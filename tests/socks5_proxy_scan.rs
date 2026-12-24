//! TLS scans tunnel through a SOCKS5 `--proxy`: a local fake SOCKS5 proxy in
//! front of a local TLS server sees every connection, by address for
//! `socks5://` and by name for `socks5h://`.

use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Accept TLS handshakes on a loopback port until the runtime stops.
async fn start_tls_server() -> u16 {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("test certificate should be generated");
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        certificate.signing_key.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        cipherrun::utils::rustls_provider::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the selected provider supports the default protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![certificate.cert.der().clone()], key)
    .expect("test TLS server configuration should be valid");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TLS");
    let port = listener.local_addr().expect("TLS address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    // Answer an HTTP request, so a `--headers` scan through
                    // the proxy completes its header analysis.
                    let mut buf = [0u8; 1024];
                    if matches!(tls.read(&mut buf).await, Ok(read) if read > 0) {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    port
}

/// Multi-connection no-auth SOCKS5 proxy relaying to loopback; records each
/// CONNECT destination as `host:port` (names unresolved).
async fn start_socks5_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let port = listener.local_addr().expect("proxy address").port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(relay(client, record.clone()));
        }
    });
    (port, seen)
}

async fn relay(mut client: TcpStream, seen: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    let mut methods = vec![0u8; usize::from(head[1])];
    client.read_exact(&mut methods).await?;
    client.write_all(&[5, 0]).await?;
    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let len = client.read_u8().await?;
            let mut name = vec![0u8; usize::from(len)];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Ok(()),
    };
    let port = client.read_u16().await?;
    seen.lock().unwrap().push(format!("{host}:{port}"));
    let mut upstream = TcpStream::connect(("127.0.0.1", port)).await?;
    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn scan_through(
    proxy_scheme: &str,
    target_host: &str,
    extra_args: &[&str],
) -> (String, Vec<String>) {
    let tls_port = start_tls_server().await;
    let (proxy_port, seen) = start_socks5_proxy().await;
    let proxy = format!("{proxy_scheme}://127.0.0.1:{proxy_port}");
    let target = format!("{target_host}:{tls_port}");
    let extra_args: Vec<String> = extra_args.iter().map(|arg| arg.to_string()).collect();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args([target.as_str(), "--allow-private", "-p", "--proxy", &proxy])
            .args(["--connect-timeout", "5"])
            .args(&extra_args)
            .output()
            .expect("CLI should execute")
    })
    .await
    .expect("scan task");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the proxy saw no connection: {stderr}");
    // Every connection goes to the scanned port, except the plain-HTTP
    // route (port 80) of the Observatory redirection test under `--headers`.
    assert!(
        seen.iter()
            .all(|dest| dest.ends_with(&format!(":{tls_port}")) || dest.ends_with(":80")),
        "{seen:?}"
    );
    (stdout, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_scan_tunnels_every_connection_by_address() {
    let (stdout, seen) = scan_through("socks5", "127.0.0.1", &[]).await;
    assert!(stdout.contains("TLS 1.3"), "{stdout}");
    assert!(
        seen.iter().all(|dest| dest.starts_with("127.0.0.1:")),
        "{seen:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5h_scan_sends_the_target_name_to_the_proxy() {
    let (stdout, seen) = scan_through("socks5h", "localhost", &[]).await;
    assert!(stdout.contains("TLS 1.3"), "{stdout}");
    assert!(
        seen.iter().all(|dest| dest.starts_with("localhost:")),
        "{seen:?}"
    );
}

/// `--ip` pins the address under `socks5h://` too: the proxy is asked for
/// that address (SOCKS5 ATYP IPv4), never for the name, by the gate, the
/// protocol probes, a vulnerability probe and the header request alike.
#[tokio::test(flavor = "multi_thread")]
async fn socks5h_scan_with_ip_connects_to_the_pinned_address() {
    let (stdout, seen) = scan_through(
        "socks5h",
        "localhost",
        &["--ip", "127.0.0.1", "--headers", "--heartbleed"],
    )
    .await;
    assert!(stdout.contains("TLS 1.3"), "{stdout}");
    assert!(
        seen.iter().all(|dest| dest.starts_with("127.0.0.1:")),
        "{seen:?}"
    );
}

/// `-4`/`-6` and `--resolvers` cannot be honoured when a `socks5h://` proxy
/// resolves the target name: the scan is refused before any connection,
/// unless `--ip` pins an address of the requested family.
#[tokio::test(flavor = "multi_thread")]
async fn socks5h_scan_refuses_family_and_resolver_flags_without_ip() {
    let (proxy_port, seen) = start_socks5_proxy().await;
    let proxy = format!("socks5h://127.0.0.1:{proxy_port}");
    for flags in [&["-4"][..], &["-6"], &["--resolvers", "127.0.0.1"]] {
        let proxy = proxy.clone();
        let flags: Vec<String> = flags.iter().map(|flag| flag.to_string()).collect();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_cipherrun"))
                .args(["localhost:443", "--allow-private", "-p", "--proxy", &proxy])
                .args(&flags)
                .output()
                .expect("CLI should execute")
        })
        .await
        .expect("scan task");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(
            stderr.contains("cannot be enforced") || stderr.contains("cannot be used"),
            "{stderr}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());

    let (stdout, seen) = scan_through("socks5h", "localhost", &["--ip", "127.0.0.1", "-4"]).await;
    assert!(stdout.contains("TLS 1.3"), "{stdout}");
    assert!(
        seen.iter().all(|dest| dest.starts_with("127.0.0.1:")),
        "{seen:?}"
    );
}
