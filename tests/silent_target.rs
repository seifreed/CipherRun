//! A target that accepts TCP but never answers a ClientHello (a non-TLS
//! service waiting for the client, or a hung listener) is refused up front,
//! like testssl.sh's and sslyze's connectivity checks. Before the fix a
//! default scan ran every phase to its timeout (~265 s) and then "succeeded"
//! with every protocol reported as not supported and a grade.

use cipherrun::TlsError;
use cipherrun::application::ScanRequest;
use cipherrun::application::scan_request::ScanRequestStarttls;
use cipherrun::cli::Args;
use cipherrun::scanner::Scanner;
use cipherrun::scanner::probe_status::ErrorType;
use cipherrun::utils::network::Target;
use clap::Parser;
use std::net::{IpAddr, TcpListener};
use std::time::{Duration, Instant};

/// The request a plain `cipherrun <target>` builds (the default scan), with
/// 1 s timeouts.
fn request(target: String) -> ScanRequest {
    let args = Args::try_parse_from([
        "cipherrun",
        target.as_str(),
        "--allow-private",
        "--connect-timeout",
        "1",
        "--socket-timeout",
        "1",
        "--no-retry",
    ])
    .unwrap();
    args.to_scan_request().unwrap()
}

async fn refused(request: ScanRequest) -> TlsError {
    let started = Instant::now();
    let error = Scanner::new(request)
        .unwrap()
        .run()
        .await
        .expect_err("a silent target must not be scanned");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
    error
}

#[tokio::test]
async fn default_scan_of_a_silent_target_fails_fast_with_a_timeout() {
    // The kernel accepts from the backlog; nobody ever reads or writes.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();

    let error = refused(request(format!("127.0.0.1:{port}"))).await;
    assert_eq!(
        error.to_string(),
        format!(
            "cannot connect to 127.0.0.1:{port} (connection accepted, but no reply to a TLS ClientHello; not a TLS/SSL service?)"
        )
    );
    assert!(matches!(
        error,
        TlsError::TargetUnreachable {
            timed_out: true,
            ..
        }
    ));

    // --probe-status reports the failure instead of erroring.
    let mut probe_only = request(format!("127.0.0.1:{port}"));
    probe_only.scan.prefs.probe_status = true;
    let results = Scanner::new(probe_only).unwrap().run().await.unwrap();
    let status = &results.scan_metadata.probe_status;
    assert!(!status.success);
    assert_eq!(status.error_type, Some(ErrorType::Timeout));
    assert!(results.protocols.is_empty());
    assert!(results.rating.is_none());
}

#[tokio::test]
async fn starttls_target_silent_before_the_greeting_fails_fast() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let mut smtp = request(format!("127.0.0.1:{port}"));
    smtp.starttls = ScanRequestStarttls {
        protocol: Some("smtp".to_string()),
        ..Default::default()
    };

    let error = refused(smtp).await;
    assert!(
        error
            .to_string()
            .contains("connection accepted, but no reply to the STARTTLS negotiation"),
        "{error}"
    );
    assert!(matches!(
        error,
        TlsError::TargetUnreachable {
            timed_out: true,
            ..
        }
    ));
}

fn rdp(target: String) -> ScanRequest {
    let mut request = request(target);
    request.starttls = ScanRequestStarttls {
        rdp: true,
        ..Default::default()
    };
    request
}

#[tokio::test]
async fn rdp_scan_of_a_tls_service_that_is_not_rdp_is_refused() {
    // Before the fix every phase failed its X.224 exchange in ~1 ms and the
    // scan exited 0 with every protocol Inconclusive.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    serve_tls(listener);

    let error = refused(rdp(format!("127.0.0.1:{port}"))).await;
    // OpenSSL answers the TPKT bytes with an alert and closes with unread
    // input, so the client sees the alert record or a reset.
    assert!(
        error
            .to_string()
            .contains("connection accepted, but the RDP negotiation failed: "),
        "{error}"
    );
    assert!(matches!(
        error,
        TlsError::TargetUnreachable {
            timed_out: false,
            ..
        }
    ));
}

#[tokio::test]
async fn rdp_server_refusing_tls_security_is_refused_with_its_reason() {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        // RDP_NEG_FAILURE SSL_NOT_ALLOWED_BY_SERVER (MS-RDPBCGR 2.2.1.2.2).
        let failure = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0, 0, 0, 0x03, 0, 0x08, 0, 0x02, 0, 0, 0,
        ];
        for mut stream in listener.incoming().flatten() {
            let mut request = [0u8; 19];
            if stream.read_exact(&mut request).is_ok() {
                drop(stream.write_all(&failure));
            }
        }
    });

    let error = refused(rdp(format!("127.0.0.1:{port}"))).await;
    assert!(
        error
            .to_string()
            .contains("RDP server refused TLS security: SSL_NOT_ALLOWED_BY_SERVER (0x2)"),
        "{error}"
    );
}

/// TLS server on 127.0.0.1 and a silent listener on ::1 at the same port;
/// `None` when this host has no IPv6 loopback.
fn tls_v4_silent_v6() -> Option<(u16, TcpListener)> {
    let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = v4.local_addr().unwrap().port();
    let silent_v6 = TcpListener::bind(("::1", port)).ok()?;
    serve_tls(v4);
    Some((port, silent_v6))
}

/// Answers every connection on `listener` with a TLS server (self-signed
/// Ed25519 certificate).
fn serve_tls(listener: TcpListener) {
    use openssl::ssl::{SslAcceptor, SslMethod};
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::null())
        .unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    let acceptor = std::sync::Arc::new(acceptor.build());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let acceptor = acceptor.clone();
            std::thread::spawn(move || {
                // Probes stop mid-handshake; the outcome does not matter.
                drop(acceptor.accept(stream));
            });
        }
    });
}

#[tokio::test]
async fn multi_ip_scan_reports_a_silent_address_and_scans_the_others() {
    let Some((port, _silent_v6)) = tls_v4_silent_v6() else {
        return;
    };
    let mut protocols_only = request(format!("localhost:{port}"));
    protocols_only.scan.proto.enabled = true;
    protocols_only.scan.prefs.disable_rating = true;
    let scanner = Scanner::new(protocols_only).unwrap();
    let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    scanner.set_target(Target::with_ips("localhost".to_string(), port, ips).unwrap());

    let results = scanner.run().await.unwrap();
    assert!(results.protocols.iter().any(|p| p.supported));
    let report = results.scan_metadata.multi_ip_report.as_ref().unwrap();
    assert_eq!(report.failed_scans, 1);
    let silent = &report.per_ip_results[&"::1".parse::<IpAddr>().unwrap()];
    assert!(
        silent
            .error
            .as_deref()
            .is_some_and(|error| error.contains("no reply to a TLS ClientHello")),
        "{:?}",
        silent.error
    );
}

/// An SSLv2-only server (legacy appliances, DROWN labs): an SSLv2
/// CLIENT-HELLO gets a SERVER-HELLO offering DES-CBC3-MD5, while a TLS record
/// header reads as an SSLv2 header announcing ~5.6 KB, so the TLS ClientHello
/// is never answered.
fn sslv2_only_server() -> u16 {
    use std::io::{Read, Write};
    let mut body = vec![0x04, 0x00, 0x01, 0x00, 0x02];
    let certificate = [0x30; 32];
    let cipher_spec = [0x07, 0x00, 0xC0];
    let connection_id = [0x5a; 16];
    for len in [certificate.len(), cipher_spec.len(), connection_id.len()] {
        body.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    }
    body.extend_from_slice(&certificate);
    body.extend_from_slice(&cipher_spec);
    body.extend_from_slice(&connection_id);
    let mut server_hello = vec![0x80, u8::try_from(body.len()).unwrap()];
    server_hello.extend_from_slice(&body);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let server_hello = server_hello.clone();
            std::thread::spawn(move || {
                let mut hello = [0u8; 2048];
                if matches!(stream.read(&mut hello), Ok(read) if read > 0) && hello[0] == 0x80 {
                    drop(stream.write_all(&server_hello));
                }
                while matches!(stream.read(&mut hello), Ok(read) if read > 0) {}
            });
        }
    });
    port
}

#[tokio::test]
async fn sslv2_only_server_is_scanned_not_refused() {
    let port = sslv2_only_server();
    let mut probe_only = request(format!("127.0.0.1:{port}"));
    probe_only.scan.prefs.probe_status = true;
    let results = Scanner::new(probe_only).unwrap().run().await.unwrap();
    let status = &results.scan_metadata.probe_status;
    assert!(status.success, "{status:?}");

    // The protocol scan then finds SSLv2.
    let mut protocols_only = request(format!("127.0.0.1:{port}"));
    protocols_only.scan.proto.enabled = true;
    protocols_only.scan.prefs.disable_rating = true;
    let results = Scanner::new(protocols_only).unwrap().run().await.unwrap();
    let sslv2 = results
        .protocols
        .iter()
        .find(|p| p.protocol == cipherrun::protocols::Protocol::SSLv2)
        .expect("SSLv2 result");
    assert!(sslv2.supported, "{:?}", results.protocols);
}

/// A forwarding HTTP CONNECT proxy on 127.0.0.1; returns its port and the
/// number of tunnels it opened.
async fn connect_proxy() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tunnels = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opened = tunnels.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let opened = opened.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0u8; 1];
                    if client.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    request.push(byte[0]);
                }
                let request = String::from_utf8(request).unwrap();
                let authority = request.split(' ').nth(1).unwrap().to_string();
                let Ok(mut upstream) = tokio::net::TcpStream::connect(&authority).await else {
                    drop(client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await);
                    return;
                };
                opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                drop(tokio::io::copy_bidirectional(&mut client, &mut upstream).await);
            });
        }
    });
    (port, tunnels)
}

fn proxied(target: String, proxy_port: u16) -> ScanRequest {
    let mut request = request(target);
    request.network.proxy = Some(format!("127.0.0.1:{proxy_port}"));
    request
}

#[tokio::test]
async fn silent_target_behind_a_proxy_fails_fast() {
    let (proxy_port, tunnels) = connect_proxy().await;
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();

    let error = refused(proxied(format!("127.0.0.1:{port}"), proxy_port)).await;
    assert!(
        error
            .to_string()
            .contains("connection accepted, but no reply to a TLS ClientHello"),
        "{error}"
    );
    // The TLS probe and its SSLv2 retry both went through the proxy.
    assert_eq!(tunnels.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn tls_server_behind_a_proxy_is_scanned() {
    let (proxy_port, tunnels) = connect_proxy().await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    serve_tls(listener);

    let mut probe_only = proxied(format!("127.0.0.1:{port}"), proxy_port);
    probe_only.scan.prefs.probe_status = true;
    let results = Scanner::new(probe_only).unwrap().run().await.unwrap();
    let status = &results.scan_metadata.probe_status;
    assert!(status.success, "{status:?}");
    assert!(tunnels.load(std::sync::atomic::Ordering::SeqCst) >= 2);
}
