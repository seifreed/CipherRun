//! Header requests to servers rustls cannot negotiate with, repeated through
//! OpenSSL with the suites current browsers offer.

use super::*;
use crate::utils::test_support::localhost_target;
use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVersion};
use std::io::{Read, Write};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

/// TLS server limited to `min..=max` and `ciphers` (OpenSSL names), with a
/// certificate for localhost and 127.0.0.1, answering every request with
/// `response`. Returns its port, certificate PEM and the request heads seen.
fn spawn_openssl_server(
    min: SslVersion,
    max: SslVersion,
    ciphers: &str,
    response: &'static [u8],
) -> (u16, String, Arc<Mutex<Vec<String>>>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&openssl::x509::X509::from_pem(cert.cert.pem().as_bytes()).unwrap())
        .unwrap();
    let key = cert.signing_key.serialize_pem();
    acceptor
        .set_private_key(&openssl::pkey::PKey::private_key_from_pem(key.as_bytes()).unwrap())
        .unwrap();
    acceptor.set_security_level(0);
    acceptor.clear_options(SslOptions::NO_TLSV1 | SslOptions::NO_TLSV1_1);
    acceptor.set_min_proto_version(Some(min)).unwrap();
    acceptor.set_max_proto_version(Some(max)).unwrap();
    acceptor.set_cipher_list(ciphers).unwrap();
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let Ok(mut tls) = acceptor.accept(socket) else {
                continue;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && tls.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            drop(tls.write_all(response));
            drop(tls.shutdown());
        }
    });
    (port, cert.cert.pem(), requests)
}

/// A TLS 1.2 server offering only ECDHE-ECDSA-AES128-SHA, a CBC suite every
/// current browser offers and rustls does not.
fn spawn_cbc_server(response: &'static [u8]) -> (u16, String, Arc<Mutex<Vec<String>>>) {
    spawn_openssl_server(
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        "ECDHE-ECDSA-AES128-SHA",
        response,
    )
}

/// An HTTP CONNECT proxy relaying every tunnel to 127.0.0.1; returns its port
/// and the CONNECT authorities it was asked for.
async fn spawn_relaying_connect_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let authorities = Arc::new(Mutex::new(Vec::new()));
    let seen = authorities.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).await.unwrap_or(0) == 1
                {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let authority = head.split(' ').nth(1).unwrap_or_default().to_string();
                seen.lock().unwrap().push(authority.clone());
                let target_port = authority.rsplit(':').next().unwrap_or_default().to_string();
                let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(format!("127.0.0.1:{target_port}")).await
                else {
                    return;
                };
                drop(
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await,
                );
                drop(tokio::io::copy_bidirectional(&mut client, &mut upstream).await);
            });
        }
    });
    (port, authorities)
}

fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn analyzer(port: u16) -> HeaderAnalyzer {
    let mut analyzer = super::tests::test_analyzer(localhost_target(port));
    analyzer.http_port = closed_port();
    analyzer
}

const CHUNKED_HTML: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\nTransfer-Encoding: chunked\r\n\r\n28\r\n<meta name=referrer content=no-referrer>\r\n2a;ext=1\r\n<script src=http://cdn.test/a.js></script>\r\n0\r\n\r\n";

fn observatory_result(result: &HeaderAnalysisResult, test: &str) -> String {
    let found = result.observatory_tests.iter().find(|t| t.test == test);
    found.map(|t| t.result.clone()).unwrap_or_default()
}

/// Regression: rustls has no CBC suites, so the header check failed on a
/// TLS 1.2 server offering only CBC suites, which every browser opens.
#[tokio::test]
async fn headers_of_a_cbc_only_server_are_fetched_through_openssl() {
    let (port, _, requests) = spawn_cbc_server(CHUNKED_HTML);
    let result = analyzer(port)
        .analyze()
        .await
        .expect("a CBC-only server must serve its headers");
    assert_eq!(result.http_status_code, Some(200));
    assert_eq!(
        result.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    // The chunked body was decoded and fed to the HTML tests.
    assert_eq!(
        observatory_result(&result, "subresource-integrity"),
        "sri-not-implemented-and-external-scripts-not-loaded-securely"
    );
    assert_eq!(
        observatory_result(&result, "referrer-policy"),
        "referrer-policy-private"
    );
    let requests = requests.lock().unwrap().clone();
    let get = requests.iter().find(|r| r.starts_with("GET / ")).unwrap();
    assert!(get.contains(&format!("host: localhost:{port}")), "{get}");
    assert!(
        get.contains(&format!("accept: {OBSERVATORY_ACCEPT}")),
        "{get}"
    );
    assert!(
        requests.iter().any(|r| r.starts_with("OPTIONS / ")),
        "the CORS preflight is sent through OpenSSL too: {requests:?}"
    );
}

/// Browsers no longer accept TLS 1.0, so a TLS 1.0-only server still has no
/// header grade; the error names both attempts.
#[tokio::test]
async fn a_server_no_browser_can_open_still_fails_the_header_check() {
    let (port, _, _) = spawn_openssl_server(
        SslVersion::TLS1,
        SslVersion::TLS1,
        "ECDHE-ECDSA-AES128-SHA",
        b"HTTP/1.1 200 OK\r\n\r\n",
    );
    let error = analyzer(port).analyze().await.unwrap_err().to_string();
    assert!(error.contains("through OpenSSL"), "{error}");
    assert!(error.contains("OpenSSL handshake failed"), "{error}");
}

/// Behind an HTTP proxy the fallback CONNECTs to the host reqwest asked
/// for, or to the pinned address when the request tunnels itself.
#[tokio::test]
async fn cbc_only_server_is_reached_through_an_http_proxy() {
    let (port, _, _) = spawn_cbc_server(b"HTTP/1.1 204 No Content\r\nServer: cbc\r\n\r\n");
    let (proxy_port, authorities) = spawn_relaying_connect_proxy().await;
    let proxy = Some(format!("http://127.0.0.1:{proxy_port}"));

    let result = network_runtime::scope_proxy(proxy.clone(), analyzer(port).analyze())
        .await
        .expect("headers through the proxy");
    assert_eq!(result.server_hostname.as_deref(), Some("cbc"));
    assert!(
        authorities
            .lock()
            .unwrap()
            .contains(&format!("localhost:{port}")),
        "{authorities:?}"
    );

    let pinned = analyzer(port).with_pinned_address(true);
    let result = network_runtime::scope_proxy(proxy, pinned.analyze())
        .await
        .expect("pinned headers through the proxy tunnel");
    assert_eq!(result.http_status_code, Some(204));
    assert!(
        authorities
            .lock()
            .unwrap()
            .contains(&format!("127.0.0.1:{port}")),
        "{authorities:?}"
    );
}

/// An https hop of the `redirection` route is verified through OpenSSL as
/// through rustls: trusted with the test root, retried unverified otherwise.
#[tokio::test]
async fn cbc_only_route_hops_are_verified_through_openssl() {
    let (port, root, _) = spawn_cbc_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let url = reqwest::Url::parse(&format!("https://localhost:{port}/")).unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], port));

    let mut trusted = analyzer(port);
    trusted.route_root_pem = Some(root.into_bytes());
    let (meta, verified) = trusted
        .fetch_route_address(&url, "localhost", address, None)
        .await
        .unwrap();
    assert_eq!((meta.status_code, verified), (200, true));

    // The platform trust store does not know the self-signed certificate.
    let (meta, verified) = analyzer(port)
        .fetch_route_address(&url, "localhost", address, None)
        .await
        .unwrap();
    assert_eq!((meta.status_code, verified), (200, false));

    let (proxy_port, _) = spawn_relaying_connect_proxy().await;
    let proxy =
        crate::utils::proxy::ProxyConfig::parse(&format!("http://127.0.0.1:{proxy_port}")).unwrap();
    let mut tunnelled = analyzer(port).with_pinned_address(true);
    tunnelled.route_root_pem = trusted.route_root_pem.clone();
    let (meta, verified) = tunnelled
        .fetch_route_address(&url, "localhost", address, Some(&proxy))
        .await
        .unwrap();
    assert_eq!((meta.status_code, verified), (200, true));
}

#[test]
fn route_verifier_rejects_an_unparsable_root() {
    let mut analyzer = analyzer(1);
    analyzer.route_root_pem =
        Some(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec());
    assert!(analyzer.route_verifier().is_err());
    analyzer.route_root_pem = Some(Vec::new());
    let error = analyzer.route_verifier().err().unwrap().to_string();
    assert!(error.contains("Failed to fetch headers"), "{error}");
}

#[test]
fn legacy_connect_follows_the_request_it_repeats() {
    use super::super::legacy_tls::Connect;
    let proxy = crate::utils::proxy::ProxyConfig::parse("http://127.0.0.1:3128").unwrap();
    let pinned = SocketAddr::from(([192, 0, 2, 1], 8443));
    assert!(matches!(
        legacy_connect(Some(&proxy), "example.test", 443, Some(pinned)),
        Ok(Connect::Proxy {
            host: "example.test",
            ..
        })
    ));
    assert!(matches!(
        legacy_connect(None, "example.test", 443, Some(pinned)),
        Ok(Connect::Direct(address)) if address == pinned
    ));
    assert!(matches!(
        legacy_connect(None, "::1", 8443, None),
        Ok(Connect::Direct(address)) if address == SocketAddr::from((Ipv6Addr::LOCALHOST, 8443))
    ));
    let error = legacy_connect(None, "example.test", 443, None)
        .err()
        .unwrap();
    assert!(error.to_string().contains("no address"), "{error}");
}

#[test]
fn only_negotiation_failures_are_repeated_through_openssl() {
    use std::io::{Error, ErrorKind};
    let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
    let wrapped = crate::error::TlsError::from(Error::new(ErrorKind::InvalidData, alert));
    assert!(rustls_could_not_negotiate(&wrapped));
    let certificate = Error::new(
        ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    );
    assert!(!rustls_could_not_negotiate(&certificate));
    for (kind, expected) in [
        (ErrorKind::UnexpectedEof, true),
        (ErrorKind::ConnectionReset, true),
        (ErrorKind::ConnectionAborted, true),
        (ErrorKind::ConnectionRefused, false),
        (ErrorKind::TimedOut, false),
    ] {
        assert_eq!(rustls_could_not_negotiate(&Error::from(kind)), expected);
    }
    let other = crate::error::TlsError::Other("x".into());
    assert!(!rustls_could_not_negotiate(&other));
}
