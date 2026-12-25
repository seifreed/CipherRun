use super::super::{CertificateRequestScan, ClientAuthMode, ClientCAsResult, ClientCAsTester};
use crate::utils::test_support::localhost_target;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion};
use openssl::stack::Stack;
use openssl::x509::{X509, X509Name, X509NameBuilder};
use std::time::Duration;

#[derive(Clone, Copy)]
enum Key {
    Rsa,
    /// RSA, signing the handshake only with SHA-1 (a legacy server).
    RsaSha1Only,
    Ecdsa,
}

#[derive(Clone, Copy)]
enum Request {
    /// Ask for a certificate listing two CAs and refuse to go on without one.
    RequiredWithCas,
    /// Ask for a certificate without listing CAs.
    OptionalWithoutCas,
    /// Ask for a certificate without listing CAs, then reset the connection
    /// once the handshake completed, without an answer.
    OptionalThenReset,
    None,
}

fn name(entries: &[(&str, &str)]) -> X509Name {
    let mut name = X509NameBuilder::new().expect("name builder");
    for (field, value) in entries {
        name.append_entry_by_text(field, value).expect("name entry");
    }
    name.build()
}

fn self_signed(key: &PKey<Private>, subject: &X509Name) -> X509 {
    let mut cert = X509::builder().expect("x509 builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(subject).expect("subject");
    cert.set_issuer_name(subject).expect("issuer");
    cert.set_pubkey(key).expect("public key");
    cert.set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("set not before");
    cert.set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
        .expect("set not after");
    cert.sign(key, MessageDigest::sha256()).expect("sign");
    cert.build()
}

/// A local server with an RSA or ECDSA certificate, capped at `max_version`,
/// that answers `connections` handshakes and requests a client certificate as
/// `request` says.
fn spawn_server(
    key: Key,
    min_version: SslVersion,
    max_version: SslVersion,
    request: Request,
    connections: usize,
) -> u16 {
    let pkey = match key {
        Key::Rsa | Key::RsaSha1Only => {
            PKey::from_rsa(Rsa::generate(2048).expect("RSA key")).expect("RSA pkey")
        }
        Key::Ecdsa => {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
            PKey::from_ec_key(EcKey::generate(&group).expect("EC key")).expect("EC pkey")
        }
    };
    let cert = self_signed(&pkey, &name(&[("CN", "localhost")]));
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&pkey).expect("private key");
    acceptor.set_certificate(&cert).expect("certificate");
    if matches!(key, Key::RsaSha1Only) {
        acceptor.set_security_level(0);
        acceptor
            .set_sigalgs_list("RSA+SHA1")
            .expect("SHA-1 sigalgs");
    }
    if min_version == SslVersion::TLS1 {
        // A legacy server: TLS 1.0 needs security level 0 in OpenSSL 3.
        acceptor.set_security_level(0);
        acceptor.clear_options(openssl::ssl::SslOptions::NO_TLSV1);
        acceptor
            .set_cipher_list("ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0")
            .expect("legacy suite");
    }
    acceptor
        .set_min_proto_version(Some(min_version))
        .expect("floor");
    acceptor
        .set_max_proto_version(Some(max_version))
        .expect("ceiling");
    match request {
        Request::RequiredWithCas => {
            let mut cas = Stack::new().expect("CA name stack");
            cas.push(name(&[
                ("C", "US"),
                ("O", "Acme Corp"),
                ("CN", "Acme Client CA"),
            ]))
            .expect("first CA");
            cas.push(name(&[("O", "Beta, Inc"), ("CN", "Beta CA")]))
                .expect("second CA");
            acceptor.set_client_ca_list(cas);
            acceptor.set_verify_callback(
                SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                |_, _| true,
            );
        }
        Request::OptionalWithoutCas | Request::OptionalThenReset => {
            acceptor.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        }
        Request::None => {}
    }
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("read timeout");
            // A probe without a client certificate is refused by servers that
            // require one; that refusal is what the probe observes.
            match acceptor.accept(stream) {
                Ok(tls) if matches!(request, Request::OptionalThenReset) => {
                    socket2::SockRef::from(tls.get_ref())
                        .set_linger(Some(Duration::ZERO))
                        .expect("linger");
                }
                Ok(mut tls) => {
                    // Outlast the probe's wait for a refusal: silence accepts.
                    tls.get_ref()
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .expect("read timeout");
                    let mut byte = [0u8; 1];
                    let _ = std::io::Read::read(&mut tls, &mut byte);
                }
                Err(openssl::ssl::HandshakeError::Failure(mut refused)) => {
                    // Close after the alert as a server that read the
                    // client's flight does: closing with its Finished unread
                    // resets the connection, and Winsock discards the alert
                    // a reset follows.
                    let stream = refused.get_mut();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let _ = std::io::copy(stream, &mut std::io::sink());
                }
                Err(_) => {}
            }
        }
    });
    port
}

async fn enumerate(port: u16) -> ClientCAsResult {
    ClientCAsTester::new(localhost_target(port))
        .enumerate_client_cas()
        .await
        .expect("client CA enumeration should not fail")
}

fn assert_two_cas(result: &ClientCAsResult) {
    assert!(result.requires_client_auth);
    // The server refuses a handshake without a certificate.
    assert_eq!(result.client_auth, Some(ClientAuthMode::Required));
    assert!(result.client_certificate_required());
    assert_eq!(result.client_auth_label(), "required");
    assert!(!result.inconclusive);
    let names: Vec<_> = result
        .cas
        .iter()
        .map(|ca| ca.distinguished_name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "CN=Acme Client CA,O=Acme Corp,C=US",
            "CN=Beta CA,O=Beta\\, Inc"
        ]
    );
    assert_eq!(result.cas[0].organization.as_deref(), Some("Acme Corp"));
    assert_eq!(result.cas[1].common_name.as_deref(), Some("Beta CA"));
}

#[tokio::test]
async fn tls13_only_rsa_server_requesting_client_auth_lists_its_cas() {
    let port = spawn_server(
        Key::Rsa,
        SslVersion::TLS1_3,
        SslVersion::TLS1_3,
        Request::RequiredWithCas,
        2,
    );
    assert_two_cas(&enumerate(port).await);
}

#[tokio::test]
async fn tls13_only_ecdsa_server_requesting_client_auth_without_cas_is_detected() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1_3,
        SslVersion::TLS1_3,
        Request::OptionalWithoutCas,
        2,
    );
    let result = enumerate(port).await;
    assert!(result.requires_client_auth);
    assert!(!result.inconclusive);
    assert!(result.cas.is_empty());
    // It completes the handshake without one.
    assert_eq!(result.client_auth, Some(ClientAuthMode::Optional));
    assert!(!result.client_certificate_required());
}

/// A TLS 1.3 server that resets the connection once the handshake without a
/// certificate completed neither refused the client with an alert nor
/// accepted it: whether it requires a certificate is unknown, not optional.
#[tokio::test]
async fn a_reset_after_a_tls13_handshake_leaves_client_auth_unknown() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1_3,
        SslVersion::TLS1_3,
        Request::OptionalThenReset,
        2,
    );
    let result = enumerate(port).await;
    assert!(result.requires_client_auth);
    assert_eq!(result.client_auth, None);
    assert_eq!(
        result.client_auth_label(),
        "requested (whether required is unknown)"
    );
}

/// A TLS 1.2 server asks for a certificate in the clear flight the raw
/// probe reads; a second, OpenSSL handshake without one tells optional from
/// required.
#[tokio::test]
async fn tls12_server_requesting_an_optional_certificate_is_optional() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        Request::OptionalWithoutCas,
        2,
    );
    let result = enumerate(port).await;
    assert!(result.requires_client_auth);
    assert_eq!(result.client_auth, Some(ClientAuthMode::Optional));
    assert_eq!(result.client_auth_label(), "optional");
}

/// When the OpenSSL handshake cannot run after the raw probe saw the
/// request (the server accepts one connection only), whether it insists on
/// a certificate is unknown, not "optional".
#[tokio::test]
async fn a_request_whose_refusal_could_not_be_probed_is_requested_only() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        Request::RequiredWithCas,
        1,
    );
    let result = enumerate(port).await;
    assert!(result.requires_client_auth);
    assert_eq!(result.client_auth, None);
    assert_eq!(
        result.client_auth_label(),
        "requested (whether required is unknown)"
    );
    assert_eq!(result.cas.len(), 2);
}

#[tokio::test]
async fn tls13_capable_ecdsa_server_requesting_client_auth_lists_its_cas() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1_2,
        SslVersion::TLS1_3,
        Request::RequiredWithCas,
        2,
    );
    assert_two_cas(&enumerate(port).await);
}

#[tokio::test]
async fn tls12_only_ecdsa_server_requesting_client_auth_lists_its_cas() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        Request::RequiredWithCas,
        2,
    );
    assert_two_cas(&enumerate(port).await);
}

#[tokio::test]
async fn tls12_only_rsa_server_requesting_client_auth_lists_its_cas() {
    let port = spawn_server(
        Key::Rsa,
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        Request::RequiredWithCas,
        2,
    );
    assert_two_cas(&enumerate(port).await);
}

/// Regression: the OpenSSL fallback used OpenSSL's default policy, which
/// refuses SHA-1 handshake signatures, so a legacy server signing only with
/// SHA-1 (it refuses the raw probe, which offers SHA-2 only) came out
/// inconclusive.
#[tokio::test]
async fn sha1_signing_server_requesting_client_auth_lists_its_cas() {
    let port = spawn_server(
        Key::RsaSha1Only,
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        Request::RequiredWithCas,
        2,
    );
    assert_two_cas(&enumerate(port).await);
}

/// Regression: the OpenSSL fallback required TLS 1.2 and OpenSSL's default
/// policy, so a TLS 1.0-only server (which refuses the raw TLS 1.2 probe)
/// asking for a client certificate came out inconclusive.
#[tokio::test]
async fn tls10_only_ecdsa_server_requesting_client_auth_lists_its_cas() {
    let port = spawn_server(
        Key::Ecdsa,
        SslVersion::TLS1,
        SslVersion::TLS1,
        Request::RequiredWithCas,
        2,
    );
    assert_two_cas(&enumerate(port).await);
}

#[tokio::test]
async fn servers_not_requesting_client_auth_are_a_definitive_negative() {
    for (min, max) in [
        (SslVersion::TLS1_2, SslVersion::TLS1_2),
        (SslVersion::TLS1_3, SslVersion::TLS1_3),
    ] {
        let port = spawn_server(Key::Ecdsa, min, max, Request::None, 2);
        let result = enumerate(port).await;
        assert_eq!(result.client_auth_required(), Some(false));
        assert_eq!(result.client_auth, Some(ClientAuthMode::None));
        assert_eq!(result.client_auth_label(), "none");
        assert!(result.cas.is_empty());
    }
}

async fn connect(port: u16) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("probe should connect")
}

#[tokio::test]
async fn openssl_probe_reports_a_request_the_server_then_refuses() {
    let port = spawn_server(
        Key::Rsa,
        SslVersion::TLS1_2,
        SslVersion::TLS1_2,
        Request::RequiredWithCas,
        1,
    );
    let stream = connect(port).await;
    let (scan, logs) = tokio::task::spawn_blocking(move || {
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let scan =
            super::probe_certificate_request(stream, Some("localhost"), Duration::from_secs(5));
        drop(guard);
        (scan, logs)
    })
    .await
    .expect("probe task");
    let scan = scan.expect("probe should run");
    assert!(matches!(
        scan,
        CertificateRequestScan::RequestedDer { names: Ok(names), refused_without_certificate: Some(true) }
            if names.len() == 2
    ));
    // The refusal names the TLS alert (RFC 5246 §7.2: handshake_failure).
    let logs = String::from_utf8(logs.lock().expect("logs").clone()).expect("UTF-8 logs");
    let refusal: serde_json::Value = logs
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON log line"))
        .find(|event| event["fields"]["event_name"] == "client_cas.openssl.refusal")
        .unwrap_or_else(|| panic!("no refusal event in {logs}"));
    assert_eq!(refusal["fields"]["alert"], 40, "{refusal}");
}

#[tokio::test]
async fn openssl_probe_is_incomplete_when_the_peer_closes_before_answering() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let server = tokio::spawn(async move { drop(listener.accept().await) });
    let tester = ClientCAsTester::new(localhost_target(port));
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let scan = tester
        .openssl_certificate_request(addr, Duration::from_secs(5), Duration::from_secs(5))
        .await
        .expect("a closed peer is not a probe error");
    server.await.expect("listener task");
    assert!(matches!(scan, CertificateRequestScan::Incomplete));
}

#[tokio::test]
async fn openssl_probe_fails_on_bad_sni_and_is_incomplete_without_a_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener address");
    let tester =
        ClientCAsTester::new(localhost_target(addr.port())).with_sni(Some("x".repeat(300)));
    let scan = tester
        .openssl_certificate_request(addr, Duration::from_secs(5), Duration::from_secs(5))
        .await;
    assert!(scan.is_err(), "an SNI OpenSSL cannot send is a probe error");

    drop(listener);
    let scan = ClientCAsTester::new(localhost_target(addr.port()))
        .openssl_certificate_request(addr, Duration::from_secs(5), Duration::from_secs(5))
        .await
        .expect("a refused connection is not a probe error");
    assert!(matches!(scan, CertificateRequestScan::Incomplete));
}

/// The client certificate callback only records into the slot the probe sets
/// up; on any other handshake it records nothing and still sends no
/// certificate.
#[test]
fn certificate_callback_records_nothing_without_a_capture_slot() {
    use foreign_types_shared::ForeignType;
    let index = super::capture_index().expect("capture index");
    let context = openssl::ssl::SslContext::builder(SslMethod::tls_client())
        .expect("context builder")
        .build();
    let ssl = openssl::ssl::Ssl::new(&context).expect("ssl");
    let answer =
        super::record_certificate_request(ssl.as_ptr(), std::ptr::null_mut(), std::ptr::null_mut());
    assert_eq!(answer, 0, "no client certificate is sent");
    assert!(ssl.ex_data(index).is_none(), "nothing is recorded");
}

/// HTTP CONNECT proxy that tunnels `connections` requests to the local
/// `upstream` port, whatever they ask for, and returns the request lines.
fn spawn_forwarding_proxy(
    upstream: u16,
    connections: usize,
) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("proxy should bind");
    listener.set_nonblocking(true).expect("nonblocking proxy");
    let port = listener.local_addr().expect("proxy address").port();
    let task = tokio::spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).expect("tokio proxy");
        let mut requests = Vec::new();
        for _ in 0..connections {
            let (socket, _) = listener.accept().await.expect("proxy should accept");
            let mut client = BufReader::new(socket);
            let mut request = String::new();
            client.read_line(&mut request).await.expect("CONNECT line");
            let mut header = String::new();
            while header != "\r\n" {
                header.clear();
                client.read_line(&mut header).await.expect("CONNECT header");
            }
            requests.push(request.trim_end().to_string());
            let mut client = client.into_inner();
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .expect("CONNECT reply");
            let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", upstream))
                .await
                .expect("upstream should accept");
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
        requests
    });
    (port, task)
}

/// Behind `--proxy` both the raw TLS 1.2 probe and the OpenSSL fallback must
/// tunnel through the proxy: TEST-NET-1 (192.0.2.1) is only reachable there.
#[tokio::test]
async fn both_client_ca_probes_go_through_the_configured_proxy() {
    let upstream = spawn_server(
        Key::Rsa,
        SslVersion::TLS1_3,
        SslVersion::TLS1_3,
        Request::RequiredWithCas,
        2,
    );
    let (proxy_port, proxy) = spawn_forwarding_proxy(upstream, 2);
    let target = crate::utils::network::Target::with_ips(
        "localhost".to_string(),
        443,
        vec!["192.0.2.1".parse().expect("TEST-NET-1 address")],
    )
    .expect("target");
    let result = crate::utils::network_runtime::scope_proxy(
        Some(format!("http://127.0.0.1:{proxy_port}")),
        async {
            ClientCAsTester::new(target)
                .enumerate_client_cas_with_timeouts(
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    Duration::from_secs(2),
                )
                .await
        },
    )
    .await
    .expect("client CA enumeration should not fail");
    assert_two_cas(&result);
    let requests = proxy.await.expect("proxy task");
    assert_eq!(
        requests,
        [
            "CONNECT 192.0.2.1:443 HTTP/1.1",
            "CONNECT 192.0.2.1:443 HTTP/1.1"
        ]
    );
}

/// Regression: a server that resets the connection before the probe set its
/// socket timeouts made macOS refuse them with EINVAL, so the probe failed
/// with a local error (and the enumeration with it) instead of reading the
/// reset as a handshake that did not complete.
#[tokio::test]
async fn a_connection_reset_before_the_probe_starts_is_an_incomplete_handshake() {
    let stream = crate::utils::test_support::connection_reset_after(b"");
    stream.set_nonblocking(true).expect("non-blocking");
    let stream = tokio::net::TcpStream::from_std(stream).expect("tokio stream");
    let scan = super::probe_certificate_request(stream, Some("localhost"), Duration::from_secs(2))
        .expect("a reset is the server's answer, not a probe failure");
    assert!(matches!(scan, CertificateRequestScan::Incomplete));
}
