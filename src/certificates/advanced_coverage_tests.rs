use std::sync::Arc;
use std::time::Duration;

use super::CertificateAdvancedTester;
use crate::utils::network::Target;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::{X509Builder, X509NameBuilder, extension::SubjectAlternativeName};
use tokio::net::TcpListener;

#[cfg_attr(coverage_nightly, coverage(off))]
async fn spawn_local_tls_server(
    expected_connections: usize,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<usize>) {
    let key = PKey::from_rsa(Rsa::generate(2048).expect("RSA key should generate"))
        .expect("private key should build");
    let mut name = X509NameBuilder::new().expect("name builder should initialize");
    name.append_entry_by_text("CN", "localhost")
        .expect("common name should be valid");
    let name = name.build();
    let mut certificate = X509Builder::new().expect("certificate builder should initialize");
    certificate
        .set_subject_name(&name)
        .expect("subject should be set");
    certificate
        .set_issuer_name(&name)
        .expect("issuer should be set");
    certificate
        .set_pubkey(&key)
        .expect("public key should be set");
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).expect("start time should be valid"))
        .expect("start time should be set");
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).expect("end time should be valid"))
        .expect("end time should be set");
    let mut san = SubjectAlternativeName::new();
    san.dns("localhost").ip("127.0.0.1").ip("::1");
    let san = san
        .build(&certificate.x509v3_context(None, None))
        .expect("subject alternative names should be valid");
    certificate
        .append_extension(san)
        .expect("subject alternative names should be added");
    certificate
        .sign(&key, MessageDigest::sha256())
        .expect("certificate should be signed");

    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls())
        .expect("TLS acceptor should initialize");
    acceptor
        .set_private_key(&key)
        .expect("server private key should be set");
    acceptor
        .set_certificate(&certificate.build())
        .expect("server certificate should be set");
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .expect("TLS 1.3 maximum should be set");
    acceptor
        .check_private_key()
        .expect("server key should match certificate");
    let acceptor = Arc::new(acceptor.build());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test server should bind");
    let address = listener.local_addr().expect("local address should exist");
    let server = tokio::spawn(async move {
        let mut accepted = 0;
        for _ in 0..expected_connections {
            let Ok(Ok((socket, _))) =
                tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
            else {
                break;
            };
            let acceptor = acceptor.clone();
            let handshake = tokio::task::spawn_blocking(move || {
                let stream = socket.into_std().expect("socket should convert");
                stream
                    .set_nonblocking(false)
                    .expect("server socket should be blocking");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("server read timeout should be set");
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .expect("server write timeout should be set");
                acceptor.accept(stream)
            })
            .await;
            if matches!(handshake, Ok(Ok(_))) {
                accepted += 1;
            }
        }
        accepted
    });

    (address, server)
}

#[tokio::test]
async fn advanced_certificate_probes_run_against_local_tls() {
    let (address, server) = spawn_local_tls_server(12).await;
    let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
        .expect("loopback target should be valid");
    let tester = CertificateAdvancedTester::new(target);

    let delegated = tester
        .test_delegated_credentials()
        .await
        .expect("peer certificate should be analyzed");
    assert!(!delegated.credential_observed);
    assert_eq!(delegated.status, "not_observed");

    let compression = tester
        .test_certificate_compression()
        .await
        .expect("TLS 1.3 certificate compression probe should complete");
    assert!(compression.inconclusive);
    assert!(!compression.compression_supported);

    let selected_cipher = tester
        .test_cipher_selection(&["ECDHE-RSA-AES128-GCM-SHA256"])
        .await
        .expect("a supported TLS 1.2 cipher should be negotiated");
    assert_eq!(selected_cipher, "ECDHE-RSA-AES128-GCM-SHA256");

    let cipher_order = tester
        .test_cipher_order_enforcement()
        .await
        .expect("cipher-order analysis should complete");
    assert_eq!(cipher_order.test_results.len(), 4);

    let certificates = tester
        .test_multiple_certificates()
        .await
        .expect("certificate analysis should complete");
    assert_eq!(certificates.certificates_count, 1);
    assert!(!certificates.virtual_hosts_detected);
    assert!(
        certificates.certificates[0]
            .san_entries
            .contains(&"DNS:localhost".to_string())
    );
    assert!(
        certificates.certificates[0]
            .san_entries
            .contains(&"IP:127.0.0.1".to_string())
    );

    assert!(server.await.expect("test server should finish") > 0);
}
