use std::sync::Arc;
use std::time::Duration;

use super::{
    CertificateAdvancedTester, DelegatedCredentialRole, complete_peer_certificate_capture,
};
use crate::utils::network::Target;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::{X509Builder, X509NameBuilder, extension::SubjectAlternativeName};
use tokio::net::TcpListener;

#[test]
fn delegated_credential_transcript_ignores_non_certificate_messages() {
    let transcript = [2, 0, 0, 0]; // an empty ServerHello handshake message
    let analysis = super::analyze_delegated_credential_tls_transcript(
        &transcript,
        DelegatedCredentialRole::Server,
    )
    .expect("a transcript without Certificate messages should parse");

    assert!(analysis.is_none());
}

#[test]
fn delegated_credential_transcript_ignores_other_certificate_extensions() {
    let mut transcript = vec![11, 0, 0, 13]; // Certificate handshake message
    transcript.extend_from_slice(&[
        0, // empty certificate request context
        0, 0, 9, // one CertificateEntry
        0, 0, 0, // empty certificate bytes
        0, 4, // one extension
        0, 43, 0, 0, // supported_versions with empty data
    ]);

    let analysis = super::analyze_delegated_credential_tls_transcript(
        &transcript,
        DelegatedCredentialRole::Server,
    )
    .expect("a certificate with unrelated extensions should parse");

    assert!(analysis.is_none());
}

#[test]
fn missing_peer_certificate_returns_a_diagnostic_error() {
    let error = complete_peer_certificate_capture(None, Vec::new())
        .expect_err("a successful TLS handshake without a peer certificate must fail");

    assert!(error.to_string().contains("No certificate presented"));
}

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
            .iter()
            .any(|i: &String| i == "DNS:localhost")
    );
    assert!(
        certificates.certificates[0]
            .san_entries
            .iter()
            .any(|i: &String| i == "IP:127.0.0.1")
    );

    assert!(server.await.expect("test server should finish") > 0);
}

#[tokio::test]
async fn certificate_task_outcomes_and_missing_certificate_compression_are_observable() {
    let value = super::map_advanced_task_result(Ok(Ok(7_u8)), "fixture")
        .expect("successful blocking task should preserve its value");
    assert_eq!(value, 7);

    let task = tokio::spawn(async {});
    task.abort();
    let join_error = task.await.expect_err("aborted task should fail to join");
    let error = super::map_advanced_task_result::<()>(Err(join_error), "certificate compression")
        .expect_err("failed blocking task should map to an application error");
    assert!(
        error
            .to_string()
            .contains("certificate compression task failed")
    );

    let analysis = super::analyze_peer_certificate_compression(None)
        .expect("certificate-free result should be inconclusive");
    assert!(!analysis.compression_supported);
    assert!(analysis.inconclusive);
    assert_eq!(analysis.details, "No certificate presented");

    assert!(matches!(
        super::negotiated_cipher_name(None),
        Err(crate::TlsError::InvalidHandshake { details }) if details == "No cipher negotiated"
    ));
    assert_eq!(super::format_ip_address(&[127, 0, 0, 1]), "IP:127.0.0.1");
    assert_eq!(
        super::format_ip_address(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]),
        "IP:aabbccddee"
    );
}

#[tokio::test]
async fn cipher_selection_reports_tls_handshake_failure() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let address = listener.local_addr().expect("local address should exist");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("client should connect");
        drop(socket);
    });

    let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
        .expect("loopback target should be valid");
    let error = CertificateAdvancedTester::new(target)
        .test_cipher_selection(&["ECDHE-RSA-AES128-GCM-SHA256"])
        .await
        .expect_err("a peer that closes during TLS negotiation should fail");

    server.await.expect("fixture server should finish");
    assert!(error.to_string().contains("Connection failed"));
}

#[test]
fn delegated_credential_analyzes_certificate_entry_extension() {
    let key = PKey::from_rsa(Rsa::generate(2048).expect("test key should generate"))
        .expect("private key should build");
    let mut name = X509NameBuilder::new().expect("name builder should initialize");
    name.append_entry_by_text("CN", "delegated-credential.example.test")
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
    certificate
        .sign(&key, MessageDigest::sha256())
        .expect("certificate should be signed");
    let certificate = certificate.build();
    let certificate_der = certificate
        .to_der()
        .expect("certificate should encode as DER");

    let extension = [
        0, 0, 0, 60, // valid_time
        0x04, 0x03, // ecdsa_secp256r1_sha256 credential key
        0, 0, 3, 1, 2, 3, // public key opaque vector
        0x99, 0x99, // unsupported delegation signature scheme
        0, 2, 4, 5, // signature opaque vector
    ];
    let mut entry = Vec::new();
    entry.extend_from_slice(&(certificate_der.len() as u32).to_be_bytes()[1..]);
    entry.extend_from_slice(&certificate_der);
    entry.extend_from_slice(&((extension.len() + 4) as u16).to_be_bytes());
    entry.extend_from_slice(&super::DELEGATED_CREDENTIAL_EXTENSION_TYPE.to_be_bytes());
    entry.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    entry.extend_from_slice(&extension);

    let mut body = vec![0]; // empty certificate_request_context
    body.extend_from_slice(&(entry.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&entry);
    let mut transcript = vec![11]; // TLS HandshakeType::certificate
    transcript.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    transcript.extend_from_slice(&body);

    let analysis = super::analyze_delegated_credentials_from_transcript(
        &certificate,
        &[(super::TLS_1_3_VERSION, transcript)],
    )
    .expect("delegated-credential extension should be found and analyzed");
    assert!(analysis.credential_observed);
    assert!(analysis.structurally_valid);
    assert_eq!(analysis.status, "observed");
}
