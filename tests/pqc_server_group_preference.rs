//! Server group preference probe against local OpenSSL servers that do not
//! accept x25519 (like microsoft.com): the probe lists the server's strongest
//! classical group first, so its answer shows a real preference.

use cipherrun::pqc::PqcReadinessAssessment;
use cipherrun::pqc::group_negotiation::{classical_first_fallback, negotiate};
use cipherrun::pqc::server_group_preference::ServerGroupPreferenceVerdict as V;
use cipherrun::protocols::pq_client_hello::PqClientHelloTester;
use cipherrun::utils::network::Target;
use std::net::SocketAddr;
use std::time::Duration;

/// TLS 1.3 server offering `groups` (OpenSSL 3.5 syntax); `None` when the
/// linked OpenSSL lacks the hybrid groups.
fn server(groups: &str) -> Option<SocketAddr> {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "pq.example.test").unwrap();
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
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list(groups).ok()?;
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Some(Ok(stream)) = listener.incoming().next() {
            // The probe stops at the ServerHello, so the handshake never completes.
            assert!(acceptor.accept(stream).is_err());
        }
    });
    Some(addr)
}

async fn verdict(groups: &str) -> Option<(V, String)> {
    let addr = server(groups)?;
    let target =
        Target::with_ips("pq.example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();
    let tester = PqClientHelloTester::new(target)
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
    // Group enumeration measured P-256 and the hybrids, no x25519.
    let profile = classical_first_fallback(&[0x0017, 0x11EB, 0x11EC]).unwrap();
    let probe = negotiate(&tester, profile).await;
    let mut assessment: PqcReadinessAssessment = serde_json::from_value(serde_json::json!({
        "score": 50,
        "level": "Partial",
        "pq_safe_groups": ["SecP256r1MLKEM768", "X25519MLKEM768"],
        "quantum_vulnerable_only": false,
        "hndl_risk": true,
        "recommendations": [],
    }))
    .unwrap();
    assessment.apply_server_group_preference(probe, profile, Some(true));
    let preference = assessment.server_group_preference.unwrap();
    assert_eq!(preference.probe.client_profile, "classical-first-secp256r1");
    Some((preference.verdict, preference.detail))
}

#[tokio::test]
async fn server_without_x25519_that_follows_the_client_answers_p256() {
    let Some((verdict, detail)) = verdict("P-256:SecP256r1MLKEM768:X25519MLKEM768").await else {
        return;
    };
    assert_eq!(verdict, V::FollowsClient, "{detail}");
    assert!(detail.contains("negotiated secp256r1 (P-256)"), "{detail}");
}

#[tokio::test]
async fn server_without_x25519_that_insists_on_pq_retries_to_the_hybrid() {
    let Some((verdict, detail)) = verdict("SecP256r1MLKEM768:X25519MLKEM768 / P-256").await else {
        return;
    };
    assert_eq!(verdict, V::InsistsOnPq, "{detail}");
    assert!(detail.contains("(after HelloRetryRequest)"), "{detail}");
}
