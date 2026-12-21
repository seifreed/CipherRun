use super::*;
use crate::pqc::{PqcLevel, PqcReadinessAssessment};
use crate::protocols::pq_client_hello::HelloProbeKind;
use crate::utils::network::Target;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::time::Duration;

/// Local OpenSSL TLS 1.3 server offering `groups` (OpenSSL groups-list
/// syntax), optionally behind an SMTP STARTTLS dialogue. `None` when the
/// linked OpenSSL cannot offer the groups.
fn openssl_server(groups: &str, smtp: bool) -> Option<SocketAddr> {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

    let key = openssl::pkey::PKey::generate_ed25519().expect("key should generate");
    let mut name = openssl::x509::X509NameBuilder::new().expect("name should build");
    name.append_entry_by_text("CN", "mx.example.test")
        .expect("CN should be set");
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().expect("certificate should build");
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::null())
        .unwrap();
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list(groups).ok()?;
    let acceptor = acceptor.build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("address should exist");
    std::thread::spawn(move || {
        let Some(Ok(mut stream)) = listener.incoming().next() else {
            return;
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        if smtp {
            stream.write_all(b"220 mx.example.test ESMTP\r\n").unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("EHLO "), "{line}");
            stream
                .write_all(b"250-mx.example.test\r\n250 STARTTLS\r\n")
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "STARTTLS\r\n");
            stream
                .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                .unwrap();
        }
        // The probe stops at the ServerHello, so the handshake never completes.
        let _ = acceptor.accept(stream);
    });
    Some(addr)
}

fn tester(addr: SocketAddr, smtp: bool) -> PqClientHelloTester {
    let target = Target::with_ips("mx.example.test".to_string(), addr.port(), vec![addr.ip()])
        .expect("target should build");
    let starttls = smtp.then_some(crate::starttls::StarttlsProtocol::SMTP);
    PqClientHelloTester::new(target)
        .with_starttls(starttls, None)
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2))
}

#[tokio::test]
async fn smtp_starttls_server_negotiates_the_hybrid_group_the_client_prefers() {
    let Some(addr) = openssl_server("X25519:X25519MLKEM768", true) else {
        return;
    };
    let result = negotiate(&tester(addr, true), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.outcome, HelloProbeOutcome::ServerHello, "{result:?}");
    assert_eq!(result.negotiated_group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(result.post_quantum, Some(true));
    assert!(!result.hello_retry);
    assert_eq!(result.client_profile, "openssl-3.5-default");
    assert_eq!(result.label(), "X25519MLKEM768");
}

#[tokio::test]
async fn classical_only_server_negotiates_x25519() {
    let Some(addr) = openssl_server("X25519:P-256", true) else {
        return;
    };
    let result = negotiate(&tester(addr, true), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.negotiated_group.as_deref(), Some("x25519"));
    assert_eq!(result.post_quantum, Some(false));
}

#[tokio::test]
async fn server_wanting_an_unshared_group_answers_with_a_hello_retry() {
    let Some(addr) = openssl_server("P-384", false) else {
        return;
    };
    let result = negotiate(&tester(addr, false), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.outcome, HelloProbeOutcome::HelloRetryRequest);
    assert!(result.hello_retry);
    assert_eq!(
        result.negotiated_group.as_deref(),
        Some("secp384r1 (P-384)")
    );
    assert_eq!(
        result.label(),
        "secp384r1 (P-384) (after HelloRetryRequest)"
    );
}

#[tokio::test]
async fn failed_key_generation_and_missing_address_are_not_sent() {
    let target = Target {
        hostname: "mx.example.test".to_string(),
        port: 25,
        ip_addresses: Vec::new(),
    };
    let tester = PqClientHelloTester::new(target);

    let failed = negotiate_with_shares(&tester, &OPENSSL_35_DEFAULT, || {
        Err(crate::TlsError::Other("no key".to_string()))
    })
    .await;
    assert_eq!(failed.outcome, HelloProbeOutcome::NotSent);
    assert!(failed.detail.as_deref().unwrap().contains("no key"));

    let unreachable = negotiate(&tester, &OPENSSL_35_DEFAULT).await;
    assert_eq!(unreachable.outcome, HelloProbeOutcome::NotSent);
    assert_eq!(unreachable.label(), "not sent");
    assert_eq!(unreachable.negotiated_group, None);
    assert_eq!(unreachable.post_quantum, None);
}

fn probe(outcome: HelloProbeOutcome) -> HelloProbeResult {
    HelloProbeResult {
        kind: HelloProbeKind::GroupPreference,
        outcome,
        client_hello_bytes: 0,
        records: 1,
        alert: None,
        selected_group: None,
        detail: None,
    }
}

#[test]
fn tls12_and_alert_replies_explain_the_missing_group() {
    assert_eq!(
        HelloProbeKind::GroupPreference.label(),
        "client group preference (one record)"
    );
    let tls12 = from_probe(&OPENSSL_35_DEFAULT, probe(HelloProbeOutcome::ServerHello));
    assert_eq!(tls12.label(), "no TLS 1.3 key share");
    assert!(tls12.detail.as_deref().unwrap().contains("TLS 1.2"));

    let alert = from_probe(
        &OPENSSL_35_DEFAULT,
        HelloProbeResult {
            alert: Some("handshake_failure".to_string()),
            ..probe(HelloProbeOutcome::Alert)
        },
    );
    assert_eq!(alert.detail.as_deref(), Some("alert: handshake_failure"));
    assert_eq!(alert.label(), "alert");

    let silent = from_probe(&OPENSSL_35_DEFAULT, probe(HelloProbeOutcome::Timeout));
    assert_eq!(silent.detail, None);
}

#[test]
fn profile_mirrors_the_openssl_default_group_order() {
    use crate::protocols::groups::group_name;
    let names: Vec<String> = OPENSSL_35_DEFAULT
        .groups
        .iter()
        .map(|g| group_name(*g).map_or_else(|| format!("0x{g:04x}"), str::to_string))
        .collect();
    assert_eq!(
        names,
        [
            "X25519MLKEM768",
            "x25519",
            "secp256r1 (P-256)",
            "x448",
            "secp384r1 (P-384)",
            "secp521r1 (P-521)",
            "ffdhe2048",
            "ffdhe3072"
        ]
    );
    assert!(is_post_quantum("SecP256r1MLKEM768"));
    assert!(is_post_quantum("X25519Kyber768Draft00"));
    assert!(!is_post_quantum("x25519"));
}

fn negotiated(group: &str) -> GroupNegotiationResult {
    from_probe(
        &OPENSSL_35_DEFAULT,
        HelloProbeResult {
            selected_group: Some(group.to_string()),
            ..probe(HelloProbeOutcome::ServerHello)
        },
    )
}

fn assessment(pq_safe_groups: &[&str]) -> PqcReadinessAssessment {
    serde_json::from_value(serde_json::json!({
        "score": 50,
        "level": PqcLevel::Partial,
        "pq_safe_groups": pq_safe_groups,
        "quantum_vulnerable_only": pq_safe_groups.is_empty(),
        "hndl_risk": true,
        "recommendations": [],
    }))
    .expect("assessment JSON must deserialize")
}

#[test]
fn classical_pick_despite_an_accepted_hybrid_group_is_recommended_against() {
    let mut overriding = assessment(&["X25519MLKEM768"]);
    overriding.apply_group_negotiation(negotiated("x25519"));
    assert_eq!(overriding.score, 50);
    assert_eq!(overriding.recommendations.len(), 1);
    assert!(
        overriding.recommendations[0].starts_with(
            "Group preference: the server accepts X25519MLKEM768 but negotiates x25519"
        )
    );

    let mut following = assessment(&["X25519MLKEM768"]);
    following.apply_group_negotiation(negotiated("X25519MLKEM768"));
    assert!(following.recommendations.is_empty());

    let mut classical_only = assessment(&[]);
    classical_only.apply_group_negotiation(negotiated("x25519"));
    assert!(classical_only.recommendations.is_empty());
    assert_eq!(
        classical_only
            .negotiated_group
            .as_ref()
            .and_then(|n| n.negotiated_group.as_deref()),
        Some("x25519")
    );

    let json = serde_json::to_value(&following).unwrap();
    assert_eq!(
        json["negotiated_group"]["negotiated_group"],
        "X25519MLKEM768"
    );
    assert_eq!(json["negotiated_group"]["outcome"], "server_hello");
    assert_eq!(
        json["negotiated_group"]["client_profile"],
        "openssl-3.5-default"
    );
}

#[test]
fn completion_event_carries_profile_and_group() {
    #[derive(Clone)]
    struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer_logs = std::sync::Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
        .finish();
    crate::test_tracing::with_subscriber(subscriber, || log_done(&negotiated("X25519MLKEM768")));

    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains(EVENT_DONE), "{output}");
    assert!(
        output.contains("\"negotiated_group\":\"X25519MLKEM768\""),
        "{output}"
    );
    assert!(
        output.contains("\"client_profile\":\"openssl-3.5-default\""),
        "{output}"
    );
}
