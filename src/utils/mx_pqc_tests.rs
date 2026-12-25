use super::*;
use crate::TlsError;
use crate::pqc::group_negotiation::GroupNegotiationResult;
use crate::pqc::{PqcLevel, PqcReadinessAssessment};
use crate::protocols::ProtocolTestResult;
use crate::protocols::groups::KeyExchangeGroup;
use crate::scanner::AdvancedResults;
use std::sync::{Arc, Mutex};

fn mx(priority: u16, hostname: &str) -> MxRecord {
    MxRecord {
        priority,
        hostname: hostname.to_string(),
    }
}

fn protocol(protocol: Protocol, supported: bool, inconclusive: bool) -> ProtocolTestResult {
    ProtocolTestResult {
        protocol,
        supported,
        inconclusive,
        preferred: false,
        ciphers_count: 0,
        handshake_time_ms: None,
        heartbeat_enabled: None,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: None,
    }
}

fn group(name: &str, group_type: GroupType, supported: bool) -> KeyExchangeGroup {
    KeyExchangeGroup {
        name: name.to_string(),
        iana_value: 0,
        group_type,
        bits: 0,
        supported,
        quantum_vulnerable: group_type != GroupType::PostQuantum,
    }
}

type Groups = Option<(bool, Vec<KeyExchangeGroup>)>;

fn scan(
    protocols: Vec<ProtocolTestResult>,
    groups: Groups,
    pqc: Option<(u8, PqcLevel)>,
) -> ScanResults {
    ScanResults {
        protocols,
        advanced: Some(AdvancedResults {
            key_exchange_groups: groups.map(|(measured, groups)| GroupEnumerationResult {
                groups,
                measured,
                details: String::new(),
            }),
            pqc_readiness: pqc.map(|(score, level)| assessment(score, level)),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Built from JSON so optional sections added to the assessment default.
fn assessment(score: u8, level: PqcLevel) -> PqcReadinessAssessment {
    serde_json::from_value(serde_json::json!({
        "score": score,
        "level": level,
        "pq_safe_groups": [],
        "quantum_vulnerable_only": false,
        "hndl_risk": true,
        "recommendations": [],
    }))
    .expect("assessment JSON must deserialize")
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn summary_reports_hybrid_groups_tls13_and_reachability_per_mx() {
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(5, "hybrid.example.com"),
            Ok(scan(
                vec![
                    protocol(Protocol::TLS12, true, false),
                    protocol(Protocol::TLS13, true, false),
                ],
                Some((
                    true,
                    vec![
                        group("x25519", GroupType::EllipticCurve, true),
                        group("X25519MLKEM768", GroupType::PostQuantum, true),
                        group("SecP256r1MLKEM768", GroupType::PostQuantum, false),
                        group("MLKEM1024", GroupType::PostQuantum, true),
                    ],
                )),
                Some((50, PqcLevel::Partial)),
            )),
        ),
        (
            mx(10, "pure.example.com"),
            Ok(scan(
                vec![protocol(Protocol::TLS13, false, false)],
                Some((true, vec![group("MLKEM1024", GroupType::PostQuantum, true)])),
                None,
            )),
        ),
        (
            mx(20, "classic.example.com"),
            Ok(scan(
                vec![
                    protocol(Protocol::TLS12, true, false),
                    protocol(Protocol::TLS13, false, true),
                ],
                Some((false, Vec::new())),
                None,
            )),
        ),
        (mx(30, "silent.example.com"), Ok(ScanResults::default())),
        (
            mx(40, "blocked.example.com"),
            Err(TlsError::ConnectionTimeout {
                duration: std::time::Duration::from_secs(5),
                addr: "192.0.2.1:25".parse().unwrap(),
            }),
        ),
        (
            mx(50, "broken.example.com"),
            Err(TlsError::Other("starttls rejected".to_string())),
        ),
    ];

    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.clone())
        .finish();
    let summaries =
        crate::test_tracing::with_subscriber(subscriber, || summarize_mail_transport_pqc(&results));

    let hybrid = &summaries[0];
    assert_eq!(hybrid.priority, 5);
    assert_eq!(hybrid.status, MailTransportStatus::Measured);
    assert_eq!(hybrid.hybrid_kex, Some(true));
    assert_eq!(hybrid.pq_groups, vec!["X25519MLKEM768", "MLKEM1024"]);
    assert_eq!(hybrid.tls13, Some(true));
    assert_eq!(hybrid.tls_versions, vec!["TLS 1.2", "TLS 1.3"]);
    assert_eq!(hybrid.pqc_level.as_deref(), Some("Partial"));
    assert_eq!(hybrid.pqc_score, Some(50));

    // Pure ML-KEM is post-quantum but not a hybrid; TLS 1.3 conclusively off.
    let pure = &summaries[1];
    assert_eq!(pure.status, MailTransportStatus::Measured);
    assert_eq!(pure.hybrid_kex, Some(false));
    assert_eq!(pure.pq_groups, vec!["MLKEM1024"]);
    assert_eq!(pure.tls13, Some(false));
    assert!(pure.tls_versions.is_empty());

    // Unmeasured groups and an inconclusive TLS 1.3 probe stay unknown.
    let classic = &summaries[2];
    assert_eq!(classic.status, MailTransportStatus::Measured);
    assert_eq!(classic.hybrid_kex, None);
    assert_eq!(classic.tls13, None);
    assert_eq!(classic.pqc_level, None);

    assert_eq!(summaries[3].status, MailTransportStatus::Unmeasured);
    assert_eq!(summaries[3].tls13, None);
    assert_eq!(summaries[4].status, MailTransportStatus::Unreachable);
    assert_eq!(summaries[5].status, MailTransportStatus::Error);

    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let event: serde_json::Value = logs
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .find(|event: &serde_json::Value| event["fields"]["event_name"] == "dns.mx.pqc.summarized")
        .expect("summary event must be logged");
    assert_eq!(event["level"], "INFO");
    assert_eq!(event["fields"]["total_records"], 6);
    assert_eq!(event["fields"]["hybrid_kex_hosts"], 1);
    assert_eq!(event["fields"]["unreachable_hosts"], 1);
    assert!(!logs.contains("hybrid.example.com"));

    let rendered = render_mail_transport_pqc(&summaries, 25);
    assert!(rendered.contains("Mail Transport PQC"));
    assert!(rendered.contains("X25519MLKEM768, MLKEM1024"));
    assert!(rendered.contains("unreachable from this network"));
    assert!(rendered.contains("no TLS handshake"));
    assert!(rendered.contains("scan error"));
    // Four hosts have no measured groups: they are not counted as "no".
    assert!(rendered.contains(
        "1/2 measured MX hosts accept a hybrid post-quantum key exchange (4 of 6 not measured)."
    ));
    let measured_only = render_mail_transport_pqc(&summaries[..2], 25);
    assert!(measured_only.contains("1/2 MX hosts accept a hybrid post-quantum key exchange.\n"));
    assert!(!rendered.contains("Outbound port 25"));
}

#[test]
fn render_flags_a_network_that_reaches_no_mx_and_marks_unknowns() {
    let blocked = MxPqcSummary {
        priority: 10,
        hostname: "mx.example.com".to_string(),
        status: MailTransportStatus::Unreachable,
        hybrid_kex: None,
        pq_groups: Vec::new(),
        negotiated_group: None,
        negotiated_pq: None,
        negotiated_classical_addresses: Vec::new(),
        client_profile: None,
        negotiated_label: None,
        tls13: None,
        tls_versions: Vec::new(),
        pqc_level: None,
        pqc_score: None,
    };
    let rendered = render_mail_transport_pqc(std::slice::from_ref(&blocked), 25);
    assert!(rendered.contains("Mail Transport PQC (port 25)"));
    assert!(rendered.contains("Outbound port 25 is often blocked"));
    // `--mx --port 2525`: the table names the scanned port, and the port 25
    // blocking hint does not apply to it.
    let rendered = render_mail_transport_pqc(std::slice::from_ref(&blocked), 2525);
    assert!(
        rendered.contains("Mail Transport PQC (port 2525)"),
        "{rendered}"
    );
    assert!(rendered.contains("No MX host completed a TLS handshake on port 2525."));
    assert!(!rendered.contains("port 25 "), "{rendered}");

    let unknown = MxPqcSummary {
        status: MailTransportStatus::Measured,
        ..blocked
    };
    let rendered = render_mail_transport_pqc(&[unknown], 25);
    assert!(rendered.contains("Accepted PQ groups: -"));
    assert!(rendered.contains("Negotiated: ?"));
    assert!(!rendered.contains("OpenSSL 3.5's default groups"));
}

fn negotiation(
    group: Option<&str>,
    post_quantum: Option<bool>,
    hello_retry: bool,
) -> GroupNegotiationResult {
    use crate::protocols::pq_client_hello::HelloProbeOutcome;
    GroupNegotiationResult {
        client_profile: "openssl-3.5-default".to_string(),
        client_profile_description: "OpenSSL 3.5+ default client groups".to_string(),
        outcome: if hello_retry {
            HelloProbeOutcome::HelloRetryRequest
        } else {
            HelloProbeOutcome::ServerHello
        },
        negotiated_group: group.map(str::to_string),
        post_quantum,
        hello_retry,
        detail: None,
        ..Default::default()
    }
}

#[test]
fn negotiated_group_is_reported_next_to_the_accepted_groups() {
    let host = |name: &str, negotiated: Option<GroupNegotiationResult>| {
        let mut scan = scan(
            vec![protocol(Protocol::TLS13, true, false)],
            Some((
                true,
                vec![group("X25519MLKEM768", GroupType::PostQuantum, true)],
            )),
            Some((50, PqcLevel::Partial)),
        );
        if let Some(pqc) = scan
            .advanced
            .as_mut()
            .and_then(|a| a.pqc_readiness.as_mut())
        {
            pqc.negotiated_group = negotiated;
        }
        (mx(10, name), Ok(scan))
    };
    let results = vec![
        host(
            "pq.example.com",
            Some(negotiation(Some("X25519MLKEM768"), Some(true), false)),
        ),
        host(
            "classic.example.com",
            Some(negotiation(Some("x25519"), Some(false), false)),
        ),
        host(
            "retry.example.com",
            Some(negotiation(Some("secp384r1 (P-384)"), Some(false), true)),
        ),
        host("tls12.example.com", Some(negotiation(None, None, false))),
        host("unprobed.example.com", None),
        host(
            "multi.example.com",
            GroupNegotiationResult::merge(&[
                GroupNegotiationResult {
                    address: Some("192.0.2.1:25".to_string()),
                    ..negotiation(Some("X25519MLKEM768"), Some(true), false)
                },
                GroupNegotiationResult {
                    address: Some("192.0.2.2:25".to_string()),
                    ..negotiation(Some("x25519"), Some(false), false)
                },
            ]),
        ),
    ];
    let summaries = summarize_mail_transport_pqc(&results);

    assert_eq!(
        summaries[0].negotiated_group.as_deref(),
        Some("X25519MLKEM768")
    );
    assert_eq!(summaries[0].negotiated_pq, Some(true));
    assert_eq!(
        summaries[0].client_profile.as_deref(),
        Some("openssl-3.5-default")
    );
    assert_eq!(summaries[0].pq_groups, vec!["X25519MLKEM768"]);
    assert_eq!(summaries[1].negotiated_pq, Some(false));
    assert_eq!(
        summaries[2].negotiated_group.as_deref(),
        Some("secp384r1 (P-384)")
    );
    assert_eq!(
        summaries[2].negotiated_label.as_deref(),
        Some("secp384r1 (P-384) (after HelloRetryRequest)")
    );
    assert_eq!(summaries[3].negotiated_group, None);
    assert_eq!(
        summaries[3].negotiated_label.as_deref(),
        Some("no ephemeral group")
    );
    assert_eq!(summaries[4].client_profile, None);
    // Several addresses: classical if any address is, and that one is named.
    assert_eq!(summaries[5].negotiated_group.as_deref(), Some("x25519"));
    assert_eq!(summaries[5].negotiated_pq, Some(false));
    assert_eq!(
        summaries[5].negotiated_classical_addresses,
        vec!["192.0.2.2:25"]
    );
    assert_eq!(
        summaries[5].negotiated_label.as_deref(),
        Some("x25519 (1 of 2 addresses)")
    );
    assert!(
        serde_json::to_value(&summaries[0])
            .unwrap()
            .get("negotiated_classical_addresses")
            .is_none()
    );

    let json = serde_json::to_value(&summaries[2]).unwrap();
    assert_eq!(json["negotiated_group"], "secp384r1 (P-384)");
    assert_eq!(json["negotiated_pq"], false);
    assert_eq!(json["client_profile"], "openssl-3.5-default");
    assert!(json.get("negotiated_label").is_none());

    colored::control::set_override(false);
    let rendered = render_mail_transport_pqc(&summaries, 25);
    assert!(rendered.contains("Negotiated: X25519MLKEM768 | Accepted PQ groups: X25519MLKEM768"));
    assert!(rendered.contains("Negotiated: x25519 |"));
    assert!(rendered.contains("Negotiated: secp384r1 (P-384) (after HelloRetryRequest) |"));
    assert!(rendered.contains("Negotiated: no ephemeral group |"));
    assert!(rendered.contains("Negotiated: ? |"));
    assert!(rendered.contains("OpenSSL 3.5's default groups"));
}

#[test]
fn status_labels_and_serialization_are_stable() {
    let statuses = [
        (MailTransportStatus::Measured, "measured", "\"measured\""),
        (
            MailTransportStatus::Unmeasured,
            "no TLS handshake",
            "\"unmeasured\"",
        ),
        (
            MailTransportStatus::Unreachable,
            "unreachable from this network",
            "\"unreachable\"",
        ),
        (MailTransportStatus::Error, "scan error", "\"error\""),
    ];
    for (status, label, json) in statuses {
        assert_eq!(status.label(), label);
        assert_eq!(serde_json::to_string(&status).unwrap(), json);
    }
}

#[test]
fn pqc_data_is_detected_from_groups_or_readiness_only() {
    let with =
        |groups: Groups, pqc| vec![(mx(10, "mx.example.com"), Ok(scan(Vec::new(), groups, pqc)))];
    assert!(has_pqc_data(&with(Some((false, Vec::new())), None)));
    assert!(has_pqc_data(&with(None, Some((0, PqcLevel::None)))));
    assert!(!has_pqc_data(&with(None, None)));
    assert!(!has_pqc_data(&[(
        mx(10, "mx.example.com"),
        Err(TlsError::Other("failed".to_string()))
    )]));
    assert!(!has_pqc_data(&[(
        mx(10, "mx.example.com"),
        Ok(ScanResults::default())
    )]));
}
