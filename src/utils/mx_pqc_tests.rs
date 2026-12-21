use super::*;
use crate::TlsError;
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

    let rendered = render_mail_transport_pqc(&summaries);
    assert!(rendered.contains("Mail Transport PQC"));
    assert!(rendered.contains("X25519MLKEM768, MLKEM1024"));
    assert!(rendered.contains("unreachable from this network"));
    assert!(rendered.contains("no TLS handshake"));
    assert!(rendered.contains("scan error"));
    assert!(rendered.contains("1/6 MX hosts accept a hybrid post-quantum key exchange"));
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
        tls13: None,
        tls_versions: Vec::new(),
        pqc_level: None,
        pqc_score: None,
    };
    let rendered = render_mail_transport_pqc(std::slice::from_ref(&blocked));
    assert!(rendered.contains("Outbound port 25 is often blocked"));

    let unknown = MxPqcSummary {
        status: MailTransportStatus::Measured,
        ..blocked
    };
    let rendered = render_mail_transport_pqc(&[unknown]);
    assert!(rendered.contains("PQ groups: -"));
    assert!(rendered.contains('?'));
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
