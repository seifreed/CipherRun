use super::*;
use crate::certificates::parser::CertificateInfo;
use crate::certificates::validator::ValidationResult;
use crate::ciphers::CipherSuite;
use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
use crate::rating::grader::Grade;
use crate::rating::scoring::RatingResult;
use crate::scanner::test_support::{make_cipher, successful_ip_scan};
use crate::scanner::{
    AdvancedResults, CertificateAnalysisResult, ProtocolTestResult, RatingResults, ScanResults,
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn test_inconsistency_type_display() {
    assert_eq!(
        format!("{}", InconsistencyType::ProtocolSupport),
        "Protocol Support"
    );
    assert_eq!(
        format!("{}", InconsistencyType::Certificates),
        "Certificates"
    );
    assert_eq!(
        format!("{}", InconsistencyType::CipherSuites),
        "Cipher Suites"
    );
    assert_eq!(
        format!("{}", InconsistencyType::TlsVersions),
        "TLS Versions"
    );
    assert_eq!(
        format!("{}", InconsistencyType::SecurityGrade),
        "Security Grade"
    );
    assert_eq!(
        format!("{}", InconsistencyType::SessionResumption),
        "Session Resumption"
    );
}

#[test]
fn test_inconsistency_type_display_alpn() {
    assert_eq!(format!("{}", InconsistencyType::Alpn), "ALPN Support");
}

#[test]
fn test_single_ip_scan_result_success_flag_with_error() {
    let ip = "192.0.2.1".parse().expect("test assertion should succeed");
    let result = successful_ip_scan(ip, ScanResults::default(), 10);
    assert!(result.is_successful());

    let result = SingleIpScanResult {
        error: Some("fail".to_string()),
        ..result
    };
    assert!(!result.is_successful());
}

#[test]
fn test_detector_with_no_results() {
    let detector = InconsistencyDetector::new(HashMap::new());
    let inconsistencies = detector.detect_all();
    assert!(inconsistencies.is_empty());
}

fn failed_ip_scan(ip: IpAddr, scan_duration_ms: u64, error: &str) -> SingleIpScanResult {
    SingleIpScanResult {
        ip,
        scan_result: ScanResults::default(),
        scan_duration_ms,
        error: Some(error.to_string()),
    }
}

fn pair_detector(scan1: ScanResults, scan2: ScanResults) -> InconsistencyDetector {
    let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let results = HashMap::from([
        (ip1, successful_ip_scan(ip1, scan1, 10)),
        (ip2, successful_ip_scan(ip2, scan2, 20)),
    ]);
    InconsistencyDetector::new(results)
}

fn detect_pair(scan1: ScanResults, scan2: ScanResults) -> Vec<Inconsistency> {
    pair_detector(scan1, scan2).detect_all()
}

#[test]
fn test_detector_with_single_result() {
    let mut results = HashMap::new();
    let ip = "192.168.1.1"
        .parse()
        .expect("test assertion should succeed");
    results.insert(ip, successful_ip_scan(ip, ScanResults::default(), 1000));

    let detector = InconsistencyDetector::new(results);
    let inconsistencies = detector.detect_all();
    // Single IP should not have inconsistencies
    assert!(inconsistencies.is_empty());
}

fn make_scan(
    protocol: Protocol,
    supported: bool,
    fingerprint: Option<&str>,
    cipher_name: &str,
    grade: Grade,
    (caching, tickets): (Option<bool>, Option<bool>),
    alpn_protocols: Option<Vec<String>>,
) -> ScanResults {
    let mut scan = ScanResults {
        target: "example.test:443".to_string(),
        ..Default::default()
    };

    scan.protocols.push(ProtocolTestResult {
        protocol,
        supported,
        inconclusive: false,
        preferred: false,
        ciphers_count: 1,
        handshake_time_ms: None,
        heartbeat_enabled: None,
        session_resumption_caching: caching,
        session_resumption_tickets: tickets,
        secure_renegotiation: None,
    });

    let summary = ProtocolCipherSummary {
        protocol,
        supported_ciphers: vec![make_cipher(cipher_name, 128, "RSA", "AES")],
        server_ordered: false,
        cipher_order: crate::ciphers::tester::CipherOrder::Client,
        server_preference: Vec::new(),
        preferred_cipher: None,
        counts: CipherCounts::default(),
        avg_handshake_time_ms: None,
        failed_probes: 0,
    };
    scan.ciphers.insert(protocol, summary);

    if let Some(fp) = fingerprint {
        let cert = CertificateInfo {
            fingerprint_sha256: Some(fp.to_string()),
            ..Default::default()
        };
        let chain = crate::certificates::parser::CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let validation = ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        };
        scan.certificate_chain = Some(CertificateAnalysisResult {
            sct_delivery: None,
            chain,
            validation,
            revocation: None,
        });
    }

    scan.rating = Some(RatingResults {
        ssl_rating: Some(RatingResult {
            grade,
            score: match grade {
                Grade::A => 90,
                Grade::B => 80,
                _ => 70,
            },
            certificate_score: 90,
            protocol_score: 90,
            key_exchange_score: 90,
            cipher_strength_score: 90,
            warnings: Vec::new(),
        }),
    });

    if let Some(protocols) = alpn_protocols {
        scan.advanced = Some(AdvancedResults {
            alpn_result: Some(crate::protocols::alpn::AlpnReport {
                alpn_enabled: true,
                alpn_result: crate::protocols::alpn::AlpnResult {
                    supported_protocols: protocols,
                    http2_supported: true,
                    http3_supported: false,
                    http3_inconclusive: false,
                    negotiated_protocol: None,
                    details: Vec::new(),
                    inconclusive: false,
                },
                spdy_supported: false,
                recommendations: Vec::new(),
                inconclusive: false,
            }),
            ..Default::default()
        });
    }

    scan
}

#[test]
fn test_detects_multiple_inconsistencies() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let scan1 = make_scan(
        Protocol::TLS13,
        true,
        Some("fp1"),
        "CIPHER1",
        Grade::A,
        (Some(true), Some(true)),
        Some(vec!["h2".to_string()]),
    );
    let scan2 = make_scan(
        Protocol::TLS12,
        true,
        Some("fp2"),
        "CIPHER2",
        Grade::B,
        (None, None),
        None,
    );

    let mut results = HashMap::new();
    results.insert(ip1, successful_ip_scan(ip1, scan1, 100));
    results.insert(ip2, successful_ip_scan(ip2, scan2, 120));

    let detector = InconsistencyDetector::new(results);
    let inconsistencies = detector.detect_all();

    let kinds: Vec<InconsistencyType> = inconsistencies
        .iter()
        .map(|i| i.inconsistency_type.clone())
        .collect();

    assert!(kinds.contains(&InconsistencyType::ProtocolSupport));
    assert!(kinds.contains(&InconsistencyType::Certificates));
    assert!(kinds.contains(&InconsistencyType::CipherSuites));
    assert!(kinds.contains(&InconsistencyType::SecurityGrade));
    assert!(kinds.contains(&InconsistencyType::SessionResumption));
    assert!(kinds.contains(&InconsistencyType::Alpn));

    // Each backend's chain is reported as readable fingerprints, not the
    // internal comparison key ("fp:" prefix, U+001F separators).
    let certificates = inconsistencies
        .iter()
        .find(|i| i.inconsistency_type == InconsistencyType::Certificates)
        .expect("certificate inconsistency");
    let InconsistencyDetails::Certificates { fingerprints } = &certificates.details else {
        panic!("certificate details expected");
    };
    assert_eq!(fingerprints[&ip1], "fp1");
    assert_eq!(fingerprints[&ip2], "fp2");
}

#[test]
fn certificate_chains_are_described_by_their_fingerprints() {
    use crate::certificates::parser::CertificateChain;
    let certificate = |fingerprint: Option<&str>| CertificateInfo {
        fingerprint_sha256: fingerprint.map(str::to_string),
        der_bytes: vec![0x30, 0x00],
        ..Default::default()
    };
    let chain = |certificates| CertificateChain {
        certificates,
        chain_length: 0,
        chain_size_bytes: 0,
    };
    assert_eq!(
        chain_fingerprints(&chain(vec![
            certificate(Some("AA:BB")),
            certificate(None),
            certificate(Some("CC:DD")),
        ])),
        "AA:BB > no fingerprint > CC:DD"
    );
    assert_eq!(chain_fingerprints(&chain(Vec::new())), "no certificate");
}

#[test]
fn test_protocol_inconsistency_denominator_excludes_failed_scans() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let ip3: IpAddr = Ipv4Addr::new(127, 0, 0, 3).into();

    let scan1 = make_scan(
        Protocol::TLS13,
        true,
        None,
        "CIPHER",
        Grade::A,
        (None, None),
        None,
    );
    let scan2 = make_scan(
        Protocol::TLS13,
        false,
        None,
        "CIPHER",
        Grade::A,
        (None, None),
        None,
    );

    let mut results = HashMap::new();
    results.insert(ip1, successful_ip_scan(ip1, scan1, 100));
    results.insert(ip2, successful_ip_scan(ip2, scan2, 120));
    results.insert(ip3, failed_ip_scan(ip3, 80, "timeout"));

    let detector = InconsistencyDetector::new(results);
    let inconsistencies = detector.detect_all();

    let protocol_inconsistency = inconsistencies
        .into_iter()
        .find(|inconsistency| {
            matches!(
                inconsistency.details,
                InconsistencyDetails::Protocols {
                    protocol: Protocol::TLS13,
                    ..
                }
            )
        })
        .expect("protocol inconsistency should be detected");

    assert_eq!(
        protocol_inconsistency.description,
        "TLS 1.3 support is inconsistent across backends (1/2 IPs support it)"
    );
}

#[test]
fn test_session_resumption_ignores_ips_without_supported_protocols() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    // ip1 supports TLS 1.3 with full session resumption.
    let scan1 = make_scan(
        Protocol::TLS13,
        true,
        None,
        "CIPHER",
        Grade::A,
        (Some(true), Some(true)),
        None,
    );
    // ip2 completes without error but supports no TLS protocol, so it was never
    // evaluated for resumption and must not be counted as "without resumption".
    let scan2 = make_scan(
        Protocol::TLS13,
        false,
        None,
        "CIPHER",
        Grade::A,
        (None, None),
        None,
    );

    let mut results = HashMap::new();
    results.insert(ip1, successful_ip_scan(ip1, scan1, 100));
    results.insert(ip2, successful_ip_scan(ip2, scan2, 120));

    let detector = InconsistencyDetector::new(results);
    let inconsistencies = detector.detect_all();

    assert!(
        !inconsistencies
            .iter()
            .any(|i| i.inconsistency_type == InconsistencyType::SessionResumption),
        "an IP with no supported protocols must not trigger a session-resumption inconsistency"
    );
}

#[test]
fn test_detects_missing_certificate_and_cipher_suites() {
    let scan1 = make_scan(
        Protocol::TLS13,
        true,
        Some("fingerprint"),
        "CIPHER",
        Grade::A,
        (None, None),
        None,
    );
    let mut scan2 = make_scan(
        Protocol::TLS13,
        true,
        None,
        "CIPHER",
        Grade::A,
        (None, None),
        None,
    );
    scan2.ciphers.clear();

    let inconsistencies = detect_pair(scan1, scan2);

    assert!(inconsistencies.iter().any(|item| {
        item.description == "Certificate chain present on 1 backends but missing on 1 backends"
    }));
    assert!(inconsistencies.iter().any(|item| {
        item.description == "Cipher suites present on 1 backends but missing on 1 backends"
    }));
}

#[test]
fn test_identical_backend_security_results_have_no_inconsistencies() {
    let scan = || {
        make_scan(
            Protocol::TLS13,
            true,
            Some("shared-fingerprint"),
            "SHARED_CIPHER",
            Grade::A,
            (Some(true), Some(true)),
            Some(vec!["h2".into(), "http/1.1".into()]),
        )
    };

    assert!(detect_pair(scan(), scan()).is_empty());
}

#[test]
fn cipher_discrepancy_severity_follows_the_weakest_suite_only_some_backends_offer() {
    let severity_of = |extra: CipherSuite, shared_weak: Option<CipherSuite>| {
        let scan = || {
            make_scan(
                Protocol::TLS12,
                true,
                None,
                "AES128-SHA",
                Grade::A,
                (None, None),
                None,
            )
        };
        let mut scan1 = scan();
        let mut scan2 = scan();
        for scan in [&mut scan1, &mut scan2] {
            if let Some(weak) = &shared_weak {
                scan.ciphers
                    .get_mut(&Protocol::TLS12)
                    .expect("make_scan adds the protocol's cipher summary")
                    .supported_ciphers
                    .push(weak.clone());
            }
        }
        scan1
            .ciphers
            .get_mut(&Protocol::TLS12)
            .expect("make_scan adds the protocol's cipher summary")
            .supported_ciphers
            .push(extra);
        detect_pair(scan1, scan2)
            .into_iter()
            .find(|item| item.inconsistency_type == InconsistencyType::CipherSuites)
            .expect("the cipher difference is reported")
            .severity
    };

    assert_eq!(
        severity_of(make_cipher("NULL-SHA", 0, "RSA", "None"), None),
        Severity::Critical
    );
    assert_eq!(
        severity_of(make_cipher("RC4-SHA", 128, "RSA", "RC4"), None),
        Severity::High
    );
    assert_eq!(
        severity_of(make_cipher("DES-CBC3-SHA", 168, "RSA", "3DES"), None),
        Severity::Medium
    );
    // A strong suite only some backends offer; the weak suite every backend
    // offers is not a difference between them.
    assert_eq!(
        severity_of(
            make_cipher("AES256-SHA", 256, "RSA", "AES"),
            Some(make_cipher("RC4-MD5", 128, "RSA", "RC4"))
        ),
        Severity::Low
    );
}

#[test]
fn protocol_discrepancy_severity_follows_the_weak_backend_grade_cap() {
    // A deprecated protocol on one backend is worse than a modern one missing.
    let severity_of = |protocol| {
        let scan1 = make_scan(protocol, true, None, "CIPHER", Grade::A, (None, None), None);
        let scan2 = make_scan(
            Protocol::TLS12,
            true,
            None,
            "CIPHER",
            Grade::A,
            (None, None),
            None,
        );
        detect_pair(scan1, scan2)
            .into_iter()
            .find(|item| {
                matches!(
                    item.details,
                    InconsistencyDetails::Protocols { protocol: p, .. } if p == protocol
                )
            })
            .expect("the protocol difference is reported")
            .severity
    };

    assert_eq!(severity_of(Protocol::SSLv2), Severity::Critical);
    assert_eq!(severity_of(Protocol::SSLv3), Severity::High);
    assert_eq!(severity_of(Protocol::TLS10), Severity::Medium);
    assert_eq!(severity_of(Protocol::TLS11), Severity::Medium);
    assert_eq!(severity_of(Protocol::TLS13), Severity::Low);
}

#[test]
fn test_grade_detector_handles_equal_and_different_ratings() {
    let scan = |grade| {
        make_scan(
            Protocol::TLS13,
            true,
            None,
            "CIPHER",
            grade,
            (None, None),
            None,
        )
    };

    assert!(
        pair_detector(scan(Grade::A), scan(Grade::A))
            .detect_grade_inconsistencies()
            .is_empty()
    );
    let inconsistencies =
        pair_detector(scan(Grade::A), scan(Grade::B)).detect_grade_inconsistencies();
    assert_eq!(inconsistencies.len(), 1);
    assert_eq!(
        inconsistencies[0].inconsistency_type,
        InconsistencyType::SecurityGrade
    );
}

#[test]
fn grade_discrepancy_severity_follows_the_worst_backend_grade() {
    let severity_of = |worst| {
        let scan = |grade| {
            make_scan(
                Protocol::TLS13,
                true,
                None,
                "CIPHER",
                grade,
                (None, None),
                None,
            )
        };
        let found = pair_detector(scan(Grade::APlus), scan(worst)).detect_grade_inconsistencies();
        assert_eq!(found.len(), 1);
        found[0].severity
    };

    assert_eq!(severity_of(Grade::F), Severity::Critical);
    assert_eq!(severity_of(Grade::T), Severity::Critical);
    assert_eq!(severity_of(Grade::M), Severity::Critical);
    assert_eq!(severity_of(Grade::C), Severity::High);
    assert_eq!(severity_of(Grade::E), Severity::High);
    assert_eq!(severity_of(Grade::B), Severity::Medium);
    assert_eq!(severity_of(Grade::Unverified), Severity::Medium);
    // A+ against A is a difference among A grades, not a weak backend.
    assert_eq!(severity_of(Grade::A), Severity::Low);
    assert_eq!(severity_of(Grade::AMinus), Severity::Low);
}

#[test]
fn test_session_resumption_reports_ticket_and_caching_mismatches() {
    let scan = |caching, tickets| {
        make_scan(
            Protocol::TLS13,
            true,
            None,
            "CIPHER",
            Grade::A,
            (caching, tickets),
            None,
        )
    };

    let tickets = detect_pair(scan(Some(true), Some(true)), scan(Some(true), Some(false)));
    assert!(tickets.iter().any(|item| {
        item.inconsistency_type == InconsistencyType::SessionResumption
            && item.description == "Session resumption ticket support inconsistent across backends"
    }));

    let caching = detect_pair(scan(Some(true), Some(true)), scan(Some(false), Some(true)));
    assert!(caching.iter().any(|item| {
        item.inconsistency_type == InconsistencyType::SessionResumption
            && item.description == "Session resumption caching support inconsistent across backends"
    }));
}

#[test]
fn test_alpn_comparison_accepts_identical_and_reports_different_protocols() {
    let scan = |protocols| {
        make_scan(
            Protocol::TLS13,
            true,
            None,
            "CIPHER",
            Grade::A,
            (None, None),
            Some(protocols),
        )
    };

    let identical = detect_pair(scan(vec!["h2".into()]), scan(vec!["h2".into()]));
    assert!(
        !identical
            .iter()
            .any(|item| item.inconsistency_type == InconsistencyType::Alpn)
    );

    let different = detect_pair(scan(vec!["h2".into()]), scan(vec!["http/1.1".into()]));
    assert!(different.iter().any(|item| {
        item.inconsistency_type == InconsistencyType::Alpn
            && item.description == "Different ALPN protocols available across 2 backends"
    }));
}

#[test]
fn test_single_ip_scan_result_success_flag() {
    let ip: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let scan = make_scan(
        Protocol::TLS12,
        true,
        None,
        "CIPHER",
        Grade::A,
        (None, None),
        None,
    );

    let ok = successful_ip_scan(ip, scan, 1);
    assert!(ok.is_successful());

    let failed = failed_ip_scan(ip, 1, "boom");
    assert!(!failed.is_successful());
}

fn advanced_result(
    ip: &str,
    advanced: crate::scanner::AdvancedResults,
) -> (IpAddr, SingleIpScanResult) {
    let ip: IpAddr = ip.parse().unwrap();
    let result = SingleIpScanResult {
        ip,
        scan_result: crate::scanner::ScanResults {
            advanced: Some(advanced),
            ..Default::default()
        },
        scan_duration_ms: 0,
        error: None,
    };
    (ip, result)
}

fn simulated(
    success: bool,
    inconclusive: bool,
    protocol: Option<Protocol>,
) -> crate::client_sim::simulator::ClientSimulationResult {
    crate::client_sim::simulator::ClientSimulationResult {
        client_name: "Chrome".to_string(),
        client_id: "chrome".to_string(),
        success,
        protocol,
        cipher: None,
        error: None,
        handshake_time_ms: None,
        alpn: None,
        key_exchange: None,
        forward_secrecy: false,
        certificate_type: None,
        inconclusive,
        client_certificate_required: false,
    }
}

#[test]
fn client_simulation_and_intolerance_differences_are_flagged() {
    let with = |ip: &str, sim, extension_intolerance| {
        advanced_result(
            ip,
            crate::scanner::AdvancedResults {
                client_simulations: Some(vec![sim]),
                intolerance: Some(crate::protocols::intolerance::IntoleranceTestResult {
                    extension_intolerance,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
    };
    let results = HashMap::from([
        with(
            "192.0.2.1",
            simulated(true, false, Some(Protocol::TLS13)),
            false,
        ),
        with("192.0.2.2", simulated(false, false, None), true),
        with("192.0.2.3", simulated(false, true, None), false),
        with("192.0.2.4", simulated(true, false, None), false),
    ]);
    let found = InconsistencyDetector::new(results).detect_all();
    let sim = found
        .iter()
        .find(|i| i.inconsistency_type == InconsistencyType::ClientSimulation)
        .expect("client simulation difference flagged");
    assert_eq!(sim.severity, Severity::Medium);
    assert_eq!(
        sim.description,
        "Client simulation Chrome differs across backends (4 distinct results)"
    );
    let InconsistencyDetails::Values {
        subject,
        values_by_ip,
    } = &sim.details
    else {
        panic!("values details expected");
    };
    assert_eq!(subject, "Client simulation Chrome");
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(values_by_ip[&ip("192.0.2.1")], "connects (TLS 1.3)");
    assert_eq!(values_by_ip[&ip("192.0.2.2")], "fails");
    assert_eq!(values_by_ip[&ip("192.0.2.3")], "inconclusive");
    assert_eq!(values_by_ip[&ip("192.0.2.4")], "connects");

    let intolerance: Vec<_> = found
        .iter()
        .filter(|i| i.inconsistency_type == InconsistencyType::Intolerance)
        .collect();
    assert_eq!(intolerance.len(), 1);
    assert_eq!(intolerance[0].severity, Severity::Low);
    assert_eq!(
        intolerance[0].description,
        "Extension intolerance differs across backends (2 distinct results)"
    );
    assert_eq!(intolerance[0].ips_affected.len(), 4);
    assert_eq!(
        InconsistencyType::ClientSimulation.to_string(),
        "Client Simulation"
    );
    assert_eq!(InconsistencyType::Intolerance.to_string(), "Intolerance");
}

#[test]
fn matching_client_simulations_and_intolerance_are_not_flagged() {
    let same = |ip: &str| {
        advanced_result(
            ip,
            crate::scanner::AdvancedResults {
                client_simulations: Some(vec![simulated(true, false, Some(Protocol::TLS13))]),
                intolerance: Some(Default::default()),
                ..Default::default()
            },
        )
    };
    let results = HashMap::from([same("192.0.2.1"), same("192.0.2.2")]);
    assert!(InconsistencyDetector::new(results).detect_all().is_empty());
}

#[test]
fn heartbeat_and_secure_renegotiation_differences_are_flagged() {
    let row = |heartbeat, renegotiation| ProtocolTestResult {
        protocol: Protocol::TLS12,
        supported: true,
        inconclusive: false,
        preferred: false,
        ciphers_count: 0,
        handshake_time_ms: None,
        heartbeat_enabled: heartbeat,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: renegotiation,
    };
    let backend = |ip: &str, rows: Vec<ProtocolTestResult>| {
        let ip: IpAddr = ip.parse().unwrap();
        let result = SingleIpScanResult {
            ip,
            scan_result: ScanResults {
                protocols: rows,
                ..Default::default()
            },
            scan_duration_ms: 0,
            error: None,
        };
        (ip, result)
    };
    let unsupported = ProtocolTestResult {
        supported: false,
        ..row(Some(true), Some(false))
    };
    let results = HashMap::from([
        backend("192.0.2.1", vec![row(Some(false), Some(true))]),
        backend("192.0.2.2", vec![row(Some(true), Some(false))]),
        backend("192.0.2.3", vec![row(None, None)]),
        backend("192.0.2.4", vec![unsupported]),
    ]);
    let found: Vec<_> = InconsistencyDetector::new(results)
        .detect_all()
        .into_iter()
        .filter(|i| i.inconsistency_type == InconsistencyType::ProtocolFeature)
        .collect();
    let described: Vec<_> = found
        .iter()
        .map(|i| (i.description.as_str(), i.severity, i.ips_affected.len()))
        .collect();
    assert_eq!(
        described,
        vec![
            (
                "TLS 1.2 heartbeat extension differs across backends (2 distinct results)",
                Severity::Low,
                2
            ),
            (
                "TLS 1.2 secure renegotiation differs across backends (2 distinct results)",
                Severity::Medium,
                2
            ),
        ]
    );
    assert_eq!(
        InconsistencyType::ProtocolFeature.to_string(),
        "Protocol Feature"
    );
}

#[test]
fn signature_scheme_and_client_ca_differences_are_flagged() {
    use crate::protocols::client_cas::{ClientCA, ClientCAsResult};
    use crate::protocols::signatures::{SignatureAlgorithm, SignatureEnumerationResult};
    let with = |ip: &str, sha1: bool, cas: Vec<&str>, requested: bool| {
        advanced_result(
            ip,
            crate::scanner::AdvancedResults {
                signature_algorithms: Some(SignatureEnumerationResult {
                    algorithms: vec![
                        SignatureAlgorithm {
                            name: "rsa_pkcs1_sha1".to_string(),
                            iana_value: 0x0201,
                            supported: sha1,
                        },
                        SignatureAlgorithm {
                            name: "rsa_pss_rsae_sha256".to_string(),
                            iana_value: 0x0804,
                            supported: true,
                        },
                    ],
                    inconclusive: false,
                }),
                client_cas: Some(ClientCAsResult {
                    cas: cas
                        .into_iter()
                        .map(|name| ClientCA {
                            distinguished_name: name.to_string(),
                            organization: None,
                            common_name: None,
                        })
                        .collect(),
                    requires_client_auth: requested,
                    inconclusive: false,
                    client_auth: None,
                }),
                ..Default::default()
            },
        )
    };
    let results = HashMap::from([
        with("192.0.2.1", false, vec![], false),
        with("192.0.2.2", true, vec!["CN=B", "CN=A"], true),
        with("192.0.2.3", false, vec![], true),
    ]);
    let found = InconsistencyDetector::new(results).detect_all();
    let of = |kind: InconsistencyType| {
        found
            .iter()
            .filter(|i| i.inconsistency_type == kind)
            .map(|i| (i.description.clone(), i.severity, i.details.clone()))
            .collect::<Vec<_>>()
    };
    let schemes = of(InconsistencyType::SignatureAlgorithms);
    assert_eq!(schemes.len(), 1);
    assert_eq!(
        schemes[0].0,
        "Signature scheme rsa_pkcs1_sha1 differs across backends (2 distinct results)"
    );
    assert_eq!(schemes[0].1, Severity::Medium);
    let cas = of(InconsistencyType::ClientCas);
    assert_eq!(cas.len(), 1);
    assert_eq!(cas[0].1, Severity::Low);
    let InconsistencyDetails::Values { values_by_ip, .. } = &cas[0].2 else {
        panic!("values details expected");
    };
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(
        values_by_ip[&ip("192.0.2.1")],
        "no client certificate request"
    );
    assert_eq!(
        values_by_ip[&ip("192.0.2.2")],
        "client certificate requested: CN=A; CN=B"
    );
    assert_eq!(
        values_by_ip[&ip("192.0.2.3")],
        "client certificate requested"
    );
    assert_eq!(
        InconsistencyType::SignatureAlgorithms.to_string(),
        "Signature Algorithms"
    );
    assert_eq!(InconsistencyType::ClientCas.to_string(), "Client CAs");
}

#[test]
fn differing_server_fingerprints_are_listed_per_backend() {
    let with = |ip: &str, ja3s: &str, jarm: &str| {
        let ip: IpAddr = ip.parse().unwrap();
        let scan_result = ScanResults {
            fingerprints: Some(crate::scanner::FingerprintResults {
                ja3s_fingerprint: Some(crate::fingerprint::Ja3sFingerprint {
                    ja3s_string: String::new(),
                    ja3s_hash: ja3s.to_string(),
                    ssl_version: 0x0303,
                    cipher: 0x1301,
                    extensions: Vec::new(),
                }),
                jarm_fingerprint: Some(crate::fingerprint::JarmFingerprint {
                    hash: jarm.to_string(),
                    raw_responses: Vec::new(),
                    failed_probes: 0,
                    signature: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let result = SingleIpScanResult {
            ip,
            scan_result,
            scan_duration_ms: 0,
            error: None,
        };
        (ip, result)
    };
    let results = HashMap::from([
        with("192.0.2.1", "aaa", "same"),
        with("192.0.2.2", "bbb", "same"),
    ]);
    let found: Vec<_> = InconsistencyDetector::new(results)
        .detect_all()
        .into_iter()
        .filter(|i| i.inconsistency_type == InconsistencyType::Fingerprints)
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Info);
    let InconsistencyDetails::Values {
        subject,
        values_by_ip,
    } = &found[0].details
    else {
        panic!("values details expected");
    };
    assert_eq!(subject, "JA3S fingerprint");
    assert_eq!(values_by_ip[&"192.0.2.2".parse::<IpAddr>().unwrap()], "bbb");
    assert_eq!(InconsistencyType::Fingerprints.to_string(), "Fingerprints");
}

#[test]
fn http_header_differences_are_listed_per_backend() {
    use crate::scanner::test_support::http_scan;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let results = HashMap::from([
        (
            ip("192.0.2.1"),
            successful_ip_scan(
                ip("192.0.2.1"),
                http_scan(
                    100,
                    &[("x-frame-options", "x-frame-options-sameorigin")],
                    &[],
                    None,
                    None,
                ),
                0,
            ),
        ),
        (
            ip("192.0.2.2"),
            successful_ip_scan(
                ip("192.0.2.2"),
                http_scan(
                    80,
                    &[("referrer-policy", "referrer-policy-unsafe")],
                    &[],
                    Some("https://example.com/"),
                    None,
                ),
                0,
            ),
        ),
    ]);
    let found = InconsistencyDetector::new(results).detect_all();
    let http: Vec<_> = found
        .iter()
        .filter(|i| i.inconsistency_type == InconsistencyType::HttpHeaders)
        .collect();
    let values = |subject: &str| {
        let item = http
            .iter()
            .find(|i| matches!(&i.details, InconsistencyDetails::Values { subject: s, .. } if s == subject))
            .unwrap_or_else(|| panic!("{subject} missing"));
        let InconsistencyDetails::Values { values_by_ip, .. } = &item.details else {
            unreachable!()
        };
        (item.severity, values_by_ip.clone())
    };
    let (severity, grade) = values("HTTP security headers grade");
    assert_eq!(severity, Severity::Medium);
    assert_eq!(grade[&ip("192.0.2.1")], "A+ (score 100)");
    assert_eq!(grade[&ip("192.0.2.2")], "B+ (score 80)");
    let (_, frame) = values("Observatory test x-frame-options");
    assert_eq!(frame[&ip("192.0.2.2")], "not evaluated");
    let (_, redirects) = values("HTTP redirect chain");
    assert_eq!(redirects[&ip("192.0.2.1")], "no redirect");
    assert_eq!(redirects[&ip("192.0.2.2")], "301 https://example.com/");
    assert_eq!(http.len(), 4);
    assert_eq!(InconsistencyType::HttpHeaders.to_string(), "HTTP Headers");
}
