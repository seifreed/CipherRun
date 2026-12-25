use super::*;
use crate::certificates::parser::{CertificateChain, CertificateInfo};
use crate::certificates::validator::ValidationResult;
use crate::ciphers::CipherSuite;
use crate::ciphers::tester::{CipherCounts, CipherOrder, ProtocolCipherSummary};
use crate::protocols::ProtocolTestResult;
use crate::rating::grader::Grade;
use crate::rating::scoring::RatingResult;
use crate::scanner::test_support::make_cipher;
use crate::scanner::{AdvancedResults, CertificateAnalysisResult, RatingResults, ScanResults};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn certificate_signature_falls_back_to_der_bytes() {
    let certificate = CertificateInfo {
        der_bytes: vec![0x30, 0x82, 0x01],
        ..Default::default()
    };

    assert_eq!(certificate_signature(&certificate), "der:308201");
}

#[test]
fn certificate_signature_serializes_metadata_without_fingerprint_or_der() {
    let certificate = CertificateInfo {
        subject: "CN=example.test".to_string(),
        ..Default::default()
    };

    assert_eq!(
        certificate_signature(&certificate),
        serde_json::to_string(&certificate).unwrap()
    );
}

#[test]
fn empty_certificate_chain_has_a_stable_signature() {
    let chain = CertificateChain {
        certificates: Vec::new(),
        chain_length: 0,
        chain_size_bytes: 0,
    };

    assert_eq!(certificate_chain_signature(&chain), "<empty>");
}

#[test]
fn test_empty_aggregation() {
    let aggregator = ConservativeAggregator::new(HashMap::new(), Vec::new());
    let result = aggregator.aggregate();
    assert!(result.protocols.is_empty());
    assert_eq!(result.grade, None);
}

#[test]
fn test_certificate_consistency_single_cert() {
    let aggregator = ConservativeAggregator::new(HashMap::new(), Vec::new());
    assert!(aggregator.check_certificate_consistency());
}

#[test]
fn test_certificate_consistency_detects_different_full_chains_with_same_leaf() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            ScanResults {
                certificate_chain: Some(make_certificate_chain(&[
                    "leaf",
                    "intermediate-a",
                    "root",
                ])),
                ..Default::default()
            },
            10,
        ),
    );
    results.insert(
        ip2,
        successful_scan(
            ip2,
            ScanResults {
                certificate_chain: Some(make_certificate_chain(&[
                    "leaf",
                    "intermediate-b",
                    "root",
                ])),
                ..Default::default()
            },
            12,
        ),
    );

    let aggregator = ConservativeAggregator::new(results, vec![]);
    let aggregated = aggregator.aggregate();

    assert!(!aggregated.certificate_consistent);
    assert_eq!(
        aggregated
            .certificate_info
            .and_then(|cert| cert.fingerprint_sha256),
        Some("leaf".to_string())
    );
}

#[test]
fn test_aggregate_grade_conservative_prefers_certificate_over_low_numeric_score() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            make_scan_result(Vec::new(), HashMap::new(), "fp1", Grade::T, 95, Vec::new()),
            10,
        ),
    );
    results.insert(
        ip2,
        successful_scan(
            ip2,
            make_scan_result(Vec::new(), HashMap::new(), "fp2", Grade::A, 10, Vec::new()),
            12,
        ),
    );

    let aggregator = ConservativeAggregator::new(results, vec![]);
    assert_eq!(
        aggregator.aggregate_grade_conservative(),
        Some(("T".to_string(), 95))
    );
}

#[test]
fn test_aggregate_grade_replaces_current_worst_deterministically() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let mut rated = HashMap::from([
        (ip1, successful_scan(ip1, ScanResults::default(), 0)),
        (ip2, successful_scan(ip2, ScanResults::default(), 0)),
    ]);
    let order = rated.keys().copied().collect::<Vec<_>>();
    rated.get_mut(&order[0]).unwrap().scan_result = make_scan_result(
        Vec::new(),
        HashMap::new(),
        "first",
        Grade::A,
        90,
        Vec::new(),
    );
    rated.get_mut(&order[1]).unwrap().scan_result = make_scan_result(
        Vec::new(),
        HashMap::new(),
        "second",
        Grade::T,
        1,
        Vec::new(),
    );

    assert_eq!(
        ConservativeAggregator::new(rated, Vec::new()).aggregate_grade_conservative(),
        Some(("T".to_string(), 1))
    );

    let mut missing_rating = HashMap::from([
        (ip1, successful_scan(ip1, ScanResults::default(), 0)),
        (ip2, successful_scan(ip2, ScanResults::default(), 0)),
    ]);
    let order = missing_rating.keys().copied().collect::<Vec<_>>();
    missing_rating.get_mut(&order[0]).unwrap().scan_result = make_scan_result(
        Vec::new(),
        HashMap::new(),
        "rated",
        Grade::A,
        90,
        Vec::new(),
    );

    assert_eq!(
        ConservativeAggregator::new(missing_rating, Vec::new()).aggregate_grade_conservative(),
        Some(("T".to_string(), 0))
    );
}

#[test]
fn test_aggregate_grade_without_a_rating_uses_worst_case() {
    let rated_ip: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let unrated_ip: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let mut results = HashMap::new();
    results.insert(
        rated_ip,
        successful_scan(
            rated_ip,
            make_scan_result(Vec::new(), HashMap::new(), "fp", Grade::A, 100, Vec::new()),
            0,
        ),
    );
    results.insert(
        unrated_ip,
        successful_scan(unrated_ip, ScanResults::default(), 0),
    );

    let aggregator = ConservativeAggregator::new(results, Vec::new());
    assert_eq!(
        aggregator.aggregate_grade_conservative(),
        Some(("T".to_string(), 0))
    );
}

#[test]
fn test_aggregate_grade_is_absent_when_no_backend_was_graded() {
    // `-p` alone or `--disable-rating`: no address computes a rating, and
    // the multi-IP report must not invent a T grade for the fleet.
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let results = HashMap::from([
        (ip1, successful_scan(ip1, ScanResults::default(), 0)),
        (ip2, successful_scan(ip2, ScanResults::default(), 0)),
    ]);

    assert_eq!(
        ConservativeAggregator::new(results, Vec::new()).aggregate_grade_conservative(),
        None
    );
}

#[test]
fn test_aggregate_grade_tie_between_t_and_unverified_goes_to_lowest_address() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let results = HashMap::from([
        (
            ip2,
            successful_scan(
                ip2,
                make_scan_result(Vec::new(), HashMap::new(), "b", Grade::T, 0, Vec::new()),
                0,
            ),
        ),
        (
            ip1,
            successful_scan(
                ip1,
                make_scan_result(
                    Vec::new(),
                    HashMap::new(),
                    "a",
                    Grade::Unverified,
                    0,
                    Vec::new(),
                ),
                0,
            ),
        ),
    ]);

    assert_eq!(
        ConservativeAggregator::new(results, Vec::new()).aggregate_grade_conservative(),
        Some(("Unverified".to_string(), 0))
    );
}

#[test]
fn test_certificate_consistency_is_false_when_some_successful_backends_lack_certificates() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            ScanResults {
                certificate_chain: Some(make_certificate("leaf-a")),
                ..Default::default()
            },
            10,
        ),
    );
    results.insert(ip2, successful_scan(ip2, ScanResults::default(), 12));

    let aggregator = ConservativeAggregator::new(results, vec![]);
    let aggregated = aggregator.aggregate();

    assert!(!aggregated.certificate_consistent);
}

pub(crate) fn make_summary(protocol: Protocol, ciphers: Vec<CipherSuite>) -> ProtocolCipherSummary {
    ProtocolCipherSummary {
        protocol,
        supported_ciphers: ciphers,
        server_ordered: false,
        cipher_order: crate::ciphers::tester::CipherOrder::Client,
        server_preference: Vec::new(),
        preferred_cipher: None,
        counts: CipherCounts::default(),
        avg_handshake_time_ms: None,
        failed_probes: 0,
    }
}

pub(crate) fn protocol_result(
    protocol: Protocol,
    supported: bool,
    preferred: bool,
    ciphers_count: usize,
) -> ProtocolTestResult {
    ProtocolTestResult {
        protocol,
        supported,
        inconclusive: false,
        preferred,
        ciphers_count,
        handshake_time_ms: None,
        heartbeat_enabled: None,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: None,
    }
}

pub(crate) fn make_certificate(fingerprint: &str) -> CertificateAnalysisResult {
    let cert = CertificateInfo {
        fingerprint_sha256: Some(fingerprint.to_string()),
        der_bytes: vec![0x01, 0x02],
        ..Default::default()
    };

    let chain = CertificateChain {
        certificates: vec![cert],
        chain_length: 1,
        chain_size_bytes: 2,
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

    CertificateAnalysisResult {
        sct_delivery: None,
        chain,
        validation,
        revocation: None,
    }
}

pub(crate) fn make_certificate_chain(chain_fingerprints: &[&str]) -> CertificateAnalysisResult {
    let certificates: Vec<_> = chain_fingerprints
        .iter()
        .enumerate()
        .map(|(index, fingerprint)| {
            let subject = format!("CN={}", fingerprint);
            let issuer = if index + 1 == chain_fingerprints.len() {
                subject.clone()
            } else {
                format!("CN=issuer-{}", fingerprint)
            };

            CertificateInfo {
                fingerprint_sha256: Some((*fingerprint).to_string()),
                subject,
                issuer,
                is_ca: index > 0,
                ..Default::default()
            }
        })
        .collect();

    let chain = CertificateChain {
        chain_length: certificates.len(),
        chain_size_bytes: certificates.len() * 2,
        certificates,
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

    CertificateAnalysisResult {
        sct_delivery: None,
        chain,
        validation,
        revocation: None,
    }
}

pub(crate) fn make_scan_result(
    protocols: Vec<ProtocolTestResult>,
    ciphers: HashMap<Protocol, ProtocolCipherSummary>,
    fingerprint: &str,
    grade: Grade,
    score: u8,
    alpn_protocols: Vec<String>,
) -> ScanResults {
    ScanResults {
        target: "example.test:443".to_string(),
        protocols,
        ciphers,
        certificate_chain: Some(make_certificate(fingerprint)),
        rating: Some(RatingResults {
            ssl_rating: Some(RatingResult {
                grade,
                score,
                certificate_score: score,
                protocol_score: score,
                key_exchange_score: score,
                cipher_strength_score: score,
                warnings: Vec::new(),
            }),
        }),
        advanced: Some(AdvancedResults {
            alpn_result: Some(crate::protocols::alpn::AlpnReport {
                alpn_enabled: true,
                alpn_result: crate::protocols::alpn::AlpnResult {
                    supported_protocols: alpn_protocols,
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
        }),
        ..Default::default()
    }
}

fn successful_scan(
    ip: IpAddr,
    scan_result: ScanResults,
    scan_duration_ms: u64,
) -> SingleIpScanResult {
    SingleIpScanResult {
        ip,
        scan_result,
        scan_duration_ms,
        error: None,
    }
}

#[test]
fn test_conservative_aggregation_merges_results() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let protocol_tls12 = ProtocolTestResult {
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        ..protocol_result(Protocol::TLS12, true, true, 2)
    };
    let protocol_tls13 = ProtocolTestResult {
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        ..protocol_result(Protocol::TLS13, true, false, 1)
    };

    let mut ciphers_ip1 = HashMap::new();
    ciphers_ip1.insert(
        Protocol::TLS12,
        make_summary(
            Protocol::TLS12,
            vec![make_cipher(
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                256,
                "ECDHE",
                "AES-256-GCM",
            )],
        ),
    );
    let scan1 = make_scan_result(
        vec![protocol_tls12.clone(), protocol_tls13.clone()],
        ciphers_ip1,
        "fp1",
        Grade::A,
        90,
        vec!["h2".to_string(), "http/1.1".to_string()],
    );

    let mut ciphers_ip2 = HashMap::new();
    ciphers_ip2.insert(
        Protocol::TLS12,
        make_summary(
            Protocol::TLS12,
            vec![make_cipher("AES128-SHA", 128, "RSA", "AES-128-CBC")],
        ),
    );
    let protocol_tls12_ip2 = ProtocolTestResult {
        session_resumption_caching: Some(false),
        session_resumption_tickets: Some(false),
        ..protocol_tls12.clone()
    };
    let scan2 = make_scan_result(
        vec![protocol_tls12_ip2],
        ciphers_ip2,
        "fp2",
        Grade::B,
        80,
        vec!["http/1.1".to_string()],
    );

    let mut results = HashMap::new();
    results.insert(ip1, successful_scan(ip1, scan1, 100));
    results.insert(ip2, successful_scan(ip2, scan2, 120));

    let aggregator = ConservativeAggregator::new(results, vec![]);
    let aggregated = aggregator.aggregate();

    let tls13 = aggregated
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13)
        .expect("TLS13 should be present");
    assert!(!tls13.supported);

    let tls12 = aggregated
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS12)
        .expect("TLS12 should be present");
    assert!(tls12.supported);

    let summary = aggregated
        .ciphers
        .get(&Protocol::TLS12)
        .expect("TLS12 summary should exist");
    assert_eq!(summary.supported_ciphers.len(), 2);
    assert_eq!(summary.counts.total, 2);
    assert_eq!(summary.counts.forward_secrecy, 1);
    assert_eq!(summary.counts.aead, 1);
    assert_eq!(summary.counts.high_strength, 1);
    assert_eq!(summary.counts.medium_strength, 1);

    assert_eq!(aggregated.grade, Some(("B".to_string(), 80)));
    assert!(aggregated.certificate_info.is_some());
    assert!(!aggregated.certificate_consistent);
    assert_eq!(aggregated.alpn_protocols, vec!["http/1.1".to_string()]);
    assert_eq!(aggregated.session_resumption_caching, Some(false));
    assert_eq!(aggregated.session_resumption_tickets, Some(false));
}

#[test]
fn test_quic_only_multi_ip_scan_reports_quic_and_no_untested_tls() {
    // `--quic` on a host with several addresses probes only QUIC per IP; the
    // aggregate must keep the QUIC verdict and not invent Inconclusive rows
    // for TLS versions that were never requested.
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let mut results = HashMap::new();
    for ip in [ip1, ip2] {
        let scan = make_scan_result(
            vec![protocol_result(Protocol::QUIC, true, false, 0)],
            HashMap::new(),
            "fp1",
            Grade::A,
            90,
            Vec::new(),
        );
        results.insert(ip, successful_scan(ip, scan, 10));
    }

    let aggregated = ConservativeAggregator::new(results, vec![]).aggregate();

    assert_eq!(aggregated.protocols.len(), 1);
    assert_eq!(aggregated.protocols[0].protocol, Protocol::QUIC);
    assert!(aggregated.protocols[0].supported);
    assert!(!aggregated.protocols[0].inconclusive);
}

#[test]
fn test_aggregate_ciphers_conservative_is_stable_and_conservative() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let cipher_a = make_cipher("AES128-SHA", 128, "RSA", "AES-128-CBC");
    let cipher_b = make_cipher("ECDHE-ECDSA-AES256-GCM-SHA384", 256, "ECDHE", "AES-256-GCM");

    let mut ciphers_ip1 = HashMap::new();
    let mut summary_ip1 = make_summary(Protocol::TLS12, vec![cipher_a.clone()]);
    summary_ip1.server_ordered = true;
    summary_ip1.cipher_order = CipherOrder::Server;
    summary_ip1.server_preference = vec!["0x002F".to_string()];
    summary_ip1.preferred_cipher = Some(cipher_a.clone());
    summary_ip1.avg_handshake_time_ms = Some(10);
    ciphers_ip1.insert(Protocol::TLS12, summary_ip1);

    let mut ciphers_ip2 = HashMap::new();
    let mut summary_ip2 = make_summary(Protocol::TLS12, vec![cipher_b.clone()]);
    summary_ip2.server_ordered = false;
    summary_ip2.cipher_order = CipherOrder::Client;
    summary_ip2.server_preference = vec!["0xC030".to_string()];
    summary_ip2.preferred_cipher = Some(cipher_b.clone());
    summary_ip2.avg_handshake_time_ms = Some(20);
    ciphers_ip2.insert(Protocol::TLS12, summary_ip2);

    let protocol = ProtocolTestResult {
        handshake_time_ms: Some(10),
        heartbeat_enabled: Some(true),
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        secure_renegotiation: Some(true),
        ..protocol_result(Protocol::TLS12, true, true, 1)
    };
    let protocol_ip2 = ProtocolTestResult {
        handshake_time_ms: Some(20),
        heartbeat_enabled: Some(true),
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        secure_renegotiation: Some(false),
        preferred: false,
        ..protocol.clone()
    };

    let scan_ip1 = make_scan_result(
        vec![protocol.clone()],
        ciphers_ip1,
        "fp1",
        Grade::A,
        90,
        vec!["h2".to_string()],
    );
    let scan_ip2 = make_scan_result(
        vec![protocol_ip2],
        ciphers_ip2,
        "fp2",
        Grade::A,
        90,
        vec!["h2".to_string()],
    );

    let mut results_a = HashMap::new();
    results_a.insert(ip1, successful_scan(ip1, scan_ip1.clone(), 100));
    results_a.insert(ip2, successful_scan(ip2, scan_ip2.clone(), 120));

    let mut results_b = HashMap::new();
    results_b.insert(ip2, successful_scan(ip2, scan_ip2, 120));
    results_b.insert(ip1, successful_scan(ip1, scan_ip1, 100));

    let aggregated_a = ConservativeAggregator::new(results_a, vec![]).aggregate();
    let aggregated_b = ConservativeAggregator::new(results_b, vec![]).aggregate();

    let summary_a = aggregated_a
        .ciphers
        .get(&Protocol::TLS12)
        .expect("TLS12 summary should exist");
    let summary_b = aggregated_b
        .ciphers
        .get(&Protocol::TLS12)
        .expect("TLS12 summary should exist");

    let names_a: Vec<_> = summary_a
        .supported_ciphers
        .iter()
        .map(|cipher| cipher.openssl_name.as_str())
        .collect();
    let names_b: Vec<_> = summary_b
        .supported_ciphers
        .iter()
        .map(|cipher| cipher.openssl_name.as_str())
        .collect();

    assert_eq!(names_a, names_b);
    assert_eq!(
        names_a,
        vec![
            cipher_a.openssl_name.as_str(),
            cipher_b.openssl_name.as_str()
        ]
    );
    assert!(!summary_a.server_ordered);
    assert!(summary_a.server_preference.is_empty());
    assert!(summary_a.preferred_cipher.is_none());
    assert_eq!(summary_a.avg_handshake_time_ms, Some(15));
    assert_eq!(summary_a.counts.total, 2);
    assert_eq!(summary_a.counts.forward_secrecy, 1);
    assert_eq!(summary_a.counts.aead, 1);
}

#[test]
fn test_aggregate_ciphers_counts_weak_categories_and_rejects_preference_disagreement() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let null_cipher = make_cipher("NULL-SHA", 0, "RSA", "NULL");
    let mut export_cipher = make_cipher("EXP-RC4-MD5", 40, "RSA", "RC4");
    export_cipher.export = true;
    let low_cipher = make_cipher("RC4-SHA", 64, "RSA", "RC4");

    let mut summary_ip1 = make_summary(
        Protocol::TLS12,
        vec![null_cipher.clone(), export_cipher.clone()],
    );
    summary_ip1.server_ordered = true;
    summary_ip1.cipher_order = CipherOrder::Server;
    summary_ip1.server_preference = vec!["0x0000".to_string()];
    summary_ip1.preferred_cipher = Some(null_cipher);

    let mut summary_ip2 = make_summary(Protocol::TLS12, vec![low_cipher.clone()]);
    summary_ip2.server_ordered = true;
    summary_ip2.cipher_order = CipherOrder::Server;
    summary_ip2.server_preference = vec!["0x0000".to_string()];
    summary_ip2.preferred_cipher = Some(low_cipher);

    let scan_ip1 = make_scan_result(
        Vec::new(),
        HashMap::from([(Protocol::TLS12, summary_ip1)]),
        "fp1",
        Grade::A,
        90,
        Vec::new(),
    );
    let scan_ip2 = make_scan_result(
        Vec::new(),
        HashMap::from([(Protocol::TLS12, summary_ip2)]),
        "fp2",
        Grade::A,
        90,
        Vec::new(),
    );
    let results = HashMap::from([
        (ip1, successful_scan(ip1, scan_ip1, 100)),
        (ip2, successful_scan(ip2, scan_ip2, 120)),
    ]);

    let aggregate = ConservativeAggregator::new(results, Vec::new()).aggregate();
    let summary = aggregate
        .ciphers
        .get(&Protocol::TLS12)
        .expect("TLS 1.2 cipher summary should be aggregated");

    assert_eq!(summary.counts.null_ciphers, 1);
    assert_eq!(summary.counts.export_ciphers, 1);
    assert_eq!(summary.counts.low_strength, 1);
    assert_eq!(summary.counts.total, 3);
    assert!(summary.server_ordered);
    assert_eq!(summary.server_preference, vec!["0x0000"]);
    assert!(summary.preferred_cipher.is_none());
}

#[test]
fn test_aggregate_ciphers_preserves_matching_server_preference_and_deduplicates() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let preferred = make_cipher("AES128-SHA", 128, "RSA", "AES-128-CBC");
    let additional = make_cipher("AES256-SHA", 256, "RSA", "AES-256-CBC");
    let preference = vec!["0x002F".to_string(), "0x0035".to_string()];

    let mut first = make_summary(Protocol::TLS12, vec![preferred.clone(), additional.clone()]);
    first.server_ordered = true;
    first.cipher_order = CipherOrder::Server;
    first.server_preference = preference.clone();
    first.preferred_cipher = Some(preferred.clone());

    let mut second = make_summary(Protocol::TLS12, vec![preferred.clone()]);
    second.server_ordered = true;
    second.cipher_order = CipherOrder::Server;
    second.server_preference = preference.clone();
    second.preferred_cipher = Some(preferred.clone());

    let mut first_ciphers = HashMap::new();
    first_ciphers.insert(Protocol::TLS12, first);
    let mut second_ciphers = HashMap::new();
    second_ciphers.insert(Protocol::TLS12, second);

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            make_scan_result(Vec::new(), first_ciphers, "fp1", Grade::A, 90, Vec::new()),
            100,
        ),
    );
    results.insert(
        ip2,
        successful_scan(
            ip2,
            make_scan_result(Vec::new(), second_ciphers, "fp2", Grade::A, 90, Vec::new()),
            120,
        ),
    );

    let aggregated = ConservativeAggregator::new(results, Vec::new()).aggregate();
    let summary = aggregated
        .ciphers
        .get(&Protocol::TLS12)
        .expect("TLS12 summary should exist");

    assert!(summary.server_ordered);
    assert_eq!(summary.server_preference, preference);
    assert_eq!(
        summary
            .preferred_cipher
            .as_ref()
            .map(|cipher| cipher.openssl_name.as_str()),
        Some("AES128-SHA")
    );
    assert_eq!(
        summary
            .supported_ciphers
            .iter()
            .map(|cipher| cipher.openssl_name.as_str())
            .collect::<Vec<_>>(),
        vec!["AES128-SHA", "AES256-SHA"]
    );
    assert_eq!(summary.avg_handshake_time_ms, None);
}

#[test]
fn test_aggregate_ciphers_saturates_overflowing_handshake_average() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let cipher = make_cipher("AES128-SHA", 128, "RSA", "AES-128-CBC");

    let mut summary_ip1 = make_summary(Protocol::TLS12, vec![cipher.clone()]);
    summary_ip1.avg_handshake_time_ms = Some(u64::MAX);
    summary_ip1.failed_probes = 3;

    let mut summary_ip2 = make_summary(Protocol::TLS12, vec![cipher]);
    summary_ip2.avg_handshake_time_ms = Some(1);
    summary_ip2.failed_probes = 4;

    let mut ciphers_ip1 = HashMap::new();
    ciphers_ip1.insert(Protocol::TLS12, summary_ip1);
    let mut ciphers_ip2 = HashMap::new();
    ciphers_ip2.insert(Protocol::TLS12, summary_ip2);

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            make_scan_result(Vec::new(), ciphers_ip1, "fp1", Grade::A, 90, Vec::new()),
            100,
        ),
    );
    results.insert(
        ip2,
        successful_scan(
            ip2,
            make_scan_result(Vec::new(), ciphers_ip2, "fp2", Grade::A, 90, Vec::new()),
            120,
        ),
    );

    let aggregated = ConservativeAggregator::new(results, vec![]).aggregate();
    let summary = aggregated
        .ciphers
        .get(&Protocol::TLS12)
        .expect("TLS12 summary should exist");

    assert_eq!(summary.avg_handshake_time_ms, Some(u64::MAX / 2));
    // Either address's failed probes leave the union of suites incomplete.
    assert_eq!(summary.failed_probes, 7);
}

#[test]
fn test_aggregate_protocols_conservative_uses_consensus_metadata() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let cipher_ip1 = make_cipher("TLS_AES_128_GCM_SHA256", 128, "ECDHE", "AES-128-GCM");
    let cipher_ip2 = make_cipher(
        "TLS_CHACHA20_POLY1305_SHA256",
        256,
        "ECDHE",
        "CHACHA20-POLY1305",
    );

    let mut ciphers_ip1 = HashMap::new();
    ciphers_ip1.insert(
        Protocol::TLS13,
        make_summary(Protocol::TLS13, vec![cipher_ip1.clone()]),
    );

    let mut ciphers_ip2 = HashMap::new();
    ciphers_ip2.insert(
        Protocol::TLS13,
        make_summary(Protocol::TLS13, vec![cipher_ip2.clone()]),
    );

    let protocol_ip1 = ProtocolTestResult {
        handshake_time_ms: Some(10),
        heartbeat_enabled: Some(true),
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        secure_renegotiation: Some(true),
        ..protocol_result(Protocol::TLS13, true, true, 1)
    };
    let protocol_ip2 = ProtocolTestResult {
        preferred: false,
        handshake_time_ms: Some(20),
        heartbeat_enabled: Some(true),
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        secure_renegotiation: Some(false),
        ..protocol_ip1.clone()
    };

    let scan_ip1 = make_scan_result(
        vec![protocol_ip1],
        ciphers_ip1,
        "fp1",
        Grade::A,
        90,
        vec!["h2".to_string()],
    );
    let scan_ip2 = make_scan_result(
        vec![protocol_ip2],
        ciphers_ip2,
        "fp2",
        Grade::A,
        90,
        vec!["h2".to_string()],
    );

    let mut results_a = HashMap::new();
    results_a.insert(ip1, successful_scan(ip1, scan_ip1.clone(), 100));
    results_a.insert(ip2, successful_scan(ip2, scan_ip2.clone(), 120));

    let mut results_b = HashMap::new();
    results_b.insert(ip2, successful_scan(ip2, scan_ip2, 120));
    results_b.insert(ip1, successful_scan(ip1, scan_ip1, 100));

    let aggregated_a = ConservativeAggregator::new(results_a, vec![]).aggregate();
    let aggregated_b = ConservativeAggregator::new(results_b, vec![]).aggregate();

    let tls13_a = aggregated_a
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13)
        .expect("TLS13 should be present");
    let tls13_b = aggregated_b
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13)
        .expect("TLS13 should be present");

    assert!(tls13_a.supported);
    assert!(tls13_b.supported);
    assert!(!tls13_a.preferred);
    assert!(!tls13_b.preferred);
    assert_eq!(tls13_a.ciphers_count, 2);
    assert_eq!(tls13_b.ciphers_count, 2);
    assert_eq!(tls13_a.handshake_time_ms, Some(20));
    assert_eq!(tls13_b.handshake_time_ms, Some(20));
    assert_eq!(tls13_a.heartbeat_enabled, Some(true));
    assert_eq!(tls13_b.heartbeat_enabled, Some(true));
    assert_eq!(tls13_a.session_resumption_caching, Some(true));
    assert_eq!(tls13_b.session_resumption_caching, Some(true));
    assert_eq!(tls13_a.session_resumption_tickets, Some(true));
    assert_eq!(tls13_b.session_resumption_tickets, Some(true));
    // One backend without secure renegotiation decides the fleet.
    assert_eq!(tls13_a.secure_renegotiation, Some(false));
    assert_eq!(tls13_b.secure_renegotiation, Some(false));
}

#[test]
fn protocol_features_take_the_worst_backend_in_any_order() {
    let ip1: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(192, 0, 2, 2).into();
    let ip3: IpAddr = Ipv4Addr::new(192, 0, 2, 3).into();
    let row = |heartbeat, tickets, renegotiation| ProtocolTestResult {
        heartbeat_enabled: heartbeat,
        session_resumption_caching: Some(true),
        session_resumption_tickets: tickets,
        secure_renegotiation: renegotiation,
        ..protocol_result(Protocol::TLS12, true, true, 1)
    };
    let scan = |row| make_scan_result(vec![row], HashMap::new(), "fp", Grade::A, 90, vec![]);
    let backends = [
        (ip1, scan(row(Some(false), Some(true), Some(true)))),
        (ip2, scan(row(Some(true), None, Some(true)))),
        (ip3, scan(row(None, Some(false), None))),
    ];
    let tls12 = |order: &[usize]| {
        let results = order
            .iter()
            .map(|&i| {
                (
                    backends[i].0,
                    successful_scan(backends[i].0, backends[i].1.clone(), 1),
                )
            })
            .collect();
        ConservativeAggregator::new(results, vec![])
            .aggregate()
            .protocols
            .into_iter()
            .find(|p| p.protocol == Protocol::TLS12)
            .unwrap()
    };
    for order in [[0, 1, 2], [2, 1, 0]] {
        let all = tls12(&order);
        assert_eq!(all.heartbeat_enabled, Some(true));
        assert_eq!(all.session_resumption_caching, Some(true));
        assert_eq!(all.session_resumption_tickets, Some(false));
        assert_eq!(all.secure_renegotiation, None);
    }
    // Measured and agreeing everywhere: the shared value.
    let two = tls12(&[0, 1]);
    assert_eq!(two.secure_renegotiation, Some(true));
    // Not measured on one backend and not worse anywhere: unknown.
    let pair = [
        (ip1, backends[0].1.clone()),
        (ip3, scan(row(Some(false), None, Some(true)))),
    ];
    let results = pair
        .into_iter()
        .map(|(ip, scan)| (ip, successful_scan(ip, scan, 1)))
        .collect();
    let row = &ConservativeAggregator::new(results, vec![])
        .aggregate()
        .protocols[0];
    assert_eq!(row.session_resumption_tickets, None);
    assert_eq!(row.heartbeat_enabled, Some(false));
}

#[test]
fn test_aggregate_certificate_tie_break_is_deterministic() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let scan_a = make_scan_result(vec![], HashMap::new(), "bbbb", Grade::A, 90, Vec::new());
    let scan_b = make_scan_result(vec![], HashMap::new(), "aaaa", Grade::A, 90, Vec::new());

    let mut results_a = HashMap::new();
    results_a.insert(ip1, successful_scan(ip1, scan_a.clone(), 100));
    results_a.insert(ip2, successful_scan(ip2, scan_b.clone(), 120));

    let mut results_b = HashMap::new();
    results_b.insert(ip2, successful_scan(ip2, scan_b, 120));
    results_b.insert(ip1, successful_scan(ip1, scan_a, 100));

    let aggregated_a = ConservativeAggregator::new(results_a, vec![]).aggregate();
    let aggregated_b = ConservativeAggregator::new(results_b, vec![]).aggregate();

    let fingerprint_a = aggregated_a
        .certificate_info
        .as_ref()
        .and_then(|cert| cert.fingerprint_sha256.as_deref());
    let fingerprint_b = aggregated_b
        .certificate_info
        .as_ref()
        .and_then(|cert| cert.fingerprint_sha256.as_deref());

    assert_eq!(fingerprint_a, Some("aaaa"));
    assert_eq!(fingerprint_a, fingerprint_b);
    assert!(!aggregated_a.certificate_consistent);
    assert!(!aggregated_b.certificate_consistent);
}

#[test]
fn test_aggregate_protocols_marks_unsupported_when_not_all_support() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let protocols_ip1 = vec![protocol_result(Protocol::TLS13, true, true, 1)];

    let protocols_ip2 = vec![protocol_result(Protocol::TLS13, false, false, 0)];

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            make_scan_result(
                protocols_ip1,
                HashMap::new(),
                "fp1",
                Grade::A,
                90,
                Vec::new(),
            ),
            1,
        ),
    );
    results.insert(
        ip2,
        successful_scan(
            ip2,
            make_scan_result(
                protocols_ip2,
                HashMap::new(),
                "fp1",
                Grade::A,
                90,
                Vec::new(),
            ),
            1,
        ),
    );

    let aggregator = ConservativeAggregator::new(results, Vec::new());
    let aggregated = aggregator.aggregate();

    let tls13 = aggregated
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13)
        .expect("TLS 1.3 entry should exist");
    assert!(!tls13.supported);
}

#[test]
fn test_aggregate_protocols_marks_partial_backend_failure_inconclusive() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let protocols = vec![protocol_result(Protocol::TLS13, true, true, 1)];

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            make_scan_result(protocols, HashMap::new(), "fp1", Grade::A, 90, Vec::new()),
            1,
        ),
    );
    results.insert(
        ip2,
        SingleIpScanResult {
            ip: ip2,
            scan_result: ScanResults::default(),
            scan_duration_ms: 1,
            error: Some("timeout".to_string()),
        },
    );

    let aggregated = ConservativeAggregator::new(results, Vec::new()).aggregate();
    let tls13 = aggregated
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13)
        .expect("TLS 1.3 entry should exist");

    assert!(tls13.supported);
    assert!(tls13.inconclusive);
}

#[test]
fn test_aggregate_protocols_preserves_inconclusive_when_all_support() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();

    let protocols_ip1 = vec![ProtocolTestResult {
        inconclusive: true,
        ..protocol_result(Protocol::TLS13, true, true, 1)
    }];

    let protocols_ip2 = vec![protocol_result(Protocol::TLS13, true, true, 1)];

    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            make_scan_result(
                protocols_ip1,
                HashMap::new(),
                "fp1",
                Grade::A,
                90,
                Vec::new(),
            ),
            1,
        ),
    );
    results.insert(
        ip2,
        successful_scan(
            ip2,
            make_scan_result(
                protocols_ip2,
                HashMap::new(),
                "fp1",
                Grade::A,
                90,
                Vec::new(),
            ),
            1,
        ),
    );

    let aggregated = ConservativeAggregator::new(results, Vec::new()).aggregate();
    let tls13 = aggregated
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13)
        .expect("TLS 1.3 entry should exist");

    assert!(tls13.supported);
    assert!(tls13.inconclusive);
}

#[test]
fn deprecated_protocol_accepted_on_one_backend_is_supported_for_certain() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let failed: IpAddr = Ipv4Addr::new(127, 0, 0, 3).into();
    let legacy = make_cipher("ECDHE-RSA-AES128-SHA", 128, "ECDHE", "AES-128-CBC");
    let modern = make_cipher("ECDHE-RSA-AES128-GCM-SHA256", 128, "ECDHE", "AES-128-GCM");

    let tls10_offered = ProtocolTestResult {
        heartbeat_enabled: Some(true),
        ..protocol_result(Protocol::TLS10, true, false, 1)
    };
    let backend = |protocols, protocol, cipher: &CipherSuite| {
        let ciphers = HashMap::from([(protocol, make_summary(protocol, vec![cipher.clone()]))]);
        make_scan_result(protocols, ciphers, "fp1", Grade::A, 90, Vec::new())
    };
    let mut results = HashMap::new();
    results.insert(
        ip1,
        successful_scan(
            ip1,
            backend(
                vec![
                    tls10_offered,
                    protocol_result(Protocol::TLS13, false, false, 0),
                ],
                Protocol::TLS10,
                &legacy,
            ),
            1,
        ),
    );
    // The other backend refuses TLS 1.0 but lists a TLS 1.0 suite anyway
    // (a stale summary must not be counted for the accepting backend).
    results.insert(
        ip2,
        successful_scan(
            ip2,
            backend(
                vec![
                    protocol_result(Protocol::TLS10, false, false, 0),
                    protocol_result(Protocol::TLS13, true, true, 1),
                ],
                Protocol::TLS10,
                &modern,
            ),
            1,
        ),
    );
    results.insert(
        failed,
        SingleIpScanResult {
            ip: failed,
            scan_result: ScanResults::default(),
            scan_duration_ms: 1,
            error: Some("timeout".to_string()),
        },
    );

    let aggregated = ConservativeAggregator::new(results, Vec::new()).aggregate();
    let row = |protocol| {
        aggregated
            .protocols
            .iter()
            .find(|p| p.protocol == protocol)
            .cloned()
            .expect("protocol row")
    };

    // TLS 1.0 is offered by 127.0.0.1 whatever the others answered.
    let tls10 = row(Protocol::TLS10);
    assert!(tls10.supported && !tls10.inconclusive, "{tls10:?}");
    assert_eq!(tls10.ciphers_count, 1);
    assert_eq!(tls10.heartbeat_enabled, Some(true));
    // TLS 1.3 still needs every backend.
    let tls13 = row(Protocol::TLS13);
    assert!(!tls13.supported && tls13.inconclusive, "{tls13:?}");
}

#[test]
fn test_aggregate_ciphers_ignores_unenumerated_addresses_for_order_consensus() {
    let ip1: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let ip2: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
    let cipher = make_cipher("ECDHE-RSA-AES128-GCM-SHA256", 128, "ECDHE", "AES-128-GCM");
    let protocols = || vec![protocol_result(Protocol::TLS12, true, true, 1)];
    let scan = |summary: ProtocolCipherSummary| {
        make_scan_result(
            protocols(),
            HashMap::from([(Protocol::TLS12, summary)]),
            "fp",
            Grade::A,
            90,
            Vec::new(),
        )
    };

    let mut enumerated = make_summary(Protocol::TLS12, vec![cipher.clone()]);
    enumerated.server_ordered = true;
    enumerated.cipher_order = CipherOrder::Server;
    enumerated.server_preference = vec![cipher.openssl_name.clone()];
    enumerated.preferred_cipher = Some(cipher.clone());
    enumerated.failed_probes = 1;
    let mut rate_limited = make_summary(Protocol::TLS12, Vec::new());
    rate_limited.failed_probes = 300;

    // One address enumerated, the other was rate limited: the order and
    // preference come from the one that answered; failures add up.
    let results = HashMap::from([
        (ip1, successful_scan(ip1, scan(enumerated), 100)),
        (ip2, successful_scan(ip2, scan(rate_limited.clone()), 100)),
    ]);
    let aggregated = ConservativeAggregator::new(results, vec![]).aggregate();
    let summary = &aggregated.ciphers[&Protocol::TLS12];
    assert!(summary.server_ordered);
    assert_eq!(
        summary
            .preferred_cipher
            .as_ref()
            .map(|c| c.openssl_name.as_str()),
        Some(cipher.openssl_name.as_str())
    );
    assert_eq!(summary.server_preference, vec![cipher.openssl_name.clone()]);
    assert_eq!(summary.failed_probes, 301);
    assert!(!summary.not_enumerated());

    // Every address rate limited: the entry stays, not enumerated, and
    // claims no server order.
    let results = HashMap::from([
        (ip1, successful_scan(ip1, scan(rate_limited.clone()), 100)),
        (ip2, successful_scan(ip2, scan(rate_limited), 100)),
    ]);
    let aggregated = ConservativeAggregator::new(results, vec![]).aggregate();
    let summary = &aggregated.ciphers[&Protocol::TLS12];
    assert!(summary.not_enumerated());
    assert!(!summary.server_ordered);
    assert_eq!(summary.cipher_order, CipherOrder::Undetermined);
    assert!(summary.preferred_cipher.is_none());
    assert_eq!(summary.failed_probes, 600);
}

#[test]
fn aggregated_cipher_order_needs_every_address_to_agree() {
    let summary = |order: CipherOrder| {
        let mut summary = make_summary(
            Protocol::TLS12,
            vec![make_cipher("AES128-SHA", 128, "RSA", "AES-128-CBC")],
        );
        summary.server_ordered = order == CipherOrder::Server;
        summary.cipher_order = order;
        summary
    };
    let aggregate = |orders: &[CipherOrder]| {
        let results = orders
            .iter()
            .enumerate()
            .map(|(index, order)| {
                let ip: IpAddr = Ipv4Addr::new(127, 0, 0, index as u8 + 1).into();
                let scan = make_scan_result(
                    Vec::new(),
                    HashMap::from([(Protocol::TLS12, summary(*order))]),
                    "fp",
                    Grade::A,
                    90,
                    Vec::new(),
                );
                (ip, successful_scan(ip, scan, 100))
            })
            .collect();
        let aggregate = ConservativeAggregator::new(results, Vec::new()).aggregate();
        let summary = aggregate.ciphers[&Protocol::TLS12].clone();
        (summary.cipher_order, summary.server_ordered)
    };

    assert_eq!(
        aggregate(&[CipherOrder::Client, CipherOrder::Client]),
        (CipherOrder::Client, false)
    );
    assert_eq!(
        aggregate(&[CipherOrder::Server, CipherOrder::Server]),
        (CipherOrder::Server, true)
    );
    // One address with mixed choices, or addresses that disagree, leave the
    // aggregate undetermined rather than "client chooses".
    assert_eq!(
        aggregate(&[CipherOrder::Client, CipherOrder::Undetermined]),
        (CipherOrder::Undetermined, false)
    );
    assert_eq!(
        aggregate(&[CipherOrder::Server, CipherOrder::Client]),
        (CipherOrder::Undetermined, false)
    );
}
