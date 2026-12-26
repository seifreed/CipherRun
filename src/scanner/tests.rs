use super::*;
use crate::Args;
use crate::certificates::parser::{CertificateChain, CertificateInfo};
use crate::certificates::validator::ValidationResult;
use crate::client_sim::simulator::ClientSimulationResult;
use crate::fingerprint::{CdnDetection, Ja3Fingerprint, Ja3Signature, LoadBalancerInfo};
use crate::http::tester::{HeaderAnalysisResult, SecurityGrade};
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};
use crate::utils::network::Target;
use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
use std::collections::HashMap;
use std::time::Duration;

fn successful_protocol_result(protocol: Protocol, handshake_time_ms: u64) -> ProtocolTestResult {
    ProtocolTestResult {
        protocol,
        supported: true,
        inconclusive: false,
        preferred: true,
        ciphers_count: 1,
        handshake_time_ms: Some(handshake_time_ms),
        heartbeat_enabled: None,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: None,
    }
}

fn example_target(ips: Vec<std::net::IpAddr>) -> Target {
    Target::with_ips("example.com".to_string(), 443, ips).expect("test assertion should succeed")
}

#[test]
fn test_scan_results_json() {
    let results = ScanResults {
        target: "example.com:443".to_string(),
        scan_time_ms: 1234,
        ..Default::default()
    };

    let json = results
        .to_json(false)
        .expect("test assertion should succeed");
    assert!(json.contains("example.com"));
}

#[test]
fn test_scan_results_accessors_and_mutators() {
    let mut results = ScanResults::default();

    results.http_mut().http_headers = Some(HeaderAnalysisResult {
        headers: HashMap::new(),
        issues: vec![],
        score: 100,
        grade: SecurityGrade::A,
        hsts_analysis: None,
        hsts_preload: None,
        hpkp_analysis: None,
        cookie_analysis: None,
        datetime_check: None,
        banner_detection: None,
        reverse_proxy_detection: None,
        http_status_code: None,
        redirect_location: None,
        redirect_chain: vec![],
        observatory_tests: Vec::new(),
        server_hostname: None,
    });
    results.rating_mut().ssl_rating = Some(crate::rating::scoring::RatingResult {
        grade: crate::rating::grader::Grade::A,
        score: 95,
        certificate_score: 90,
        protocol_score: 95,
        key_exchange_score: 95,
        cipher_strength_score: 95,
        warnings: vec![],
    });
    results.fingerprints_mut().ja3_fingerprint = Some(Ja3Fingerprint {
        ja3_string: "771,4865-4866,0-11-10,29-23,0".to_string(),
        ja3_hash: "deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ssl_version: 771,
        ciphers: vec![4865, 4866],
        extensions: vec![0, 11, 10],
        curves: vec![29, 23],
        point_formats: vec![0],
    });
    results.fingerprints_mut().ja3_match = Some(Ja3Signature {
        name: "Test".to_string(),
        category: "Tool".to_string(),
        description: "Synthetic".to_string(),
        threat_level: "none".to_string(),
    });
    results.advanced_mut().client_simulations = Some(vec![ClientSimulationResult {
        client_name: "TestClient".to_string(),
        inconclusive: false,
        client_certificate_required: false,
        client_id: "test".to_string(),
        success: true,
        protocol: None,
        cipher: None,
        error: None,
        handshake_time_ms: Some(5),
        alpn: None,
        key_exchange: None,
        forward_secrecy: false,
        certificate_type: None,
    }]);

    assert!(results.http_headers().is_some());
    assert!(results.ssl_rating().is_some());
    assert!(results.ja3_fingerprint().is_some());
    assert!(results.ja3_match().is_some());
    assert!(results.client_simulations().is_some());
}

#[test]
fn test_scan_results_connection_evidence_requires_successful_subtests() {
    let mut results = ScanResults::default();
    results.advanced_mut().alpn_result = Some(crate::protocols::alpn::AlpnReport {
        alpn_enabled: false,
        alpn_result: crate::protocols::alpn::AlpnResult {
            supported_protocols: vec![],
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: vec![],
            inconclusive: false,
        },
        spdy_supported: false,
        recommendations: vec![],
        inconclusive: false,
    });
    results.advanced_mut().client_simulations = Some(vec![ClientSimulationResult {
        client_name: "TestClient".to_string(),
        inconclusive: false,
        client_certificate_required: false,
        client_id: "test".to_string(),
        success: false,
        protocol: None,
        cipher: None,
        error: Some("failed".to_string()),
        handshake_time_ms: None,
        alpn: None,
        key_exchange: None,
        forward_secrecy: false,
        certificate_type: None,
    }]);

    assert!(!results.has_connection_evidence());

    results.advanced_mut().signature_algorithms =
        Some(crate::protocols::signatures::SignatureEnumerationResult {
            algorithms: vec![crate::protocols::signatures::SignatureAlgorithm {
                name: "rsa_pkcs1_sha256".to_string(),
                iana_value: 0x0401,
                supported: false,
            }],
            inconclusive: false,
        });
    results.advanced_mut().key_exchange_groups =
        Some(crate::protocols::groups::GroupEnumerationResult {
            groups: vec![crate::protocols::groups::KeyExchangeGroup {
                name: "x25519".to_string(),
                iana_value: 29,
                group_type: crate::protocols::groups::GroupType::EllipticCurve,
                bits: 253,
                supported: false,
                quantum_vulnerable: true,
            }],
            measured: false,
            details: "No negotiation".to_string(),
        });
    results.advanced_mut().client_cas = Some(crate::protocols::client_cas::ClientCAsResult {
        cas: vec![],
        requires_client_auth: false,
        inconclusive: false,
        client_auth: None,
    });
    results.advanced_mut().intolerance =
        Some(crate::protocols::intolerance::IntoleranceTestResult::default());
    results.advanced_mut().alpn_result = Some(crate::protocols::alpn::AlpnReport {
        alpn_enabled: false,
        alpn_result: crate::protocols::alpn::AlpnResult {
            supported_protocols: vec![],
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: vec![],
            inconclusive: false,
        },
        spdy_supported: false,
        recommendations: vec![],
        inconclusive: false,
    });

    assert!(!results.has_connection_evidence());

    results.advanced_mut().client_simulations = Some(vec![ClientSimulationResult {
        client_name: "TestClient".to_string(),
        inconclusive: false,
        client_certificate_required: false,
        client_id: "test".to_string(),
        success: true,
        protocol: Some(Protocol::TLS13),
        cipher: Some("TLS_AES_128_GCM_SHA256".to_string()),
        error: None,
        handshake_time_ms: Some(8),
        alpn: Some("h2".to_string()),
        key_exchange: Some("x25519".to_string()),
        forward_secrecy: true,
        certificate_type: Some("RSA 2048".to_string()),
    }]);
    assert!(results.has_connection_evidence());
}

#[test]
fn test_scan_results_connection_evidence_treats_completed_vulnerability_batch_as_signal() {
    let results = ScanResults {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::ROBOT,
            vulnerable: false,
            not_executed: false,
            inconclusive: false,
            details: "Not vulnerable".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        }],
        ..Default::default()
    };

    assert!(results.has_connection_evidence());
}

#[test]
fn test_scan_results_connection_evidence_includes_cdn_detection() {
    let mut results = ScanResults::default();
    results.advanced = Some(crate::scanner::results::AdvancedResults {
        cdn_detection: Some(CdnDetection {
            is_cdn: true,
            cdn_provider: Some("Cloudflare".to_string()),
            confidence: 0.9,
            indicators: vec!["Header: cf-ray".to_string()],
        }),
        ..Default::default()
    });

    assert!(results.has_connection_evidence());
}

#[test]
fn test_scan_results_connection_evidence_includes_load_balancer_detection() {
    let mut results = ScanResults::default();
    results.advanced = Some(crate::scanner::results::AdvancedResults {
        load_balancer_info: Some(LoadBalancerInfo {
            detected: true,
            lb_type: Some("AWS ELB/ALB".to_string()),
            sticky_sessions: false,
            indicators: vec!["AWS header: x-amzn-trace-id".to_string()],
        }),
        ..Default::default()
    });

    assert!(results.has_connection_evidence());
}

#[test]
fn test_aggregate_vulnerabilities_merges_by_type() {
    let mut results = HashMap::new();

    let scan_a = ScanResults {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: false,
            not_executed: false,
            inconclusive: false,
            details: "Not vulnerable".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        }],
        ..Default::default()
    };

    let scan_b = ScanResults {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "RC4 supported".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Medium,
        }],
        ..Default::default()
    };

    results.insert(
        "127.0.0.1".parse().unwrap(),
        successful_ip_scan("127.0.0.1".parse().unwrap(), scan_a, 10),
    );
    results.insert(
        "127.0.0.2".parse().unwrap(),
        successful_ip_scan("127.0.0.2".parse().unwrap(), scan_b, 12),
    );

    let aggregated = Scanner::aggregate_vulnerabilities(&results);
    assert_eq!(aggregated.len(), 1);
    assert!(aggregated[0].vulnerable);
    assert_eq!(aggregated[0].severity, Severity::Medium);
    // The vulnerable verdict names the address it was found on.
    assert_eq!(aggregated[0].details, "127.0.0.2: RC4 supported");
}

#[test]
fn test_aggregate_vulnerabilities_preserves_all_detail_segments_deterministically() {
    let ip1: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let scan_short = ScanResults {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "TLS 1.2".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Medium,
        }],
        ..Default::default()
    };

    let scan_long = ScanResults {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "TLS 1.2 support".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Medium,
        }],
        ..Default::default()
    };

    let mut results_a = HashMap::new();
    results_a.insert(ip1, successful_ip_scan(ip1, scan_short.clone(), 10));
    results_a.insert(ip2, successful_ip_scan(ip2, scan_long.clone(), 12));

    let mut results_b = HashMap::new();
    results_b.insert(ip2, successful_ip_scan(ip2, scan_long, 12));
    results_b.insert(ip1, successful_ip_scan(ip1, scan_short, 10));

    let aggregated_a = Scanner::aggregate_vulnerabilities(&results_a);
    let aggregated_b = Scanner::aggregate_vulnerabilities(&results_b);

    assert_eq!(aggregated_a.len(), 1);
    assert_eq!(aggregated_b.len(), 1);
    // Backends that disagree name themselves in the merged details.
    assert_eq!(
        aggregated_a[0].details,
        "127.0.0.1: TLS 1.2; 127.0.0.2: TLS 1.2 support"
    );
    assert_eq!(aggregated_a[0].details, aggregated_b[0].details);
    assert!(aggregated_a[0].details.contains("TLS 1.2"));
    assert!(aggregated_a[0].details.contains("TLS 1.2 support"));
}

#[test]
fn test_aggregate_vulnerabilities_marks_results_inconclusive_when_backend_fails() {
    let ip1: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let successful_scan = ScanResults {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: false,
            not_executed: false,
            inconclusive: false,
            details: "Not vulnerable".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        }],
        ..Default::default()
    };

    let mut results = HashMap::new();
    results.insert(ip1, successful_ip_scan(ip1, successful_scan, 10));
    results.insert(
        ip2,
        crate::scanner::inconsistency::SingleIpScanResult {
            ip: ip2,
            scan_result: ScanResults::default(),
            scan_duration_ms: 11,
            error: Some("connection reset".to_string()),
        },
    );

    let aggregated = Scanner::aggregate_vulnerabilities(&results);

    assert_eq!(aggregated.len(), 1);
    assert!(!aggregated[0].vulnerable);
    // The failed address may be vulnerable: the negative is not conclusive.
    assert!(aggregated[0].inconclusive);
    assert!(
        aggregated[0]
            .details
            .contains("incomplete backend coverage")
    );

    // A vulnerability confirmed on the scanned address stays confirmed.
    let mut confirmed = results[&ip1].clone();
    confirmed.scan_result.vulnerabilities[0].vulnerable = true;
    results.insert(ip1, confirmed);
    let aggregated = Scanner::aggregate_vulnerabilities(&results);
    assert_eq!(
        aggregated[0].status(),
        crate::vulnerabilities::FindingStatus::ConfirmedVulnerable
    );
}

#[test]
fn test_select_common_certificate_chain_prefers_matching_fingerprint() {
    let mut results = HashMap::new();

    let leaf_a = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        ..Default::default()
    };
    let chain_a = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf_a],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let leaf_b = CertificateInfo {
        fingerprint_sha256: Some("BB".to_string()),
        ..Default::default()
    };
    let chain_b = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf_b.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let scan_a = ScanResults {
        certificate_chain: Some(chain_a),
        ..Default::default()
    };
    let scan_b = ScanResults {
        certificate_chain: Some(chain_b.clone()),
        ..Default::default()
    };

    results.insert(
        "127.0.0.1".parse().unwrap(),
        successful_ip_scan("127.0.0.1".parse().unwrap(), scan_a, 10),
    );
    results.insert(
        "127.0.0.2".parse().unwrap(),
        successful_ip_scan("127.0.0.2".parse().unwrap(), scan_b, 12),
    );

    let cert_info = leaf_b;
    let selected = Scanner::select_common_certificate_chain(&results, Some(&cert_info));
    assert!(selected.is_some());
    let selected = selected.expect("test assertion should succeed");
    let leaf = selected
        .chain
        .leaf()
        .expect("test assertion should succeed");
    assert_eq!(leaf.fingerprint_sha256.as_deref(), Some("BB"));
}

#[test]
fn test_select_common_certificate_chain_prefers_majority_full_chain_for_same_leaf() {
    let mut results = HashMap::new();

    let leaf = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        ..Default::default()
    };
    let intermediate_a = CertificateInfo {
        fingerprint_sha256: Some("IA".to_string()),
        subject: "CN=intermediate-a".to_string(),
        issuer: "CN=root".to_string(),
        is_ca: true,
        ..Default::default()
    };
    let intermediate_b = CertificateInfo {
        fingerprint_sha256: Some("IB".to_string()),
        subject: "CN=intermediate-b".to_string(),
        issuer: "CN=root".to_string(),
        is_ca: true,
        ..Default::default()
    };
    let root = CertificateInfo {
        fingerprint_sha256: Some("RR".to_string()),
        subject: "CN=root".to_string(),
        issuer: "CN=root".to_string(),
        is_ca: true,
        ..Default::default()
    };

    let chain_a = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf.clone(), intermediate_a.clone(), root.clone()],
            chain_length: 3,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };
    let chain_b = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf.clone(), intermediate_b.clone(), root.clone()],
            chain_length: 3,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    results.insert(
        "127.0.0.2".parse().unwrap(),
        successful_ip_scan(
            "127.0.0.2".parse().unwrap(),
            ScanResults {
                certificate_chain: Some(chain_a.clone()),
                ..Default::default()
            },
            10,
        ),
    );
    results.insert(
        "127.0.0.3".parse().unwrap(),
        successful_ip_scan(
            "127.0.0.3".parse().unwrap(),
            ScanResults {
                certificate_chain: Some(chain_a.clone()),
                ..Default::default()
            },
            12,
        ),
    );
    results.insert(
        "127.0.0.1".parse().unwrap(),
        successful_ip_scan(
            "127.0.0.1".parse().unwrap(),
            ScanResults {
                certificate_chain: Some(chain_b),
                ..Default::default()
            },
            14,
        ),
    );

    let cert_info = leaf;
    let selected = Scanner::select_common_certificate_chain(&results, Some(&cert_info))
        .expect("expected a certificate chain");

    assert_eq!(
        selected.chain.intermediates().len(),
        1,
        "expected the majority chain to be selected"
    );
    assert_eq!(
        selected.chain.intermediates()[0]
            .fingerprint_sha256
            .as_deref(),
        Some("IA")
    );
}

#[test]
fn test_select_chain_by_fingerprint_uses_sorted_chain_order() {
    let low_leaf = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        subject: "CN=low-ip".to_string(),
        ..Default::default()
    };
    let low_chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![low_leaf],
            chain_length: 1,
            chain_size_bytes: 111,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let high_leaf = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        subject: "CN=high-ip".to_string(),
        ..Default::default()
    };
    let high_chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![high_leaf],
            chain_length: 1,
            chain_size_bytes: 222,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let selected = Scanner::select_chain_by_fingerprint(&[low_chain.clone(), high_chain], "AA")
        .expect("expected a matching chain");

    assert_eq!(selected.chain.chain_size_bytes, 111);
    assert_eq!(selected.chain.leaf().unwrap().subject, "CN=low-ip");
}

#[test]
fn test_select_common_certificate_chain_fallback_to_first_success() {
    let mut results = HashMap::new();

    let leaf = CertificateInfo {
        fingerprint_sha256: Some("CC".to_string()),
        ..Default::default()
    };
    let chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let scan = ScanResults {
        certificate_chain: Some(chain.clone()),
        ..Default::default()
    };

    results.insert(
        "127.0.0.1".parse().unwrap(),
        successful_ip_scan("127.0.0.1".parse().unwrap(), scan, 5),
    );

    let selected = Scanner::select_common_certificate_chain(&results, None);
    assert!(selected.is_some());
    assert_eq!(
        selected.unwrap().chain.leaf().unwrap().fingerprint_sha256,
        Some("CC".to_string())
    );
}

#[test]
fn test_select_common_certificate_chain_is_deterministic_without_fingerprint() {
    let mut results = HashMap::new();

    let low_leaf = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        ..Default::default()
    };
    let low_chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![low_leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let high_leaf = CertificateInfo {
        fingerprint_sha256: Some("BB".to_string()),
        ..Default::default()
    };
    let high_chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![high_leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    results.insert(
        "127.0.0.2".parse().unwrap(),
        successful_ip_scan(
            "127.0.0.2".parse().unwrap(),
            ScanResults {
                certificate_chain: Some(high_chain),
                ..Default::default()
            },
            12,
        ),
    );
    results.insert(
        "127.0.0.1".parse().unwrap(),
        successful_ip_scan(
            "127.0.0.1".parse().unwrap(),
            ScanResults {
                certificate_chain: Some(low_chain),
                ..Default::default()
            },
            10,
        ),
    );

    let selected = Scanner::select_common_certificate_chain(&results, None)
        .expect("lowest IP should be selected deterministically");
    assert_eq!(
        selected.chain.leaf().unwrap().fingerprint_sha256,
        Some("AA".to_string())
    );
}

#[test]
fn test_scan_results_advanced_accessors() {
    let mut results = ScanResults::default();
    results.fingerprints_mut().ja3s_fingerprint = Some(crate::fingerprint::Ja3sFingerprint {
        ja3s_string: "771,4865,0-10".to_string(),
        ja3s_hash: "abc".to_string(),
        ssl_version: 771,
        cipher: 4865,
        extensions: vec![0, 10],
    });
    results.fingerprints_mut().ja3s_match = Some(crate::fingerprint::Ja3sSignature {
        name: "Test".to_string(),
        server_type: crate::fingerprint::ja3s::ServerType::WebServer,
        description: "desc".to_string(),
        common_ports: vec![443],
        indicators: vec![],
    });
    results.fingerprints_mut().jarm_fingerprint = Some(crate::fingerprint::JarmFingerprint {
        hash: "hash".to_string(),
        raw_responses: vec![],
        failed_probes: 0,
        signature: None,
    });
    results.advanced_mut().alpn_result = Some(crate::protocols::alpn::AlpnReport {
        alpn_enabled: false,
        alpn_result: crate::protocols::alpn::AlpnResult {
            supported_protocols: vec![],
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: vec![],
            inconclusive: false,
        },
        spdy_supported: false,
        recommendations: vec![],
        inconclusive: false,
    });
    results.advanced_mut().signature_algorithms =
        Some(crate::protocols::signatures::SignatureEnumerationResult {
            algorithms: vec![],
            inconclusive: false,
        });
    results.advanced_mut().key_exchange_groups =
        Some(crate::protocols::groups::GroupEnumerationResult {
            groups: vec![],
            measured: false,
            details: String::new(),
        });
    results.advanced_mut().client_cas = Some(crate::protocols::client_cas::ClientCAsResult {
        cas: vec![],
        requires_client_auth: false,
        inconclusive: false,
        client_auth: None,
    });

    assert!(results.ja3s_fingerprint().is_some());
    assert!(results.ja3s_match().is_some());
    assert!(results.jarm_fingerprint().is_some());
    assert!(results.alpn_result().is_some());
    assert!(results.signature_algorithms().is_some());
    assert!(results.key_exchange_groups().is_some());
    assert!(results.client_cas().is_some());
}

#[test]
fn test_build_conservative_multi_ip_result() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let leaf = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        ..Default::default()
    };
    let chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };

    let scan_result = ScanResults {
        target: "192.0.2.10:443".to_string(),
        certificate_chain: Some(chain),
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "RC4 supported".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::High,
        }],
        ..Default::default()
    };

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let second_ip: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let mut per_ip_results = HashMap::new();
    // The weakest backend's DH group is the aggregate's.
    let with_dh = |bits| ScanResults {
        dh_group: Some(crate::protocols::intolerance::DhGroupSize::Measured { bits }),
        ..scan_result.clone()
    };
    per_ip_results.insert(ip, successful_ip_scan(ip, with_dh(2048), 10));
    per_ip_results.insert(second_ip, successful_ip_scan(second_ip, with_dh(1024), 10));

    let aggregated = crate::scanner::aggregation::AggregatedScanResult {
        protocols: Vec::new(),
        ciphers: HashMap::new(),
        grade: None,
        certificate_info: Some(leaf),
        certificate_consistent: true,
        inconsistencies: Vec::new(),
        alpn_protocols: Vec::new(),
        session_resumption_caching: Some(false),
        session_resumption_tickets: Some(false),
    };

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip]),
        per_ip_results,
        total_ips: 1,
        successful_scans: 1,
        failed_scans: 0,
        total_duration_ms: 10,
        inconsistencies: Vec::new(),
        aggregated,
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");
    assert_eq!(result.target, "example.com:443");
    assert_eq!(result.vulnerabilities.len(), 1);
    assert!(result.certificate_chain.is_some());
    assert!(result.rating.is_some());
    assert_eq!(
        result.dh_group,
        Some(crate::protocols::intolerance::DhGroupSize::Measured { bits: 1024 })
    );
}

#[test]
fn multi_ip_result_keeps_advanced_http_and_fingerprints_from_the_weakest_pqc_backend() {
    let scanner = Scanner::new(
        Args {
            target: Some("example.com".to_string()),
            scan: crate::cli::ScanArgs {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        }
        .to_scan_request()
        .expect("scan request should build"),
    )
    .expect("test assertion should succeed");

    let backend = |score: u8, server: &str| ScanResults {
        protocols: vec![successful_protocol_result(Protocol::TLS13, 5)],
        http: Some(crate::scanner::HttpResults::default()),
        fingerprints: Some(crate::scanner::FingerprintResults::default()),
        advanced: Some(crate::scanner::AdvancedResults {
            pqc_readiness: Some(crate::pqc::PqcReadinessAssessment {
                score,
                level: crate::pqc::PqcLevel::Hybrid,
                pq_safe_groups: vec![server.to_string()],
                quantum_vulnerable_only: false,
                hndl_risk: false,
                recommendations: Vec::new(),
                dnssec: None,
                chain_size_projection: None,
                client_hello_tolerance: None,
                negotiated_group: Some(crate::pqc::group_negotiation::GroupNegotiationResult {
                    negotiated_group: Some(server.to_string()),
                    post_quantum: Some(server == "weak"),
                    address: Some(format!("192.0.2.{}:443", if score == 90 { 1 } else { 2 })),
                    ..Default::default()
                }),
                // The weakest-PQC backend insists on the hybrid group, the
                // other follows a client that lists x25519 first.
                server_group_preference: Some(
                    crate::pqc::server_group_preference::ServerGroupPreference::classify(
                        crate::pqc::group_negotiation::GroupNegotiationResult {
                            negotiated_group: Some(server.to_string()),
                            post_quantum: Some(server == "weak"),
                            address: Some(format!(
                                "192.0.2.{}:443",
                                if score == 90 { 1 } else { 2 }
                            )),
                            ..Default::default()
                        },
                        Some(true),
                    ),
                ),
                migration_roadmap: None,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let strong: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let weak: std::net::IpAddr = "192.0.2.2".parse().unwrap();
    let no_pqc: std::net::IpAddr = "192.0.2.3".parse().unwrap();
    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(
        strong,
        successful_ip_scan(strong, backend(90, "strong"), 10),
    );
    per_ip_results.insert(weak, successful_ip_scan(weak, backend(40, "weak"), 10));
    let without_pqc = ScanResults {
        advanced: None,
        ..backend(0, "none")
    };
    per_ip_results.insert(no_pqc, successful_ip_scan(no_pqc, without_pqc, 10));

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![strong, weak, no_pqc]),
        per_ip_results,
        total_ips: 3,
        successful_scans: 3,
        failed_scans: 0,
        total_duration_ms: 10,
        inconsistencies: Vec::new(),
        aggregated: crate::scanner::aggregation::AggregatedScanResult {
            protocols: Vec::new(),
            ciphers: HashMap::new(),
            grade: Some(("A".to_string(), 90)),
            certificate_info: None,
            certificate_consistent: true,
            inconsistencies: Vec::new(),
            alpn_protocols: Vec::new(),
            session_resumption_caching: None,
            session_resumption_tickets: None,
        },
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");
    let pqc = result
        .advanced
        .as_ref()
        .and_then(|advanced| advanced.pqc_readiness.as_ref())
        .expect("advanced results must survive multi-IP aggregation");
    assert_eq!(pqc.score, 40);
    assert_eq!(pqc.pq_safe_groups, vec!["weak".to_string()]);
    // The negotiated group is merged per address: the weakest-PQC backend
    // negotiates post-quantum, but 192.0.2.1 is classical, so the fleet is.
    let negotiated = pqc.negotiated_group.as_ref().expect("merged negotiation");
    assert_eq!(negotiated.post_quantum, Some(false));
    assert_eq!(negotiated.negotiated_group.as_deref(), Some("strong"));
    assert_eq!(
        negotiated.classical_addresses,
        vec!["192.0.2.1:443".to_string()]
    );
    assert_eq!(negotiated.addresses.len(), 2);
    assert!(
        pqc.recommendations
            .iter()
            .any(|r| r.contains("on 192.0.2.1:443"))
    );
    let preference = pqc
        .server_group_preference
        .as_ref()
        .expect("merged server group preference");
    assert_eq!(
        preference.verdict,
        crate::pqc::server_group_preference::ServerGroupPreferenceVerdict::FollowsClient
    );
    assert_eq!(
        preference.follows_client_addresses,
        vec!["192.0.2.1:443".to_string()]
    );
    assert!(
        pqc.recommendations
            .iter()
            .any(|r| r.starts_with("Server group preference: ") && r.contains("on 192.0.2.1:443"))
    );
    assert!(result.http.is_some());
    assert!(result.fingerprints.is_some());

    // When no backend reports any advanced section, none is invented.
    let mut bare = report.clone();
    for result in bare.per_ip_results.values_mut() {
        result.scan_result.advanced = None;
    }
    let result = scanner
        .build_conservative_multi_ip_result(&bare)
        .expect("test assertion should succeed");
    assert!(result.advanced.is_none());
}

#[test]
fn test_build_conservative_multi_ip_result_rejects_all_failed_scans() {
    let request = crate::application::ScanRequest {
        target: Some("example.com".to_string()),
        scan: crate::application::scan_request::ScanRequestScan {
            proto: crate::application::scan_request::ScanRequestProto {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(request).expect("scanner should build");
    let ip: std::net::IpAddr = "127.0.0.1".parse().expect("valid loopback IP");
    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(
        ip,
        crate::scanner::inconsistency::SingleIpScanResult {
            ip,
            scan_result: ScanResults::default(),
            scan_duration_ms: 1,
            error: Some("connection refused".to_string()),
        },
    );
    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip]),
        per_ip_results,
        total_ips: 1,
        successful_scans: 0,
        failed_scans: 1,
        total_duration_ms: 1,
        inconsistencies: Vec::new(),
        aggregated: empty_aggregated_result(),
    };

    let error = scanner
        .build_conservative_multi_ip_result(&report)
        .expect_err("aggregation should fail when every scan failed");

    assert!(error.to_string().contains("All 1 IP address scans failed"));
}

#[test]
fn test_build_conservative_multi_ip_result_missing_cert_yields_grade_unverified() {
    // A full scan that gathered no certificate from any IP must be graded T,
    // matching the single-IP path. Previously the multi-IP path computed the
    // rating without that override and reported a normal letter grade.
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let scan_result = ScanResults {
        target: "192.0.2.10:443".to_string(),
        certificate_chain: None,
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        ..Default::default()
    };

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip, successful_ip_scan(ip, scan_result, 10));

    let aggregated = empty_aggregated_result();

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip]),
        per_ip_results,
        total_ips: 1,
        successful_scans: 1,
        failed_scans: 0,
        total_duration_ms: 10,
        inconsistencies: Vec::new(),
        aggregated,
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");
    assert!(result.certificate_chain.is_none());
    let rating = result
        .rating
        .and_then(|r| r.ssl_rating)
        .expect("full scan should produce a rating");
    // Cert phase ran but retrieved nothing → trust unknown (Unverified), not failed (T).
    assert_eq!(rating.grade, crate::rating::grader::Grade::Unverified);
}

#[test]
fn test_build_conservative_multi_ip_result_respects_disable_rating() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            disable_rating: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let scan_result = ScanResults {
        target: "example.com:443".to_string(),
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        ..Default::default()
    };

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip, successful_ip_scan(ip, scan_result, 10));

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip]),
        per_ip_results,
        total_ips: 1,
        successful_scans: 1,
        failed_scans: 0,
        total_duration_ms: 10,
        inconsistencies: Vec::new(),
        aggregated: empty_aggregated_result(),
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    assert!(result.rating.is_none());
}

#[test]
fn test_build_conservative_multi_ip_result_aggregates_probe_metadata() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip1: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let slow_result = ScanResults {
        scan_metadata: ScanMetadata {
            probe_status: ProbeStatus::success(Duration::from_millis(25)),
            pre_handshake_used: false,
            ..Default::default()
        },
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        ..Default::default()
    };

    let fast_result = ScanResults {
        scan_metadata: ScanMetadata {
            probe_status: ProbeStatus::success(Duration::from_millis(8)),
            pre_handshake_used: true,
            ..Default::default()
        },
        protocols: vec![successful_protocol_result(Protocol::TLS13, 4)],
        ..Default::default()
    };

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip1, successful_ip_scan(ip1, slow_result, 25));
    per_ip_results.insert(ip2, successful_ip_scan(ip2, fast_result, 8));

    let aggregated = empty_aggregated_result();

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip1, ip2]),
        per_ip_results,
        total_ips: 2,
        successful_scans: 2,
        failed_scans: 0,
        total_duration_ms: 33,
        inconsistencies: Vec::new(),
        aggregated,
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    assert!(result.scan_metadata.probe_status.success);
    assert_eq!(
        result.scan_metadata.probe_status.connection_time_ms,
        Some(8)
    );
    assert_eq!(result.scan_metadata.probe_status.attempts, 2);
    assert!(result.scan_metadata.pre_handshake_used);
}

#[test]
fn test_build_conservative_multi_ip_result_saturates_probe_attempts() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip1: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let mut first_status = ProbeStatus::success(Duration::from_millis(10));
    first_status.attempts = u32::MAX;
    let mut second_status = ProbeStatus::success(Duration::from_millis(20));
    second_status.attempts = 1;

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(
        ip1,
        successful_ip_scan(
            ip1,
            ScanResults {
                scan_metadata: ScanMetadata {
                    probe_status: first_status,
                    ..Default::default()
                },
                ..Default::default()
            },
            10,
        ),
    );
    per_ip_results.insert(
        ip2,
        successful_ip_scan(
            ip2,
            ScanResults {
                scan_metadata: ScanMetadata {
                    probe_status: second_status,
                    ..Default::default()
                },
                ..Default::default()
            },
            20,
        ),
    );

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip1, ip2]),
        per_ip_results,
        total_ips: 2,
        successful_scans: 2,
        failed_scans: 0,
        total_duration_ms: 30,
        inconsistencies: Vec::new(),
        aggregated: crate::scanner::aggregation::AggregatedScanResult {
            protocols: Vec::new(),
            ciphers: HashMap::new(),
            grade: None,
            certificate_info: None,
            certificate_consistent: true,
            inconsistencies: Vec::new(),
            alpn_protocols: Vec::new(),
            session_resumption_caching: None,
            session_resumption_tickets: None,
        },
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    assert_eq!(result.scan_metadata.probe_status.attempts, u32::MAX);
}

#[test]
fn test_build_conservative_multi_ip_result_keeps_success_with_failed_ips() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip1: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let successful_result = ScanResults {
        scan_metadata: ScanMetadata {
            probe_status: ProbeStatus::success(Duration::from_millis(11)),
            ..Default::default()
        },
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        ..Default::default()
    };

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip1, successful_ip_scan(ip1, successful_result, 11));
    per_ip_results.insert(
        ip2,
        crate::scanner::inconsistency::SingleIpScanResult {
            ip: ip2,
            scan_result: ScanResults::default(),
            scan_duration_ms: 50,
            error: Some("timeout".to_string()),
        },
    );

    let aggregated = empty_aggregated_result();

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip1, ip2]),
        per_ip_results,
        total_ips: 2,
        successful_scans: 1,
        failed_scans: 1,
        total_duration_ms: 61,
        inconsistencies: Vec::new(),
        aggregated,
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    assert!(result.scan_metadata.probe_status.success);
    assert_eq!(
        result.scan_metadata.probe_status.error_type,
        Some(crate::scanner::probe_status::ErrorType::Warning)
    );
    assert_eq!(
        result.scan_metadata.probe_status.connection_time_ms,
        Some(11)
    );
    assert_eq!(result.scan_metadata.probe_status.attempts, 1);
}

#[test]
fn test_build_conservative_multi_ip_result_uses_stable_probe_fallback() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip_low: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip_high: std::net::IpAddr = "127.0.0.2".parse().unwrap();

    let fallback_low = ScanResults {
        scan_metadata: ScanMetadata {
            probe_status: ProbeStatus::failure_string(
                "low-ip".to_string(),
                crate::scanner::probe_status::ErrorType::Timeout,
            ),
            ..Default::default()
        },
        ..Default::default()
    };

    let fallback_high = ScanResults {
        scan_metadata: ScanMetadata {
            probe_status: ProbeStatus::failure_string(
                "high-ip".to_string(),
                crate::scanner::probe_status::ErrorType::Timeout,
            ),
            ..Default::default()
        },
        ..Default::default()
    };

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip_high, successful_ip_scan(ip_high, fallback_high, 9));
    per_ip_results.insert(ip_low, successful_ip_scan(ip_low, fallback_low, 7));

    let aggregated = empty_aggregated_result();

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip_high, ip_low]),
        per_ip_results,
        total_ips: 2,
        successful_scans: 2,
        failed_scans: 0,
        total_duration_ms: 16,
        inconsistencies: Vec::new(),
        aggregated,
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    assert_eq!(
        result.scan_metadata.probe_status.error.as_deref(),
        Some("low-ip")
    );
    assert_eq!(result.scan_metadata.probe_status.attempts, 2);
}

#[test]
fn test_build_conservative_multi_ip_result_without_probe_attempts_is_not_attempted() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            disable_rating: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let scan_result = ScanResults {
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        ..Default::default()
    };

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip, successful_ip_scan(ip, scan_result, 9));

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip]),
        per_ip_results,
        total_ips: 1,
        successful_scans: 1,
        failed_scans: 0,
        total_duration_ms: 9,
        inconsistencies: Vec::new(),
        aggregated: empty_aggregated_result(),
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    // No address ran the preflight: not attempted, not a failed preflight.
    let status = &result.scan_metadata.probe_status;
    assert_eq!(
        status.error_type,
        Some(crate::scanner::probe_status::ErrorType::NotAttempted)
    );
    assert!(!status.error.as_deref().unwrap_or("").contains("failed"));
    assert_eq!(status.connection_time_ms, None);
    assert_eq!(status.attempts, 0);
}

#[test]
fn test_build_conservative_multi_ip_result_partial_success_preserves_unknown_probe_time() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            disable_rating: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip1: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let mut success_without_time = ProbeStatus::success(Duration::from_millis(1));
    success_without_time.connection_time_ms = None;
    let successful_result = ScanResults {
        scan_metadata: ScanMetadata {
            probe_status: success_without_time,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip1, successful_ip_scan(ip1, successful_result, 9));
    per_ip_results.insert(
        ip2,
        crate::scanner::inconsistency::SingleIpScanResult {
            ip: ip2,
            scan_result: ScanResults::default(),
            scan_duration_ms: 50,
            error: Some("timeout".to_string()),
        },
    );

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip1, ip2]),
        per_ip_results,
        total_ips: 2,
        successful_scans: 1,
        failed_scans: 1,
        total_duration_ms: 59,
        inconsistencies: Vec::new(),
        aggregated: empty_aggregated_result(),
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    assert!(result.scan_metadata.probe_status.success);
    assert_eq!(
        result.scan_metadata.probe_status.error_type,
        Some(crate::scanner::probe_status::ErrorType::Warning)
    );
    assert_eq!(result.scan_metadata.probe_status.connection_time_ms, None);
}

#[test]
fn test_build_conservative_multi_ip_result_keeps_only_sections_every_backend_agrees_on() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("test assertion should succeed");

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    let mut scan_result = ScanResults {
        target: "example.com:443".to_string(),
        protocols: vec![successful_protocol_result(Protocol::TLS12, 5)],
        ..Default::default()
    };
    scan_result.http_mut().http_headers = Some(HeaderAnalysisResult {
        headers: HashMap::new(),
        issues: vec![],
        score: 100,
        grade: SecurityGrade::A,
        hsts_analysis: None,
        hsts_preload: None,
        hpkp_analysis: None,
        cookie_analysis: None,
        datetime_check: None,
        banner_detection: None,
        reverse_proxy_detection: None,
        http_status_code: None,
        redirect_location: None,
        redirect_chain: vec![],
        observatory_tests: Vec::new(),
        server_hostname: None,
    });
    scan_result.fingerprints_mut().ja3_fingerprint = Some(Ja3Fingerprint {
        ja3_string: "771,4865-4866,0-11-10,29-23,0".to_string(),
        ja3_hash: "deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ssl_version: 771,
        ciphers: vec![4865, 4866],
        extensions: vec![0, 11, 10],
        curves: vec![29, 23],
        point_formats: vec![0],
    });
    scan_result.fingerprints_mut().ja3_match = Some(Ja3Signature {
        name: "Test".to_string(),
        category: "Tool".to_string(),
        description: "Synthetic".to_string(),
        threat_level: "none".to_string(),
    });
    scan_result.advanced_mut().client_simulations = Some(vec![ClientSimulationResult {
        client_name: "TestClient".to_string(),
        inconclusive: false,
        client_certificate_required: false,
        client_id: "test".to_string(),
        success: true,
        protocol: None,
        cipher: None,
        error: None,
        handshake_time_ms: Some(5),
        alpn: None,
        key_exchange: None,
        forward_secrecy: false,
        certificate_type: None,
    }]);
    scan_result.advanced_mut().alpn_result = Some(crate::protocols::alpn::AlpnReport {
        alpn_enabled: true,
        alpn_result: crate::protocols::alpn::AlpnResult {
            supported_protocols: vec!["h2".to_string()],
            http2_supported: true,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: Some("h2".to_string()),
            details: vec!["Server prefers: h2".to_string()],
            inconclusive: false,
        },
        spdy_supported: false,
        recommendations: vec![],
        inconclusive: false,
    });
    scan_result.advanced_mut().signature_algorithms =
        Some(crate::protocols::signatures::SignatureEnumerationResult {
            algorithms: vec![],
            inconclusive: false,
        });
    scan_result.advanced_mut().key_exchange_groups =
        Some(crate::protocols::groups::GroupEnumerationResult {
            groups: vec![],
            measured: false,
            details: String::new(),
        });
    scan_result.advanced_mut().client_cas = Some(crate::protocols::client_cas::ClientCAsResult {
        cas: vec![],
        requires_client_auth: false,
        inconclusive: false,
        client_auth: None,
    });
    scan_result.advanced_mut().intolerance =
        Some(crate::protocols::intolerance::IntoleranceTestResult {
            extension_intolerance: false,
            version_intolerance: false,
            long_handshake_intolerance: false,
            incorrect_sni_alerts: false,
            uses_common_dh_primes: false,
            inconclusive: false,
            inconclusive_checks: Vec::new(),
            details: HashMap::new(),
        });

    // A second backend that agrees on everything except the HTTP header grade.
    let other_ip: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let mut other = scan_result.clone();
    other
        .http_mut()
        .http_headers
        .as_mut()
        .expect("headers set above")
        .score = 50;

    let mut per_ip_results = HashMap::new();
    per_ip_results.insert(ip, successful_ip_scan(ip, scan_result, 10));
    per_ip_results.insert(other_ip, successful_ip_scan(other_ip, other, 10));

    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(vec![ip, other_ip]),
        per_ip_results,
        total_ips: 2,
        successful_scans: 2,
        failed_scans: 0,
        total_duration_ms: 10,
        inconsistencies: Vec::new(),
        aggregated: empty_aggregated_result(),
    };

    let result = scanner
        .build_conservative_multi_ip_result(&report)
        .expect("test assertion should succeed");

    // The backends disagree on the headers: the weaker backend's grade is shown.
    assert_eq!(result.http_headers().map(|h| h.score), Some(50));
    assert!(result.ja3_fingerprint().is_some());
    assert!(result.client_simulations().is_some());
    assert!(result.alpn_result().is_some());
    assert!(result.signature_algorithms().is_some());
    assert!(result.key_exchange_groups().is_some());
    assert!(result.client_cas().is_some());
    assert!(result.intolerance().is_some());
}

#[test]
fn test_scanner_new_requires_target() {
    let args = Args::default();
    let err = Scanner::new(args.to_scan_request().expect("scan request should build"))
        .err()
        .expect("should error");
    assert!(
        err.to_string()
            .contains("A target is required for scan execution")
    );
}

/// One backend of a strong TLS 1.2/1.3 server with a valid certificate whose
/// HTTP headers carry `hsts_max_age` (no HSTS header when `None`).
fn hsts_backend(hsts_max_age: Option<u64>, header_score: u8) -> (ScanResults, CertificateInfo) {
    let leaf = CertificateInfo {
        fingerprint_sha256: Some("AA".to_string()),
        ..Default::default()
    };
    let chain = CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    };
    let mut headers = HashMap::new();
    if let Some(max_age) = hsts_max_age {
        headers.insert(
            "strict-transport-security".to_string(),
            format!("max-age={max_age}"),
        );
    }
    // A backend is graded on its own too, so it carries a strong
    // protocol and cipher configuration.
    let mut results = ScanResults {
        protocols: vec![
            successful_protocol_result(Protocol::TLS12, 5),
            successful_protocol_result(Protocol::TLS13, 5),
        ],
        ciphers: strong_tls_ciphers(),
        certificate_chain: Some(chain),
        ..Default::default()
    };
    results.http_mut().http_headers = Some(HeaderAnalysisResult {
        hsts_analysis: Some(crate::http::headers_advanced::parse_hsts(&headers)),
        hsts_preload: None,
        headers,
        issues: vec![],
        score: header_score,
        grade: SecurityGrade::A,
        hpkp_analysis: None,
        cookie_analysis: None,
        datetime_check: None,
        banner_detection: None,
        reverse_proxy_detection: None,
        http_status_code: Some(200),
        redirect_location: None,
        redirect_chain: vec![],
        observatory_tests: Vec::new(),
        server_hostname: None,
    });
    (results, leaf)
}

fn strong_tls_ciphers() -> HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary> {
    HashMap::from([(
        Protocol::TLS13,
        crate::ciphers::tester::ProtocolCipherSummary {
            protocol: Protocol::TLS13,
            supported_ciphers: Vec::new(),
            server_ordered: true,
            cipher_order: crate::ciphers::tester::CipherOrder::Server,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: crate::ciphers::tester::CipherCounts {
                total: 3,
                high_strength: 3,
                forward_secrecy: 3,
                aead: 3,
                ..Default::default()
            },
            avg_handshake_time_ms: None,
            failed_probes: 0,
        },
    )])
}

fn full_scan_scanner() -> Scanner {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: crate::cli::ScanArgs {
            all: true,
            ..Default::default()
        },
        ..Default::default()
    };
    Scanner::new(args.to_scan_request().expect("scan request should build"))
        .expect("scanner should build")
}

#[test]
fn single_ip_rating_awards_a_plus_only_for_long_hsts() {
    use crate::rating::grader::Grade;
    let scanner = full_scan_scanner();
    let grade_for = |hsts_max_age| {
        let (mut results, _) = hsts_backend(hsts_max_age, 100);
        results.protocols = vec![
            successful_protocol_result(Protocol::TLS12, 5),
            successful_protocol_result(Protocol::TLS13, 5),
        ];
        results.ciphers = strong_tls_ciphers();
        scanner.calculate_rating(&results).grade
    };
    assert_eq!(grade_for(Some(31_536_000)), Grade::APlus);
    assert_eq!(grade_for(Some(15_552_000)), Grade::APlus);
    assert_eq!(grade_for(Some(86_400)), Grade::A);
    assert_eq!(grade_for(None), Grade::A);

    // No HTTP headers collected at all: no "+".
    let (mut results, _) = hsts_backend(Some(31_536_000), 100);
    results.http = None;
    results.protocols = vec![successful_protocol_result(Protocol::TLS13, 5)];
    results.ciphers = strong_tls_ciphers();
    assert_eq!(scanner.calculate_rating(&results).grade, Grade::A);
}

#[test]
fn multi_ip_rating_awards_a_plus_only_when_every_backend_sends_long_hsts() {
    use crate::rating::grader::Grade;
    let scanner = full_scan_scanner();
    let grade_for = |ages: [Option<u64>; 2]| {
        let first: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let second: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let mut per_ip_results = HashMap::new();
        let mut leaf = None;
        // Different header scores merge to the weaker backend's headers; the
        // bonus must still come from every backend's HSTS policy.
        for (ip, (max_age, score)) in [first, second]
            .into_iter()
            .zip(ages.into_iter().zip([90, 80]))
        {
            let (results, cert) = hsts_backend(max_age, score);
            leaf = Some(cert);
            per_ip_results.insert(ip, successful_ip_scan(ip, results, 10));
        }
        let mut aggregated = empty_aggregated_result();
        aggregated.protocols = vec![
            successful_protocol_result(Protocol::TLS12, 5),
            successful_protocol_result(Protocol::TLS13, 5),
        ];
        aggregated.ciphers = strong_tls_ciphers();
        aggregated.certificate_info = leaf;
        let report = crate::scanner::multi_ip::MultiIpScanReport {
            target: example_target(vec![first, second]),
            per_ip_results,
            total_ips: 2,
            successful_scans: 2,
            failed_scans: 0,
            total_duration_ms: 10,
            inconsistencies: Vec::new(),
            aggregated,
        };
        let result = scanner
            .build_conservative_multi_ip_result(&report)
            .expect("aggregation should succeed");
        // Differing HTTP sections merge to the lower score and shortest HSTS.
        let headers = result.http_headers().expect("merged HTTP headers");
        assert_eq!(headers.score, 80);
        let shortest = ages.iter().copied().min().flatten();
        let served = headers.hsts_analysis.as_ref().filter(|h| h.enabled);
        assert_eq!(served.and_then(|h| h.max_age), shortest);
        result
            .rating
            .and_then(|rating| rating.ssl_rating)
            .expect("full scan should produce a rating")
            .grade
    };
    assert_eq!(
        grade_for([Some(31_536_000), Some(15_552_000)]),
        Grade::APlus
    );
    assert_eq!(grade_for([Some(31_536_000), Some(86_400)]), Grade::A);
    assert_eq!(grade_for([Some(31_536_000), None]), Grade::A);
}

/// Multi-IP result of two backends with the given protocol rows; both serve
/// the same trusted certificate so only the protocols affect the grade.
fn two_backend_multi_ip_result(
    first: Vec<ProtocolTestResult>,
    second: Vec<ProtocolTestResult>,
) -> ScanResults {
    let backend = |protocols: Vec<ProtocolTestResult>| ScanResults {
        protocols,
        certificate_chain: Some(trusted_chain("AA", true)),
        ..Default::default()
    };
    multi_ip_result_of(vec![backend(first), backend(second)])
}

/// A one-certificate chain with fingerprint `fingerprint`; `valid` false
/// makes it expired.
fn trusted_chain(fingerprint: &str, valid: bool) -> CertificateAnalysisResult {
    CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![CertificateInfo {
                fingerprint_sha256: Some(fingerprint.to_string()),
                ..Default::default()
            }],
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: valid,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    }
}

/// Multi-IP result of one backend per entry, at 192.0.2.1, 192.0.2.2...
fn multi_ip_result_of(backends: Vec<ScanResults>) -> ScanResults {
    let scanner = Scanner::new(
        Args {
            target: Some("example.com".to_string()),
            scan: crate::cli::ScanArgs {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        }
        .to_scan_request()
        .expect("scan request should build"),
    )
    .expect("scanner should build");
    let ips: Vec<std::net::IpAddr> = (1..=backends.len())
        .map(|n| format!("192.0.2.{n}").parse().unwrap())
        .collect();
    let per_ip_results: HashMap<_, _> = ips
        .iter()
        .zip(backends)
        .map(|(ip, backend)| (*ip, successful_ip_scan(*ip, backend, 10)))
        .collect();
    let inconsistencies =
        crate::scanner::inconsistency::InconsistencyDetector::new(per_ip_results.clone())
            .detect_all();
    let aggregated = crate::scanner::aggregation::ConservativeAggregator::new(
        per_ip_results.clone(),
        inconsistencies.clone(),
    )
    .aggregate();
    let report = crate::scanner::multi_ip::MultiIpScanReport {
        target: example_target(ips.clone()),
        total_ips: ips.len(),
        successful_scans: ips.len(),
        per_ip_results,
        failed_scans: 0,
        total_duration_ms: 10,
        inconsistencies,
        aggregated,
    };
    scanner
        .build_conservative_multi_ip_result(&report)
        .expect("aggregation should succeed")
}

#[test]
fn multi_ip_grade_counts_a_legacy_protocol_accepted_on_one_backend() {
    let unsupported = |protocol| ProtocolTestResult {
        supported: false,
        ..successful_protocol_result(protocol, 1)
    };
    let result = two_backend_multi_ip_result(
        vec![
            unsupported(Protocol::SSLv2),
            successful_protocol_result(Protocol::TLS12, 1),
            successful_protocol_result(Protocol::TLS13, 1),
        ],
        vec![
            successful_protocol_result(Protocol::SSLv2, 1),
            successful_protocol_result(Protocol::TLS12, 1),
            successful_protocol_result(Protocol::TLS13, 1),
        ],
    );
    let rating = result.ssl_rating().expect("multi-IP scan is rated");
    assert_eq!(rating.grade, crate::rating::Grade::F, "{rating:?}");
    // The displayed row says so too: a client can land on that backend.
    let sslv2 = result
        .protocols
        .iter()
        .find(|row| row.protocol == Protocol::SSLv2)
        .expect("SSLv2 row");
    assert!(sslv2.supported && !sslv2.inconclusive);

    // A modern protocol still counts only when every backend offers it: TLS
    // 1.3 on one backend keeps the "no TLS 1.3" cap.
    let result = two_backend_multi_ip_result(
        vec![
            unsupported(Protocol::TLS13),
            successful_protocol_result(Protocol::TLS12, 1),
        ],
        vec![
            successful_protocol_result(Protocol::TLS13, 1),
            successful_protocol_result(Protocol::TLS12, 1),
        ],
    );
    let rating = result.ssl_rating().expect("multi-IP scan is rated");
    assert!(
        rating
            .warnings
            .iter()
            .any(|w| w.contains("TLS 1.3 not supported")),
        "{rating:?}"
    );
}

#[test]
fn multi_ip_grade_counts_an_invalid_certificate_served_by_one_backend() {
    let protocols = vec![
        successful_protocol_result(Protocol::TLS12, 1),
        successful_protocol_result(Protocol::TLS13, 1),
    ];
    let ciphers = HashMap::from([(
        Protocol::TLS12,
        crate::ciphers::tester::ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: vec![crate::scanner::test_support::make_cipher(
                "ECDHE-RSA-AES256-GCM-SHA384",
                256,
                "ECDHE",
                "AESGCM",
            )],
            server_ordered: true,
            cipher_order: crate::ciphers::tester::CipherOrder::Server,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: Default::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        },
    )]);
    let backend = |chain| ScanResults {
        protocols: protocols.clone(),
        ciphers: ciphers.clone(),
        certificate_chain: Some(chain),
        ..Default::default()
    };
    // Two backends serve the valid certificate, one a stale expired one.
    let result = multi_ip_result_of(vec![
        backend(trusted_chain("AA", true)),
        backend(trusted_chain("BB", false)),
        backend(trusted_chain("AA", true)),
    ]);
    let rating = result.ssl_rating().expect("multi-IP scan is rated");
    assert_eq!(rating.grade, crate::rating::Grade::T, "{rating:?}");
    // The displayed chain is still the one most backends serve.
    let shown = result.certificate_chain.as_ref().expect("chain");
    assert!(shown.validation.valid);

    // A second, equally valid certificate on one backend grades no worse:
    // the displayed chain's rating stands.
    let result = multi_ip_result_of(vec![
        backend(trusted_chain("AA", true)),
        backend(trusted_chain("BB", true)),
        backend(trusted_chain("AA", true)),
    ]);
    let rating = result.ssl_rating().expect("multi-IP scan is rated");
    assert_ne!(rating.grade, crate::rating::Grade::T, "{rating:?}");
    assert_eq!(rating.grade, crate::rating::Grade::A, "{rating:?}");
}

#[test]
fn multi_ip_result_keeps_the_sni_every_backend_was_scanned_with() {
    let backend = |sni: &str| {
        let mut result = ScanResults::default();
        result.scan_metadata.sni_used = Some(sni.to_string());
        result.scan_metadata.sni_generation_method =
            Some(crate::scanner::SniMethod::Custom(sni.to_string()));
        result
    };
    let result = multi_ip_result_of(vec![backend("svc.example.net"), backend("svc.example.net")]);
    assert_eq!(
        result.scan_metadata.sni_used.as_deref(),
        Some("svc.example.net")
    );
    assert_eq!(
        result.scan_metadata.sni_generation_method,
        Some(crate::scanner::SniMethod::Custom(
            "svc.example.net".to_string()
        ))
    );

    // Backends scanned with different names have no common SNI.
    let result = multi_ip_result_of(vec![backend("a.example.net"), backend("b.example.net")]);
    assert_eq!(result.scan_metadata.sni_used, None);
    assert_eq!(result.scan_metadata.sni_generation_method, None);
}

/// TLS 1.2 cipher list of one backend; the first suite is the server's choice.
fn tls12_suites(
    suites: Vec<crate::ciphers::CipherSuite>,
) -> HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary> {
    HashMap::from([(
        Protocol::TLS12,
        crate::ciphers::tester::ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            preferred_cipher: suites.first().cloned(),
            counts: crate::ciphers::tester::CipherCounts {
                total: suites.len(),
                ..Default::default()
            },
            supported_ciphers: suites,
            server_ordered: true,
            cipher_order: crate::ciphers::tester::CipherOrder::Server,
            server_preference: Vec::new(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        },
    )])
}

#[test]
fn multi_ip_grade_keeps_cipher_caps_of_a_single_backend() {
    use crate::scanner::test_support::make_cipher;
    let protocols = vec![
        successful_protocol_result(Protocol::TLS12, 1),
        successful_protocol_result(Protocol::TLS13, 1),
    ];
    let backend = |suites| ScanResults {
        protocols: protocols.clone(),
        ciphers: tls12_suites(suites),
        certificate_chain: Some(trusted_chain("AA", true)),
        ..Default::default()
    };
    let ecdhe_gcm = make_cipher("ECDHE-RSA-AES128-GCM-SHA256", 128, "ECDH", "AESGCM(128)");
    let rsa_gcm = make_cipher("AES128-GCM-SHA256", 128, "RSA", "AESGCM(128)");
    let des3 = make_cipher("ECDHE-RSA-DES-CBC3-SHA", 112, "ECDH", "3DES(168)");
    let rc4 = make_cipher("RC4-SHA", 128, "RSA", "RC4(128)");

    let grade_of = |second: Vec<crate::ciphers::CipherSuite>| {
        let result = multi_ip_result_of(vec![backend(vec![ecdhe_gcm.clone()]), backend(second)]);
        result.ssl_rating().expect("multi-IP scan is rated").clone()
    };
    // The healthy backend alone grades A.
    assert_eq!(
        grade_of(vec![ecdhe_gcm.clone()]).grade,
        crate::rating::Grade::A
    );
    // A backend without forward secrecy caps at B, as it would on its own.
    let rating = grade_of(vec![rsa_gcm]);
    assert_eq!(rating.grade, crate::rating::Grade::B, "{rating:?}");
    // A backend that prefers 3DES on TLS 1.2 caps at C.
    let rating = grade_of(vec![des3, ecdhe_gcm.clone()]);
    assert_eq!(rating.grade, crate::rating::Grade::C, "{rating:?}");
    // A backend that offers only RC4 fails.
    let rating = grade_of(vec![rc4]);
    assert_eq!(rating.grade, crate::rating::Grade::F, "{rating:?}");
}
