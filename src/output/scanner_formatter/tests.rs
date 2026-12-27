use super::*;
use crate::certificates::parser::{CertificateChain, CertificateInfo};
use crate::certificates::revocation::{RevocationMethod, RevocationResult, RevocationStatus};
use crate::certificates::trust_stores::{
    PlatformTrustStatus, TrustStore, TrustValidationResult, ValidationDetails,
};
use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue, ValidationResult};
use crate::ciphers::CipherSuite;
use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
use crate::client_sim::simulator::ClientSimulationResult;
use crate::fingerprint::ja3s::ServerType;
use crate::fingerprint::{
    CdnDetection, Ja3Fingerprint, Ja3Signature, Ja3sFingerprint, Ja3sSignature, JarmFingerprint,
    JarmSignature, LoadBalancerInfo,
};
use crate::http::headers::{
    HeaderIssue, IssueSeverity as HeaderSeverity, IssueType as HeaderIssueType,
};
use crate::http::headers_advanced::{
    BannerDetection, CookieAnalysis, CookieInfo, DateTimeCheck, Grade as HeaderGrade, HpkpAnalysis,
    HstsAnalysis, ReverseProxyDetection,
};
use crate::http::tester::{HeaderAnalysisResult, SecurityGrade};
use crate::pqc::{PqcLevel, PqcReadinessAssessment};
use crate::protocols::alpn::{AlpnReport, AlpnResult};
use crate::protocols::client_cas::{ClientCA, ClientCAsResult};
use crate::protocols::groups::{GroupEnumerationResult, GroupType, KeyExchangeGroup};
use crate::protocols::intolerance::IntoleranceTestResult;
use crate::protocols::signatures::{SignatureAlgorithm, SignatureEnumerationResult};
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::rating::RatingResult;
use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
use std::collections::{BTreeMap, HashMap};

#[test]
fn test_scanner_formatter_creation() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);
    assert!(!formatter.args.output.show_times);
    assert_eq!(formatter.warning_mode(), WarningMode::Default);
    assert!(formatter.show_warnings_inline());
    assert!(
        formatter
            .section_header("Summary")
            .to_string()
            .contains("Summary")
    );
}

#[test]
fn test_warning_and_width_display_options() {
    let mut args = Args::default();
    args.output.warnings = Some(" batch ".to_string());
    args.output.colorblind = true;
    args.output.wide = true;
    let formatter = ScannerFormatter::new(&args);

    assert_eq!(formatter.warning_mode(), WarningMode::Batch);
    assert!(!formatter.show_warnings_inline());
    assert_eq!(formatter.divider(3), "======");
    assert_eq!(formatter.expand_width(3), 6);
    assert!(
        formatter
            .section_header("Summary")
            .to_string()
            .contains("Summary")
    );

    let mut args = Args::default();
    args.output.warnings = Some("off".to_string());
    let formatter = ScannerFormatter::new(&args);
    assert_eq!(formatter.warning_mode(), WarningMode::Off);
    assert!(!formatter.show_warnings_inline());
    assert_eq!(formatter.divider(3), "===");
    assert_eq!(formatter.expand_width(3), 3);
}

#[test]
fn test_client_simulation_results_with_uniform_outcomes() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);
    let result = |success| ClientSimulationResult {
        client_name: "TestClient".to_string(),
        inconclusive: false,
        client_certificate_required: false,
        client_id: "test".to_string(),
        success,
        protocol: None,
        cipher: None,
        error: None,
        handshake_time_ms: None,
        alpn: None,
        key_exchange: None,
        forward_secrecy: false,
        certificate_type: None,
    };

    formatter.display_client_simulation_results(&[result(true)]);
    formatter.display_client_simulation_results(&[result(false)]);
    let mut with_alpn = result(true);
    with_alpn.alpn = Some("h2".to_string());
    formatter.display_client_simulation_results(&[with_alpn]);
    let mut needs_certificate = result(true);
    needs_certificate.client_certificate_required = true;
    formatter.display_client_simulation_results(&[needs_certificate]);

    let mut inconclusive = result(false);
    inconclusive.inconclusive = true;
    let mut explained = inconclusive.clone();
    explained.error = Some("Inconclusive: rejected".to_string());
    formatter.display_client_simulation_results(&[inconclusive.clone(), explained]);
    formatter.display_client_sim_summary(Some(&vec![result(true), inconclusive]));
    formatter.display_client_sim_summary(Some(&vec![result(true)]));
}

#[test]
fn test_display_dns_only_results_formats_certificate_domains() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);
    let results = crate::scanner::ScanResults {
        certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![CertificateInfo {
                    subject: "CN=api.example.com".to_string(),
                    san: vec!["www.example.com".to_string()],
                    ..Default::default()
                }],
                chain_length: 1,
                chain_size_bytes: 1,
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
        }),
        ..Default::default()
    };

    let output = crate::output::dns_only::DnsOnlyMode::format_scan_results(&results);
    assert!(output.contains("api.example.com"));
    assert!(output.contains("www.example.com"));

    formatter.display_dns_only_results(&results);

    let empty_results = crate::scanner::ScanResults::default();
    assert!(crate::output::dns_only::DnsOnlyMode::format_scan_results(&empty_results).is_empty());
    formatter.display_dns_only_results(&empty_results);
}

#[test]
fn test_collect_human_warnings_includes_rating_certificate_and_inconclusive_vulns() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    let cert = CertificateInfo {
        debian_weak_key: Some(true),
        ..Default::default()
    };

    let results = crate::scanner::ScanResults {
        certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![cert],
                chain_length: 1,
                chain_size_bytes: 1,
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
        }),
        rating: Some(crate::scanner::RatingResults {
            ssl_rating: Some(RatingResult {
                grade: crate::rating::Grade::B,
                score: 80,
                certificate_score: 80,
                protocol_score: 80,
                key_exchange_score: 80,
                cipher_strength_score: 80,
                warnings: vec!["Weak protocol mix".to_string()],
            }),
        }),
        vulnerabilities: vec![
            VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "handshake failed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            },
            VulnerabilityResult::not_executed(
                VulnerabilityType::ROBOT,
                "Not run: the target stopped answering during the scan",
            ),
            VulnerabilityResult {
                vuln_type: VulnerabilityType::LUCKY13,
                vulnerable: true,
                not_executed: false,
                inconclusive: true,
                details: "CBC suites offered".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Low,
            },
        ],
        ..Default::default()
    };

    let warnings = formatter.collect_human_warnings(&results);
    // Each unsettled check by its own status.
    for expected in [
        "Heartbleed: inconclusive - handshake failed",
        "ROBOT: not executed - Not run: the target stopped answering during the scan",
        "LUCKY13: potential exposure - CBC suites offered",
    ] {
        assert!(
            warnings.iter().any(|warning| warning == expected),
            "{expected}: {warnings:?}"
        );
    }
    assert!(
        warnings
            .iter()
            .any(|warning| warning == "Weak protocol mix")
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("Debian weak key detected"))
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("Heartbleed") && warning.contains("inconclusive"))
    );
}

#[test]
fn test_collect_human_warnings_includes_structured_runtime_warnings_once() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    let mut results = crate::scanner::ScanResults::default();
    results.add_human_warning("Runtime warning");
    results.add_human_warning("Runtime warning");

    let warnings = formatter.collect_human_warnings(&results);
    assert_eq!(
        warnings
            .iter()
            .filter(|warning| warning.as_str() == "Runtime warning")
            .count(),
        1
    );
}

#[test]
fn test_format_bool_indicator() {
    let yes_result = format_bool_indicator(true, "Yes", "No");
    assert!(yes_result.to_string().contains("Y Yes"));

    let no_result = format_bool_indicator(false, "Yes", "No");
    assert!(no_result.to_string().contains("X No"));
}

#[test]
fn test_truncate_with_ellipsis_cases() {
    for (input, max_len, expected) in [
        ("short", 10, "short"),
        ("this is a long string", 10, "this is..."),
        ("tenletters", 10, "tenletters"),
        ("longstring", 2, "lo"),
        ("longstring", 3, "lon"),
        ("longstring", 6, "lon..."),
    ] {
        assert_eq!(truncate_with_ellipsis(input, max_len), expected);
    }
}

#[test]
fn test_format_timing() {
    assert_eq!(format_timing(false, Some(100)), "");
    let timing = format_timing(true, Some(100));
    assert!(timing.contains("100"));
    assert_eq!(format_timing(true, None), "");
}

#[test]
fn test_format_status_indicator() {
    let yes = format_status_indicator(true);
    assert!(yes.to_string().contains("Y"));

    let no = format_status_indicator(false);
    assert!(no.to_string().contains("X"));
}

#[test]
fn test_format_threat_level_variants() {
    let critical = format_threat_level("critical");
    assert!(critical.to_string().contains("critical"));

    let low = format_threat_level("low");
    assert!(low.to_string().contains("low"));

    let unknown = format_threat_level("informational");
    assert!(unknown.to_string().contains("informational"));
}

#[test]
fn test_get_cert_type() {
    assert_eq!(get_cert_type(0, 3), "Leaf Certificate");
    assert_eq!(get_cert_type(1, 3), "Intermediate CA");
    assert_eq!(get_cert_type(2, 3), "Root/Top CA");
    assert_eq!(get_cert_type(1, 2), "Issuer CA");
}

#[test]
fn test_more_format_helpers() {
    assert_eq!(format_avg_timing(false, Some(10)), "");
    let avg = format_avg_timing(true, Some(10));
    assert!(avg.contains("avg"));
}

#[test]
fn test_grade_and_threat_helpers() {
    let grade_a = format_ssl_grade(&crate::rating::Grade::A);
    let grade_c = format_ssl_grade(&crate::rating::Grade::C);
    let grade_f = format_ssl_grade(&crate::rating::Grade::F);
    let grade_unverified = format_ssl_grade(&crate::rating::Grade::Unverified);
    assert!(grade_a.to_string().contains("Grade"));
    assert!(grade_c.to_string().contains("Grade C"));
    assert!(grade_f.to_string().contains("Grade"));
    assert!(grade_unverified.to_string().contains("Grade Unverified"));

    let http_a = format_http_grade(&SecurityGrade::A);
    let http_c = format_http_grade(&SecurityGrade::C);
    let http_f = format_http_grade(&SecurityGrade::F);
    assert!(http_a.to_string().contains("Grade"));
    assert!(http_c.to_string().contains("Grade"));
    assert!(http_f.to_string().contains("Grade"));

    let adv_a = format_advanced_grade(&HeaderGrade::A);
    let adv_b = format_advanced_grade(&HeaderGrade::B);
    let adv_d = format_advanced_grade(&HeaderGrade::D);
    let adv_f = format_advanced_grade(&HeaderGrade::F);
    assert!(adv_a.to_string().contains("Grade A"));
    assert!(adv_b.to_string().contains("Grade B"));
    assert!(adv_d.to_string().contains("Grade D"));
    assert!(adv_f.to_string().contains("Grade F"));

    assert!(
        format_threat_level("critical")
            .to_string()
            .contains("critical")
    );
    assert!(format_threat_level("high").to_string().contains("high"));
    assert!(format_threat_level("medium").to_string().contains("medium"));
    let threat_unknown = format_threat_level("unknown");
    assert!(
        threat_unknown
            .to_string()
            .to_lowercase()
            .contains("unknown")
    );
}

#[test]
fn test_advanced_grade_mid_range() {
    let grade_c = format_advanced_grade(&HeaderGrade::C);
    assert!(grade_c.to_string().contains("Grade C"));
}

#[test]
fn test_ssl_grade_d_and_e_are_orange() {
    use colored::Color;

    assert_eq!(
        format_ssl_grade(&crate::rating::Grade::D).fgcolor,
        Some(Color::TrueColor {
            r: 255,
            g: 165,
            b: 0,
        })
    );
    assert_eq!(
        format_ssl_grade(&crate::rating::Grade::E).fgcolor,
        Some(Color::TrueColor {
            r: 255,
            g: 165,
            b: 0,
        })
    );
}

#[test]
fn test_http_grade_d_is_orange() {
    use colored::Color;

    assert_eq!(
        format_http_grade(&crate::http::tester::SecurityGrade::D).fgcolor,
        Some(Color::TrueColor {
            r: 255,
            g: 165,
            b: 0,
        })
    );
}

#[test]
fn test_certificate_helpers() {
    let good_key = format_key_size(2048, "rsaEncryption");
    let bad_key = format_key_size(1024, "rsaEncryption");
    assert!(good_key.to_string().contains("2048"));
    assert!(bad_key.to_string().contains("1024"));

    let status = format_revocation_status(&RevocationStatus::Revoked);
    assert!(status.to_string().contains("REVOKED"));
    assert!(
        format_revocation_status(&RevocationStatus::Good)
            .to_string()
            .contains("Not Revoked")
    );
    assert!(
        format_revocation_status(&RevocationStatus::Unknown)
            .to_string()
            .contains("Unknown")
    );
    assert!(
        format_revocation_status(&RevocationStatus::Error)
            .to_string()
            .contains("Failed")
    );
    assert!(
        format_revocation_status(&RevocationStatus::NotChecked)
            .to_string()
            .contains("Not Checked")
    );
}

#[test]
fn test_format_key_size_rsa_thresholds() {
    use colored::Color;
    assert_eq!(
        format_key_size(1024, "rsaEncryption").fgcolor,
        Some(Color::Red)
    );
    assert_eq!(
        format_key_size(2048, "rsaEncryption").fgcolor,
        Some(Color::Green)
    );
}

#[test]
fn test_format_key_size_ec_keys_not_flagged_weak() {
    use colored::Color;
    // Strong EC keys must not render red under the RSA 2048-bit floor.
    assert_eq!(
        format_key_size(256, "id-ecPublicKey").fgcolor,
        Some(Color::Green)
    );
    assert_eq!(format_key_size(384, "ecdsa").fgcolor, Some(Color::Green));
    // EdDSA and X25519 keys are curve-sized; an RSA-PSS key is RSA-sized.
    for (bits, algorithm) in [(256, "ed25519"), (456, "ed448"), (256, "x25519")] {
        assert_eq!(
            format_key_size(bits, algorithm).fgcolor,
            Some(Color::Green),
            "{algorithm}"
        );
    }
    assert_eq!(format_key_size(1024, "rsassaPss").fgcolor, Some(Color::Red));
    // Genuinely weak EC keys still render red.
    assert_eq!(
        format_key_size(160, "ecPublicKey").fgcolor,
        Some(Color::Red)
    );
}

#[test]
fn test_cipher_and_http_helpers() {
    let counts = CipherCounts {
        total: 5,
        null_ciphers: 1,
        export_ciphers: 1,
        low_strength: 1,
        medium_strength: 1,
        high_strength: 1,
        forward_secrecy: 2,
        aead: 3,
    };
    display_cipher_strength_distribution(&counts);
    display_cipher_security_features(&counts);

    let ok = format_http_status(200);
    let informational = format_http_status(199);
    let redirect = format_http_status(302);
    let err = format_http_status(404);
    assert!(ok.to_string().contains("200"));
    assert!(informational.to_string().contains("199"));
    assert!(redirect.to_string().contains("302"));
    assert!(err.to_string().contains("404"));

    assert_eq!(format_http_issue_icon(&HeaderIssueType::Missing), "X");
    assert_eq!(format_http_issue_icon(&HeaderIssueType::Insecure), "!");
    assert_eq!(format_http_issue_icon(&HeaderIssueType::Deprecated), "i");
}

#[test]
fn test_cipher_results_render_each_scan_focus_and_empty_states() {
    let make_cipher =
        |hexcode: &str, bits, encryption: &str, export, key_exchange: &str| CipherSuite {
            hexcode: hexcode.to_string(),
            openssl_name: format!("TEST_{hexcode}"),
            iana_name: format!("TLS_TEST_{hexcode}"),
            protocol: "TLSv1.2".to_string(),
            key_exchange: key_exchange.to_string(),
            authentication: "RSA".to_string(),
            encryption: encryption.to_string(),
            mac: "SHA256".to_string(),
            bits,
            export,
        };
    let ciphers = vec![
        make_cipher("0000", 0, "NULL", false, "RSA"),
        make_cipher("0001", 40, "RC4", true, "RSA"),
        make_cipher("0002", 112, "AES", false, "RSA"),
        make_cipher("0003", 128, "AES", false, "ECDHE"),
        make_cipher("0004", 256, "CHACHA20", false, "ECDHE"),
    ];
    let make_summary = |supported_ciphers: Vec<CipherSuite>, server_ordered, server_preference| {
        let total = supported_ciphers.len();
        ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            preferred_cipher: supported_ciphers.first().cloned(),
            supported_ciphers,
            server_ordered,
            cipher_order: if server_ordered {
                crate::ciphers::tester::CipherOrder::Server
            } else {
                crate::ciphers::tester::CipherOrder::Client
            },
            server_preference,
            counts: CipherCounts {
                total,
                null_ciphers: 1,
                export_ciphers: 1,
                low_strength: 1,
                medium_strength: 1,
                high_strength: 1,
                forward_secrecy: 2,
                aead: 1,
            },
            avg_handshake_time_ms: Some(12),
            failed_probes: 0,
        }
    };
    let display = |args: &Args, summary| {
        let formatter = ScannerFormatter::new(args);
        formatter.display_cipher_results(&HashMap::from([(Protocol::TLS12, summary)]), false);
    };

    let empty_summary = make_summary(Vec::new(), false, Vec::new());
    ScannerFormatter::new(&Args::default()).display_cipher_results(
        &HashMap::from([
            (Protocol::TLS12, empty_summary.clone()),
            (Protocol::TLS13, empty_summary),
        ]),
        false,
    );

    display(
        &Args::default(),
        make_summary(Vec::new(), false, Vec::new()),
    );
    let mut not_enumerated = make_summary(Vec::new(), false, Vec::new());
    not_enumerated.failed_probes = 12;
    display(&Args::default(), not_enumerated.clone());
    ScannerFormatter::new(&Args::default())
        .display_cipher_results(&HashMap::from([(Protocol::TLS12, not_enumerated)]), true);

    let mut args = Args::default();
    args.scan.each_cipher = true;
    args.output.iana_names = true;
    args.output.show_cipher_ids = true;
    display(&args, make_summary(ciphers.clone(), true, Vec::new()));

    let mut args = Args::default();
    args.scan.categories = true;
    display(&args, make_summary(ciphers.clone(), false, Vec::new()));

    let mut args = Args::default();
    args.scan.forward_secrecy = true;
    display(
        &args,
        make_summary(
            ciphers
                .iter()
                .filter(|cipher| cipher.has_forward_secrecy())
                .cloned()
                .collect(),
            false,
            Vec::new(),
        ),
    );
    display(&args, make_summary(ciphers.clone(), false, Vec::new()));

    let mut args = Args::default();
    args.scan.server_preference = true;
    display(&args, make_summary(ciphers.clone(), false, Vec::new()));
    let mut undetermined = make_summary(ciphers.clone(), false, Vec::new());
    undetermined.cipher_order = crate::ciphers::tester::CipherOrder::Undetermined;
    display(&args, undetermined);
    display(
        &args,
        make_summary(ciphers.clone(), true, vec!["0003".into(), "ffff".into()]),
    );

    let mut args = Args::default();
    args.output.iana_names = true;
    args.output.show_cipher_ids = true;
    args.output.show_times = true;
    display(&args, make_summary(ciphers, true, Vec::new()));

    let mut summary = make_summary(
        vec![make_cipher("0003", 128, "AES", false, "ECDHE")],
        true,
        Vec::new(),
    );
    summary.preferred_cipher = None;
    display(&Args::default(), summary);
}

#[test]
fn cipher_per_proto_lists_each_cipher_like_each_cipher() {
    assert!(!ScannerFormatter::new(&Args::default()).lists_each_cipher());

    let mut each = Args::default();
    each.scan.each_cipher = true;
    assert!(ScannerFormatter::new(&each).lists_each_cipher());

    let mut per_proto = Args::default();
    per_proto.scan.cipher_per_proto = true;
    assert!(ScannerFormatter::new(&per_proto).lists_each_cipher());
}

#[test]
fn test_client_sim_summary_helper() {
    let all_ok = format_client_sim_summary(2, 2);
    let none_ok = format_client_sim_summary(0, 2);
    let some_ok = format_client_sim_summary(1, 2);
    assert!(all_ok.to_string().contains("2/2"));
    assert!(none_ok.to_string().contains("0/2"));
    assert!(some_ok.to_string().contains("1/2"));
}

#[test]
fn test_intolerance_checks_display() {
    let mut details = HashMap::new();
    details.insert(
        "extension_intolerance".to_string(),
        "Extension intolerance".to_string(),
    );
    details.insert(
        "version_intolerance".to_string(),
        "Version intolerance".to_string(),
    );
    details.insert(
        "long_handshake_intolerance".to_string(),
        "Long handshake intolerance".to_string(),
    );
    details.insert(
        "incorrect_sni_alerts".to_string(),
        "Incorrect SNI alerts".to_string(),
    );
    details.insert(
        "uses_common_dh_primes".to_string(),
        "Common DH primes".to_string(),
    );

    let results = IntoleranceTestResult {
        extension_intolerance: true,
        version_intolerance: true,
        long_handshake_intolerance: true,
        incorrect_sni_alerts: true,
        uses_common_dh_primes: true,
        inconclusive: false,
        inconclusive_checks: Vec::new(),
        details,
    };

    for check in build_intolerance_checks(&results) {
        check.display(&results.details);
    }
}

#[test]
fn test_display_sections_smoke() {
    let args = Args {
        scan: crate::cli::ScanArgs {
            show_certificates: true,
            ocsp: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let formatter = ScannerFormatter::new(&args);

    let leaf = CertificateInfo {
        subject: "CN=example.com".to_string(),
        issuer: "CN=Test CA".to_string(),
        serial_number: "01".to_string(),
        not_before: "2025-01-01".to_string(),
        not_after: "2026-01-01".to_string(),
        expiry_countdown: Some("expires in 2 months".to_string()),
        signature_algorithm: "sha256WithRSAEncryption".to_string(),
        public_key_algorithm: "RSA".to_string(),
        public_key_size: Some(2048),
        rsa_exponent: Some("e 65537".to_string()),
        san: vec!["example.com".to_string()],
        key_usage: vec![
            "Digital Signature".to_string(),
            "Key Encipherment".to_string(),
        ],
        extended_key_usage: vec!["Server Authentication".to_string()],
        ev_oids: vec!["1.2.3.4".to_string()],
        debian_weak_key: Some(true),
        fingerprint_sha256: Some("AA:BB".to_string()),
        pin_sha256: Some("pin".to_string()),
        aia_url: Some("http://ca.example.com".to_string()),
        certificate_transparency: Some("Yes (certificate)".to_string()),
        der_bytes: vec![0u8; 4],
        ..Default::default()
    };

    let root = CertificateInfo {
        subject: "CN=Root".to_string(),
        issuer: "CN=Root".to_string(),
        is_ca: true,
        signature_algorithm: "sha256WithRSAEncryption".to_string(),
        public_key_algorithm: "RSA".to_string(),
        public_key_size: Some(4096),
        der_bytes: vec![0u8; 4],
        ..Default::default()
    };

    let chain = CertificateChain {
        certificates: vec![leaf.clone(), root],
        chain_length: 2,
        chain_size_bytes: 8,
    };

    let mut platform_status = BTreeMap::new();
    platform_status.insert(
        TrustStore::Mozilla,
        PlatformTrustStatus {
            platform: TrustStore::Mozilla,
            trusted: true,
            trusted_root: Some("Mozilla Root".to_string()),
            message: "Trusted".to_string(),
            details: ValidationDetails {
                chain_verified: true,
                root_in_store: true,
                signatures_valid: true,
                trust_anchor: Some("Mozilla Root".to_string()),
            },
        },
    );
    platform_status.insert(
        TrustStore::Windows,
        PlatformTrustStatus {
            platform: TrustStore::Windows,
            trusted: false,
            trusted_root: None,
            message: "Untrusted".to_string(),
            details: ValidationDetails {
                chain_verified: false,
                root_in_store: false,
                signatures_valid: false,
                trust_anchor: None,
            },
        },
    );
    platform_status.insert(
        TrustStore::Apple,
        PlatformTrustStatus {
            platform: TrustStore::Apple,
            trusted: true,
            trusted_root: None,
            message: "Trusted without root details".to_string(),
            details: ValidationDetails {
                chain_verified: true,
                root_in_store: true,
                signatures_valid: true,
                trust_anchor: None,
            },
        },
    );

    let platform_trust = TrustValidationResult {
        platform_status,
        overall_trusted: true,
        trusted_count: 2,
        total_platforms: 3,
        per_certificate: vec![
            crate::certificates::trust_stores::CertificateValidation {
                subject: "CN=example.com".to_string(),
                issuer: "CN=Test CA".to_string(),
                role: crate::certificates::trust_stores::CertificateRole::Leaf,
                in_trust_stores: true,
                platforms: vec![TrustStore::Mozilla],
            },
            crate::certificates::trust_stores::CertificateValidation {
                subject: "CN=Test CA".to_string(),
                issuer: "CN=Root".to_string(),
                role: crate::certificates::trust_stores::CertificateRole::Intermediate,
                in_trust_stores: false,
                platforms: Vec::new(),
            },
        ],
    };

    let validation = ValidationResult {
        verified_path: None,
        valid: false,
        issues: vec![ValidationIssue {
            severity: IssueSeverity::High,
            issue_type: IssueType::HostnameMismatch,
            description: "Hostname mismatch".to_string(),
        }],
        trust_chain_valid: false,
        hostname_match: false,
        not_expired: true,
        signature_valid: true,
        trusted_ca: Some("Test CA".to_string()),
        platform_trust: Some(platform_trust),
    };

    let revocation = RevocationResult {
        status: RevocationStatus::Revoked,
        method: RevocationMethod::OCSP,
        details: "Revoked".to_string(),
        ocsp_stapling: true,
        ocsp_stapling_details: Some(crate::certificates::revocation::OcspStaplingResult {
            stapling_supported: false,
            stapled_response_present: true,
            stapled_response_valid: Some(false),
            details: "invalid response".to_string(),
        }),
        must_staple: false,
    };

    let mut cert_result = crate::scanner::CertificateAnalysisResult {
        sct_delivery: Some(crate::certificates::ct::SctDeliveryReport::default()),
        chain,
        validation,
        revocation: Some(revocation),
    };
    formatter.display_certificate_results(&cert_result);
    // Later displays also print the "SCT Logs" line (Google Argon2026h1).
    let argon = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        "DleUvPOuqT4zGyyZB7P3kN+bwj1xMiXdIaklrGHFTiE=",
    )
    .expect("log ID decodes");
    let mut sct_list = vec![0x00, 35, 0x00, 33, 0x00];
    sct_list.extend_from_slice(&argon);
    let embedded = crate::certificates::ct::SctSource::from_list(&sct_list).expect("SCT list");
    assert_eq!(embedded.logs[0].name(), "Google Argon2026h1");
    cert_result.sct_delivery = Some(crate::certificates::ct::SctDeliveryReport {
        embedded,
        ..Default::default()
    });

    for status in [
        RevocationStatus::Good,
        RevocationStatus::Unknown,
        RevocationStatus::Error,
        RevocationStatus::NotChecked,
    ] {
        cert_result
            .revocation
            .as_mut()
            .expect("revocation fixture should exist")
            .status = status;
        formatter.display_certificate_results(&cert_result);
    }
    for method in [
        RevocationMethod::CRL,
        RevocationMethod::OCSPStapling,
        RevocationMethod::None,
    ] {
        cert_result
            .revocation
            .as_mut()
            .expect("revocation fixture should exist")
            .method = method;
        formatter.display_certificate_results(&cert_result);
    }

    let revocation = cert_result
        .revocation
        .as_mut()
        .expect("revocation fixture should exist");
    revocation.status = RevocationStatus::Good;
    revocation.method = RevocationMethod::OCSP;
    revocation.must_staple = true;
    revocation.ocsp_stapling_details = Some(crate::certificates::revocation::OcspStaplingResult {
        stapling_supported: true,
        stapled_response_present: false,
        stapled_response_valid: Some(true),
        details: "not present".to_string(),
    });
    formatter.display_certificate_results(&cert_result);
    cert_result
        .revocation
        .as_mut()
        .expect("revocation fixture should exist")
        .ocsp_stapling_details = None;
    formatter.display_certificate_results(&cert_result);
    cert_result
        .revocation
        .as_mut()
        .expect("revocation fixture should exist")
        .ocsp_stapling_details = Some(crate::certificates::revocation::OcspStaplingResult {
        stapling_supported: true,
        stapled_response_present: true,
        stapled_response_valid: None,
        details: "validation unavailable".to_string(),
    });
    formatter.display_certificate_results(&cert_result);
    ScannerFormatter::new(&Args::default()).display_certificate_results(&cert_result);

    let mut minimal_args = Args::default();
    minimal_args.scan.show_certificates = true;
    minimal_args.scan.ocsp = true;
    minimal_args.output.warnings = Some("off".to_string());
    let minimal_formatter = ScannerFormatter::new(&minimal_args);
    let mut minimal_result = crate::scanner::CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![CertificateInfo::default()],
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
    minimal_formatter.display_certificate_results(&minimal_result);

    minimal_result.chain.certificates.clear();
    minimal_result.chain.chain_length = 0;
    minimal_formatter.display_certificate_results(&minimal_result);

    let ca_args = Args::default();
    let ca_formatter = ScannerFormatter::new(&ca_args);
    ca_formatter.display_certificate_results(&crate::scanner::CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: vec![CertificateInfo {
                subject: "CN=Root".to_string(),
                issuer: "CN=Root".to_string(),
                is_ca: true,
                debian_weak_key: Some(false),
                ..Default::default()
            }],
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
    });

    minimal_formatter.display_platform_trust_breakdown(&TrustValidationResult {
        platform_status: BTreeMap::new(),
        overall_trusted: true,
        trusted_count: 2,
        total_platforms: 2,
        per_certificate: Vec::new(),
    });
    minimal_formatter.display_platform_trust_breakdown(&TrustValidationResult {
        platform_status: BTreeMap::from([(
            TrustStore::Windows,
            PlatformTrustStatus {
                platform: TrustStore::Windows,
                trusted: false,
                trusted_root: None,
                message: "not trusted".to_string(),
                details: ValidationDetails {
                    chain_verified: false,
                    root_in_store: false,
                    signatures_valid: false,
                    trust_anchor: None,
                },
            },
        )]),
        overall_trusted: false,
        trusted_count: 0,
        total_platforms: 1,
        per_certificate: Vec::new(),
    });

    let protocol_results = vec![
        ProtocolTestResult {
            protocol: Protocol::TLS12,
            supported: true,
            inconclusive: false,
            preferred: true,
            ciphers_count: 3,
            handshake_time_ms: Some(12),
            heartbeat_enabled: Some(true),
            session_resumption_caching: Some(false),
            session_resumption_tickets: Some(true),
            secure_renegotiation: Some(true),
        },
        ProtocolTestResult {
            protocol: Protocol::TLS13,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 2,
            handshake_time_ms: Some(9),
            heartbeat_enabled: Some(false),
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        },
        ProtocolTestResult {
            protocol: Protocol::SSLv3,
            supported: false,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        },
        ProtocolTestResult {
            protocol: Protocol::TLS11,
            supported: false,
            inconclusive: true,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        },
    ];
    formatter.display_protocol_results(&protocol_results);

    let cipher = CipherSuite {
        hexcode: "0x1301".to_string(),
        openssl_name: "TLS_AES_128_GCM_SHA256".to_string(),
        iana_name: "TLS_AES_128_GCM_SHA256".to_string(),
        protocol: "TLSv1.3".to_string(),
        key_exchange: "ECDHE".to_string(),
        authentication: "RSA".to_string(),
        encryption: "AES_128_GCM".to_string(),
        mac: "AEAD".to_string(),
        bits: 128,
        export: false,
    };
    let summary = ProtocolCipherSummary {
        protocol: Protocol::TLS12,
        supported_ciphers: vec![cipher.clone()],
        server_ordered: true,
        cipher_order: crate::ciphers::tester::CipherOrder::Server,
        server_preference: vec!["0x1301".to_string(), "0xdead".to_string()],
        preferred_cipher: Some(cipher),
        counts: CipherCounts {
            total: 1,
            null_ciphers: 0,
            export_ciphers: 0,
            low_strength: 0,
            medium_strength: 0,
            high_strength: 1,
            forward_secrecy: 1,
            aead: 1,
        },
        avg_handshake_time_ms: Some(8),
        failed_probes: 0,
    };
    let mut cipher_map = HashMap::new();
    cipher_map.insert(Protocol::TLS12, summary);
    formatter.display_cipher_results(&cipher_map, false);

    let alpn_report = AlpnReport {
        alpn_enabled: true,
        alpn_result: AlpnResult {
            supported_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
            http2_supported: true,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: Some("h2".to_string()),
            details: vec!["ALPN ok".to_string()],
            inconclusive: false,
        },
        spdy_supported: false,
        recommendations: vec!["Enable HTTP/3".to_string()],
        inconclusive: false,
    };
    formatter.display_alpn_results(&alpn_report);

    let mut headers = HashMap::new();
    headers.insert(
        "strict-transport-security".to_string(),
        "max-age=63072000; includeSubDomains; preload".to_string(),
    );
    let header_result = HeaderAnalysisResult {
        headers,
        issues: vec![HeaderIssue {
            header_name: "Content-Security-Policy".to_string(),
            severity: HeaderSeverity::High,
            issue_type: HeaderIssueType::Missing,
            description: "CSP missing".to_string(),
            recommendation: "Add CSP".to_string(),
            preload_status: None,
        }],
        score: 75,
        grade: SecurityGrade::B,
        hsts_preload: None,
        hsts_analysis: Some(HstsAnalysis {
            enabled: true,
            max_age: Some(63_072_000),
            include_subdomains: true,
            preload: true,
            details: "Strong policy".to_string(),
            grade: HeaderGrade::A,
        }),
        hpkp_analysis: Some(HpkpAnalysis {
            enabled: true,
            max_age: Some(1000),
            include_subdomains: false,
            report_uri: None,
            pins: vec!["pin1".to_string()],
            backup_pins: vec!["pin2".to_string()],
            details: "HPKP enabled".to_string(),
        }),
        cookie_analysis: Some(CookieAnalysis {
            cookies: vec![CookieInfo {
                name: "session".to_string(),
                secure: true,
                httponly: true,
                samesite: Some("Lax".to_string()),
                domain: Some("example.com".to_string()),
                path: Some("/".to_string()),
                expires: None,
            }],
            secure_count: 1,
            httponly_count: 1,
            samesite_count: 1,
            insecure_count: 0,
            details: "Cookies are secure".to_string(),
            grade: HeaderGrade::A,
        }),
        datetime_check: Some(DateTimeCheck {
            server_date: Some("Tue, 01 Jan 2026 00:00:00 GMT".to_string()),
            skew_seconds: Some(5),
            synchronized: Some(true),
            details: "Clock OK".to_string(),
        }),
        banner_detection: Some(BannerDetection {
            server: Some("nginx".to_string()),
            powered_by: Some("Rust".to_string()),
            application: Some("CipherRun".to_string()),
            framework: Some("axum".to_string()),
            version_exposed: true,
            details: "Version exposed".to_string(),
            grade: HeaderGrade::C,
        }),
        reverse_proxy_detection: Some(ReverseProxyDetection {
            detected: true,
            via_header: Some("1.1 proxy".to_string()),
            x_forwarded_for: true,
            x_real_ip: false,
            x_forwarded_proto: true,
            proxy_type: Some("CDN".to_string()),
            details: "Proxy detected".to_string(),
        }),
        http_status_code: Some(302),
        redirect_location: Some("https://example.com".to_string()),
        redirect_chain: vec![crate::http::redirects::RedirectHop {
            status: 302,
            location: "https://example.com/".to_string(),
            not_followed: Some(crate::http::redirects::RedirectStop::FetchFailed),
        }],
        observatory_tests: Vec::new(),
        server_hostname: Some("example.com".to_string()),
    };
    formatter.display_http_headers_results(&header_result);

    let vulnerabilities = vec![
        VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable: false,
            not_executed: false,
            inconclusive: false,
            details: "Safe".to_string(),
            cve: Some("CVE-2014-0160".to_string()),
            cwe: None,
            severity: Severity::Low,
        },
        VulnerabilityResult {
            vuln_type: VulnerabilityType::POODLE,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "Vulnerable".to_string(),
            cve: Some("CVE-2014-3566".to_string()),
            cwe: None,
            severity: Severity::High,
        },
    ];
    formatter.display_vulnerability_results(&vulnerabilities);

    let rating = RatingResult {
        grade: crate::rating::Grade::B,
        score: 80,
        certificate_score: 90,
        protocol_score: 85,
        key_exchange_score: 78,
        cipher_strength_score: 82,
        warnings: vec!["Warn".to_string()],
    };
    formatter.display_rating_results(&rating);

    let clients = vec![
        ClientSimulationResult {
            client_name: "Firefox".to_string(),
            inconclusive: false,
            client_certificate_required: false,
            client_id: "fx".to_string(),
            success: true,
            protocol: Some(Protocol::TLS13),
            cipher: Some("TLS_AES_128_GCM_SHA256".to_string()),
            error: None,
            handshake_time_ms: Some(12),
            alpn: Some("h2".to_string()),
            key_exchange: Some("ECDHE".to_string()),
            forward_secrecy: true,
            certificate_type: Some("RSA 2048".to_string()),
        },
        ClientSimulationResult {
            client_name: "OldBrowser".to_string(),
            inconclusive: false,
            client_certificate_required: false,
            client_id: "old".to_string(),
            success: false,
            protocol: None,
            cipher: None,
            error: Some("Handshake failed".to_string()),
            handshake_time_ms: None,
            alpn: None,
            key_exchange: None,
            forward_secrecy: false,
            certificate_type: None,
        },
    ];
    formatter.display_client_simulation_results(&clients);

    let client_cas = ClientCAsResult {
        cas: vec![ClientCA {
            distinguished_name: "CN=Client CA".to_string(),
            organization: Some("Example Org".to_string()),
            common_name: Some("Client CA".to_string()),
        }],
        requires_client_auth: true,
        inconclusive: false,
        client_auth: None,
    };
    formatter.display_client_cas_results(&client_cas);
}

#[test]
fn test_display_results_summary_and_headers() {
    let args = Args {
        output: crate::cli::OutputArgs {
            show_times: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let formatter = ScannerFormatter::new(&args);

    let protocol_results = vec![ProtocolTestResult {
        protocol: Protocol::TLS13,
        supported: true,
        inconclusive: false,
        preferred: true,
        ciphers_count: 2,
        handshake_time_ms: Some(5),
        heartbeat_enabled: Some(false),
        session_resumption_caching: Some(true),
        session_resumption_tickets: Some(true),
        secure_renegotiation: Some(true),
    }];

    let mut headers = HashMap::new();
    headers.insert("server".to_string(), "nginx".to_string());
    let http_headers = HeaderAnalysisResult {
        headers,
        issues: Vec::new(),
        score: 100,
        grade: SecurityGrade::A,
        hsts_analysis: None,
        hsts_preload: None,
        hpkp_analysis: None,
        cookie_analysis: None,
        datetime_check: None,
        banner_detection: None,
        reverse_proxy_detection: None,
        http_status_code: Some(200),
        redirect_location: None,
        redirect_chain: Vec::new(),
        observatory_tests: Vec::new(),
        server_hostname: Some("example.com".to_string()),
    };

    let rating = RatingResult {
        grade: crate::rating::Grade::A,
        score: 95,
        certificate_score: 98,
        protocol_score: 90,
        key_exchange_score: 92,
        cipher_strength_score: 94,
        warnings: Vec::new(),
    };

    let ja3 = Ja3Fingerprint {
        ja3_string: "771,4865,0-10,23,0".to_string(),
        ja3_hash: "deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ssl_version: 771,
        ciphers: vec![4865],
        extensions: vec![0, 10],
        curves: vec![23],
        point_formats: vec![0],
    };

    let ja3_sig = Ja3Signature {
        name: "TestClient".to_string(),
        category: "Browser".to_string(),
        description: "Test signature".to_string(),
        threat_level: "high".to_string(),
    };

    let results = crate::scanner::ScanResults {
        target: "example.com:443".to_string(),
        scan_time_ms: 123,
        protocols: protocol_results,
        http: Some(crate::scanner::HttpResults {
            http_headers: Some(http_headers),
        }),
        rating: Some(crate::scanner::RatingResults {
            ssl_rating: Some(rating),
        }),
        fingerprints: Some(crate::scanner::FingerprintResults {
            ja3_fingerprint: Some(ja3),
            ja3_match: Some(ja3_sig),
            ja3s_fingerprint: None,
            ja3s_match: None,
            jarm_fingerprint: None,
            client_hello_raw: None,
            server_hello_raw: None,
        }),
        scan_metadata: crate::scanner::ScanMetadata {
            starttls_protocol: Some("smtp".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    formatter.display_results_summary(&results);
}

#[test]
fn http_headers_without_response_metadata_render_without_metadata_lines() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);
    let result = HeaderAnalysisResult {
        headers: HashMap::new(),
        issues: Vec::new(),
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
        redirect_chain: Vec::new(),
        observatory_tests: Vec::new(),
        server_hostname: None,
    };

    formatter.display_http_headers_results(&result);
}

#[test]
fn client_auth_formatter_handles_optional_auth_and_ca_details() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    formatter.display_client_cas_results(&ClientCAsResult {
        cas: Vec::new(),
        requires_client_auth: false,
        inconclusive: false,
        client_auth: None,
    });
    formatter.display_client_cas_results(&ClientCAsResult {
        cas: Vec::new(),
        requires_client_auth: true,
        inconclusive: false,
        client_auth: None,
    });
    formatter.display_client_cas_results(&ClientCAsResult {
        cas: vec![ClientCA {
            distinguished_name: "CN=Unknown CA".to_string(),
            organization: None,
            common_name: None,
        }],
        requires_client_auth: true,
        inconclusive: false,
        client_auth: None,
    });
}

#[test]
fn test_misc_display_helpers_and_fingerprints() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    formatter.print_scan_header("example.com", 443, Some("SMTP"));
    formatter.print_scan_header("example.com", 443, None);
    formatter.print_phase_progress("phase");
    formatter.print_phase_progress_nl("phase");
    formatter.print_error("error");

    let mut response_only_args = Args::default();
    response_only_args.cert_filters.response_only = true;
    ScannerFormatter::new(&response_only_args).print_scan_header("example.com", 443, None);

    let signature_result = SignatureEnumerationResult {
        algorithms: vec![
            SignatureAlgorithm {
                name: "rsa_pkcs1_sha256".to_string(),
                iana_value: 0x0401,
                supported: true,
            },
            SignatureAlgorithm {
                name: "ecdsa_secp256r1_sha256".to_string(),
                iana_value: 0x0403,
                supported: false,
            },
        ],
        inconclusive: false,
    };
    formatter.display_signature_results(&signature_result);

    let group_result = GroupEnumerationResult {
        groups: vec![
            KeyExchangeGroup {
                name: "secp256r1".to_string(),
                iana_value: 23,
                group_type: GroupType::EllipticCurve,
                bits: 256,
                supported: true,
                quantum_vulnerable: true,
            },
            KeyExchangeGroup {
                name: "ffdhe2048".to_string(),
                iana_value: 256,
                group_type: GroupType::FiniteField,
                bits: 2048,
                supported: false,
                quantum_vulnerable: true,
            },
        ],
        measured: true,
        details: "test fixture".to_string(),
    };
    formatter.display_group_results(&group_result);

    let ja3 = Ja3Fingerprint {
        ja3_string: "771,4865,0-10,23,0".to_string(),
        ja3_hash: "deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ssl_version: 771,
        ciphers: vec![4865],
        extensions: vec![0, 10],
        curves: vec![23],
        point_formats: vec![0],
    };
    let ja3_sig = Ja3Signature {
        name: "TestClient".to_string(),
        category: "Tool".to_string(),
        description: "Test signature".to_string(),
        threat_level: "low".to_string(),
    };
    formatter.display_ja3_results(&ja3, Some(&ja3_sig));

    let ja3s = Ja3sFingerprint {
        ja3s_string: "771,4865,0-10".to_string(),
        ja3s_hash: "abcabcabcabcabcabcabcabcabcabcab".to_string(),
        ssl_version: 771,
        cipher: 4865,
        extensions: vec![0, 10],
    };
    let ja3s_sig = Ja3sSignature {
        name: "TestServer".to_string(),
        server_type: ServerType::CDN,
        description: "Test JA3S".to_string(),
        common_ports: vec![443],
        indicators: vec!["cdn".to_string()],
    };
    formatter.display_ja3s_results(&ja3s, Some(&ja3s_sig));

    let jarm = JarmFingerprint {
        hash: "abc123".to_string(),
        raw_responses: vec!["resp1".to_string(), "resp2".to_string()],
        failed_probes: 0,
        signature: Some(JarmSignature {
            hash: "abc123".to_string(),
            name: "TestJarm".to_string(),
            server_type: "server".to_string(),
            description: Some("desc".to_string()),
            threat_level: Some("low".to_string()),
        }),
    };
    formatter.display_jarm_results(&jarm);
}

#[test]
fn test_rating_warnings_can_be_disabled() {
    let mut args = Args::default();
    args.output.warnings = Some("off".to_string());
    let formatter = ScannerFormatter::new(&args);
    let rating = RatingResult {
        grade: crate::rating::Grade::A,
        score: 95,
        certificate_score: 98,
        protocol_score: 90,
        key_exchange_score: 92,
        cipher_strength_score: 94,
        warnings: vec!["suppressed warning".to_string()],
    };

    formatter.display_rating_results(&rating);
}

#[test]
fn test_protocol_features_are_omitted_when_none_are_supported() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    formatter.display_protocol_results(&[]);
}

#[test]
fn test_pqc_sections_render_without_panic() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    for assessment in [
        PqcReadinessAssessment {
            score: 0,
            level: PqcLevel::None,
            pq_safe_groups: vec![],
            quantum_vulnerable_only: true,
            hndl_risk: true,
            recommendations: vec!["Deploy X25519MLKEM768.".to_string()],
            dnssec: None,
            chain_size_projection: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            migration_roadmap: None,
        },
        PqcReadinessAssessment {
            score: 90,
            level: PqcLevel::Full,
            pq_safe_groups: vec!["X25519MLKEM768".to_string()],
            quantum_vulnerable_only: false,
            hndl_risk: false,
            recommendations: vec![],
            dnssec: None,
            chain_size_projection: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            migration_roadmap: None,
        },
        PqcReadinessAssessment {
            score: 30,
            level: PqcLevel::Partial,
            pq_safe_groups: vec![],
            quantum_vulnerable_only: true,
            hndl_risk: true,
            recommendations: vec![
                "Enable TLS 1.3.".to_string(),
                "Deploy X25519MLKEM768.".to_string(),
            ],
            dnssec: None,
            chain_size_projection: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            migration_roadmap: None,
        },
        PqcReadinessAssessment {
            score: 60,
            level: PqcLevel::Hybrid,
            pq_safe_groups: vec!["X25519MLKEM768".to_string()],
            quantum_vulnerable_only: false,
            hndl_risk: false,
            recommendations: vec![],
            dnssec: None,
            chain_size_projection: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            migration_roadmap: None,
        },
    ] {
        formatter.display_pqc_readiness_results(&assessment);
    }
}

#[test]
fn test_pqc_chain_projection_renders_without_panic() {
    use crate::pqc::MlDsaLevel;
    use crate::pqc::chain_size::{MlDsaCertificateProjection, SizeThreshold};
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);
    let threshold = |current_exceeds, projected_exceeds| SizeThreshold {
        name: "limit".to_string(),
        limit_bytes: 3600,
        reference: "RFC".to_string(),
        current_exceeds,
        projected_exceeds,
    };
    for (leaf_already_pqc, cv) in [(false, Some(256)), (true, None)] {
        let assessment = PqcReadinessAssessment {
            score: 0,
            level: PqcLevel::None,
            pq_safe_groups: vec![],
            quantum_vulnerable_only: false,
            hndl_risk: false,
            recommendations: vec![],
            dnssec: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            chain_size_projection: Some(crate::pqc::MlDsaChainProjection {
                certificates: vec![MlDsaCertificateProjection {
                    subject: "CN=leaf".to_string(),
                    current_key: "RSA-2048".to_string(),
                    projected_key: MlDsaLevel::MlDsa44,
                    projected_signature: MlDsaLevel::MlDsa65,
                    level_assumed: false,
                    already_pqc: leaf_already_pqc,
                    current_der_bytes: 1000,
                    projected_der_bytes: 5000,
                }],
                current_chain_bytes: 1000,
                projected_chain_bytes: 5000,
                chain_increase_percent: 400.0,
                current_certificate_verify_signature_bytes: cv,
                projected_certificate_verify_signature_bytes: 2420,
                current_auth_bytes: 1300,
                projected_auth_bytes: 7500,
                auth_increase_percent: 476.9,
                leaf_already_pqc,
                thresholds: vec![
                    threshold(true, true),
                    threshold(false, true),
                    threshold(false, false),
                ],
            }),
            migration_roadmap: None,
        };
        formatter.display_pqc_readiness_results(&assessment);
    }
}

#[test]
fn test_cdn_section_renders_without_panic() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    let cdn = CdnDetection {
        is_cdn: true,
        cdn_provider: Some("Cloudflare".to_string()),
        confidence: 0.9,
        indicators: vec!["Header: cf-ray".to_string()],
    };
    let load_balancer = LoadBalancerInfo {
        detected: true,
        lb_type: Some("AWS ELB/ALB".to_string()),
        sticky_sessions: true,
        indicators: vec!["AWS header: x-amzn-trace-id".to_string()],
    };

    formatter.display_cdn_results(Some(&cdn), Some(&load_balancer));
}

#[test]
fn test_fingerprint_renderers_handle_missing_cdn_and_critical_jarm() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    formatter.display_cdn_results(None, None);

    let jarm = JarmFingerprint {
        hash: "critical-signature".to_string(),
        raw_responses: vec!["successful-response".to_string(); 10],
        failed_probes: 0,
        signature: Some(JarmSignature {
            hash: "critical-signature".to_string(),
            name: "Critical test signature".to_string(),
            server_type: "server".to_string(),
            description: None,
            threat_level: Some("critical".to_string()),
        }),
    };
    formatter.display_jarm_results(&jarm);
}

#[test]
fn test_fingerprint_renderers_handle_absent_optional_details() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    let ja3 = Ja3Fingerprint {
        ja3_string: "771,4865,0-10,23,0".to_string(),
        ja3_hash: "deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ssl_version: 771,
        ciphers: vec![4865],
        extensions: vec![],
        curves: vec![],
        point_formats: vec![],
    };
    let ja3_signature = Ja3Signature {
        name: "benign".to_string(),
        category: "client".to_string(),
        description: "known benign fingerprint".to_string(),
        threat_level: "none".to_string(),
    };
    formatter.display_ja3_results(&ja3, Some(&ja3_signature));

    let ja3s = Ja3sFingerprint {
        ja3s_string: "771,4865,".to_string(),
        ja3s_hash: "abcabcabcabcabcabcabcabcabcabcab".to_string(),
        ssl_version: 771,
        cipher: 4865,
        extensions: vec![],
    };
    let ja3s_signature = Ja3sSignature {
        name: "server".to_string(),
        server_type: ServerType::WebServer,
        description: "known server fingerprint".to_string(),
        common_ports: vec![],
        indicators: vec![],
    };
    formatter.display_ja3s_results(&ja3s, Some(&ja3s_signature));

    let cdn = CdnDetection {
        is_cdn: false,
        cdn_provider: None,
        confidence: 0.0,
        indicators: vec![],
    };
    formatter.display_cdn_results(Some(&cdn), None);
    formatter.display_cdn_results(
        Some(&cdn),
        Some(&LoadBalancerInfo {
            detected: true,
            lb_type: None,
            sticky_sessions: false,
            indicators: vec![],
        }),
    );
    formatter.display_cdn_results(
        None,
        Some(&LoadBalancerInfo {
            detected: false,
            lb_type: None,
            sticky_sessions: false,
            indicators: vec![],
        }),
    );

    formatter.display_jarm_results(&JarmFingerprint {
        hash: "no-threat-level".to_string(),
        raw_responses: vec!["successful-response".to_string(); 10],
        failed_probes: 0,
        signature: Some(JarmSignature {
            hash: "no-threat-level".to_string(),
            name: "unsigned threat classification".to_string(),
            server_type: "server".to_string(),
            description: None,
            threat_level: None,
        }),
    });
}

#[test]
fn test_cdn_section_renders_sticky_sessions_without_lb_detection() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);

    let load_balancer = LoadBalancerInfo {
        detected: false,
        lb_type: None,
        sticky_sessions: true,
        indicators: vec!["Sticky session cookie detected".to_string()],
    };

    formatter.display_cdn_results(None, Some(&load_balancer));
}

#[test]
fn test_advanced_header_formatter_covers_disabled_and_optional_details() {
    let args = Args::default();
    let formatter = ScannerFormatter::new(&args);
    let mut result = HeaderAnalysisResult {
        headers: std::collections::HashMap::new(),
        issues: vec![],
        score: 100,
        grade: SecurityGrade::A,
        hsts_preload: None,
        hsts_analysis: Some(HstsAnalysis {
            enabled: false,
            max_age: None,
            include_subdomains: false,
            preload: false,
            details: "Strict-Transport-Security header missing".to_string(),
            grade: HeaderGrade::F,
        }),
        hpkp_analysis: None,
        cookie_analysis: Some(CookieAnalysis {
            cookies: vec![CookieInfo {
                name: "session".to_string(),
                secure: false,
                httponly: false,
                samesite: None,
                domain: None,
                path: None,
                expires: None,
            }],
            secure_count: 0,
            httponly_count: 0,
            samesite_count: 0,
            insecure_count: 1,
            details: "Session cookie lacks security attributes".to_string(),
            grade: HeaderGrade::F,
        }),
        datetime_check: Some(DateTimeCheck {
            server_date: Some("Wed, 01 Jan 2025 00:00:00 GMT".to_string()),
            skew_seconds: None,
            synchronized: Some(false),
            details: "Server clock differs from local time".to_string(),
        }),
        banner_detection: Some(BannerDetection {
            server: None,
            powered_by: None,
            application: None,
            framework: None,
            version_exposed: false,
            details: "Version headers are absent".to_string(),
            grade: HeaderGrade::A,
        }),
        reverse_proxy_detection: Some(ReverseProxyDetection {
            detected: true,
            via_header: None,
            x_forwarded_for: false,
            x_real_ip: true,
            x_forwarded_proto: false,
            proxy_type: None,
            details: "Reverse proxy header detected".to_string(),
        }),
        http_status_code: None,
        redirect_location: None,
        redirect_chain: vec![],
        observatory_tests: Vec::new(),
        server_hostname: None,
    };

    formatter.display_advanced_header_analysis(&result);

    result.hsts_analysis = Some(HstsAnalysis {
        enabled: true,
        max_age: Some(31_536_000),
        include_subdomains: true,
        preload: true,
        details: "Strict-Transport-Security is configured".to_string(),
        grade: HeaderGrade::A,
    });
    result
        .cookie_analysis
        .as_mut()
        .unwrap()
        .cookies
        .push(CookieInfo {
            name: "secure_session".to_string(),
            secure: true,
            httponly: true,
            samesite: Some("Strict".to_string()),
            domain: None,
            path: None,
            expires: None,
        });
    result.datetime_check.as_mut().unwrap().skew_seconds = Some(120);
    let banners = result.banner_detection.as_mut().unwrap();
    banners.server = Some("example-server".to_string());
    banners.powered_by = Some("framework".to_string());
    banners.application = Some("example-app".to_string());
    let proxy = result.reverse_proxy_detection.as_mut().unwrap();
    proxy.x_forwarded_for = true;
    proxy.x_forwarded_proto = true;
    proxy.proxy_type = Some("reverse proxy".to_string());
    formatter.display_advanced_header_analysis(&result);

    result.hsts_preload = Some(crate::http::hsts_preload::PreloadStatus {
        domain: "example.com".to_string(),
        state: crate::http::hsts_preload::PreloadState::Pending,
        list_status: Some("pending".to_string()),
        preloaded_domain: None,
        source: crate::http::hsts_preload::PreloadSource::Api,
    });
    result.hsts_analysis.as_mut().unwrap().max_age = None;
    result.cookie_analysis.as_mut().unwrap().cookies.clear();
    let proxy = result.reverse_proxy_detection.as_mut().unwrap();
    proxy.x_forwarded_for = false;
    proxy.x_real_ip = false;
    proxy.x_forwarded_proto = false;
    formatter.display_advanced_header_analysis(&result);
}

#[test]
fn test_certificate_key_info_lines_includes_rsa_exponent_without_key_size() {
    let cert = CertificateInfo {
        rsa_exponent: Some("e 3".to_string()),
        ..Default::default()
    };

    let lines = crate::output::scanner_formatter::certificates::certificate_key_info_lines(&cert);

    assert_eq!(lines, vec!["  RSA Exponent: e 3".to_string()]);
}

#[test]
fn test_certificate_key_info_lines_names_keys_without_a_size() {
    let mut cert = CertificateInfo {
        public_key_algorithm: "ML-DSA-65".to_string(),
        ..Default::default()
    };
    let lines = |cert: &CertificateInfo| {
        crate::output::scanner_formatter::certificates::certificate_key_info_lines(cert)
    };
    assert_eq!(lines(&cert), vec!["  Key:        ML-DSA-65".to_string()]);

    cert.public_key_algorithm = "rsaEncryption".to_string();
    cert.rsa_exponent = Some("e 65537".to_string());
    assert_eq!(
        lines(&cert),
        vec!["  Key:        rsaEncryption, e 65537".to_string()]
    );
}

/// jarm.py records a probe the server refused (alert or close) as zeros, a
/// complete answer; only probes that failed in transport make it partial. A
/// TLS 1.3-only server refuses 8 of the 10 probes.
#[test]
fn jarm_probe_note_reports_partial_only_for_transport_failures() {
    use super::fingerprints::jarm_probe_note;

    let jarm = |hellos: usize, failed_probes: usize| {
        let mut raw_responses = vec!["|||".to_string(); 10];
        for response in raw_responses.iter_mut().take(hellos) {
            *response = "1301|0303|h2|002b-0033".to_string();
        }
        JarmFingerprint {
            hash: "hash".to_string(),
            raw_responses,
            failed_probes,
            signature: None,
        }
    };

    assert_eq!(jarm_probe_note(&jarm(2, 0)), None);
    assert_eq!(jarm_probe_note(&jarm(10, 0)), None);
    assert_eq!(
        jarm_probe_note(&jarm(2, 3)),
        Some(("!", "Some JARM probes failed (partial fingerprint)"))
    );
    assert_eq!(
        jarm_probe_note(&jarm(0, 10)),
        Some((
            "!",
            "All JARM probes failed (server may be offline or blocking)"
        ))
    );
    assert_eq!(
        jarm_probe_note(&jarm(0, 0)),
        Some((
            "i",
            "The server refused every JARM probe (all-zero fingerprint)"
        ))
    );

    let args = Args::default();
    ScannerFormatter::new(&args).display_jarm_results(&jarm(2, 3));
}

#[test]
fn revocation_note_explains_every_status_that_is_not_a_verdict() {
    let revocation = |status| RevocationResult {
        status,
        method: RevocationMethod::None,
        details: format!("reason for {status:?}"),
        ocsp_stapling: false,
        ocsp_stapling_details: None,
        must_staple: false,
    };
    for status in [
        RevocationStatus::NotChecked,
        RevocationStatus::Unknown,
        RevocationStatus::Error,
    ] {
        let expected = format!("reason for {status:?}");
        assert_eq!(
            super::certificates::revocation_note(&revocation(status)),
            Some(expected.as_str())
        );
    }
    for status in [RevocationStatus::Good, RevocationStatus::Revoked] {
        assert_eq!(
            super::certificates::revocation_note(&revocation(status)),
            None
        );
    }
}
