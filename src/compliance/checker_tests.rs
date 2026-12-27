use super::*;
use crate::application::ScanAssessment;
use crate::certificates::parser::{CertificateChain, CertificateInfo};
use crate::certificates::revocation::{RevocationMethod, RevocationResult, RevocationStatus};
use crate::certificates::validator::ValidationResult;
use crate::ciphers::CipherSuite;
use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
use crate::compliance::Rule;
use crate::compliance::test_support::base_rule;
use crate::protocols::Protocol;
use crate::protocols::test_support::supported_protocol_result as protocol_result;
use crate::scanner::CertificateAnalysisResult;
use crate::vulnerabilities::{Severity as VulnSeverity, VulnerabilityResult, VulnerabilityType};
use std::collections::HashMap;

fn create_certificate_assessment(not_after: String, not_expired: bool) -> ScanAssessment {
    create_certificate_assessment_with_revocation(not_after, not_expired, None)
}

fn create_certificate_assessment_with_revocation(
    not_after: String,
    not_expired: bool,
    revocation: Option<RevocationResult>,
) -> ScanAssessment {
    let cert = CertificateInfo {
        subject: "CN=example.com".to_string(),
        issuer: "CN=Test CA".to_string(),
        serial_number: "123456".to_string(),
        not_before: "2024-01-01 00:00:00 +0000".to_string(),
        not_after,
        expiry_countdown: None,
        signature_algorithm: "SHA256-RSA".to_string(),
        public_key_algorithm: "RSA".to_string(),
        public_key_size: Some(2048),
        rsa_exponent: None,
        san: vec!["example.com".to_string()],
        is_ca: false,
        key_usage: vec![],
        extended_key_usage: vec![],
        extended_validation: false,
        ev_oids: vec![],
        pin_sha256: None,
        fingerprint_sha256: None,
        debian_weak_key: None,
        aia_url: None,
        certificate_transparency: Some("Yes (certificate)".to_string()),
        der_bytes: vec![],
    };

    ScanAssessment {
        certificate_chain: Some(CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![cert],
                chain_length: 1,
                chain_size_bytes: 1000,
            },
            validation: ValidationResult {
                verified_path: None,
                valid: not_expired,
                issues: Vec::new(),
                trust_chain_valid: true,
                hostname_match: true,
                not_expired,
                signature_valid: true,
                trusted_ca: None,
                platform_trust: None,
            },
            revocation,
        }),
        ..Default::default()
    }
}

fn leaf_certificate_mut(results: &mut ScanAssessment) -> &mut CertificateInfo {
    &mut results
        .certificate_chain
        .as_mut()
        .unwrap()
        .chain
        .certificates[0]
}

fn protocol_assessment(protocols: &[Protocol]) -> ScanAssessment {
    ScanAssessment {
        protocols: protocols.iter().cloned().map(protocol_result).collect(),
        ..Default::default()
    }
}

fn cipher_assessment(protocol: Protocol, cipher: CipherSuite) -> ScanAssessment {
    let mut ciphers = HashMap::new();
    ciphers.insert(
        protocol,
        ProtocolCipherSummary {
            protocol,
            supported_ciphers: vec![cipher],
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: vec![],
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        },
    );
    ScanAssessment {
        ciphers,
        ..Default::default()
    }
}

fn tls13_cipher(
    hexcode: &str,
    name: &str,
    protocol: &str,
    encryption: &str,
    mac: &str,
) -> CipherSuite {
    CipherSuite {
        hexcode: hexcode.to_string(),
        openssl_name: name.to_string(),
        iana_name: name.to_string(),
        protocol: protocol.to_string(),
        key_exchange: "".to_string(),
        authentication: "any".to_string(),
        encryption: encryption.to_string(),
        mac: mac.to_string(),
        bits: 128,
        export: false,
    }
}

#[test]
fn dh_group_size_rules_fail_small_groups_and_warn_on_unmeasured_ones() {
    use crate::protocols::intolerance::DhGroupSize;
    let rule = Rule {
        min_dh_bits: Some(2048),
        ..base_rule("DhGroupSize")
    };
    let check = |dh_group| {
        let results = ScanAssessment {
            dh_group,
            ..ScanAssessment::default()
        };
        ComplianceChecker::check_dh_group_size(&rule, &results).unwrap()
    };
    let weak = check(Some(DhGroupSize::Measured { bits: 1024 }));
    assert_eq!(weak.len(), 1);
    assert_eq!(weak[0].violation_type, "Weak DH Parameters");
    assert_eq!(weak[0].severity, Severity::High);
    assert_eq!(
        weak[0].description,
        "DHE suites use a 1024-bit DH group, below the 2048-bit minimum"
    );
    let unmeasured = check(Some(DhGroupSize::Undetermined {
        reason: "timeout".to_string(),
    }));
    assert_eq!(
        (
            unmeasured[0].violation_type.as_str(),
            unmeasured[0].severity
        ),
        ("DH Group Size Not Measured", Severity::Medium)
    );
    assert_eq!(unmeasured[0].evidence, "DH group not measured: timeout");
    assert!(check(Some(DhGroupSize::Measured { bits: 2048 })).is_empty());
    assert!(check(None).is_empty());
    // A rule without a minimum judges nothing.
    let results = ScanAssessment {
        dh_group: Some(DhGroupSize::Measured { bits: 512 }),
        ..ScanAssessment::default()
    };
    assert!(
        ComplianceChecker::check_dh_group_size(&base_rule("DhGroupSize"), &results)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn test_check_protocols_denied() {
    let rule = Rule {
        denied: vec!["SSLv2".to_string(), "SSLv3".to_string()],
        ..base_rule("ProtocolVersion")
    };

    let results = protocol_assessment(&[Protocol::SSLv2, Protocol::TLS12]);

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Prohibited Protocol");
}

#[test]
fn test_check_protocols_allowed() {
    let rule = Rule {
        allowed: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
        ..base_rule("ProtocolVersion")
    };

    let results = protocol_assessment(&[Protocol::TLS10, Protocol::TLS12]);

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Non-Compliant Protocol");
}

#[test]
fn test_check_protocols_ignores_unsupported_protocols() {
    let rule = Rule {
        denied: vec!["SSLv3".to_string()],
        ..base_rule("ProtocolVersion")
    };
    let mut results = protocol_assessment(&[Protocol::SSLv3]);
    results.protocols[0].supported = false;

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert!(violations.is_empty());
}

#[test]
fn test_check_protocols_warns_when_a_prohibited_protocol_probe_is_inconclusive() {
    let rule = Rule {
        denied: vec!["TLS 1.0".to_string()],
        ..base_rule("ProtocolVersion")
    };
    let mut results = protocol_assessment(&[Protocol::TLS10, Protocol::TLS12]);
    results.protocols[0].supported = false;
    results.protocols[0].inconclusive = true;
    // An inconclusive probe of a protocol that is not prohibited says nothing.
    results.protocols[1].inconclusive = true;

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Unverified Prohibited Protocol"
    );
    assert_eq!(violations[0].severity, Severity::Medium);

    // Accepted on another backend: reported once, as prohibited.
    results.any_supported_protocols = vec![Protocol::TLS10];
    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Prohibited Protocol");
}

#[test]
fn test_check_protocols_allowed_names_are_normalized() {
    let rule = Rule {
        allowed: vec![" tls 1.2 ".to_string()],
        ..base_rule("ProtocolVersion")
    };

    let results = protocol_assessment(&[Protocol::TLS12]);

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert!(violations.is_empty());
}

#[test]
fn test_check_protocols_denied_names_are_normalized() {
    let rule = Rule {
        denied: vec!["sslv3".to_string()],
        ..base_rule("ProtocolVersion")
    };

    let results = protocol_assessment(&[Protocol::SSLv3]);

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Prohibited Protocol");
}

#[test]
fn test_check_key_size_flags_ec_public_key_algorithm() {
    let rule = Rule {
        min_ecc_bits: Some(256),
        ..base_rule("CertificateKeySize")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    let cert = leaf_certificate_mut(&mut results);
    cert.public_key_algorithm = "id-ecPublicKey".to_string();
    cert.public_key_size = Some(224);

    let violations =
        ComplianceChecker::check_key_size(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Insufficient Key Size");
    assert!(violations[0].description.contains("ECC key size"));
}

#[test]
fn test_check_key_size_flags_small_rsa_key() {
    let rule = Rule {
        min_rsa_bits: Some(3072),
        ..base_rule("CertificateKeySize")
    };
    let results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);

    let violations =
        ComplianceChecker::check_key_size(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert!(violations[0].description.contains("RSA key size 2048 bits"));
}

/// Compliance judges the path the validator chose (built with the scan's
/// trust store and `--add-ca` roots), not one rebuilt from the sent
/// certificates without them: here that path carries a 1024-bit
/// intermediate the sent chain does not show.
#[test]
fn test_check_key_size_judges_the_validator_path() {
    let rule = Rule {
        min_rsa_bits: Some(2048),
        ..base_rule("CertificateKeySize")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    let analysis = results.certificate_chain.as_mut().expect("certificate");
    let mut weak = analysis.chain.certificates[0].clone();
    weak.subject = "CN=Weak Intermediate".to_string();
    weak.public_key_size = Some(1024);
    analysis.validation.verified_path = Some(vec![analysis.chain.certificates[0].clone(), weak]);

    let violations = ComplianceChecker::check_key_size(&rule, &results).expect("key size check");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].description.contains("1024"));
}

/// A Debian weak key passed every key-strength requirement because its size
/// meets the minimum, although its private key is public (CVE-2008-0166).
#[test]
fn test_check_key_size_fails_a_debian_weak_key_of_any_size() {
    let rule = Rule {
        min_rsa_bits: Some(2048),
        ..base_rule("CertificateKeySize")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    let cert = leaf_certificate_mut(&mut results);
    cert.public_key_size = Some(4096);
    cert.debian_weak_key = Some(true);

    let violations =
        ComplianceChecker::check_key_size(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(violations[0].violation_type, "Compromised Key");
    assert_eq!(violations[0].severity, Severity::Critical);
    assert!(violations[0].description.contains("CVE-2008-0166"));

    leaf_certificate_mut(&mut results).debian_weak_key = Some(false);
    let violations =
        ComplianceChecker::check_key_size(&rule, &results).expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_forward_secrecy_treats_tls13_cipher_metadata_case_insensitively() {
    let rule = Rule {
        required: Some(true),
        ..base_rule("ForwardSecrecy")
    };

    let results = cipher_assessment(
        Protocol::TLS13,
        tls13_cipher(
            "0x1301",
            "tls_aes_128_gcm_sha256",
            "tlsv1.3",
            "aesgcm",
            "aead",
        ),
    );

    let violations = ComplianceChecker::check_forward_secrecy(&rule, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_forward_secrecy_uses_protocol_bucket_for_tls13_ciphers() {
    let rule = Rule {
        required: Some(true),
        ..base_rule("ForwardSecrecy")
    };

    let results = cipher_assessment(
        Protocol::TLS13,
        tls13_cipher("0x00c6", "TLS_SM4_GCM_SM3", "TLS-1-3", "SM4-GCM", "AEAD"),
    );

    let violations = ComplianceChecker::check_forward_secrecy(&rule, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_forward_secrecy_detects_metadata_tls13_and_non_tls13_ciphers() {
    let rule = Rule {
        required: Some(true),
        ..base_rule("ForwardSecrecy")
    };

    let mut tls13_metadata = tls13_cipher(
        "0x00a8",
        "TLS_PSK_WITH_AES_128_GCM_SHA256",
        "TLSv1.3",
        "aesgcm",
        "aead",
    );
    tls13_metadata.iana_name = "TLS_PSK_WITH_AES_128_GCM_SHA256".to_string();
    let results = cipher_assessment(Protocol::TLS12, tls13_metadata);
    let violations = ComplianceChecker::check_forward_secrecy(&rule, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");

    for cipher_name in ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"] {
        let cipher = tls13_cipher("0x1301", cipher_name, "unknown", "aead", "aead");
        let results = cipher_assessment(Protocol::TLS12, cipher);
        let violations = ComplianceChecker::check_forward_secrecy(&rule, &results)
            .expect("test assertion should succeed");
        assert!(violations.is_empty(), "{violations:?}");
    }

    let mut non_fs = tls13_cipher(
        "0x009c",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLSv1.2",
        "aesgcm",
        "aead",
    );
    non_fs.iana_name = "TLS_RSA_WITH_AES_128_GCM_SHA256".to_string();
    let results = cipher_assessment(Protocol::TLS12, non_fs);
    let violations = ComplianceChecker::check_forward_secrecy(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Missing Forward Secrecy");
    assert!(
        violations[0]
            .evidence
            .contains("TLS_RSA_WITH_AES_128_GCM_SHA256")
    );
}

#[test]
fn test_check_ciphers_exact_lists_are_case_insensitive() {
    let results = cipher_assessment(
        Protocol::TLS13,
        tls13_cipher(
            "0x1301",
            "TLS_AES_128_GCM_SHA256",
            "TLSv1.3",
            "aesgcm",
            "aead",
        ),
    );

    let allowed_rule = Rule {
        allowed: vec!["tls_aes_128_gcm_sha256".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&allowed_rule, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");

    let denied_rule = Rule {
        denied: vec!["tls_aes_128_gcm_sha256".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&denied_rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Prohibited Cipher Suite");
}

#[test]
fn test_check_ciphers_denied_pattern_and_combined_allow_lists() {
    let results =
        assessment_with_single_cipher("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA");
    let denied = Rule {
        denied_patterns: vec![".*CBC.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations =
        ComplianceChecker::check_ciphers(&denied, &results).expect("test assertion should succeed");
    assert_eq!(violations[0].violation_type, "Prohibited Cipher Suite");

    let rejected_by_both = Rule {
        allowed: vec!["TLS_AES_128_GCM_SHA256".to_string()],
        allowed_patterns: vec![".*GCM.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&rejected_by_both, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations[0].violation_type, "Non-Compliant Cipher Suite");

    let accepted_by_pattern = Rule {
        allowed: vec!["TLS_AES_128_GCM_SHA256".to_string()],
        allowed_patterns: vec![".*CBC.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&accepted_by_pattern, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");

    let allowed_by_patterns_only = Rule {
        allowed_patterns: vec![".*_CBC_.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&allowed_by_patterns_only, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");

    let rejected_by_pattern_only = Rule {
        allowed_patterns: vec![".*GCM.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&rejected_by_pattern_only, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Non-Compliant Cipher Suite");
}

fn preferred_rule() -> Rule {
    Rule {
        preferred_patterns: vec![".*_GCM.*".to_string(), ".*_CHACHA20_POLY1305.*".to_string()],
        ..base_rule("CipherSuite")
    }
}

fn assessment_with_single_cipher(iana: &str, openssl: &str) -> ScanAssessment {
    cipher_assessment(
        Protocol::TLS12,
        CipherSuite {
            hexcode: "0x1301".to_string(),
            openssl_name: openssl.to_string(),
            iana_name: iana.to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "aes".to_string(),
            mac: "sha".to_string(),
            bits: 128,
            export: false,
        },
    )
}

#[test]
fn test_check_ciphers_preferred_pattern_matched_yields_no_violation() {
    let results = assessment_with_single_cipher(
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
    );
    let violations = ComplianceChecker::check_ciphers(&preferred_rule(), &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_ciphers_preferred_pattern_unmatched_yields_medium_warning() {
    // CBC-only cipher: allowed but not preferred (no GCM/ChaCha).
    let results =
        assessment_with_single_cipher("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA");
    let violations = ComplianceChecker::check_ciphers(&preferred_rule(), &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Preferred Cipher Suites Not Used"
    );
    assert_eq!(violations[0].severity, Severity::Medium);
}

#[test]
fn test_check_signature_denied_matches_hyphenated_alias() {
    let rule = Rule {
        denied: vec!["SHA1".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    leaf_certificate_mut(&mut results).signature_algorithm = "SHA-1-RSA".to_string();

    let violations =
        ComplianceChecker::check_signature(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Prohibited Signature Algorithm"
    );
}

#[test]
fn test_signature_algorithm_match_rejects_empty_configured_alias() {
    assert!(
        !crate::certificates::signature_algorithm::signature_algorithm_matches(
            "  -_ ",
            "SHA256-RSA"
        )
    );
}

#[test]
fn test_check_signature_allowed_matches_separator_alias() {
    let rule = Rule {
        allowed: vec!["SHA1-RSA".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    leaf_certificate_mut(&mut results).signature_algorithm = "SHA-1-RSA".to_string();

    let violations =
        ComplianceChecker::check_signature(&rule, &results).expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_signature_denied_rejects_partial_match() {
    let rule = Rule {
        denied: vec!["HA1".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    leaf_certificate_mut(&mut results).signature_algorithm = "SHA-1-RSA".to_string();

    let violations =
        ComplianceChecker::check_signature(&rule, &results).expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_signature_allowed_list_rejects_nonmatching_algorithm() {
    let rule = Rule {
        allowed: vec!["SHA256-RSA".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    leaf_certificate_mut(&mut results).signature_algorithm = "SHA-384-RSA".to_string();

    let violations =
        ComplianceChecker::check_signature(&rule, &results).expect("test assertion should succeed");
    assert_eq!(
        violations[0].violation_type,
        "Non-Compliant Signature Algorithm"
    );
}

/// A signature outside the allowed list is a Medium warning unless the rule
/// raises it with `not_allowed_severity`; a denied algorithm stays High.
#[test]
fn signature_outside_allowed_list_uses_the_rule_severity_override() {
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    leaf_certificate_mut(&mut results).signature_algorithm = "sha256WithRSAEncryption".to_string();
    let severity_of = |rule: &Rule| -> Vec<Severity> {
        ComplianceChecker::check_signature(rule, &results)
            .expect("check")
            .into_iter()
            .map(|violation| violation.severity)
            .collect()
    };
    let allow_list = Rule {
        allowed: vec!["ecdsa-with-SHA256".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    assert_eq!(severity_of(&allow_list), [Severity::Medium]);
    let raised = Rule {
        not_allowed_severity: Some(Severity::High),
        ..allow_list.clone()
    };
    assert_eq!(severity_of(&raised), [Severity::High]);
    let lowered_deny = Rule {
        denied: vec!["sha256".to_string()],
        not_allowed_severity: Some(Severity::Low),
        ..allow_list
    };
    assert_eq!(severity_of(&lowered_deny), [Severity::High]);
}

#[test]
fn test_check_cert_validation_requires_revocation_check() {
    let rule = Rule {
        require_revocation_check: Some(true),
        ..base_rule("CertificateValidation")
    };

    let results = create_certificate_assessment_with_revocation(
        "2027-01-01 00:00:00 +0000".to_string(),
        true,
        Some(RevocationResult {
            status: RevocationStatus::Revoked,
            method: RevocationMethod::OCSP,
            details: "test revocation result".to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        }),
    );

    let violations = ComplianceChecker::check_cert_validation(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Revoked Certificate");
}

#[test]
fn test_check_cert_validation_reports_missing_certificate_and_status() {
    let rule = Rule {
        require_revocation_check: Some(true),
        ..base_rule("CertificateValidation")
    };
    let violations = ComplianceChecker::check_cert_validation(&rule, &ScanAssessment::default())
        .expect("test assertion should succeed");
    assert_eq!(violations[0].violation_type, "Missing Certificate");

    let results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    let violations = ComplianceChecker::check_cert_validation(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations[0].violation_type, "Missing Revocation Status");
    assert_eq!(violations[0].severity, Severity::Medium);
}

fn revocation_result(status: RevocationStatus) -> RevocationResult {
    RevocationResult {
        status,
        method: RevocationMethod::OCSP,
        details: "test revocation result".to_string(),
        ocsp_stapling: false,
        ocsp_stapling_details: None,
        must_staple: false,
    }
}

/// A revoked certificate fails; a status the scan could not confirm is a
/// warning, since it does not show the certificate is revoked.
#[test]
fn unconfirmed_revocation_status_is_a_warning_and_revoked_fails() {
    let rule = Rule {
        require_revocation_check: Some(true),
        ..base_rule("CertificateValidation")
    };
    let violations_for = |status: RevocationStatus| {
        let results = create_certificate_assessment_with_revocation(
            "2027-01-01 00:00:00 +0000".to_string(),
            true,
            Some(revocation_result(status)),
        );
        ComplianceChecker::check_cert_validation(&rule, &results)
            .expect("check")
            .into_iter()
            .map(|violation| (violation.violation_type, violation.severity))
            .collect::<Vec<_>>()
    };
    assert!(violations_for(RevocationStatus::Good).is_empty());
    assert_eq!(
        violations_for(RevocationStatus::Revoked),
        [("Revoked Certificate".to_string(), Severity::Critical)]
    );
    for status in [
        RevocationStatus::Unknown,
        RevocationStatus::Error,
        RevocationStatus::NotChecked,
    ] {
        assert_eq!(
            violations_for(status),
            [("Unverified Revocation Status".to_string(), Severity::Medium)],
            "{status:?}"
        );
    }
}

/// PCI DSS v4.0.1 Requirement 4.2.1 requires certificates confirmed "not
/// expired or revoked": a revoked certificate fails PCI-4.2.1-certificates,
/// an unchecked status warns, a good one passes.
#[test]
fn pci_certificates_requirement_judges_revocation() {
    use crate::compliance::{ComplianceEngine, FrameworkLoader, RequirementStatus};

    let status = |revocation: Option<RevocationResult>| {
        let results = create_certificate_assessment_with_revocation(
            "2027-01-01 00:00:00 +0000".to_string(),
            true,
            revocation,
        );
        let framework = FrameworkLoader::load_builtin("pci-dss-v4").expect("builtin framework");
        let report = ComplianceEngine::new(framework)
            .evaluate(&results)
            .expect("evaluation");
        report
            .requirements
            .iter()
            .find(|r| r.requirement_id == "PCI-4.2.1-certificates")
            .expect("requirement present")
            .status
    };
    assert_eq!(
        status(Some(revocation_result(RevocationStatus::Revoked))),
        RequirementStatus::Fail
    );
    assert_eq!(status(None), RequirementStatus::Warning);
    assert_eq!(
        status(Some(revocation_result(RevocationStatus::Unknown))),
        RequirementStatus::Warning
    );
    assert_eq!(
        status(Some(revocation_result(RevocationStatus::Good))),
        RequirementStatus::Pass
    );
}

#[test]
fn test_check_cert_validation_reports_chain_expiry_and_hostname_failures() {
    let rule = Rule {
        require_valid_chain: Some(true),
        require_unexpired: Some(true),
        require_hostname_match: Some(true),
        ..base_rule("CertificateValidation")
    };
    let mut results = create_certificate_assessment("2020-01-01 00:00:00 +0000".to_string(), false);
    let validation = &mut results.certificate_chain.as_mut().unwrap().validation;
    validation.trust_chain_valid = false;
    validation.hostname_match = false;

    let violations = ComplianceChecker::check_cert_validation(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 3);
    assert_eq!(violations[0].violation_type, "Invalid Certificate Chain");
    assert_eq!(violations[1].violation_type, "Expired Certificate");
    assert_eq!(violations[2].violation_type, "Hostname Mismatch");
    assert!(
        !violations[2].evidence.contains("subject/SAN"),
        "{}",
        violations[2].evidence
    );
}

/// Hostname matching uses only the subjectAltName (no CN fallback), so the
/// evidence lists the names the certificate covers and never offers the CN.
#[test]
fn hostname_mismatch_evidence_names_the_san_entries_only() {
    let rule = Rule {
        require_hostname_match: Some(true),
        ..base_rule("CertificateValidation")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    results
        .certificate_chain
        .as_mut()
        .unwrap()
        .validation
        .hostname_match = false;
    leaf_certificate_mut(&mut results).san = vec![
        "DNS:localhost".to_string(),
        "DNS:www.example.com".to_string(),
    ];
    let evidence = |results: &ScanAssessment| {
        ComplianceChecker::check_cert_validation(&rule, results).unwrap()[0]
            .evidence
            .clone()
    };
    assert_eq!(
        evidence(&results),
        "Target hostname is not in the certificate subjectAltName (DNS:localhost, DNS:www.example.com); the subject CN is not used"
    );
    leaf_certificate_mut(&mut results).san.clear();
    assert_eq!(
        evidence(&results),
        "Certificate has no subjectAltName, and the subject CN is not used for hostname matching"
    );
    results
        .certificate_chain
        .as_mut()
        .unwrap()
        .chain
        .certificates
        .clear();
    assert_eq!(
        ComplianceChecker::check_cert_validation(&rule, &results).unwrap()[0].violation_type,
        "Hostname Mismatch"
    );
}

#[test]
fn test_check_cert_expiration_does_not_warn_for_recently_expired_certificates() {
    let rule = Rule {
        max_days_until_expiration: Some(30),
        ..base_rule("CertificateExpiration")
    };
    let not_after = (Utc::now() - chrono::Duration::hours(1))
        .format("%Y-%m-%d %H:%M:%S %z")
        .to_string();
    let results = create_certificate_assessment(not_after, false);

    let violations = ComplianceChecker::check_cert_expiration(&rule, &results)
        .expect("test assertion should succeed");
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
fn test_check_cert_expiration_warns_when_expiry_is_within_threshold() {
    let rule = Rule {
        max_days_until_expiration: Some(30),
        ..base_rule("CertificateExpiration")
    };
    let not_after = (Utc::now() + chrono::Duration::days(7))
        .format("%Y-%m-%d %H:%M:%S %z")
        .to_string();
    let results = create_certificate_assessment(not_after, true);

    let violations = ComplianceChecker::check_cert_expiration(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations[0].violation_type, "Certificate Expiring Soon");
}

#[test]
fn test_check_cert_expiration_ignores_unparseable_certificate_date() {
    let rule = Rule {
        max_days_until_expiration: Some(30),
        ..base_rule("CertificateExpiration")
    };
    let results = create_certificate_assessment("not a certificate date".to_string(), true);

    let violations = ComplianceChecker::check_cert_expiration(&rule, &results)
        .expect("invalid date should be ignored safely");

    assert!(violations.is_empty());
}

#[test]
fn test_check_vulnerabilities_maps_severity_and_evidence() {
    let rule = base_rule("Vulnerability");

    let results = ScanAssessment {
        vulnerabilities: vec![
            VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "bad".to_string(),
                cve: None,
                cwe: None,
                severity: VulnSeverity::High,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::BEAST,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "ok".to_string(),
                cve: Some("CVE-2011-3389".to_string()),
                cwe: None,
                severity: VulnSeverity::Medium,
            },
        ],
        ..Default::default()
    };

    let violations = ComplianceChecker::check_vulnerabilities(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1);
    assert!(violations[0].violation_type.contains("Heartbleed"));
    assert_eq!(violations[0].severity, Severity::High);
}

#[test]
fn test_check_vulnerabilities_ignores_inconclusive_findings() {
    // An inconclusive (unconfirmed) finding must not produce a compliance
    // violation: it would hard-fail compliance on evidence the scanner could
    // not confirm, contradicting its "Inconclusive" status in the scan report.
    let rule = base_rule("Vulnerability");

    let results = ScanAssessment {
        vulnerabilities: vec![VulnerabilityResult {
            vuln_type: VulnerabilityType::ROBOT,
            vulnerable: true,
            not_executed: false,
            inconclusive: true,
            details: "Timing signal below noise floor — unconfirmed".to_string(),
            cve: None,
            cwe: None,
            severity: VulnSeverity::Critical,
        }],
        ..Default::default()
    };

    let violations = ComplianceChecker::check_vulnerabilities(&rule, &results)
        .expect("test assertion should succeed");
    assert!(
        violations.is_empty(),
        "inconclusive findings must not create compliance violations"
    );
}

#[test]
fn checks_a_lost_target_left_unrun_warn_instead_of_passing() {
    // Regression: a --compliance scan whose target stopped answering in the
    // vulnerability phase passed PCI-6.3.3 with 13 checks never run.
    let rule = base_rule("Vulnerability");
    let not_run = |vuln_type| {
        VulnerabilityResult::not_executed(
            vuln_type,
            "Not run: the target stopped answering during the scan",
        )
    };
    let results = ScanAssessment {
        vulnerabilities: vec![
            not_run(VulnerabilityType::ROBOT),
            not_run(VulnerabilityType::FREAK),
        ],
        ..Default::default()
    };

    let violations = ComplianceChecker::check_vulnerabilities(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].violation_type,
        "Vulnerability Checks Not Executed"
    );
    assert_eq!(violations[0].severity, Severity::Medium);
    assert_eq!(violations[0].evidence, "Not run: ROBOT, FREAK");
    assert!(
        violations[0]
            .description
            .starts_with("2 vulnerability check(s) were not run")
    );
}

#[test]
fn a_vulnerability_phase_that_ran_no_check_warns_instead_of_passing() {
    let rule = base_rule("Vulnerability");
    let results = ScanAssessment {
        collected: crate::application::CollectedPhases {
            vulnerabilities: false,
            ..Default::default()
        },
        ..Default::default()
    };

    let violations = ComplianceChecker::check_vulnerabilities(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].violation_type,
        "Vulnerability Checks Not Executed"
    );
    assert_eq!(violations[0].severity, Severity::Medium);
}

#[test]
fn test_check_vulnerabilities_maps_each_severity_and_cve_fallback() {
    let rule = base_rule("Vulnerability");
    let cases = [
        (VulnSeverity::Critical, Severity::Critical),
        (VulnSeverity::High, Severity::High),
        (VulnSeverity::Medium, Severity::Medium),
        (VulnSeverity::Low, Severity::Low),
        (VulnSeverity::Info, Severity::Info),
    ];
    let results = ScanAssessment {
        vulnerabilities: cases
            .iter()
            .enumerate()
            .map(|(index, (severity, _))| VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: format!("confirmed {index}"),
                cve: (index == 0).then(|| "CVE-2014-0160".to_string()),
                cwe: None,
                severity: *severity,
            })
            .collect(),
        ..Default::default()
    };

    let violations = ComplianceChecker::check_vulnerabilities(&rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), cases.len());
    for (violation, (_, expected_severity)) in violations.iter().zip(cases) {
        assert_eq!(violation.severity, expected_severity);
    }
    assert_eq!(violations[0].evidence, "CVE-2014-0160");
    assert_eq!(violations[1].evidence, "Heartbleed");
}

/// The certificate parser emits OID short names (`sha1WithRSAEncryption`,
/// `sha256WithRSAEncryption`) with no separator between hash and key
/// algorithm; the shipped frameworks list bare hashes (`sha1`, `sha256`).
#[test]
fn test_check_signature_matches_parser_oid_short_names() {
    let rule = Rule {
        allowed: vec!["sha256".to_string(), "sha384".to_string()],
        denied: vec!["md5".to_string(), "sha1".to_string()],
        ..base_rule("SignatureAlgorithm")
    };

    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    leaf_certificate_mut(&mut results).signature_algorithm = "sha1WithRSAEncryption".to_string();
    let violations =
        ComplianceChecker::check_signature(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].violation_type,
        "Prohibited Signature Algorithm"
    );
    assert_eq!(violations[0].severity, Severity::High);

    for compliant in ["sha256WithRSAEncryption", "ecdsa-with-SHA384"] {
        leaf_certificate_mut(&mut results).signature_algorithm = compliant.to_string();
        let violations = ComplianceChecker::check_signature(&rule, &results)
            .expect("test assertion should succeed");
        assert!(violations.is_empty(), "{compliant}: {violations:?}");
    }
}

/// A multi-IP scan marks a protocol `supported` only when every backend
/// accepts it; one backend still accepting TLS 1.0 shows up only in
/// `any_supported_protocols` and must still fail a deny rule.
#[test]
fn test_check_protocols_denies_protocol_accepted_on_one_backend() {
    let rule = Rule {
        allowed: vec!["TLS 1.2".to_string()],
        denied: vec!["TLS 1.0".to_string()],
        ..base_rule("ProtocolVersion")
    };
    let mut results = protocol_assessment(&[Protocol::TLS12]);
    results.any_supported_protocols = vec![Protocol::TLS10, Protocol::TLS12];

    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(violations[0].violation_type, "Prohibited Protocol");
    assert!(violations[0].evidence.contains("TLS 1.0"));
}

/// Key-size and signature requirements cannot be verified without the leaf
/// certificate: they must fail closed like certificate validation does.
#[test]
fn test_certificate_rules_fail_closed_without_certificate() {
    let key_rule = Rule {
        min_rsa_bits: Some(2048),
        ..base_rule("CertificateKeySize")
    };
    let sig_rule = Rule {
        denied: vec!["sha1".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    let results = ScanAssessment::default();

    for violations in [
        ComplianceChecker::check_key_size(&key_rule, &results).expect("key size check"),
        ComplianceChecker::check_signature(&sig_rule, &results).expect("signature check"),
    ] {
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].violation_type, "Missing Certificate");
        assert_eq!(violations[0].severity, Severity::High);
    }

    // A certificate phase that kept an empty chain fails closed too.
    let mut empty_chain =
        create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    empty_chain
        .certificate_chain
        .as_mut()
        .unwrap()
        .chain
        .certificates
        .clear();
    for violations in [
        ComplianceChecker::check_key_size(&key_rule, &empty_chain).expect("key size"),
        ComplianceChecker::check_signature(&sig_rule, &empty_chain).expect("signature"),
    ] {
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].violation_type, "Missing Certificate");
    }

    // A rule with nothing to verify stays silent.
    let empty_key_rule = base_rule("CertificateKeySize");
    let empty_sig_rule = base_rule("SignatureAlgorithm");
    assert!(
        ComplianceChecker::check_key_size(&empty_key_rule, &results)
            .expect("key size check")
            .is_empty()
    );
    assert!(
        ComplianceChecker::check_signature(&empty_sig_rule, &results)
            .expect("signature check")
            .is_empty()
    );
}

#[test]
fn test_check_key_size_fails_closed_on_unknown_rsa_key_size() {
    let rule = Rule {
        min_rsa_bits: Some(2048),
        min_ecc_bits: Some(256),
        ..base_rule("CertificateKeySize")
    };
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    let leaf = leaf_certificate_mut(&mut results);
    leaf.public_key_algorithm = "rsaEncryption".to_string();
    leaf.public_key_size = None;

    let violations =
        ComplianceChecker::check_key_size(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(violations[0].violation_type, "Unknown Key Size");
    assert_eq!(violations[0].severity, Severity::High);

    // Approved post-quantum keys (FIPS 204/205, composite ML-DSA) have no
    // size rule, whether named or still a stored numeric OID.
    for algorithm in [
        "ML-DSA-65",
        "SLH-DSA-SHA2-128s",
        "MLDSA65-ECDSA-P256-SHA512",
        "2.16.840.1.101.3.4.3.18",
    ] {
        let leaf = leaf_certificate_mut(&mut results);
        leaf.public_key_algorithm = algorithm.to_string();
        assert!(
            ComplianceChecker::check_key_size(&rule, &results)
                .expect("test assertion should succeed")
                .is_empty(),
            "{algorithm}"
        );
    }

    // A key of no recognised type (GOST, unknown OID) fails closed.
    for algorithm in ["gost2012_256", "1.3.101.127"] {
        let leaf = leaf_certificate_mut(&mut results);
        leaf.public_key_algorithm = algorithm.to_string();
        let violations = ComplianceChecker::check_key_size(&rule, &results)
            .expect("test assertion should succeed");
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].violation_type, "Unrecognized Key Type");
        assert_eq!(violations[0].severity, Severity::High);
        assert_eq!(
            violations[0].evidence,
            format!("Certificate uses a {algorithm} key")
        );
    }
    // ... unless the rule sets no minimum at all.
    let no_minimum = base_rule("CertificateKeySize");
    assert!(
        ComplianceChecker::check_key_size(&no_minimum, &results)
            .expect("test assertion should succeed")
            .is_empty()
    );
}

#[test]
fn test_check_protocols_flags_each_missing_required_protocol() {
    let rule = Rule {
        allowed: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
        required_protocols: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
        ..base_rule("ProtocolVersion")
    };

    // `allowed` alone is satisfied by TLS 1.2; the TLS 1.3 requirement is not.
    let mut results = protocol_assessment(&[Protocol::TLS12]);
    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(violations[0].violation_type, "Missing Required Protocol");
    assert_eq!(violations[0].severity, Severity::High);
    assert_eq!(
        violations[0].evidence,
        "Server does not accept TLS 1.3 connections"
    );

    // An inconclusive TLS 1.3 probe still fails, with honest evidence.
    let mut tls13 = protocol_result(Protocol::TLS13);
    tls13.supported = false;
    tls13.inconclusive = true;
    results.protocols.push(tls13);
    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].evidence,
        "Support for TLS 1.3 could not be determined"
    );

    let results = protocol_assessment(&[Protocol::TLS12, Protocol::TLS13]);
    assert!(
        ComplianceChecker::check_protocols(&rule, &results)
            .expect("test assertion should succeed")
            .is_empty()
    );
}

/// The shipped TLS 1.3 requirements (NIST SP 800-52r2 section 3.1, FIPS PQC
/// 2.1) must fail a TLS 1.2-only server.
#[test]
fn test_shipped_tls13_requirements_fail_tls12_only_server() {
    use crate::compliance::{ComplianceEngine, FrameworkLoader, RequirementStatus};

    let results = protocol_assessment(&[Protocol::TLS12]);
    for (framework_id, requirement_id) in [
        ("nist-sp800-52r2", "NIST-3.1.1"),
        ("nist-fips-pqc", "FIPS-PQC-2.1"),
    ] {
        let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
        let report = ComplianceEngine::new(framework)
            .evaluate(&results)
            .expect("evaluation");
        let requirement = report
            .requirements
            .iter()
            .find(|r| r.requirement_id == requirement_id)
            .expect("requirement present");
        assert_eq!(
            requirement.status,
            RequirementStatus::Fail,
            "{requirement_id}"
        );
    }
}

/// A forward-secrecy preference is advisory: suites without it are a
/// Medium violation, and unenumerated suites are not judged (the suite
/// allow-lists of the same framework fail closed on those).
#[test]
fn forward_secrecy_preference_is_a_warning_that_does_not_fail_closed() {
    let rule = Rule {
        preferred: Some(true),
        ..base_rule("ForwardSecrecy")
    };
    let static_rsa = tls13_cipher(
        "0x009c",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLSv1.2",
        "aesgcm",
        "aead",
    );
    let violations = ComplianceChecker::check_forward_secrecy(
        &rule,
        &cipher_assessment(Protocol::TLS12, static_rsa),
    )
    .unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Missing Forward Secrecy");
    assert_eq!(violations[0].severity, Severity::Medium);

    let unenumerated = protocol_assessment(&[Protocol::TLS12]);
    assert!(
        ComplianceChecker::check_forward_secrecy(&rule, &unenumerated)
            .unwrap()
            .is_empty()
    );
}

/// The bundled forward-secrecy requirements whose sources only recommend
/// ephemeral key exchange are warnings on a static-RSA suite: NIST SP
/// 800-52r2 section 3.3.1.1 "prefer ephemeral keys" (RSA key transport and
/// static (EC)DH suites are listed as acceptable), and PCI DSS v4.0.1, HIPAA,
/// GDPR and SOC 2, which set no forward-secrecy mandate.
#[test]
fn shipped_forward_secrecy_recommendations_are_warnings() {
    use crate::compliance::{ComplianceEngine, FrameworkLoader, RequirementStatus};

    let static_rsa = tls13_cipher(
        "0x009c",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLSv1.2",
        "aesgcm",
        "aead",
    );
    let mut results = cipher_assessment(Protocol::TLS12, static_rsa);
    results.protocols = vec![protocol_result(Protocol::TLS12)];
    for (framework_id, requirement_id) in [
        ("nist-sp800-52r2", "NIST-3.2"),
        ("pci-dss-v4", "PCI-4.2.1-forward-secrecy"),
        ("hipaa", "HIPAA-164.312-e-2-ii-forward-secrecy"),
        ("gdpr", "GDPR-32-forward-secrecy"),
        ("soc2", "SOC2-CC6.3"),
    ] {
        let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
        let declared = framework
            .get_requirement(requirement_id)
            .expect("requirement present")
            .severity;
        let report = ComplianceEngine::new(framework)
            .evaluate(&results)
            .expect("evaluation");
        let requirement = report
            .requirements
            .iter()
            .find(|r| r.requirement_id == requirement_id)
            .expect("requirement present");
        assert_eq!(
            requirement.status,
            RequirementStatus::Warning,
            "{requirement_id}"
        );
        assert_eq!(declared, Severity::Medium, "{requirement_id}");
    }
}

/// Fails `requirement_id` of the bundled `framework_id` pack on a server
/// whose only `protocol` suite is `cipher`, with a "Prohibited Cipher
/// Suite" violation naming it.
fn assert_bundled_requirement_prohibits(
    framework_id: &str,
    requirement_id: &str,
    protocol: Protocol,
    cipher: CipherSuite,
) {
    use crate::compliance::{ComplianceEngine, FrameworkLoader, RequirementStatus};

    let name = cipher.iana_name.clone();
    let mut results = cipher_assessment(protocol, cipher);
    results.protocols = vec![protocol_result(protocol)];
    let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
    let report = ComplianceEngine::new(framework)
        .evaluate(&results)
        .expect("evaluation");
    let requirement = report
        .requirements
        .iter()
        .find(|r| r.requirement_id == requirement_id)
        .expect("requirement present");
    assert_eq!(
        requirement.status,
        RequirementStatus::Fail,
        "{requirement_id} {name}"
    );
    assert!(
        requirement.violations.iter().any(|violation| {
            violation.violation_type == "Prohibited Cipher Suite"
                && violation.evidence.contains(&name)
        }),
        "{requirement_id} {name}: {:?}",
        requirement.violations
    );
}

/// TLS 1.3 integrity-only suites (RFC 9150 TLS_SHA256_SHA256 and
/// TLS_SHA384_SHA384) send application data unencrypted, like a NULL suite,
/// but carry no "NULL" in their name, so every bundled NULL prohibition
/// lists them too.
#[test]
fn shipped_null_cipher_prohibitions_cover_integrity_only_tls13_suites() {
    for (framework_id, requirement_id) in [
        ("pci-dss-v4", "PCI-4.2.1-ciphers"),
        ("nist-sp800-52r2", "NIST-3.4"),
        ("hipaa", "HIPAA-164.312-e-2-ii-weak-ciphers"),
        ("gdpr", "GDPR-32-1-b"),
        ("soc2", "SOC2-CC6.7"),
        ("mozilla-intermediate", "MOZ-INT-2"),
        ("mozilla-modern", "MOZ-MODERN-2"),
        ("nist-fips-pqc", "FIPS-PQC-1.2"),
    ] {
        for (hexcode, name, mac) in [
            ("0xc0b4", "TLS_SHA256_SHA256", "SHA256"),
            ("0xc0b5", "TLS_SHA384_SHA384", "SHA384"),
        ] {
            assert_bundled_requirement_prohibits(
                framework_id,
                requirement_id,
                Protocol::TLS13,
                tls13_cipher(hexcode, name, "TLSv1.3", "None", mac),
            );
        }
    }
}

/// Anonymous suites authenticate no server (SSL Labs grades them F), so
/// the deny-list packs prohibit them: PCI DSS v4.0.1 4.2.1 accepts only
/// trusted keys and certificates, GDPR Art. 32, SOC 2 CC6.7 and HIPAA
/// 164.312(e)(2)(ii) require protecting data in transit, which an
/// impersonated server receives. NIST and the Mozilla profiles (and HIPAA's
/// NIST allow-list) also fail them through their allow-lists.
#[test]
fn shipped_cipher_prohibitions_cover_anonymous_suites() {
    for (framework_id, requirement_id) in [
        ("pci-dss-v4", "PCI-4.2.1-ciphers"),
        ("gdpr", "GDPR-32-1-b"),
        ("soc2", "SOC2-CC6.7"),
        ("hipaa", "HIPAA-164.312-e-2-ii-weak-ciphers"),
    ] {
        for (hexcode, name) in [
            ("0x00a6", "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
            ("0xc018", "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
        ] {
            let cipher = CipherSuite {
                key_exchange: "DH".to_string(),
                authentication: "None".to_string(),
                ..tls13_cipher(hexcode, name, "TLSv1.2", "AESGCM", "AEAD")
            };
            assert_bundled_requirement_prohibits(
                framework_id,
                requirement_id,
                Protocol::TLS12,
                cipher,
            );
        }
    }
}

/// The GDPR, SOC 2 and HIPAA weak-cipher requirements prohibit the same
/// suites by the same patterns, so a weak suite one of them fails fails the
/// others too.
#[test]
fn shipped_weak_cipher_deny_lists_agree() {
    use crate::compliance::FrameworkLoader;

    let patterns = |framework_id: &str, requirement_id: &str| {
        let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
        let requirement = framework
            .get_requirement(requirement_id)
            .expect("requirement present")
            .clone();
        requirement
            .rules
            .into_iter()
            .find(|rule| rule.rule_type == "CipherSuite")
            .map(|rule| rule.denied_patterns)
            .expect("deny-list rule")
    };
    let gdpr = patterns("gdpr", "GDPR-32-1-b");
    assert_eq!(patterns("soc2", "SOC2-CC6.7"), gdpr);
    assert_eq!(patterns("hipaa", "HIPAA-164.312-e-2-ii-weak-ciphers"), gdpr);
}

/// IDEA, like 3DES, has 64-bit blocks (SWEET32, CVE-2016-2183; testssl.sh
/// rates both MEDIUM), so every hand-written weak-cipher deny-list that
/// prohibits 3DES prohibits IDEA too; PCI DSS strong cryptography excludes
/// 64-bit-block ciphers for the same reason it excludes 3DES.
#[test]
fn shipped_3des_prohibitions_cover_idea() {
    for (framework_id, requirement_id) in [
        ("pci-dss-v4", "PCI-4.2.1-ciphers"),
        ("gdpr", "GDPR-32-1-b"),
        ("soc2", "SOC2-CC6.7"),
        ("hipaa", "HIPAA-164.312-e-2-ii-weak-ciphers"),
        ("nist-sp800-52r2", "NIST-3.4"),
        ("mozilla-intermediate", "MOZ-INT-2"),
    ] {
        let cipher = CipherSuite {
            key_exchange: "RSA".to_string(),
            authentication: "RSA".to_string(),
            ..tls13_cipher(
                "0x0007",
                "TLS_RSA_WITH_IDEA_CBC_SHA",
                "TLSv1.2",
                "IDEA",
                "SHA1",
            )
        };
        assert_bundled_requirement_prohibits(framework_id, requirement_id, Protocol::TLS12, cipher);
    }
}

/// PCI requirement IDs follow PCI DSS v4.0.1 numbering: the TLS checks all
/// belong to Requirement 4.2.1 (4.2.2 covers end-user messaging, not TLS),
/// and the vulnerability check to 6.3.3.
#[test]
fn pci_requirement_ids_follow_pci_dss_v4_0_1_numbering() {
    use crate::compliance::FrameworkLoader;

    let framework = FrameworkLoader::load_builtin("pci-dss-v4").expect("builtin framework");
    let ids: Vec<&str> = framework
        .requirements
        .iter()
        .map(|requirement| requirement.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "PCI-4.2.1-protocols",
            "PCI-4.2.1-ciphers",
            "PCI-4.2.1-dh-parameters",
            "PCI-4.2.1-forward-secrecy",
            "PCI-4.2.1-key-strength",
            "PCI-4.2.1-signatures",
            "PCI-4.2.1-certificates",
            "PCI-4.2.1-aead",
            "PCI-6.3.3",
        ]
    );
}

/// HIPAA requirement IDs follow 45 CFR 164.312 paragraphs: the protocol and
/// server certificate checks guard ePHI in transit ((e)(1) transmission
/// security), AEAD is the (e)(2)(i) integrity control and the cipher suite
/// checks are (e)(2)(ii) encryption; vulnerabilities stay with the
/// 164.308(a)(8) evaluation standard. No ID of the old numbering is reused.
#[test]
fn hipaa_requirement_ids_follow_45_cfr_164_312_paragraphs() {
    use crate::compliance::FrameworkLoader;

    let framework = FrameworkLoader::load_builtin("hipaa").expect("builtin framework");
    let ids: Vec<&str> = framework
        .requirements
        .iter()
        .map(|requirement| requirement.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "HIPAA-164.312-e-1-protocols",
            "HIPAA-164.312-e-1-certificates",
            "HIPAA-164.312-e-1-key-strength",
            "HIPAA-164.312-e-1-signatures",
            "HIPAA-164.312-e-2-i-aead",
            "HIPAA-164.312-e-2-ii-cipher-suites",
            "HIPAA-164.312-e-2-ii-weak-ciphers",
            "HIPAA-164.312-e-2-ii-forward-secrecy",
            "HIPAA-164.308-a-8",
        ]
    );
    for old in [
        "HIPAA-164.312-e-1",
        "HIPAA-164.312-e-2",
        "HIPAA-164.312-e-2-i",
        "HIPAA-164.312-e-2-ii",
        "HIPAA-164.312-a-1",
        "HIPAA-164.312-a-2-iv",
        "HIPAA-164.312-b",
        "HIPAA-164.312-c-1",
    ] {
        assert!(framework.get_requirement(old).is_none(), "{old} reused");
    }
}

/// Leaf certificate parsed from a fixture, in the single-certificate
/// assessment.
fn assessment_with_leaf_fixture(der: &[u8]) -> ScanAssessment {
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    *leaf_certificate_mut(&mut results) =
        crate::certificates::parser::CertificateParser::parse_certificate(der)
            .expect("fixture parses");
    results
}

/// Mozilla's certificate_types / certificate_curves constrain the leaf key:
/// an ECDSA key on a listed curve passes, other curves, key types and an
/// unreadable curve fail. The EC fixtures are generated by
/// `scripts/gen_ec_public_key_fixtures.sh`.
#[test]
fn key_type_rule_judges_the_leaf_key_type_and_curve() {
    let rule = Rule {
        allowed: vec!["ecdsa".to_string()],
        allowed_curves: vec!["prime256v1".to_string(), "secp384r1".to_string()],
        ..base_rule("CertificateKeyType")
    };
    let check = |results: &ScanAssessment| {
        ComplianceChecker::check_key_type(&rule, results)
            .unwrap()
            .into_iter()
            .map(|violation| (violation.violation_type, violation.severity))
            .collect::<Vec<_>>()
    };
    let high = |kind: &str| vec![(kind.to_string(), Severity::High)];

    for der in [
        &include_bytes!("../../fixtures/certificates/public-key/ec-prime256v1.der")[..],
        &include_bytes!("../../fixtures/certificates/public-key/ec-secp384r1.der")[..],
    ] {
        assert!(check(&assessment_with_leaf_fixture(der)).is_empty());
    }
    assert_eq!(
        check(&assessment_with_leaf_fixture(include_bytes!(
            "../../fixtures/certificates/public-key/ec-secp521r1.der"
        ))),
        high("Non-Compliant Curve")
    );
    assert_eq!(
        check(&assessment_with_leaf_fixture(include_bytes!(
            "../../fixtures/certificates/public-key/ec-explicit-prime256v1.der"
        ))),
        high("Unknown Curve")
    );
    for der in [
        &include_bytes!("../../fixtures/certificates/public-key/rsa-pss-2048.der")[..],
        &include_bytes!("../../fixtures/certificates/public-key/dsa-2048.der")[..],
        &include_bytes!("../../fixtures/certificates/signature/ed25519.der")[..],
    ] {
        assert_eq!(
            check(&assessment_with_leaf_fixture(der)),
            high("Non-Compliant Key Type")
        );
    }
    // The fixture-free assessment has an RSA leaf.
    let rsa = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    let violations = ComplianceChecker::check_key_type(&rule, &rsa).unwrap();
    assert_eq!(
        violations[0].description,
        "Certificate key type rsa is not in the allowed list: ecdsa"
    );

    // Without a leaf the rule fails closed; without lists it judges nothing.
    assert_eq!(
        check(&ScanAssessment::default()),
        high("Missing Certificate")
    );
    let mut no_leaf = rsa.clone();
    no_leaf
        .certificate_chain
        .as_mut()
        .unwrap()
        .chain
        .certificates
        .clear();
    assert_eq!(check(&no_leaf), high("Missing Certificate"));
    assert!(
        ComplianceChecker::check_key_type(&base_rule("CertificateKeyType"), &rsa)
            .unwrap()
            .is_empty()
    );
    // A curve list alone does not judge non-ECDSA keys.
    let curves_only = Rule {
        allowed_curves: vec!["prime256v1".to_string()],
        ..base_rule("CertificateKeyType")
    };
    assert!(
        ComplianceChecker::check_key_type(&curves_only, &rsa)
            .unwrap()
            .is_empty()
    );
}

/// FIPS 186-5 no longer approves DSA for signature generation, so
/// SP 800-131A Rev. 3 retires it: a DSA server key fails SP131A-1.3 even at
/// 2048 bits, while RSA, ECDSA and EdDSA keys pass.
#[test]
fn sp800_131a_prohibits_dsa_server_keys() {
    use crate::compliance::{ComplianceEngine, FrameworkLoader, RequirementStatus};

    let status = |algorithm: &str| {
        let mut results =
            create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
        let leaf = leaf_certificate_mut(&mut results);
        leaf.public_key_algorithm = algorithm.to_string();
        leaf.public_key_size = Some(2048);
        let framework =
            FrameworkLoader::load_builtin("nist-sp800-131a").expect("builtin framework");
        let report = ComplianceEngine::new(framework)
            .evaluate(&results)
            .expect("evaluation");
        let requirement = report
            .requirements
            .iter()
            .find(|r| r.requirement_id == "SP131A-1.3")
            .expect("requirement present")
            .clone();
        (requirement.status, requirement.violations)
    };
    let (dsa, violations) = status("dsaEncryption");
    assert_eq!(dsa, RequirementStatus::Fail);
    assert_eq!(violations[0].violation_type, "Prohibited Key Type");
    assert_eq!(
        violations[0].description,
        "Certificate key type dsa is prohibited"
    );
    for allowed in ["rsaEncryption", "id-ecPublicKey", "Ed25519"] {
        assert_eq!(status(allowed).0, RequirementStatus::Pass, "{allowed}");
    }
}

/// Leaf certificate signed with ECDSA by an intermediate that its RSA root
/// signed, like Let's Encrypt's E-series under ISRG Root X1.
fn ecdsa_leaf_under_rsa_signed_intermediate(leaf_signature: &str) -> ScanAssessment {
    let mut results = assessment_with_leaf_fixture(include_bytes!(
        "../../fixtures/certificates/public-key/ec-prime256v1.der"
    ));
    let leaf = leaf_certificate_mut(&mut results);
    leaf.subject = "CN=example.com".to_string();
    leaf.issuer = "CN=Test CA".to_string();
    leaf.signature_algorithm = leaf_signature.to_string();
    let mut intermediate = leaf.clone();
    intermediate.subject = "CN=Test CA".to_string();
    intermediate.issuer = "CN=Test Root".to_string();
    intermediate.is_ca = true;
    intermediate.signature_algorithm = "sha256WithRSAEncryption".to_string();
    let chain = &mut results.certificate_chain.as_mut().unwrap().chain;
    chain.certificates.push(intermediate);
    chain.chain_length = 2;
    results
}

/// Mozilla modern (guidelines 6.0): an ECDSA P-256 leaf signed with ECDSA
/// meets certificate_types, certificate_curves and certificate_signatures
/// even when its intermediate is RSA-signed; certificate_signatures is a
/// list for the server certificate, not for its issuers, and a leaf
/// signature outside it fails the profile, as tls-observatory's evaluator
/// reports it.
#[test]
fn mozilla_modern_judges_certificate_type_and_signature_on_the_leaf_only() {
    use crate::compliance::{ComplianceEngine, FrameworkLoader, RequirementStatus};

    let status = |framework_id: &str, results: &ScanAssessment, requirement_id: &str| {
        let framework = FrameworkLoader::load_builtin(framework_id).unwrap();
        let report = ComplianceEngine::new(framework).evaluate(results).unwrap();
        report
            .requirements
            .iter()
            .find(|r| r.requirement_id == requirement_id)
            .unwrap()
            .status
    };

    let compliant = ecdsa_leaf_under_rsa_signed_intermediate("ecdsa-with-SHA256");
    for requirement_id in ["MOZ-MODERN-4", "MOZ-MODERN-8"] {
        assert_eq!(
            status("mozilla-modern", &compliant, requirement_id),
            RequirementStatus::Pass,
            "{requirement_id}"
        );
    }
    for requirement_id in ["MOZ-INT-6", "MOZ-INT-10"] {
        assert_eq!(
            status("mozilla-intermediate", &compliant, requirement_id),
            RequirementStatus::Pass,
            "{requirement_id}"
        );
    }

    // An RSA-signed leaf is outside modern's list, which does not meet the
    // profile, but inside intermediate's.
    let rsa_signed_leaf = ecdsa_leaf_under_rsa_signed_intermediate("sha256WithRSAEncryption");
    assert_eq!(
        status("mozilla-modern", &rsa_signed_leaf, "MOZ-MODERN-4"),
        RequirementStatus::Fail
    );
    assert_eq!(
        status("mozilla-intermediate", &rsa_signed_leaf, "MOZ-INT-6"),
        RequirementStatus::Pass
    );

    // An RSA key fails modern's certificate type but meets intermediate's.
    let rsa = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    assert_eq!(
        status("mozilla-modern", &rsa, "MOZ-MODERN-8"),
        RequirementStatus::Fail
    );
    assert_eq!(
        status("mozilla-intermediate", &rsa, "MOZ-INT-10"),
        RequirementStatus::Pass
    );

    // A SHA-1 intermediate still fails the path-wide signature rule.
    let mut sha1_intermediate = ecdsa_leaf_under_rsa_signed_intermediate("ecdsa-with-SHA256");
    sha1_intermediate
        .certificate_chain
        .as_mut()
        .unwrap()
        .chain
        .certificates[1]
        .signature_algorithm = "sha1WithRSAEncryption".to_string();
    assert_eq!(
        status("mozilla-modern", &sha1_intermediate, "MOZ-MODERN-4"),
        RequirementStatus::Fail
    );
}

/// Appends a SHA-1 signed, 1024-bit intermediate issued by a self-signed
/// root with the same weaknesses to the single-leaf assessment.
fn add_weak_intermediate_and_root(results: &mut ScanAssessment) {
    let chain = &mut results.certificate_chain.as_mut().unwrap().chain;
    let mut intermediate = chain.certificates[0].clone();
    intermediate.subject = "CN=Test CA".to_string();
    intermediate.issuer = "CN=Test Root".to_string();
    intermediate.is_ca = true;
    intermediate.signature_algorithm = "sha1WithRSAEncryption".to_string();
    intermediate.public_key_algorithm = "rsaEncryption".to_string();
    intermediate.public_key_size = Some(1024);
    let mut root = intermediate.clone();
    root.subject = "CN=Test Root".to_string();
    chain.certificates.push(intermediate);
    chain.certificates.push(root);
    chain.chain_length = 3;
}

/// The SHA-1 / short-key rules judge every certificate a client verifies,
/// not only the leaf: a SHA-1 intermediate (sha1-intermediate.badssl.com)
/// passed PCI-4.2.1-signatures and NIST-4.3 while the grade was T. The self-signed root
/// is not judged: its signature is never verified.
#[test]
fn test_certificate_rules_judge_intermediates_but_not_the_root() {
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    add_weak_intermediate_and_root(&mut results);

    let signature_rule = Rule {
        allowed: vec!["sha256".to_string()],
        denied: vec!["sha1".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    let violations = ComplianceChecker::check_signature(&signature_rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].violation_type,
        "Prohibited Signature Algorithm"
    );
    assert_eq!(violations[0].severity, Severity::High);
    assert!(
        violations[0]
            .description
            .starts_with("Intermediate CA certificate 'CN=Test CA' uses"),
        "{violations:?}"
    );

    let key_rule = Rule {
        min_rsa_bits: Some(2048),
        ..base_rule("CertificateKeySize")
    };
    let violations = ComplianceChecker::check_key_size(&key_rule, &results)
        .expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(
        violations[0]
            .evidence
            .contains("'CN=Test CA' uses 1024-bit RSA key"),
        "{violations:?}"
    );
}

#[test]
fn test_check_signature_flags_algorithm_outside_allowed_list_on_intermediate() {
    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    add_weak_intermediate_and_root(&mut results);
    leaf_certificate_mut(&mut results).signature_algorithm = "sha256WithRSAEncryption".to_string();
    let rule = Rule {
        allowed: vec!["sha256".to_string()],
        ..base_rule("SignatureAlgorithm")
    };

    let violations =
        ComplianceChecker::check_signature(&rule, &results).expect("test assertion should succeed");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].violation_type,
        "Non-Compliant Signature Algorithm"
    );
    assert!(violations[0].description.contains("'CN=Test CA'"));
}

/// Real RSASSA-PSS and EdDSA certificates (openssl-issued fixtures) against
/// every shipped signature rule. PSS is judged by its parameter hash
/// (SHA-2 passes, SHA-1 is prohibited). EdDSA is allowed only where the
/// framework's source admits it: FIPS 186-5 approves it for PCI DSS "strong
/// cryptography", GDPR "state of the art" and SOC 2, while NIST SP 800-52r2
/// §3.1 (and HIPAA, which follows it) lists only RSA/ECDSA/DSA server
/// certificates, and Mozilla (Root Store Policy §5.1, CA/B Forum BR 7.1.3.2)
/// accepts no EdDSA certificate. Mozilla's certificate_signatures list
/// (guidelines 6.0) names neither PSS nor EdDSA, so the server certificate
/// is outside it.
#[test]
fn shipped_signature_rules_judge_rsassa_pss_by_hash_and_eddsa_per_framework() {
    use crate::certificates::parser::CertificateParser;
    use crate::compliance::FrameworkLoader;

    let signature_of = |der: &[u8]| {
        CertificateParser::parse_certificate(der)
            .expect("fixture certificate parses")
            .signature_algorithm
    };
    let pss_sha256 = signature_of(include_bytes!(
        "../../fixtures/certificates/signature/rsa-pss-sha256.der"
    ));
    let pss_sha1 = signature_of(include_bytes!(
        "../../fixtures/certificates/signature/rsa-pss-sha1.der"
    ));
    let ed25519 = signature_of(include_bytes!(
        "../../fixtures/certificates/signature/ed25519.der"
    ));
    let ed448 = signature_of(include_bytes!(
        "../../fixtures/certificates/signature/ed448.der"
    ));
    let eddsa_allowed = ["pci-dss-v4", "gdpr", "soc2"];
    let eddsa_flagged = [
        "nist-sp800-52r2",
        "hipaa",
        "mozilla-modern",
        "mozilla-intermediate",
    ];

    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    for (framework_id, _) in FrameworkLoader::list_builtin_frameworks() {
        let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
        let rules: Vec<&Rule> = framework
            .requirements
            .iter()
            .flat_map(|requirement| &requirement.rules)
            .filter(|rule| rule.rule_type == "SignatureAlgorithm")
            .collect();
        let mut check = |signature: &str| -> Vec<(String, Severity)> {
            leaf_certificate_mut(&mut results).signature_algorithm = signature.to_string();
            rules
                .iter()
                .flat_map(|rule| ComplianceChecker::check_signature(rule, &results).expect("check"))
                .map(|violation| (violation.violation_type, violation.severity))
                .collect()
        };

        // Mozilla's level is not met by a leaf signature outside
        // certificate_signatures, so it fails there; other packs warn.
        let mozilla = framework_id.starts_with("mozilla-");
        let not_listed = (
            "Non-Compliant Signature Algorithm".to_string(),
            if mozilla {
                Severity::High
            } else {
                Severity::Medium
            },
        );
        let leaf_list: Vec<_> = if mozilla {
            vec![not_listed.clone()]
        } else {
            vec![]
        };
        assert_eq!(check(&pss_sha256), leaf_list, "{framework_id}");
        if !rules.is_empty() {
            let mut expected = vec![("Prohibited Signature Algorithm".to_string(), Severity::High)];
            expected.extend(leaf_list.clone());
            assert_eq!(check(&pss_sha1), expected, "{framework_id}");
        }
        for eddsa in [&ed25519, &ed448] {
            let expected = if eddsa_flagged.contains(&framework_id) {
                vec![not_listed.clone()]
            } else {
                vec![]
            };
            assert_eq!(check(eddsa), expected, "{framework_id} {eddsa}");
        }
        assert!(
            eddsa_allowed.contains(&framework_id)
                || eddsa_flagged.contains(&framework_id)
                || rules.iter().all(|rule| rule.allowed.is_empty()),
            "{framework_id} needs an EdDSA decision"
        );
    }
}

/// Real openssl-issued keys through every shipped CertificateKeySize rule: an
/// RSASSA-PSS 2048 key is judged like an rsaEncryption 2048 key (it used to
/// fail closed as "size unknown"), a DSA key meets the RSA minimum, and
/// EdDSA keys meet the ECC minimum.
#[test]
fn shipped_key_size_rules_size_pss_dsa_and_eddsa_keys() {
    use crate::certificates::parser::CertificateParser;
    use crate::compliance::FrameworkLoader;

    let parse = |der: &[u8]| CertificateParser::parse_certificate(der).expect("fixture parses");
    let pss = parse(include_bytes!(
        "../../fixtures/certificates/public-key/rsa-pss-2048.der"
    ));
    let dsa = parse(include_bytes!(
        "../../fixtures/certificates/public-key/dsa-2048.der"
    ));
    let ed25519 = parse(include_bytes!(
        "../../fixtures/certificates/signature/ed25519.der"
    ));
    let ed448 = parse(include_bytes!(
        "../../fixtures/certificates/signature/ed448.der"
    ));
    let mldsa = parse(include_bytes!(
        "../certificates/parser/testdata/mldsa65-leaf.der"
    ));

    let mut results = create_certificate_assessment("2027-01-01 00:00:00 +0000".to_string(), true);
    for (framework_id, _) in FrameworkLoader::list_builtin_frameworks() {
        let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
        let rules: Vec<&Rule> = framework
            .requirements
            .iter()
            .flat_map(|requirement| &requirement.rules)
            .filter(|rule| rule.rule_type == "CertificateKeySize")
            .collect();
        let mut check = |cert: &CertificateInfo| -> Vec<String> {
            let leaf = leaf_certificate_mut(&mut results);
            leaf.public_key_algorithm = cert.public_key_algorithm.clone();
            leaf.public_key_size = cert.public_key_size;
            rules
                .iter()
                .flat_map(|rule| ComplianceChecker::check_key_size(rule, &results).expect("check"))
                .map(|violation| violation.description)
                .collect()
        };

        let rsa_2048 = CertificateInfo {
            public_key_algorithm: "rsaEncryption".to_string(),
            public_key_size: Some(2048),
            ..Default::default()
        };
        let expected_rsa = check(&rsa_2048);
        assert_eq!(check(&pss), expected_rsa, "{framework_id}");
        let expected_dsa: Vec<String> = expected_rsa
            .iter()
            .map(|description| description.replace("RSA", "DSA"))
            .collect();
        assert_eq!(check(&dsa), expected_dsa, "{framework_id}");
        assert!(check(&ed25519).is_empty(), "{framework_id}");
        assert!(check(&ed448).is_empty(), "{framework_id}");
        // ML-DSA (FIPS 204) is approved in every framework's key rule.
        assert!(check(&mldsa).is_empty(), "{framework_id}");
    }

    // A DSA key below the RSA minimum, and Ed25519 below a 384-bit ECC minimum.
    let rule = Rule {
        min_rsa_bits: Some(3072),
        min_ecc_bits: Some(384),
        ..base_rule("CertificateKeySize")
    };
    let leaf = leaf_certificate_mut(&mut results);
    leaf.public_key_algorithm = dsa.public_key_algorithm.clone();
    leaf.public_key_size = dsa.public_key_size;
    let violations = ComplianceChecker::check_key_size(&rule, &results).expect("check");
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].description,
        "Certificate DSA key size 2048 bits is below minimum required 3072 bits"
    );
    let leaf = leaf_certificate_mut(&mut results);
    leaf.public_key_algorithm = ed25519.public_key_algorithm.clone();
    leaf.public_key_size = ed25519.public_key_size;
    let violations = ComplianceChecker::check_key_size(&rule, &results).expect("check");
    assert_eq!(violations[0].evidence, "Certificate uses 256-bit ECC key");
}

/// A server serving a fine ECDSA chain and a 1024-bit RSA one fails the key
/// size rule on the RSA chain, named by its key type, before any backend.
#[test]
fn certificate_rules_judge_the_chains_of_other_key_types() {
    let mut results = create_certificate_assessment("2099-01-01 00:00:00 +0000".to_string(), true);
    let mut weak = results.certificate_chain.clone().unwrap();
    weak.chain.certificates[0].public_key_size = Some(1024);
    results.key_type_certificate_chains = vec![crate::scanner::KeyTypeCertificateChain {
        key_type: "RSA".to_string(),
        analysis: weak.clone(),
    }];
    results.backend_certificate_chains = vec![("192.0.2.7".to_string(), weak)];

    let key_rule = Rule {
        min_rsa_bits: Some(2048),
        ..base_rule("CertificateKeySize")
    };
    let violations = ComplianceChecker::check_key_size(&key_rule, &results).unwrap();
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(
        violations[0]
            .description
            .starts_with("RSA certificate: Certificate RSA key size 1024"),
        "{}",
        violations[0].description
    );
    assert!(violations[0].evidence.starts_with("RSA certificate: "));
}

/// A multi-IP target whose displayed (most common) chain is fine but one
/// backend serves an expired 1024-bit certificate: the certificate rules judge
/// that chain too, naming the backend, and a backend chain that only repeats
/// the displayed chain's findings adds nothing.
#[test]
fn certificate_rules_judge_chains_served_by_other_backends() {
    let mut results = create_certificate_assessment("2099-01-01 00:00:00 +0000".to_string(), true);
    let displayed = results.certificate_chain.clone().unwrap();
    let mut weak = displayed.clone();
    weak.chain.certificates[0].public_key_size = Some(1024);
    weak.chain.certificates[0].not_after = "2020-01-01 00:00:00 +0000".to_string();
    weak.validation.not_expired = false;
    weak.validation.valid = false;
    let backend = "192.0.2.7".to_string();
    results.backend_certificate_chains = vec![(backend.clone(), weak.clone())];

    let key_rule = Rule {
        min_rsa_bits: Some(2048),
        ..base_rule("CertificateKeySize")
    };
    let violations = ComplianceChecker::check_key_size(&key_rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert!(
        violations[0]
            .description
            .starts_with("Backend 192.0.2.7: Certificate RSA key size 1024"),
        "{}",
        violations[0].description
    );
    assert!(violations[0].evidence.starts_with("Backend 192.0.2.7: "));

    let validation_rule = Rule {
        require_unexpired: Some(true),
        ..base_rule("CertificateValidation")
    };
    let violations = ComplianceChecker::check_cert_validation(&validation_rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Expired Certificate");
    assert!(violations[0].description.starts_with("Backend 192.0.2.7: "));

    let signature_rule = Rule {
        denied: vec!["md5".to_string()],
        ..base_rule("SignatureAlgorithm")
    };
    assert!(
        ComplianceChecker::check_signature(&signature_rule, &results)
            .unwrap()
            .is_empty()
    );

    // The displayed chain's own finding is reported once, unprefixed.
    let mut expiring = displayed.clone();
    let soon = (Utc::now() + chrono::Duration::days(10)).format("%Y-%m-%d %H:%M:%S +0000");
    expiring.chain.certificates[0].not_after = soon.to_string();
    results.certificate_chain = Some(expiring.clone());
    let mut other = expiring;
    other.validation.valid = false;
    other.validation.hostname_match = false;
    results.backend_certificate_chains = vec![(backend.clone(), other)];
    let expiry_rule = Rule {
        max_days_until_expiration: Some(30),
        ..base_rule("CertificateExpiration")
    };
    let violations = ComplianceChecker::check_cert_expiration(&expiry_rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert!(!violations[0].description.starts_with("Backend"));
    // Without a certificate the expiry warning has nothing to judge.
    assert!(
        ComplianceChecker::check_cert_expiration(&expiry_rule, &ScanAssessment::default())
            .unwrap()
            .is_empty()
    );

    // A backend chain without a leaf is a missing certificate on that backend.
    let mut empty = displayed;
    empty.chain.certificates.clear();
    results.backend_certificate_chains = vec![(backend, empty)];
    let violations = ComplianceChecker::check_key_size(&key_rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].violation_type, "Missing Certificate");
    assert!(violations[0].description.starts_with("Backend 192.0.2.7: "));
}

/// Cipher violations follow protocol order on every run, not the random
/// iteration order of the per-protocol HashMap.
#[test]
fn cipher_violations_come_out_in_protocol_order() {
    let protocols = [
        Protocol::SSLv3,
        Protocol::TLS10,
        Protocol::TLS11,
        Protocol::TLS12,
    ];
    let rc4 = || tls13_cipher("0x05", "TLS_RSA_WITH_RC4_128_SHA", "TLSv1.2", "RC4", "SHA");
    let deny_rule = Rule {
        denied_patterns: vec![".*_RC4_.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let fs_rule = Rule {
        required: Some(true),
        ..base_rule("ForwardSecrecy")
    };
    let expected: Vec<String> = protocols.iter().map(ToString::to_string).collect();
    // Each fresh HashMap gets its own random iteration order.
    for _ in 0..16 {
        let mut results = ScanAssessment::default();
        for protocol in protocols.iter().rev() {
            let summary = cipher_assessment(*protocol, rc4()).ciphers.remove(protocol);
            results.ciphers.insert(*protocol, summary.unwrap());
        }
        for violations in [
            ComplianceChecker::check_ciphers(&deny_rule, &results).unwrap(),
            ComplianceChecker::check_forward_secrecy(&fs_rule, &results).unwrap(),
        ] {
            assert_eq!(violations.len(), expected.len());
            for (violation, protocol) in violations.iter().zip(&expected) {
                assert!(
                    violation.description.ends_with(&format!("for {protocol}")),
                    "{} should be for {protocol}",
                    violation.description
                );
            }
        }
    }
}

/// A scan that never enumerated cipher suites says so, instead of blaming
/// an enumeration of each accepted protocol that did not run.
#[test]
fn cipher_rules_say_when_the_scan_did_not_enumerate_suites() {
    let deny_rule = Rule {
        denied_patterns: vec![".*_RC4_.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let results = protocol_assessment(&[Protocol::TLS12, Protocol::TLS13]).with_collected(
        crate::application::CollectedPhases {
            ciphers: false,
            ..Default::default()
        },
    );

    let violations = ComplianceChecker::check_ciphers(&deny_rule, &results).unwrap();

    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].severity, Severity::High);
    assert_eq!(
        violations[0].description,
        "Cipher suites were not evaluated: the scan did not enumerate cipher suites"
    );
}

/// A cipher rule cannot pass on suites it never saw: an accepted protocol
/// whose suites were not enumerated fails it, and failed probes next to
/// accepted suites are a warning.
#[test]
fn cipher_rules_fail_closed_when_suites_were_not_enumerated() {
    let deny_rule = Rule {
        denied_patterns: vec![".*_RC4_.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let fs_rule = Rule {
        required: Some(true),
        ..base_rule("ForwardSecrecy")
    };
    let preferred_only = Rule {
        preferred_patterns: vec!["GCM".to_string()],
        ..base_rule("CipherSuite")
    };

    // Accepted, but the cipher phase produced nothing for it; QUIC has no
    // cipher enumeration of its own and is not expected to.
    let mut results = protocol_assessment(&[Protocol::TLS12, Protocol::QUIC]);
    for violations in [
        ComplianceChecker::check_ciphers(&deny_rule, &results).unwrap(),
        ComplianceChecker::check_forward_secrecy(&fs_rule, &results).unwrap(),
    ] {
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].violation_type, "Cipher Suites Not Enumerated");
        assert_eq!(violations[0].severity, Severity::High);
        assert_eq!(
            violations[0].evidence,
            "No TLS 1.2 cipher suite in the scan results"
        );
    }
    assert!(
        ComplianceChecker::check_ciphers(&preferred_only, &results)
            .unwrap()
            .is_empty()
    );

    // Every probe failed (rate limiting): still unknown.
    let gcm = tls13_cipher(
        "0xc0,0x2f",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLSv1.2",
        "AESGCM",
        "AEAD",
    );
    let mut summary = cipher_assessment(Protocol::TLS12, gcm)
        .ciphers
        .remove(&Protocol::TLS12)
        .unwrap();
    let accepted_suite = summary.supported_ciphers.clone();
    summary.supported_ciphers.clear();
    summary.failed_probes = 5;
    results.ciphers.insert(Protocol::TLS12, summary.clone());
    let violations = ComplianceChecker::check_ciphers(&deny_rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].evidence,
        "5 cipher probe(s) failed and none succeeded"
    );

    // Some suites found, some probes failed: a warning.
    summary.supported_ciphers = accepted_suite;
    summary.failed_probes = 2;
    results.ciphers.insert(Protocol::TLS12, summary.clone());
    let violations = ComplianceChecker::check_ciphers(&deny_rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Cipher Enumeration Incomplete"
    );
    assert_eq!(violations[0].severity, Severity::Medium);

    // Complete enumeration: nothing to report.
    summary.failed_probes = 0;
    results.ciphers.insert(Protocol::TLS12, summary);
    assert!(
        ComplianceChecker::check_ciphers(&deny_rule, &results)
            .unwrap()
            .is_empty()
    );
}

fn group_enumeration(
    measured: bool,
    supported: &[&str],
) -> crate::protocols::groups::GroupEnumerationResult {
    use crate::protocols::groups::{GroupType, KeyExchangeGroup};
    crate::protocols::groups::GroupEnumerationResult {
        groups: ["x25519", "X25519MLKEM768", "X25519Kyber768Draft00"]
            .iter()
            .map(|name| KeyExchangeGroup {
                name: name.to_string(),
                iana_value: 0,
                group_type: GroupType::EllipticCurve,
                bits: 256,
                supported: supported.contains(name),
                quantum_vulnerable: false,
            })
            .collect(),
        measured,
        details: String::new(),
    }
}

/// The FIPS PQC pack needs an ML-KEM group; the Kyber draft does not count,
/// and groups that were not enumerated fail closed.
#[test]
fn key_exchange_group_rule_requires_an_ml_kem_group() {
    let framework = crate::compliance::FrameworkLoader::load_builtin("nist-fips-pqc").unwrap();
    let rule = framework
        .requirements
        .iter()
        .find(|requirement| requirement.id == "FIPS-PQC-2.2")
        .expect("ML-KEM requirement")
        .rules[0]
        .clone();
    let mut results = ScanAssessment::default();

    let violations = ComplianceChecker::check_key_exchange_groups(&rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Key Exchange Groups Not Enumerated"
    );
    results.key_exchange_groups = Some(group_enumeration(false, &[]));
    assert_eq!(
        ComplianceChecker::check_key_exchange_groups(&rule, &results).unwrap()[0].violation_type,
        "Key Exchange Groups Not Enumerated"
    );

    results.key_exchange_groups = Some(group_enumeration(
        true,
        &["x25519", "X25519Kyber768Draft00"],
    ));
    let violations = ComplianceChecker::check_key_exchange_groups(&rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Required Key Exchange Group Missing"
    );
    assert_eq!(
        violations[0].evidence,
        "Supported groups: x25519, X25519Kyber768Draft00"
    );
    results.key_exchange_groups = Some(group_enumeration(true, &[]));
    assert_eq!(
        ComplianceChecker::check_key_exchange_groups(&rule, &results).unwrap()[0].evidence,
        "No supported key exchange group was found"
    );

    results.key_exchange_groups = Some(group_enumeration(true, &["x25519", "X25519MLKEM768"]));
    assert!(
        ComplianceChecker::check_key_exchange_groups(&rule, &results)
            .unwrap()
            .is_empty()
    );
    // A rule without required groups checks nothing.
    assert!(
        ComplianceChecker::check_key_exchange_groups(
            &base_rule("KeyExchangeGroup"),
            &ScanAssessment::default()
        )
        .unwrap()
        .is_empty()
    );
}

/// Regression: FIPS-PQC-2.2 was judged on the multi-IP aggregate, the
/// weakest-PQC backend's groups chosen by PQC score, so a backend without
/// an ML-KEM group (or whose groups were not enumerated) passed whenever
/// another backend's groups were the aggregate's.
#[test]
fn key_exchange_group_rule_judges_every_backend() {
    let framework = crate::compliance::FrameworkLoader::load_builtin("nist-fips-pqc").unwrap();
    let rule = framework
        .requirements
        .iter()
        .find(|requirement| requirement.id == "FIPS-PQC-2.2")
        .expect("ML-KEM requirement")
        .rules[0]
        .clone();
    let ml_kem = group_enumeration(true, &["x25519", "X25519MLKEM768"]);
    let mut results = ScanAssessment {
        key_exchange_groups: Some(ml_kem.clone()),
        backend_key_exchange_groups: vec![
            ("127.0.0.1".parse().unwrap(), Some(ml_kem.clone())),
            (
                "::1".parse().unwrap(),
                Some(group_enumeration(true, &["x25519"])),
            ),
            ("::2".parse().unwrap(), None),
        ],
        ..ScanAssessment::default()
    };

    let violations = ComplianceChecker::check_key_exchange_groups(&rule, &results).unwrap();
    let descriptions: Vec<&str> = violations
        .iter()
        .map(|violation| violation.description.as_str())
        .collect();
    assert_eq!(violations.len(), 2, "{descriptions:?}");
    assert!(descriptions[0].starts_with("Backend ::1: The server accepts none of"));
    assert_eq!(violations[0].evidence, "Supported groups: x25519");
    assert!(descriptions[1].starts_with("Backend ::2: Support for"));
    assert_eq!(
        violations[1].violation_type,
        "Key Exchange Groups Not Enumerated"
    );

    results.backend_key_exchange_groups = vec![
        ("127.0.0.1".parse().unwrap(), Some(ml_kem.clone())),
        ("::1".parse().unwrap(), Some(ml_kem)),
    ];
    assert!(
        ComplianceChecker::check_key_exchange_groups(&rule, &results)
            .unwrap()
            .is_empty()
    );
}

/// The most serious violation a rule can raise, including the fail-closed
/// violations it raises when the scan did not measure what it judges.
/// Mirrors the severities `ComplianceChecker` assigns.
fn worst_violation(rule: &Rule) -> Option<Severity> {
    let configured = |lists: &[&[String]]| lists.iter().any(|list| !list.is_empty());
    match rule.rule_type.as_str() {
        "ProtocolVersion" if !rule.denied.is_empty() => Some(Severity::Critical),
        "ProtocolVersion" if configured(&[&rule.allowed, &rule.required_protocols]) => {
            Some(Severity::High)
        }
        "CipherSuite" if configured(&[&rule.denied, &rule.denied_patterns]) => {
            Some(Severity::Critical)
        }
        "CipherSuite" if configured(&[&rule.allowed, &rule.allowed_patterns]) => {
            Some(Severity::High)
        }
        "CipherSuite" if !rule.preferred_patterns.is_empty() => Some(Severity::Medium),
        "CertificateKeySize" if rule.min_rsa_bits.is_some() || rule.min_ecc_bits.is_some() => {
            Some(Severity::High)
        }
        "SignatureAlgorithm" if configured(&[&rule.allowed, &rule.denied]) => Some(Severity::High),
        "CertificateKeyType"
            if configured(&[&rule.allowed, &rule.denied, &rule.allowed_curves]) =>
        {
            Some(Severity::High)
        }
        "ForwardSecrecy" if rule.required == Some(true) => Some(Severity::High),
        "ForwardSecrecy" if rule.preferred == Some(true) => Some(Severity::Medium),
        "CertificateValidation"
            if [
                rule.require_valid_chain,
                rule.require_unexpired,
                rule.require_revocation_check,
            ]
            .contains(&Some(true)) =>
        {
            Some(Severity::Critical)
        }
        "CertificateValidation" if rule.require_hostname_match == Some(true) => {
            Some(Severity::High)
        }
        "CertificateExpiration" if rule.max_days_until_expiration.is_some() => {
            Some(Severity::Medium)
        }
        "Vulnerability" => Some(Severity::Critical),
        "KeyExchangeGroup" if !rule.required_groups.is_empty() => Some(Severity::High),
        "DhGroupSize" if rule.min_dh_bits.is_some() => Some(Severity::High),
        _ => None,
    }
}

/// A requirement's status comes from its violations (High or Critical
/// fails, anything else warns), not from the severity it declares. Every
/// built-in requirement must therefore agree with itself: a mandatory
/// (High/Critical, the source's "shall") requirement has a rule that can
/// fail it, and a recommendation (Medium or lower, "should") has none, so
/// it can only warn.
#[test]
fn builtin_requirement_severity_matches_the_violations_its_rules_raise() {
    use crate::compliance::FrameworkLoader;

    let mut mismatches = Vec::new();
    for (framework_id, _) in FrameworkLoader::list_builtin_frameworks() {
        let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
        for requirement in &framework.requirements {
            assert!(
                !requirement.rules.is_empty(),
                "{} has no rule",
                requirement.id
            );
            let worst = requirement.rules.iter().filter_map(worst_violation).max();
            let mandatory = requirement.severity >= Severity::High;
            let can_fail = worst.is_some_and(|worst| worst >= Severity::High);
            if mandatory != can_fail {
                mismatches.push(format!(
                    "{framework_id} {}: declared {}, worst violation {worst:?}",
                    requirement.id, requirement.severity
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

/// On a multi-IP target, required protocols are judged on each backend and
/// a missing one names its backend, and a prohibited protocol only some
/// backends accept names them: the aggregate rows cannot say which.
#[test]
fn multi_ip_protocol_findings_name_the_backend() {
    let rule = Rule {
        denied: vec!["TLS 1.0".to_string()],
        allowed: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
        required_protocols: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
        ..base_rule("ProtocolVersion")
    };
    let row = |protocol, supported| crate::protocols::ProtocolTestResult {
        supported,
        ..protocol_result(protocol)
    };
    let ip = |text: &str| text.to_string();
    let mut results = ScanAssessment {
        protocols: vec![
            row(Protocol::TLS10, false),
            row(Protocol::TLS12, false),
            row(Protocol::TLS13, false),
        ],
        any_supported_protocols: vec![Protocol::TLS10, Protocol::TLS12, Protocol::TLS13],
        backend_protocols: vec![
            (
                ip("192.0.2.1"),
                vec![
                    row(Protocol::TLS10, false),
                    row(Protocol::TLS12, true),
                    row(Protocol::TLS13, true),
                ],
            ),
            (
                ip("192.0.2.2"),
                vec![
                    row(Protocol::TLS10, true),
                    row(Protocol::TLS12, false),
                    row(Protocol::TLS13, false),
                ],
            ),
        ],
        ..Default::default()
    };
    let findings = |results: &ScanAssessment| {
        ComplianceChecker::check_protocols(&rule, results)
            .expect("protocol rule evaluates")
            .into_iter()
            .map(|violation| (violation.description, violation.evidence))
            .collect::<Vec<_>>()
    };
    let pair = |description: &str, evidence: &str| (description.to_string(), evidence.to_string());
    assert_eq!(
        findings(&results),
        [
            pair(
                "TLS 1.0 is prohibited by this compliance framework",
                "Server accepts TLS 1.0 connections on backend 192.0.2.2"
            ),
            pair(
                "Backend 192.0.2.2: None of the required protocols are supported: TLS 1.2, TLS 1.3",
                "Backend 192.0.2.2: No allowed protocol found in scan results"
            ),
            pair(
                "Backend 192.0.2.2: TLS 1.2 must be supported",
                "Backend 192.0.2.2: Server does not accept TLS 1.2 connections"
            ),
            pair(
                "Backend 192.0.2.2: TLS 1.3 must be supported",
                "Backend 192.0.2.2: Server does not accept TLS 1.3 connections"
            ),
        ]
    );

    // Every backend accepting the prohibited protocol needs no names.
    results.backend_protocols[0].1[0].supported = true;
    assert_eq!(
        findings(&results)[0],
        pair(
            "TLS 1.0 is prohibited by this compliance framework",
            "Server accepts TLS 1.0 connections"
        )
    );
}

#[test]
fn allowed_protocol_is_judged_on_each_backend_of_a_multi_ip_target() {
    let rule = Rule {
        allowed: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
        ..base_rule("ProtocolVersion")
    };
    let unsupported = |protocol| crate::protocols::ProtocolTestResult {
        supported: false,
        ..protocol_result(protocol)
    };
    let ip = |text: &str| text.to_string();
    // One backend speaks only TLS 1.2, the other only TLS 1.3: the
    // aggregate supports neither, yet every backend accepts an allowed one.
    let mut results = ScanAssessment {
        protocols: vec![unsupported(Protocol::TLS12), unsupported(Protocol::TLS13)],
        backend_protocols: vec![
            (ip("192.0.2.1"), vec![protocol_result(Protocol::TLS12)]),
            (ip("192.0.2.2"), vec![protocol_result(Protocol::TLS13)]),
        ],
        ..Default::default()
    };
    assert!(
        ComplianceChecker::check_protocols(&rule, &results)
            .expect("protocol rule evaluates")
            .is_empty()
    );

    // A backend accepting no allowed protocol is named.
    results.backend_protocols.push((
        ip("192.0.2.3"),
        vec![unsupported(Protocol::TLS12), unsupported(Protocol::TLS13)],
    ));
    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("protocol rule evaluates");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(violations[0].violation_type, "Missing Required Protocol");
    assert_eq!(
        violations[0].description,
        "Backend 192.0.2.3: None of the required protocols are supported: TLS 1.2, TLS 1.3"
    );
    assert_eq!(
        violations[0].evidence,
        "Backend 192.0.2.3: No allowed protocol found in scan results"
    );

    // A single-address scan is judged on its own rows, unprefixed.
    results.backend_protocols.clear();
    let violations =
        ComplianceChecker::check_protocols(&rule, &results).expect("protocol rule evaluates");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert_eq!(
        violations[0].evidence,
        "No allowed protocol found in scan results"
    );
}

/// On a multi-IP target the aggregate holds every suite any backend offers;
/// a cipher finding used to leave out which backend offers the suite, while
/// protocol and certificate findings name it.
#[test]
fn multi_ip_cipher_findings_name_the_backends_offering_the_suite() {
    let suite = |iana: &str, openssl: &str| {
        assessment_with_single_cipher(iana, openssl).ciphers[&Protocol::TLS12].supported_ciphers[0]
            .clone()
    };
    let rsa = suite("TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256");
    let anon = suite(
        "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        "ADH-AES128-GCM-SHA256",
    );
    let summary = |suites: Vec<CipherSuite>| {
        let mut ciphers = cipher_assessment(Protocol::TLS12, suites[0].clone()).ciphers;
        ciphers.get_mut(&Protocol::TLS12).unwrap().supported_ciphers = suites;
        ciphers
    };
    let ip = |text: &str| text.to_string();
    let mut results = ScanAssessment {
        ciphers: summary(vec![rsa.clone(), anon.clone()]),
        backend_ciphers: vec![
            (ip("192.0.2.1"), summary(vec![rsa.clone()])),
            (ip("192.0.2.2"), summary(vec![rsa, anon])),
        ],
        ..Default::default()
    };
    let rule = Rule {
        denied_patterns: vec![".*_anon_.*".to_string()],
        denied: vec!["TLS_RSA_WITH_AES_128_GCM_SHA256".to_string()],
        ..base_rule("CipherSuite")
    };
    let evidence = |violations: Vec<Violation>| {
        violations
            .into_iter()
            .map(|violation| violation.evidence)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        evidence(ComplianceChecker::check_ciphers(&rule, &results).unwrap()),
        [
            "TLS_RSA_WITH_AES_128_GCM_SHA256 (AES128-GCM-SHA256)",
            "TLS_DH_anon_WITH_AES_128_GCM_SHA256 (ADH-AES128-GCM-SHA256) on backend 192.0.2.2",
        ]
    );
    let fs_rule = Rule {
        preferred: Some(true),
        ..base_rule("ForwardSecrecy")
    };
    assert_eq!(
        evidence(ComplianceChecker::check_forward_secrecy(&fs_rule, &results).unwrap()),
        [
            "Non-FS ciphers: TLS_RSA_WITH_AES_128_GCM_SHA256; TLS_DH_anon_WITH_AES_128_GCM_SHA256 on backend 192.0.2.2"
        ]
    );

    // A single-address scan names no backend.
    results.backend_ciphers.clear();
    assert_eq!(
        evidence(ComplianceChecker::check_forward_secrecy(&fs_rule, &results).unwrap()),
        ["Non-FS ciphers: TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_DH_anon_WITH_AES_128_GCM_SHA256"]
    );
}

/// A client can land on any backend of a multi-IP target, so a backend
/// offering no preferred suite is a finding even when another backend's
/// suites put a preferred one in the aggregate.
#[test]
fn preferred_suites_are_judged_on_each_backend_of_a_multi_ip_target() {
    let suite = |iana: &str, openssl: &str| {
        assessment_with_single_cipher(iana, openssl).ciphers[&Protocol::TLS12].supported_ciphers[0]
            .clone()
    };
    let gcm = suite(
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
    );
    let cbc = suite(
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "ECDHE-RSA-AES128-SHA256",
    );
    let summary = |suites: Vec<CipherSuite>| {
        let mut ciphers = cipher_assessment(Protocol::TLS12, suites[0].clone()).ciphers;
        ciphers.get_mut(&Protocol::TLS12).unwrap().supported_ciphers = suites;
        ciphers
    };
    let ip = |text: &str| text.to_string();
    let mut results = ScanAssessment {
        ciphers: summary(vec![gcm.clone(), cbc.clone()]),
        backend_ciphers: vec![
            (ip("127.0.0.1"), summary(vec![gcm])),
            (ip("::1"), summary(vec![cbc.clone()])),
        ],
        ..Default::default()
    };
    let rule = Rule {
        preferred_patterns: vec![".*_GCM_.*".to_string()],
        ..base_rule("CipherSuite")
    };
    let violations = ComplianceChecker::check_ciphers(&rule, &results).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(
        violations[0].violation_type,
        "Preferred Cipher Suites Not Used"
    );
    assert_eq!(
        violations[0].description,
        "Backend ::1: Server offers no cipher suite matching the preferred set"
    );
    assert_eq!(
        violations[0].evidence,
        "Backend ::1: Preferred patterns: .*_GCM_.*"
    );
    assert_eq!(violations[0].severity, Severity::Medium);

    // A single-address scan is judged on its own suites, naming no backend.
    results.backend_ciphers.clear();
    assert!(
        ComplianceChecker::check_ciphers(&rule, &results)
            .unwrap()
            .is_empty()
    );
    results.ciphers = summary(vec![cbc]);
    assert_eq!(
        ComplianceChecker::check_ciphers(&rule, &results).unwrap()[0].evidence,
        "Preferred patterns: .*_GCM_.*"
    );
}
