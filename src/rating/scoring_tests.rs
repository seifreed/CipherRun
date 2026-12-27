use super::*;
use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
use std::collections::HashMap;

fn protocol_result(
    protocol: Protocol,
    preferred: bool,
    ciphers_count: usize,
) -> ProtocolTestResult {
    ProtocolTestResult {
        protocol,
        supported: true,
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

fn ciphers_with_counts(counts: CipherCounts) -> HashMap<Protocol, ProtocolCipherSummary> {
    HashMap::from([(
        Protocol::TLS12,
        ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: Vec::new(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts,
            avg_handshake_time_ms: None,
            failed_probes: 0,
        },
    )])
}

#[test]
fn test_certificate_score_expired() {
    use crate::certificates::validator::{
        IssueSeverity, IssueType, ValidationIssue, ValidationResult,
    };

    let cert = ValidationResult {
        verified_path: None,
        valid: false,
        issues: vec![ValidationIssue {
            severity: IssueSeverity::Critical,
            issue_type: IssueType::Expired,
            description: "expired".to_string(),
        }],
        trust_chain_valid: true,
        hostname_match: true,
        not_expired: false,
        signature_valid: true,
        trusted_ca: None,
        platform_trust: None,
    };

    let score = RatingCalculator::calculate_certificate_score(Some(&cert));
    assert_eq!(score, 0);
}

#[test]
fn test_sslv2_forces_grade_f_in_calculate() {
    // SSLv2 support must produce Grade F even when cipher/key-exchange scores are high.
    // Before fix: (0×30 + 100×30 + 100×40)/100 = 70 → Grade B (wrong).
    // After fix: protocol_score==0 triggers early-return with Grade F.
    let protocols = vec![
        protocol_result(Protocol::SSLv2, false, 20),
        protocol_result(Protocol::TLS13, true, 5),
    ];

    let ciphers = HashMap::new();
    let result = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);
    assert_eq!(result.grade, Grade::F, "SSLv2 must produce Grade F");
    assert_eq!(result.score, 0, "SSLv2 must produce score 0");
}

#[test]
fn test_grade_conversion_follows_ssl_labs_table() {
    // SSL Labs Rating Guide table 1: score >= 80 is A; A- is only a cap.
    for (score, grade) in [
        (79, Grade::B),
        (80, Grade::A),
        (84, Grade::A),
        (100, Grade::A),
    ] {
        assert_eq!(Grade::from_score(score), grade, "Score {score}");
    }
}

#[test]
fn test_user_reported_issue_fix() {
    // User reported: Protocol 100%, Key Exchange 95%, Cipher 95%
    // Expected: A (96) with TLS 1.3, A- without TLS 1.3
    // Was getting: B (76) due to incorrect weights and TLS_FALLBACK penalty

    // With TLS 1.3 supported
    let protocols_with_tls13 = vec![
        protocol_result(Protocol::TLS12, false, 10),
        protocol_result(Protocol::TLS13, true, 5),
    ];

    let ciphers = HashMap::new();

    // TLS_FALLBACK_SCSV marked as "vulnerable" (false positive)
    let vulnerabilities = vec![crate::vulnerabilities::VulnerabilityResult {
        vuln_type: crate::vulnerabilities::VulnerabilityType::TLSFallback,
        vulnerable: true, // This should NOT affect grade anymore
        not_executed: false,
        inconclusive: false,
        details: "TLS_FALLBACK_SCSV not supported".to_string(),
        cve: None,
        cwe: Some("CWE-757".to_string()),
        severity: crate::vulnerabilities::Severity::High,
    }];

    let result =
        RatingCalculator::calculate(&protocols_with_tls13, &ciphers, None, &vulnerabilities);

    // With new calculation: (100*30 + 95*30 + 95*40) / 100 = 96
    // TLS_FALLBACK_SCSV should NOT reduce the score
    // Expected grade: A (a score alone never earns the HSTS "+")
    assert!(
        result.score >= 95,
        "Score should be 96 or close (got {})",
        result.score
    );
    assert_eq!(
        result.grade,
        Grade::A,
        "Grade should be A with TLS 1.3 and score 96"
    );
}

fn rating_with(grade: Grade, warnings: &[&str]) -> RatingResult {
    RatingResult {
        grade,
        score: 96,
        certificate_score: 100,
        protocol_score: 100,
        key_exchange_score: 100,
        cipher_strength_score: 90,
        warnings: warnings.iter().map(|w| w.to_string()).collect(),
    }
}

#[test]
fn hsts_bonus_raises_a_without_warnings_to_a_plus() {
    for max_age in [APLUS_MIN_HSTS_MAX_AGE, 31_536_000] {
        let mut rating = rating_with(Grade::A, &[]);
        RatingCalculator::apply_hsts_bonus(&mut rating, Some(max_age));
        assert_eq!(rating.grade, Grade::APlus, "max-age {max_age}");
        assert_eq!(rating.score, 96, "the bonus leaves the score alone");
    }
}

#[test]
fn hsts_bonus_needs_a_long_max_age() {
    for max_age in [
        None,
        Some(0),
        Some(APLUS_MIN_HSTS_MAX_AGE - 1),
        Some(86_400),
    ] {
        let mut rating = rating_with(Grade::A, &[]);
        RatingCalculator::apply_hsts_bonus(&mut rating, max_age);
        assert_eq!(rating.grade, Grade::A, "max-age {max_age:?}");
    }
}

#[test]
fn hsts_bonus_is_denied_with_warnings_or_other_grades() {
    let mut warned = rating_with(Grade::A, &["Low severity vulnerability: X"]);
    RatingCalculator::apply_hsts_bonus(&mut warned, Some(31_536_000));
    assert_eq!(warned.grade, Grade::A);

    for grade in [
        Grade::AMinus,
        Grade::B,
        Grade::F,
        Grade::T,
        Grade::M,
        Grade::Unverified,
    ] {
        let mut rating = rating_with(grade, &[]);
        RatingCalculator::apply_hsts_bonus(&mut rating, Some(31_536_000));
        assert_eq!(rating.grade, grade);
    }
}

#[test]
fn test_potential_exposure_does_not_penalize_grade() {
    // A potential exposure is surfaced in the report but must not tank the
    // grade without confirmed vulnerable behavior.
    let protocols_with_tls13 = vec![
        protocol_result(Protocol::TLS12, false, 10),
        protocol_result(Protocol::TLS13, true, 5),
    ];
    let ciphers = HashMap::new();

    let potential_critical = vec![crate::vulnerabilities::VulnerabilityResult {
        vuln_type: crate::vulnerabilities::VulnerabilityType::ROBOT,
        vulnerable: true,
        not_executed: false,
        inconclusive: true,
        details: "Timing signal below noise floor - potential exposure".to_string(),
        cve: None,
        cwe: None,
        severity: crate::vulnerabilities::Severity::Critical,
    }];

    let baseline = RatingCalculator::calculate(&protocols_with_tls13, &ciphers, None, &[]);
    let with_potential =
        RatingCalculator::calculate(&protocols_with_tls13, &ciphers, None, &potential_critical);

    assert_eq!(
        with_potential.score, baseline.score,
        "Potential exposure must not change the score"
    );
    assert_eq!(
        with_potential.grade, baseline.grade,
        "Potential exposure must not change the grade"
    );
    assert!(
        with_potential.warnings.is_empty(),
        "Potential exposure must not emit a grade-impact warning"
    );
}

#[test]
fn test_confirmed_critical_vulnerability_penalizes_grade() {
    // Counterpart to the inconclusive test: a CONFIRMED critical vulnerability
    // must still apply the full penalty, so the inconclusive skip cannot mask
    // real findings.
    let protocols_with_tls13 = vec![protocol_result(Protocol::TLS13, true, 5)];
    let ciphers = HashMap::new();

    let confirmed_critical = vec![crate::vulnerabilities::VulnerabilityResult {
        vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
        vulnerable: true,
        not_executed: false,
        inconclusive: false,
        details: "Confirmed via direct probe".to_string(),
        cve: None,
        cwe: None,
        severity: crate::vulnerabilities::Severity::Critical,
    }];

    let baseline = RatingCalculator::calculate(&protocols_with_tls13, &ciphers, None, &[]);
    let with_confirmed =
        RatingCalculator::calculate(&protocols_with_tls13, &ciphers, None, &confirmed_critical);

    assert!(
        with_confirmed.score < baseline.score,
        "Confirmed critical vulnerability must reduce the score"
    );
    assert!(
        !with_confirmed.warnings.is_empty(),
        "Confirmed critical vulnerability must emit a warning"
    );
}

#[test]
fn test_tls13_overall_score_cap() {
    // Without TLS 1.3 the grade is capped at A- (2009r); A- has no score band,
    // so the cap lowers the grade and leaves the numeric score alone.
    let protocols_without_tls13 = vec![protocol_result(Protocol::TLS12, true, 10)];

    let ciphers = HashMap::new();
    let vulnerabilities = vec![];

    let result =
        RatingCalculator::calculate(&protocols_without_tls13, &ciphers, None, &vulnerabilities);

    assert!(result.score >= 80, "score {}", result.score);
    assert_eq!(
        result.grade,
        Grade::AMinus,
        "Grade should be A- without TLS 1.3"
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning == "TLS 1.3 not supported - grade capped at A-"),
        "{:?}",
        result.warnings
    );

    // A lower cap still wins over A-: TLS 1.0 without TLS 1.3 is a B.
    let legacy = vec![
        protocol_result(Protocol::TLS10, true, 10),
        protocol_result(Protocol::TLS12, true, 10),
    ];
    let result = RatingCalculator::calculate(&legacy, &ciphers, None, &vulnerabilities);
    assert_eq!(result.grade, Grade::B);
}

#[test]
fn test_certificate_score_with_issues() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};

    let cert = ValidationResult {
        verified_path: None,
        valid: true,
        issues: vec![
            ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::SelfSigned,
                description: "self-signed".to_string(),
            },
            ValidationIssue {
                severity: IssueSeverity::Low,
                issue_type: IssueType::ChainOrder,
                description: "chain order".to_string(),
            },
        ],
        trust_chain_valid: true,
        hostname_match: true,
        not_expired: true,
        signature_valid: true,
        trusted_ca: None,
        platform_trust: None,
    };

    let score = RatingCalculator::calculate_certificate_score(Some(&cert));
    assert_eq!(score, 55);
}

/// Build a supported `ProtocolTestResult` for the given protocol.
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
fn supported_protocol(protocol: Protocol) -> ProtocolTestResult {
    protocol_result(protocol, false, 0)
}

#[test]
fn test_tls10_support_caps_grade_at_b() {
    // Strong modern config (TLS 1.2 + 1.3) that would otherwise score A/A+,
    // but TLS 1.0 is still enabled, so SSL Labs caps the grade at B.
    let protocols = vec![
        supported_protocol(Protocol::TLS10),
        supported_protocol(Protocol::TLS12),
        supported_protocol(Protocol::TLS13),
    ];
    let ciphers = HashMap::new();

    let result = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);

    assert_eq!(
        result.grade,
        Grade::B,
        "TLS 1.0 support must cap the grade at B, got {} (score {})",
        result.grade,
        result.score
    );
    assert!(result.score <= Grade::B.max_score());
}

#[test]
fn test_tls11_support_caps_grade_at_b() {
    let protocols = vec![
        supported_protocol(Protocol::TLS11),
        supported_protocol(Protocol::TLS12),
        supported_protocol(Protocol::TLS13),
    ];
    let ciphers = HashMap::new();

    let result = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);

    assert_eq!(
        result.grade,
        Grade::B,
        "TLS 1.1 support must cap the grade at B"
    );
}

#[test]
fn test_sslv3_support_caps_grade_at_c() {
    // SSL 3.0 is worse than TLS 1.0: the lower C cap must win even though TLS
    // 1.0 is also offered.
    let protocols = vec![
        supported_protocol(Protocol::SSLv3),
        supported_protocol(Protocol::TLS10),
        supported_protocol(Protocol::TLS12),
        supported_protocol(Protocol::TLS13),
    ];
    let ciphers = HashMap::new();

    let result = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);

    assert_eq!(
        result.grade,
        Grade::C,
        "SSL 3.0 support must cap the grade at C, got {}",
        result.grade
    );
}

#[test]
fn test_modern_protocols_not_capped_by_legacy_rule() {
    // No deprecated protocols: the legacy caps must not apply.
    let protocols = vec![
        supported_protocol(Protocol::TLS12),
        supported_protocol(Protocol::TLS13),
    ];
    let ciphers = HashMap::new();

    let result = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);

    assert!(
        result.grade >= Grade::A,
        "A TLS 1.2 + 1.3 server must not be capped by the legacy-protocol rule, got {}",
        result.grade
    );
}

fn valid_certificate() -> ValidationResult {
    ValidationResult {
        verified_path: None,
        valid: true,
        issues: Vec::new(),
        trust_chain_valid: true,
        hostname_match: true,
        not_expired: true,
        signature_valid: true,
        trusted_ca: None,
        platform_trust: None,
    }
}

#[test]
fn test_null_cipher_forces_zero_rating_and_cipher_score() {
    let ciphers = ciphers_with_counts(CipherCounts {
        total: 1,
        null_ciphers: 1,
        ..Default::default()
    });

    let result = RatingCalculator::calculate(
        &[protocol_result(Protocol::TLS13, true, 1)],
        &ciphers,
        None,
        &[],
    );
    assert_eq!(result.grade, Grade::F);
    assert_eq!(result.score, 0);
}

#[test]
fn test_certificate_grade_overrides_and_score_failures() {
    let protocols = [protocol_result(Protocol::TLS13, true, 1)];
    let ciphers = HashMap::new();

    let mut expired = valid_certificate();
    expired.not_expired = false;
    assert_eq!(
        RatingCalculator::calculate(&protocols, &ciphers, Some(&expired), &[]).grade,
        Grade::T
    );
    assert_eq!(
        RatingCalculator::calculate_certificate_score(Some(&expired)),
        0
    );

    let mut untrusted = valid_certificate();
    untrusted.trust_chain_valid = false;
    assert_eq!(
        RatingCalculator::calculate(&protocols, &ciphers, Some(&untrusted), &[]).grade,
        Grade::T
    );
    assert_eq!(
        RatingCalculator::calculate_certificate_score(Some(&untrusted)),
        0
    );

    let mut hostname_mismatch = valid_certificate();
    hostname_mismatch.hostname_match = false;
    assert_eq!(
        RatingCalculator::calculate(&protocols, &ciphers, Some(&hostname_mismatch), &[]).grade,
        Grade::M
    );
    assert_eq!(
        RatingCalculator::calculate_certificate_score(Some(&hostname_mismatch)),
        0
    );
}

#[test]
fn test_certificate_score_deducts_each_issue_severity() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};

    let mut certificate = valid_certificate();
    certificate.issues = [
        IssueSeverity::Critical,
        IssueSeverity::High,
        IssueSeverity::Medium,
        IssueSeverity::Low,
        IssueSeverity::Info,
    ]
    .into_iter()
    .map(|severity| ValidationIssue {
        severity,
        issue_type: IssueType::ExpiringSoon,
        description: "fixture issue".to_string(),
    })
    .collect();

    assert_eq!(
        RatingCalculator::calculate_certificate_score(Some(&certificate)),
        25
    );
}

fn confirmed(
    vuln_type: crate::vulnerabilities::VulnerabilityType,
    severity: crate::vulnerabilities::Severity,
) -> VulnerabilityResult {
    VulnerabilityResult {
        vuln_type,
        vulnerable: true,
        not_executed: false,
        inconclusive: false,
        details: "confirmed fixture".to_string(),
        cve: None,
        cwe: None,
        severity,
    }
}

#[test]
fn test_confirmed_vulnerability_penalties_cover_all_severities() {
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    // Vulnerabilities SSL Labs does not test keep a severity deduction.
    let vulnerabilities = [
        (Severity::Critical, VulnerabilityType::Winshock),
        (Severity::High, VulnerabilityType::StarttlsInjection),
        (Severity::Medium, VulnerabilityType::BREACH),
        (Severity::Low, VulnerabilityType::LUCKY13),
        (Severity::Info, VulnerabilityType::Opossum),
    ]
    .into_iter()
    .map(|(severity, vuln_type)| confirmed(vuln_type, severity))
    .collect::<Vec<_>>();

    let (score, warnings) = RatingCalculator::apply_vulnerability_penalties(100, &vulnerabilities);
    assert_eq!(score, 25);
    assert_eq!(warnings.len(), 4);
    assert!(warnings[0].starts_with("Critical vulnerability:"));
    assert!(warnings[1].starts_with("High severity vulnerability:"));
    assert!(warnings[2].starts_with("Medium severity vulnerability:"));
    assert!(warnings[3].starts_with("Low severity vulnerability:"));
}

#[test]
fn ssl_labs_failing_vulnerabilities_grade_f_whatever_their_severity() {
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    // A Heartbleed-vulnerable server with an otherwise perfect configuration
    // graded C (100 - 40); SSL Labs gives F.
    for vuln_type in [
        VulnerabilityType::Heartbleed,
        VulnerabilityType::CCSInjection,
        VulnerabilityType::Ticketbleed,
        VulnerabilityType::ROBOT,
        VulnerabilityType::DROWN,
        VulnerabilityType::POODLEtls,
        VulnerabilityType::PaddingOracle2016,
        VulnerabilityType::ZombiePoodle,
        VulnerabilityType::GoldenDoodle,
        VulnerabilityType::SleepingPoodle,
        VulnerabilityType::OpenSsl0Length,
        VulnerabilityType::Renegotiation,
    ] {
        let (score, warnings) = RatingCalculator::apply_vulnerability_penalties(
            100,
            &[confirmed(vuln_type, Severity::High)],
        );
        assert_eq!(Grade::from_score(score), Grade::F, "{vuln_type:?}");
        assert_eq!(
            warnings,
            [format!("Vulnerable to {vuln_type:?} - grade capped at F")]
        );
    }

    // Inconclusive evidence never caps.
    let mut potential = confirmed(VulnerabilityType::Heartbleed, Severity::Critical);
    potential.inconclusive = true;
    assert_eq!(
        RatingCalculator::apply_vulnerability_penalties(100, &[potential]),
        (100, Vec::new())
    );
}

#[test]
fn crime_and_logjam_cap_like_ssl_labs_without_lowering_further() {
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    for (vuln_type, cap) in [
        (VulnerabilityType::CRIME, Grade::C),
        (VulnerabilityType::LOGJAM, Grade::B),
    ] {
        let (score, _) = RatingCalculator::apply_vulnerability_penalties(
            100,
            &[confirmed(vuln_type, Severity::High)],
        );
        assert_eq!(score, cap.max_score(), "{vuln_type:?}");
        // An insecure DH group (below 1024 bits) is F, not B.
        if vuln_type == VulnerabilityType::LOGJAM {
            let (score, warnings) = RatingCalculator::apply_vulnerability_penalties(
                100,
                &[confirmed(vuln_type, Severity::Critical)],
            );
            assert_eq!(Grade::from_score(score), Grade::F);
            assert_eq!(warnings, ["Vulnerable to LOGJAM - grade capped at F"]);
        }
        // A cap never lowers a score already below it.
        let (score, _) = RatingCalculator::apply_vulnerability_penalties(
            40,
            &[confirmed(vuln_type, Severity::High)],
        );
        assert_eq!(score, 40, "{vuln_type:?}");
    }
}

#[test]
fn findings_graded_by_protocol_and_cipher_rules_are_not_counted_twice() {
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    // SSL 3.0 with an otherwise strong configuration: the SSL 3.0 cap gives C;
    // POODLE then deducted 20 more (D). SSL Labs grades POODLE as C.
    let protocols = [
        protocol_result(Protocol::SSLv3, false, 1),
        protocol_result(Protocol::TLS12, true, 1),
        protocol_result(Protocol::TLS13, false, 1),
    ];
    let vulns = [
        confirmed(VulnerabilityType::POODLE, Severity::High),
        confirmed(VulnerabilityType::RC4, Severity::Medium),
        confirmed(VulnerabilityType::NullCipher, Severity::Critical),
        confirmed(VulnerabilityType::FREAK, Severity::High),
    ];
    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), None, &vulns);
    assert_eq!(rating.grade, Grade::C);
    assert_eq!(rating.score, Grade::C.max_score());
    // Only the SSL 3.0 cap explains the grade; no vulnerability warning.
    assert_eq!(rating.warnings, ["SSL 3.0 supported - grade capped at C"]);
}

#[test]
fn beast_and_sweet32_do_not_deduct_points_like_ssl_labs() {
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    let vulnerabilities = [VulnerabilityType::BEAST, VulnerabilityType::SWEET32]
        .into_iter()
        .map(|vuln_type| VulnerabilityResult {
            vuln_type,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "confirmed fixture".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Medium,
        })
        .collect::<Vec<_>>();

    let (score, warnings) = RatingCalculator::apply_vulnerability_penalties(79, &vulnerabilities);
    assert_eq!(score, 79);
    assert!(warnings.is_empty());
}

fn suite(openssl_name: &str, encryption: &str) -> crate::ciphers::CipherSuite {
    crate::ciphers::CipherSuite {
        hexcode: "0000".to_string(),
        openssl_name: openssl_name.to_string(),
        iana_name: openssl_name.to_string(),
        protocol: "TLSv1.2".to_string(),
        key_exchange: "RSA".to_string(),
        authentication: "RSA".to_string(),
        encryption: encryption.to_string(),
        mac: "SHA1".to_string(),
        bits: 128,
        export: false,
    }
}

fn graded(
    protocols: &[Protocol],
    suites: &[(Protocol, crate::ciphers::CipherSuite)],
) -> RatingResult {
    let protocol_results: Vec<_> = protocols
        .iter()
        .map(|protocol| protocol_result(*protocol, false, 1))
        .collect();
    graded_results(&protocol_results, suites)
}

fn graded_results(
    protocol_results: &[ProtocolTestResult],
    suites: &[(Protocol, crate::ciphers::CipherSuite)],
) -> RatingResult {
    let mut ciphers: HashMap<Protocol, ProtocolCipherSummary> = HashMap::new();
    for (protocol, cipher) in suites {
        let summary = ciphers
            .entry(*protocol)
            .or_insert_with(|| ProtocolCipherSummary {
                protocol: *protocol,
                supported_ciphers: Vec::new(),
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                // The first suite listed for a protocol is the server's choice.
                preferred_cipher: Some(cipher.clone()),
                counts: CipherCounts {
                    total: 1,
                    high_strength: 1,
                    forward_secrecy: 1,
                    aead: 1,
                    ..Default::default()
                },
                avg_handshake_time_ms: None,
                failed_probes: 0,
            });
        summary.supported_ciphers.push(cipher.clone());
    }
    RatingCalculator::calculate(protocol_results, &ciphers, None, &[])
}

#[test]
fn ssl_labs_legacy_cipher_and_tls12_caps() {
    let aes = suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)");
    let rc4 = suite("RC4-SHA", "RC4(128)");
    let tdes = suite("DES-CBC3-SHA", "3DES(168)");

    // Baseline: TLS 1.2 + 1.3 with AES only is not capped by these rules.
    let clean = graded(
        &[Protocol::TLS12, Protocol::TLS13],
        &[(Protocol::TLS12, aes.clone())],
    );
    assert!(clean.grade > Grade::B, "{clean:?}");
    assert!(clean.warnings.is_empty(), "{clean:?}");

    // RC4-only server fails.
    let rc4_only = graded(&[Protocol::TLS12], &[(Protocol::TLS12, rc4.clone())]);
    assert_eq!(rc4_only.grade, Grade::F);

    // RC4 with TLS 1.1+ caps at C.
    let rc4_modern = graded(
        &[Protocol::TLS12],
        &[
            (Protocol::TLS12, aes.clone()),
            (Protocol::TLS12, rc4.clone()),
        ],
    );
    assert_eq!(rc4_modern.grade, Grade::C);

    // RC4 only on TLS 1.0 (with TLS 1.2 AES) caps at B.
    let rc4_legacy = graded(
        &[Protocol::TLS10, Protocol::TLS12, Protocol::TLS13],
        &[(Protocol::TLS12, aes.clone()), (Protocol::TLS10, rc4)],
    );
    assert_eq!(rc4_legacy.grade, Grade::B);
    assert!(
        rc4_legacy
            .warnings
            .iter()
            .any(|w| w.contains("RC4 supported"))
    );

    // 3DES accepted only as a last resort on TLS 1.2 (google.com) is not
    // negotiated by modern clients, so SSL Labs does not cap it.
    let tdes_last_resort = graded(
        &[Protocol::TLS12, Protocol::TLS13],
        &[
            (Protocol::TLS12, aes.clone()),
            (Protocol::TLS12, tdes.clone()),
        ],
    );
    assert!(tdes_last_resort.grade > Grade::C, "{tdes_last_resort:?}");
    assert!(tdes_last_resort.warnings.is_empty(), "{tdes_last_resort:?}");

    // 3DES preferred by the server on TLS 1.1+ caps at C.
    let sweet32 = graded(
        &[Protocol::TLS12, Protocol::TLS13],
        &[
            (Protocol::TLS12, tdes.clone()),
            (Protocol::TLS12, aes.clone()),
        ],
    );
    assert_eq!(sweet32.grade, Grade::C);

    // A 3DES-only TLS 1.2 server caps at C even without a known preference.
    let tdes_only = graded(&[Protocol::TLS12], &[(Protocol::TLS12, tdes.clone())]);
    assert_eq!(tdes_only.grade, Grade::C);

    // No TLS 1.2 (TLS 1.0 only) caps at C.
    let tls10 = graded(&[Protocol::TLS10], &[(Protocol::TLS10, aes.clone())]);
    assert_eq!(tls10.grade, Grade::C);

    // A TLS 1.2 probe that timed out (inconclusive) is not proof that TLS 1.2
    // is missing (mozilla-intermediate.badssl.com under rate limiting).
    let mut protocol_results = vec![protocol_result(Protocol::TLS11, false, 1)];
    let mut tls12_unknown = protocol_result(Protocol::TLS12, false, 0);
    tls12_unknown.supported = false;
    tls12_unknown.inconclusive = true;
    protocol_results.push(tls12_unknown);
    let inconclusive = graded_results(&protocol_results, &[(Protocol::TLS11, aes)]);
    assert!(
        !inconclusive.warnings.iter().any(|w| w.contains("TLS 1.2")),
        "{inconclusive:?}"
    );
    assert!(
        tls10
            .warnings
            .iter()
            .any(|w| w.contains("TLS 1.2 not supported"))
    );
    assert!(tdes.uses_64_bit_block());
}

#[test]
fn unenumerated_protocols_are_named_in_rating_warnings_and_block_a_plus() {
    let counts = CipherCounts {
        total: 4,
        high_strength: 4,
        forward_secrecy: 4,
        aead: 4,
        ..Default::default()
    };
    let mut ciphers = ciphers_with_counts(counts);
    for (protocol, failed_probes) in [(Protocol::TLS13, 7), (Protocol::TLS11, 3)] {
        ciphers.insert(
            protocol,
            ProtocolCipherSummary {
                protocol,
                supported_ciphers: Vec::new(),
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes,
            },
        );
    }
    let protocols = [
        protocol_result(Protocol::TLS12, true, 4),
        protocol_result(Protocol::TLS13, false, 0),
    ];

    let mut rating = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);

    // Empty, not-enumerated entries change no score, and each is named once,
    // in protocol order.
    assert_eq!(rating.cipher_strength_score, 100);
    assert_eq!(rating.key_exchange_score, 100);
    assert_eq!(
        rating.warnings,
        [
            "TLS 1.1 cipher suites not enumerated (3 probes failed) - grade based on incomplete data",
            "TLS 1.3 cipher suites not enumerated (7 probes failed) - grade based on incomplete data",
        ]
    );
    RatingCalculator::apply_hsts_bonus(&mut rating, Some(APLUS_MIN_HSTS_MAX_AGE));
    assert_ne!(rating.grade, Grade::APlus);
}

#[test]
fn partially_enumerated_protocol_warns_and_blocks_a_plus_without_lowering_grade() {
    // posteo.de TLS 1.2: one suite found, 584 probes failed to rate limiting.
    let counts = CipherCounts {
        total: 4,
        high_strength: 4,
        forward_secrecy: 4,
        aead: 4,
        ..Default::default()
    };
    let mut ciphers = ciphers_with_counts(counts);
    let protocols = [
        protocol_result(Protocol::TLS12, true, 4),
        protocol_result(Protocol::TLS13, true, 4),
    ];
    let tls12 = ciphers.get_mut(&Protocol::TLS12).expect("TLS 1.2 summary");
    tls12
        .supported_ciphers
        .push(suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM"));

    let complete = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);
    assert!(complete.warnings.is_empty());

    let tls12 = ciphers.get_mut(&Protocol::TLS12).expect("TLS 1.2 summary");
    tls12.failed_probes = 584;
    let mut rating = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);

    assert_eq!(
        rating.warnings,
        ["TLS 1.2 cipher list incomplete (584 probes failed) - grade based on incomplete data"]
    );
    // The letter grade and score the observed suites support are kept.
    assert_eq!(rating.grade, complete.grade);
    assert_eq!(rating.score, complete.score);
    assert_eq!(rating.grade, Grade::A);
    RatingCalculator::apply_hsts_bonus(&mut rating, Some(APLUS_MIN_HSTS_MAX_AGE));
    assert_eq!(rating.grade, Grade::A);
}

#[test]
fn sha1_signed_certificate_grades_t_like_ssl_labs() {
    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let cert = ValidationResult {
        verified_path: None,
        signature_valid: false,
        ..valid_certificate()
    };

    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);

    assert_eq!(rating.grade, Grade::T);
    assert_eq!(rating.score, 0);
}

#[test]
fn incomplete_chain_completed_through_aia_caps_at_b_like_ssl_labs() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};

    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let mut cert = valid_certificate();
    cert.issues.push(ValidationIssue {
        severity: IssueSeverity::Medium,
        issue_type: IssueType::ChainIncomplete,
        description: "incomplete".to_string(),
    });

    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);
    assert_eq!(rating.grade, Grade::B);
    assert!(
        rating
            .warnings
            .iter()
            .any(|warning| warning == "Incomplete certificate chain - grade capped at B")
    );

    // Untrusted even after AIA: T, not a B cap.
    cert.trust_chain_valid = false;
    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);
    assert_eq!(rating.grade, Grade::T);
}

#[test]
fn short_certificate_keys_cap_like_ssl_labs() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};

    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let key_issue = |severity| ValidationIssue {
        severity,
        issue_type: IssueType::ShortKeyLength,
        description: "short key".to_string(),
    };
    let unrelated = ValidationIssue {
        severity: IssueSeverity::Critical,
        issue_type: IssueType::ExpiringSoon,
        description: "unrelated".to_string(),
    };

    for (severities, grade, warning) in [
        (
            vec![IssueSeverity::High],
            Grade::B,
            Some("Weak certificate key - grade capped at B"),
        ),
        (
            vec![IssueSeverity::High, IssueSeverity::Critical],
            Grade::F,
            Some("Insecure certificate key - grade F"),
        ),
        (vec![IssueSeverity::Low], Grade::A, None),
    ] {
        let mut cert = valid_certificate();
        cert.issues = severities.into_iter().map(key_issue).collect();
        cert.issues.push(unrelated.clone());

        let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);

        assert_eq!(rating.grade, grade);
        assert_eq!(rating.warnings.first().map(String::as_str), warning);
    }

    // RSA exponent 1 (2009l) fails even with a long key, over a weak-key B.
    let mut cert = valid_certificate();
    cert.issues = vec![
        key_issue(IssueSeverity::High),
        ValidationIssue {
            severity: IssueSeverity::Critical,
            issue_type: IssueType::InsecureRsaExponent,
            description: "exponent 1".to_string(),
        },
    ];
    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);
    assert_eq!(rating.grade, Grade::F);
    assert_eq!(
        rating.warnings,
        ["Insecure certificate key (RSA exponent 1) - grade F"]
    );
}

#[test]
fn missing_forward_secrecy_or_aead_caps_at_b_only_on_complete_lists() {
    let fs_aead = suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)");
    let rsa_gcm = suite("AES128-GCM-SHA256", "AESGCM(128)");
    let fs_cbc = suite("ECDHE-RSA-AES128-SHA", "AES(128)");
    let modern = [Protocol::TLS12, Protocol::TLS13];

    let clean = graded(&modern, &[(Protocol::TLS12, fs_aead)]);
    assert_eq!(clean.grade, Grade::A, "{clean:?}");

    let no_fs = graded(&modern, &[(Protocol::TLS12, rsa_gcm.clone())]);
    assert_eq!(no_fs.grade, Grade::B);
    assert_eq!(
        no_fs.warnings,
        ["Forward secrecy not supported - grade capped at B"]
    );

    let no_aead = graded(&modern, &[(Protocol::TLS12, fs_cbc)]);
    assert_eq!(no_aead.grade, Grade::B);
    assert_eq!(
        no_aead.warnings,
        ["No AEAD cipher suites supported - grade capped at B"]
    );

    // A list with failed probes may be missing the FS suites: no cap.
    let protocols: Vec<_> = modern
        .iter()
        .map(|protocol| protocol_result(*protocol, false, 1))
        .collect();
    let mut ciphers = ciphers_with_counts(CipherCounts {
        total: 1,
        high_strength: 1,
        aead: 1,
        ..Default::default()
    });
    let tls12 = ciphers.get_mut(&Protocol::TLS12).expect("TLS 1.2 summary");
    tls12.supported_ciphers.push(rsa_gcm);
    tls12.failed_probes = 3;
    let incomplete = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);
    assert_eq!(incomplete.grade, Grade::A, "{incomplete:?}");
}

#[test]
fn ssl3_as_best_protocol_fails_unless_tls_may_be_supported() {
    let aes = suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)");

    let ssl3_only = graded(&[Protocol::SSLv3], &[(Protocol::SSLv3, aes.clone())]);
    assert_eq!(ssl3_only.grade, Grade::F);
    assert!(
        ssl3_only
            .warnings
            .iter()
            .any(|w| w == "SSL 3.0 is the best protocol supported - grade F")
    );

    // An inconclusive TLS 1.0 probe is not proof that TLS is missing.
    let mut tls10_unknown = protocol_result(Protocol::TLS10, false, 0);
    tls10_unknown.supported = false;
    tls10_unknown.inconclusive = true;
    let protocols = [protocol_result(Protocol::SSLv3, false, 1), tls10_unknown];
    let rating = graded_results(&protocols, &[(Protocol::SSLv3, aes)]);
    assert_ne!(rating.grade, Grade::F, "{rating:?}");
}

#[test]
fn protocol_caps_are_explained_and_inconclusive_tls13_does_not_cap() {
    let aes = suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)");

    // cloudflare.com: TLS 1.0-1.3, graded B by SSL Labs with this reason.
    let legacy = graded(
        &[
            Protocol::TLS10,
            Protocol::TLS11,
            Protocol::TLS12,
            Protocol::TLS13,
        ],
        &[(Protocol::TLS12, aes.clone())],
    );
    assert_eq!(legacy.grade, Grade::B);
    assert_eq!(
        legacy.warnings,
        ["TLS 1.0 or TLS 1.1 supported - grade capped at B"]
    );

    let no_tls13 = graded(&[Protocol::TLS12], &[(Protocol::TLS12, aes.clone())]);
    assert_eq!(no_tls13.grade, Grade::AMinus);
    assert_eq!(
        no_tls13.warnings,
        ["TLS 1.3 not supported - grade capped at A-"]
    );

    // A TLS 1.3 probe that timed out is not proof TLS 1.3 is missing: no A-
    // cap, but an incomplete-data warning that withholds A+.
    let mut tls13_unknown = protocol_result(Protocol::TLS13, false, 0);
    tls13_unknown.supported = false;
    tls13_unknown.inconclusive = true;
    let protocols = [protocol_result(Protocol::TLS12, true, 1), tls13_unknown];
    let mut rating = graded_results(&protocols, &[(Protocol::TLS12, aes)]);
    assert_eq!(rating.grade, Grade::A);
    assert_eq!(
        rating.warnings,
        ["TLS 1.3 support inconclusive - grade based on incomplete data"]
    );
    RatingCalculator::apply_hsts_bonus(&mut rating, Some(APLUS_MIN_HSTS_MAX_AGE));
    assert_eq!(rating.grade, Grade::A);
}

#[test]
fn measured_dh_groups_cap_like_ssl_labs_once() {
    use crate::protocols::intolerance::DhGroupSize;
    use crate::vulnerabilities::{Severity, VulnerabilityType};
    let measured = |bits| DhGroupSize::Measured { bits };
    let capped = |grade, dh: Option<DhGroupSize>, vulns: &[VulnerabilityResult]| {
        let mut rating = rating_with(grade, &[]);
        RatingCalculator::apply_dh_group_cap(&mut rating, dh.as_ref(), vulns);
        rating
    };

    let rating = capped(Grade::A, Some(measured(512)), &[]);
    assert_eq!((rating.grade, rating.score), (Grade::F, 19));
    assert_eq!(
        rating.warnings,
        ["Insecure DH parameters (512 bits) - grade F"]
    );
    let rating = capped(Grade::A, Some(measured(1024)), &[]);
    assert_eq!((rating.grade, rating.score), (Grade::B, 79));
    assert_eq!(
        rating.warnings,
        ["Weak DH parameters (1024 bits) - grade capped at B"]
    );
    // A strong group, or no DHE at all: nothing to grade.
    for dh in [Some(measured(2048)), None] {
        let rating = capped(Grade::A, dh, &[]);
        assert_eq!((rating.grade, rating.score), (Grade::A, 96));
        assert!(rating.warnings.is_empty());
    }
    // Unmeasured: the letter stays, the warning withholds A+.
    let rating = capped(
        Grade::A,
        Some(DhGroupSize::Undetermined {
            reason: "timeout".to_string(),
        }),
        &[],
    );
    assert_eq!(rating.grade, Grade::A);
    assert_eq!(
        rating.warnings,
        ["DH parameter size could not be measured - grade based on incomplete data"]
    );
    // A cap never raises a worse grade.
    for grade in [Grade::C, Grade::T, Grade::Unverified] {
        assert_eq!(capped(grade, Some(measured(1024)), &[]).grade, grade);
    }
    // A conclusive Logjam result already graded the group; an inconclusive
    // one did not.
    let logjam = confirmed(VulnerabilityType::LOGJAM, Severity::High);
    let rating = capped(
        Grade::B,
        Some(measured(1024)),
        std::slice::from_ref(&logjam),
    );
    assert!(rating.warnings.is_empty());
    let inconclusive = VulnerabilityResult {
        vulnerable: false,
        inconclusive: true,
        ..logjam.clone()
    };
    let rating = capped(Grade::A, Some(measured(1024)), &[inconclusive]);
    assert_eq!(rating.grade, Grade::B);
    let other = confirmed(VulnerabilityType::Heartbleed, Severity::Critical);
    assert_eq!(
        capped(Grade::A, Some(measured(1024)), &[other]).grade,
        Grade::B
    );
    // A conclusive "not vulnerable" Logjam (its probe saw another address,
    // or no weak group) applied no cap, so the measured group still caps.
    let not_vulnerable = VulnerabilityResult {
        vulnerable: false,
        severity: Severity::Info,
        ..logjam.clone()
    };
    for (bits, grade) in [(1024, Grade::B), (512, Grade::F)] {
        let rating = capped(
            Grade::A,
            Some(measured(bits)),
            std::slice::from_ref(&not_vulnerable),
        );
        assert_eq!(rating.grade, grade, "{bits}-bit group");
    }
    // A weak-group Logjam (cap B) does not cover an insecure measured group.
    let rating = capped(Grade::B, Some(measured(512)), std::slice::from_ref(&logjam));
    assert_eq!(
        (rating.grade, rating.warnings.as_slice()),
        (
            Grade::F,
            ["Insecure DH parameters (512 bits) - grade F".to_string()].as_slice()
        )
    );
    // An insecure-group Logjam (F) already covers any measured group.
    let insecure = confirmed(VulnerabilityType::LOGJAM, Severity::Critical);
    for bits in [512, 1024] {
        let rating = capped(
            Grade::F,
            Some(measured(bits)),
            std::slice::from_ref(&insecure),
        );
        assert!(rating.warnings.is_empty(), "{bits}-bit group");
    }
    // A confirmed Logjam finding graded the group the DH probe could not
    // measure; a "not vulnerable" one does not show the group is 2048 bits
    // or more (a 1024-bit group of its own is not Logjam), so the missing
    // measurement still withholds A+.
    let undetermined = DhGroupSize::Undetermined {
        reason: "timeout".to_string(),
    };
    let rating = capped(
        Grade::B,
        Some(undetermined.clone()),
        std::slice::from_ref(&logjam),
    );
    assert!(rating.warnings.is_empty());
    let rating = capped(Grade::A, Some(undetermined), &[not_vulnerable]);
    assert_eq!(
        (rating.grade, rating.warnings.as_slice()),
        (
            Grade::A,
            [
                "DH parameter size could not be measured - grade based on incomplete data"
                    .to_string()
            ]
            .as_slice()
        )
    );
}

#[test]
fn only_cap_rules_report_a_cap() {
    assert_eq!(VulnerabilityGrading::Cap(Grade::B).cap(), Some(Grade::B));
    assert_eq!(VulnerabilityGrading::GradedElsewhere.cap(), None);
    assert_eq!(VulnerabilityGrading::Severity.cap(), None);
}

#[test]
fn client_initiated_renegotiation_never_changes_the_grade() {
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    // SSL Labs and testssl.sh report CVE-2011-1473 as a warning only.
    let (score, warnings) = RatingCalculator::apply_vulnerability_penalties(
        100,
        &[confirmed(
            VulnerabilityType::ClientInitiatedRenegotiation,
            Severity::Medium,
        )],
    );
    assert_eq!(score, 100);
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// SSL Labs reports a certificate whose key browsers cannot use (GOST, an
/// unknown OID) as not trusted: T with a zero score, over a name mismatch.
/// A post-quantum key raises no issue and keeps its grade.
#[test]
fn unsupported_certificate_keys_are_graded_t() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};

    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let mut cert = valid_certificate();
    cert.issues = vec![ValidationIssue {
        severity: IssueSeverity::Critical,
        issue_type: IssueType::UnsupportedKeyAlgorithm,
        description: "Unsupported public key algorithm 'gost2012_256'".to_string(),
    }];
    cert.hostname_match = false;

    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);
    assert_eq!(rating.grade, Grade::T);
    assert_eq!(rating.score, 0);
    assert_eq!(rating.certificate_score, 0);
    assert_eq!(
        rating.warnings,
        ["Certificate key algorithm not supported by browsers - certificate not trusted (grade T)"]
    );

    cert.hostname_match = true;
    assert_eq!(
        RatingCalculator::calculate_certificate_score(Some(&cert)),
        0
    );

    let rating =
        RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&valid_certificate()), &[]);
    assert_eq!(rating.grade, Grade::A);
}

/// A leaf whose extendedKeyUsage excludes serverAuth (clientAuth only) is
/// refused by every client for a TLS server, like such an intermediate:
/// T with a zero score and certificate score, over a name mismatch.
#[test]
fn leaf_without_server_auth_is_graded_t() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};

    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let mut cert = valid_certificate();
    cert.valid = false;
    cert.issues = vec![ValidationIssue {
        severity: IssueSeverity::High,
        issue_type: IssueType::MissingExtension,
        description: "Leaf certificate's extendedKeyUsage does not permit TLS server authentication (missing serverAuth)".to_string(),
    }];
    cert.hostname_match = false;

    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&cert), &[]);
    assert_eq!(rating.grade, Grade::T);
    assert_eq!(rating.score, 0);
    assert_eq!(rating.certificate_score, 0);
    assert_eq!(
        rating.warnings,
        [
            "Certificate extendedKeyUsage does not permit TLS server authentication - certificate not trusted (grade T)"
        ]
    );

    cert.hostname_match = true;
    assert_eq!(
        RatingCalculator::calculate_certificate_score(Some(&cert)),
        0
    );
}

#[test]
fn anonymous_key_exchange_grades_f_like_ssl_labs() {
    let mut adh = suite("ADH-AES128-SHA", "AES(128)");
    adh.iana_name = "TLS_DH_anon_WITH_AES_128_CBC_SHA".to_string();
    adh.key_exchange = "DH".to_string();
    adh.authentication = "None".to_string();
    let mut aecdh = suite("AECDH-AES256-SHA", "AES(256)");
    aecdh.iana_name = "TLS_ECDH_anon_WITH_AES_256_CBC_SHA".to_string();
    aecdh.authentication = "None".to_string();
    // The IANA name alone also marks a suite anonymous.
    let mut by_name = suite("ADH-AES256-GCM-SHA384", "AESGCM(256)");
    by_name.iana_name = "TLS_DH_anon_WITH_AES_256_GCM_SHA384".to_string();
    let aes = suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)");
    assert!(adh.is_anonymous() && aecdh.is_anonymous() && by_name.is_anonymous());
    assert!(!aes.is_anonymous());

    for anonymous in [adh, aecdh, by_name] {
        let rating = graded(
            &[Protocol::TLS12, Protocol::TLS13],
            &[(Protocol::TLS12, aes.clone()), (Protocol::TLS12, anonymous)],
        );
        assert_eq!(rating.grade, Grade::F, "{rating:?}");
        assert_eq!(rating.score, 0);
        assert_eq!(rating.key_exchange_score, 0);
        assert!(rating.warnings[0].contains("Anonymous"), "{rating:?}");
    }
}

#[test]
fn missing_secure_renegotiation_caps_at_a_minus() {
    let strong = ciphers_with_counts(CipherCounts {
        total: 2,
        forward_secrecy: 2,
        aead: 2,
        high_strength: 2,
        ..Default::default()
    });
    let protocols = |secure_renegotiation| {
        vec![
            ProtocolTestResult {
                secure_renegotiation,
                ..protocol_result(Protocol::TLS12, false, 2)
            },
            protocol_result(Protocol::TLS13, true, 2),
        ]
    };
    let warning = "Secure renegotiation (RFC 5746) not supported - grade capped at A-";

    let missing = RatingCalculator::calculate(&protocols(Some(false)), &strong, None, &[]);
    assert_eq!(missing.grade, Grade::AMinus);
    assert!(missing.warnings.iter().any(|w| w == warning));

    // Supported or not measured: no cap.
    for secure_renegotiation in [Some(true), None] {
        let rating =
            RatingCalculator::calculate(&protocols(secure_renegotiation), &strong, None, &[]);
        assert_eq!(rating.grade, Grade::A, "{secure_renegotiation:?}");
        assert!(rating.warnings.iter().all(|w| w != warning));
    }
}

#[test]
fn certificate_trust_overrides_the_unconditional_f() {
    // SSL Labs grades an untrusted certificate T and a name mismatch M
    // whatever the configuration; the F is its gradeTrustIgnored.
    let untrusted = ValidationResult {
        verified_path: None,
        trust_chain_valid: false,
        ..valid_certificate()
    };
    let mismatch = ValidationResult {
        verified_path: None,
        hostname_match: false,
        ..valid_certificate()
    };
    let null_ciphers = ciphers_with_counts(CipherCounts {
        total: 1,
        null_ciphers: 1,
        ..Default::default()
    });
    let mut adh = suite("ADH-AES128-SHA", "AES(128)");
    adh.authentication = "None".to_string();
    let anonymous = HashMap::from([(
        Protocol::TLS12,
        ProtocolCipherSummary {
            supported_ciphers: vec![adh],
            counts: CipherCounts {
                total: 1,
                high_strength: 1,
                ..Default::default()
            },
            ..null_ciphers[&Protocol::TLS12].clone()
        },
    )]);
    let sslv2 = vec![
        protocol_result(Protocol::SSLv2, false, 1),
        protocol_result(Protocol::TLS12, true, 1),
    ];
    let tls12 = vec![protocol_result(Protocol::TLS12, true, 1)];
    for (protocols, ciphers, warning) in [
        (&sslv2, &HashMap::new(), "SSLv2"),
        (&tls12, &null_ciphers, "NULL"),
        (&tls12, &anonymous, "Anonymous"),
    ] {
        for (certificate, expected) in [
            (Some(&untrusted), Grade::T),
            (Some(&mismatch), Grade::M),
            (Some(&valid_certificate()), Grade::F),
            (None, Grade::F),
        ] {
            let rating = RatingCalculator::calculate(protocols, ciphers, certificate, &[]);
            assert_eq!((rating.grade, rating.score), (expected, 0), "{warning}");
            assert!(rating.warnings[0].contains(warning), "{rating:?}");
        }
    }
}

#[test]
fn category_scores_follow_the_rating_guide_tables() {
    // TLS 1.0-1.3, AES-128/256, RSA 2048 with 1024-bit DH parameters: the
    // guide gives protocol (100 + 90) / 2 = 95, key exchange 80 (the DH
    // parameters bound it) and cipher (100 + 80) / 2 = 90, 28 + 24 + 36 = 88.
    let protocols: Vec<_> = [
        Protocol::TLS10,
        Protocol::TLS11,
        Protocol::TLS12,
        Protocol::TLS13,
    ]
    .into_iter()
    .map(supported_protocol)
    .collect();
    let mut aes256 = suite("DHE-RSA-AES256-GCM-SHA384", "AESGCM");
    aes256.bits = 256;
    let mut ciphers = ciphers_with_counts(CipherCounts::default());
    ciphers
        .get_mut(&Protocol::TLS12)
        .expect("TLS 1.2 summary")
        .supported_ciphers = vec![suite("DHE-RSA-AES128-GCM-SHA256", "AESGCM"), aes256];
    let sizes = KeyExchangeSizes {
        certificate_key_bits: Some(2048),
        dh_bits: Some(1024),
        group_bits: None,
        debian_weak_key: false,
    };
    let rating =
        RatingCalculator::calculate_with_key_sizes(&protocols, &ciphers, None, &[], &sizes);
    assert_eq!(rating.protocol_score, 95);
    assert_eq!(rating.key_exchange_score, 80);
    assert_eq!(rating.cipher_strength_score, 90);
    // 88 before the TLS 1.0/1.1 cap (B, score 79 at most).
    assert_eq!(rating.score, 79);
    assert_eq!(rating.grade, Grade::B);

    let without_sizes = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);
    assert_eq!(without_sizes.key_exchange_score, 100);
}

#[test]
fn early_f_lists_every_reason_and_every_other_cap() {
    // SSL 2.0 + SSL 3.0 + TLS 1.2 (no TLS 1.3) with NULL and RC4 suites: SSL
    // Labs lists every reason the grade is F and every cap that would apply.
    let protocols: Vec<_> = [Protocol::SSLv2, Protocol::SSLv3, Protocol::TLS12]
        .into_iter()
        .map(supported_protocol)
        .collect();
    let mut ciphers = ciphers_with_counts(CipherCounts {
        total: 2,
        null_ciphers: 1,
        ..Default::default()
    });
    ciphers
        .get_mut(&Protocol::TLS12)
        .expect("TLS 1.2 summary")
        .supported_ciphers = vec![suite("NULL-SHA", "NULL"), suite("RC4-SHA", "RC4")];
    let rating = RatingCalculator::calculate(&protocols, &ciphers, None, &[]);
    assert_eq!((rating.grade, rating.score), (Grade::F, 0));
    assert_eq!(
        rating.warnings,
        [
            "SSLv2 supported - grade F",
            "NULL or EXPORT ciphers supported - grade F",
            "TLS 1.3 not supported - grade capped at A-",
            "SSL 3.0 supported - grade capped at C",
            "RC4 used with TLS 1.1 or newer - grade capped at C",
            "Forward secrecy not supported - grade capped at B",
            "No AEAD cipher suites supported - grade capped at B",
        ]
    );

    // Under T the F reasons say they are the trust-ignored grade.
    let untrusted = ValidationResult {
        verified_path: None,
        trust_chain_valid: false,
        ..valid_certificate()
    };
    let rating = RatingCalculator::calculate(&protocols, &ciphers, Some(&untrusted), &[]);
    assert_eq!(rating.grade, Grade::T);
    assert_eq!(
        rating.warnings[..2],
        [
            "SSLv2 supported - grade F if certificate issues are ignored",
            "NULL or EXPORT ciphers supported - grade F if certificate issues are ignored",
        ]
    );
}

#[test]
fn suites_weaker_than_112_bits_grade_f() {
    // Rating guide 2009n: an explicit penalty for suites weaker than 112
    // bits, because a 56-bit DES suite next to AES-256 still averaged an A.
    let aes = crate::ciphers::CipherSuite {
        bits: 256,
        ..suite("ECDHE-RSA-AES256-GCM-SHA384", "AESGCM(256)")
    };
    let des = crate::ciphers::CipherSuite {
        bits: 56,
        ..suite("EDH-RSA-DES-CBC-SHA", "DES(56)")
    };
    let tdes = crate::ciphers::CipherSuite {
        bits: 168,
        ..suite("DES-CBC3-SHA", "3DES(168)")
    };
    let protocols = [Protocol::TLS12, Protocol::TLS13];
    let weak = graded(
        &protocols,
        &[(Protocol::TLS12, aes.clone()), (Protocol::TLS12, des)],
    );
    assert_eq!(weak.grade, Grade::F, "{weak:?}");
    assert!(
        weak.warnings
            .contains(&"Cipher suites weaker than 112 bits supported - grade F".to_string()),
        "{weak:?}"
    );

    // 3DES (168-bit key) and the suites already failed as EXPORT or NULL
    // are not counted again.
    let export = crate::ciphers::CipherSuite {
        bits: 40,
        export: true,
        ..suite("EXP-RC4-MD5", "RC4(40)")
    };
    let null = crate::ciphers::CipherSuite {
        bits: 0,
        ..suite("NULL-SHA", "None")
    };
    for other in [tdes, export, null] {
        let rating = graded(
            &protocols,
            &[(Protocol::TLS12, aes.clone()), (Protocol::TLS12, other)],
        );
        assert!(
            !rating.warnings.iter().any(|w| w.contains("112 bits")),
            "{rating:?}"
        );
    }
}

#[test]
fn ssl3_caps_at_c_only_when_a_cbc_suite_allows_poodle() {
    // Rating guide 2009h caps SSL 3.0 at B; 2009g caps POODLE at C, and
    // POODLE needs a CBC suite on SSL 3.0. SSL 3.0 with only RC4 (and a
    // TLS 1.2/1.3 server otherwise clean) is the RC4 and SSL 3.0 B.
    let aes = suite("ECDHE-RSA-AES128-GCM-SHA256", "AESGCM(128)");
    let rc4 = suite("RC4-SHA", "RC4(128)");
    let cbc = suite("AES128-SHA", "AES(128)");
    let protocols = [Protocol::SSLv3, Protocol::TLS12, Protocol::TLS13];
    let rc4_only = graded(
        &protocols,
        &[
            (Protocol::TLS12, aes.clone()),
            (Protocol::SSLv3, rc4.clone()),
        ],
    );
    assert_eq!(rc4_only.grade, Grade::B, "{rc4_only:?}");
    assert!(
        rc4_only
            .warnings
            .contains(&"SSL 3.0 supported - grade capped at B".to_string()),
        "{rc4_only:?}"
    );

    let with_cbc = graded(
        &protocols,
        &[
            (Protocol::TLS12, aes.clone()),
            (Protocol::SSLv3, rc4.clone()),
            (Protocol::SSLv3, cbc),
        ],
    );
    assert_eq!(with_cbc.grade, Grade::C, "{with_cbc:?}");

    // An incomplete SSL 3.0 list does not rule POODLE out.
    let protocol_results: Vec<_> = protocols
        .iter()
        .map(|protocol| protocol_result(*protocol, false, 1))
        .collect();
    let mut ciphers = HashMap::new();
    for (protocol, cipher) in [(Protocol::TLS12, aes), (Protocol::SSLv3, rc4)] {
        let mut summary = ciphers_with_counts(CipherCounts::default())
            .remove(&Protocol::TLS12)
            .expect("summary");
        summary.protocol = protocol;
        summary.supported_ciphers = vec![cipher];
        summary.failed_probes = usize::from(protocol == Protocol::SSLv3);
        ciphers.insert(protocol, summary);
    }
    let incomplete = RatingCalculator::calculate(&protocol_results, &ciphers, None, &[]);
    assert!(
        incomplete
            .warnings
            .contains(&"SSL 3.0 supported - grade capped at C".to_string()),
        "{incomplete:?}"
    );
}

#[test]
fn a_debian_weak_key_grades_f() {
    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let sizes = KeyExchangeSizes {
        certificate_key_bits: Some(2048),
        debian_weak_key: true,
        ..KeyExchangeSizes::default()
    };
    let rating =
        RatingCalculator::calculate_with_key_sizes(&protocols, &HashMap::new(), None, &[], &sizes);
    assert_eq!((rating.grade, rating.score), (Grade::F, 0));
    assert_eq!(rating.key_exchange_score, 0);
    assert_eq!(
        rating.warnings,
        ["Certificate key is a Debian OpenSSL weak key (CVE-2008-0166) - grade F"]
    );
}

#[test]
fn an_md5_certificate_signature_grades_f() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};
    // Rating guide 2009e: MD5 certificate signatures are insecure (F). With
    // trust ignored the certificate is otherwise valid; SHA-1 (High) only
    // affects trust (T), so it adds no F.
    let protocols = [
        protocol_result(Protocol::TLS12, false, 1),
        protocol_result(Protocol::TLS13, true, 1),
    ];
    let with_signature = |severity| ValidationResult {
        verified_path: None,
        issues: vec![ValidationIssue {
            severity,
            issue_type: IssueType::WeakSignature,
            description: "signature".to_string(),
        }],
        ..valid_certificate()
    };
    let md5 = with_signature(IssueSeverity::Critical);
    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&md5), &[]);
    assert_eq!(rating.grade, Grade::F, "{rating:?}");
    assert_eq!(
        rating.warnings,
        ["Insecure certificate signature (MD2/MD4/MD5) - grade F"]
    );
    let sha1 = with_signature(IssueSeverity::High);
    let rating = RatingCalculator::calculate(&protocols, &HashMap::new(), Some(&sha1), &[]);
    assert!(rating.grade > Grade::B, "{rating:?}");
}

#[test]
fn every_grade_warning_under_a_certificate_grade_is_the_trust_ignored_grade() {
    // Under T (and M, Unverified) the grade shown is the certificate's, so
    // every F reason and cap must say it is the grade with certificate
    // issues ignored, never a plain "grade F" that contradicts the T.
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    let bits = |bits, name: &str, encryption: &str| crate::ciphers::CipherSuite {
        bits,
        ..suite(name, encryption)
    };
    let summary = |suites: Vec<crate::ciphers::CipherSuite>| {
        let mut ciphers = ciphers_with_counts(CipherCounts {
            total: 2,
            null_ciphers: 1,
            ..Default::default()
        });
        let tls12 = ciphers.get_mut(&Protocol::TLS12).expect("TLS 1.2 summary");
        tls12.preferred_cipher = suites
            .iter()
            .find(|cipher| cipher.uses_64_bit_block())
            .cloned();
        tls12.supported_ciphers = suites;
        ciphers
    };
    let key_issue = |issue_type, severity| ValidationIssue {
        severity,
        issue_type,
        description: "fixture".to_string(),
    };
    let untrusted = |issues| ValidationResult {
        verified_path: None,
        trust_chain_valid: false,
        issues,
        ..valid_certificate()
    };
    let mismatched = ValidationResult {
        verified_path: None,
        hostname_match: false,
        ..valid_certificate()
    };
    let scenarios = [
        // SSL 2.0/3.0 only, RC4-only and anonymous suites.
        (
            vec![Protocol::SSLv2, Protocol::SSLv3],
            summary(vec![crate::ciphers::CipherSuite {
                authentication: "None".to_string(),
                ..suite("ADH-RC4-MD5", "RC4")
            }]),
            untrusted(vec![key_issue(
                IssueType::ShortKeyLength,
                IssueSeverity::Critical,
            )]),
        ),
        // Weak and 64-bit suites with TLS 1.0-1.2, weak key, RC4 with TLS 1.2.
        (
            vec![Protocol::TLS10, Protocol::TLS12],
            summary(vec![
                bits(256, "ECDHE-RSA-AES256-GCM-SHA384", "AESGCM(256)"),
                bits(56, "EDH-RSA-DES-CBC-SHA", "DES(56)"),
                bits(168, "DES-CBC3-SHA", "3DES(168)"),
                suite("RC4-SHA", "RC4"),
            ]),
            untrusted(vec![key_issue(
                IssueType::ShortKeyLength,
                IssueSeverity::High,
            )]),
        ),
        (
            vec![Protocol::TLS12],
            summary(Vec::new()),
            mismatched.clone(),
        ),
    ];
    let vulnerabilities = [
        confirmed(VulnerabilityType::Heartbleed, Severity::Critical),
        confirmed(VulnerabilityType::CRIME, Severity::Medium),
    ];
    let mut seen = Vec::new();
    for (protocols, ciphers, certificate) in scenarios {
        let protocols: Vec<_> = protocols.into_iter().map(supported_protocol).collect();
        let mut rating =
            RatingCalculator::calculate(&protocols, &ciphers, Some(&certificate), &vulnerabilities);
        RatingCalculator::apply_dh_group_cap(
            &mut rating,
            Some(&crate::protocols::intolerance::DhGroupSize::Measured { bits: 512 }),
            &[],
        );
        assert!(matches!(rating.grade, Grade::T | Grade::M));
        for warning in &rating.warnings {
            let graded = warning.contains(" - grade F") || warning.contains(" - grade capped at ");
            assert_eq!(
                graded,
                warning.ends_with(" if certificate issues are ignored"),
                "{warning}"
            );
            seen.push(warning.clone());
        }
    }
    for expected in [
        "SSLv2 supported - grade F",
        "NULL or EXPORT ciphers supported - grade F",
        "Anonymous (unauthenticated) cipher suites supported - grade F",
        "Only RC4 cipher suites supported - grade F",
        "SSL 3.0 is the best protocol supported - grade F",
        "TLS 1.2 not supported - grade capped at C",
        "Insecure certificate key - grade F",
        "Cipher suites weaker than 112 bits supported - grade F",
        "64-bit block cipher (3DES) negotiated with TLS 1.1 or newer - grade capped at C",
        "RC4 used with TLS 1.1 or newer - grade capped at C",
        "TLS 1.0 or TLS 1.1 supported - grade capped at B",
        "Weak certificate key - grade capped at B",
        "Vulnerable to Heartbleed - grade capped at F",
        "Vulnerable to CRIME - grade capped at C",
        "Insecure DH parameters (512 bits) - grade F",
        "TLS 1.3 not supported - grade capped at A-",
    ] {
        let qualified = format!("{expected} if certificate issues are ignored");
        assert!(seen.contains(&qualified), "missing {qualified}: {seen:?}");
    }

    // Idempotent, and warnings that are not a grade are left alone.
    let mut warnings = vec![
        "SSLv2 supported - grade F if certificate issues are ignored".to_string(),
        "DH parameter size could not be measured - grade based on incomplete data".to_string(),
        UNSUPPORTED_KEY_WARNING.to_string(),
    ];
    let before = warnings.clone();
    qualify_grade_warnings(&mut warnings);
    assert_eq!(warnings, before);
}
