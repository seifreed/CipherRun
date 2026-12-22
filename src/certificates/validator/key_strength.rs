use super::*;

impl CertificateValidator {
    /// Check key strength
    pub(crate) fn check_key_strength(
        &self,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        self.check_key_strength_labeled(cert, None, issues) & check_rsa_exponent(cert, issues)
    }

    /// Check the key of every intermediate on the issuance path against the
    /// leaf thresholds. A weak CA key lets an attacker forge any certificate
    /// below it, so it weakens the path exactly like a weak leaf key; NSS and
    /// Chrome reject RSA keys under 1024 bits anywhere in the chain. The
    /// "3072+ recommended" advisory is leaf-only: 2048-bit CA keys are the
    /// norm. Self-issued roots and stored-root copies are skipped (their trust
    /// comes from the store).
    pub(crate) fn check_chain_key_strength(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let mut all_ok = true;
        for cert in self.path_certificates_above_leaf(chain) {
            all_ok &= self.check_key_strength_labeled(cert, Some(&cert.subject), issues);
        }
        all_ok
    }

    /// `intermediate` names the CA certificate when the key is not the leaf's.
    fn check_key_strength_labeled(
        &self,
        cert: &CertificateInfo,
        intermediate: Option<&str>,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let prefix = intermediate
            .map(|subject| format!("Intermediate CA certificate '{subject}': "))
            .unwrap_or_default();
        let advisories = intermediate.is_none() && !self.skip_warnings;
        let family = crate::certificates::parser::PublicKeyFamily::of(&cert.public_key_algorithm);
        // GOST, unknown and DSA keys: no major browser accepts them in
        // WebPKI and CA/B Forum BR 6.1.5 admits only RSA and ECDSA.
        if matches!(
            family,
            crate::certificates::parser::PublicKeyFamily::Other
                | crate::certificates::parser::PublicKeyFamily::Dsa
        ) {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::UnsupportedKeyAlgorithm,
                description: format!(
                    "{prefix}Unsupported public key algorithm '{}': no major browser accepts it, so the certificate is not trusted",
                    cert.public_key_algorithm
                ),
            });
            return false;
        }
        if let Some(key_size) = cert.public_key_size {
            let is_ec = family == crate::certificates::parser::PublicKeyFamily::EllipticCurve;

            if is_ec {
                // EC keys: below 224 is always a High severity finding regardless of skip_warnings
                if key_size < 224 {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::High,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "{prefix}Weak EC public key: {key_size} bits (minimum recommended: 224)"
                        ),
                    });
                    return false;
                } else if key_size < 256 && advisories {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::Low,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "EC key size {} bits is acceptable but 256+ recommended",
                            key_size
                        ),
                    });
                }
            } else {
                // RSA/DSA keys: below 1024 is insecure (Critical; SSL Labs F),
                // below 2048 weak (High; SSL Labs caps at B), regardless of
                // skip_warnings.
                if key_size < 1024 {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::Critical,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "{prefix}Insecure public key: {key_size} bits (minimum recommended: 2048)"
                        ),
                    });
                    return false;
                } else if key_size < 2048 {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::High,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "{prefix}Weak public key: {key_size} bits (minimum recommended: 2048)"
                        ),
                    });
                    return false;
                } else if key_size < 3072 && advisories {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::Low,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "Public key size {} bits is acceptable but 3072+ recommended",
                            key_size
                        ),
                    });
                }
            }
        }
        true
    }
}

/// RSA exponent 1 makes the public-key operation the identity, so the key
/// protects nothing: SSL Labs grades it F (rating guide 2009l, its only
/// exponent rule). `rsa_exponent` is the parser's "e {decimal}" form.
fn check_rsa_exponent(cert: &CertificateInfo, issues: &mut Vec<ValidationIssue>) -> bool {
    if cert.rsa_exponent.as_deref() != Some("e 1") {
        return true;
    }
    issues.push(ValidationIssue {
        severity: IssueSeverity::Critical,
        issue_type: IssueType::InsecureRsaExponent,
        description:
            "Insecure RSA public key: exponent 1 (anyone can forge the server's signatures)"
                .to_string(),
    });
    false
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::test_support::base_cert;
    use super::*;

    #[test]
    fn test_weak_key_detection() {
        let cert = CertificateInfo {
            public_key_size: Some(1024),
            rsa_exponent: Some("e 65537".to_string()),
            expiry_countdown: Some("expires in 1 year".to_string()),
            ..base_cert("2024-01-01".to_string(), "2025-01-01".to_string())
        };

        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        validator.check_key_strength(&cert, &mut issues);

        assert!(!issues.is_empty());
        assert!(matches!(issues[0].issue_type, IssueType::ShortKeyLength));
    }

    #[test]
    fn rsa_exponent_one_is_critical_and_other_exponents_pass() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut cert = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        cert.public_key_size = Some(4096);
        cert.rsa_exponent = Some("e 1".to_string());
        let mut issues = Vec::new();

        assert!(!validator.check_key_strength(&cert, &mut issues));
        assert_eq!(issues.len(), 1);
        assert!(matches!(issues[0].severity, IssueSeverity::Critical));
        assert_eq!(issues[0].issue_type, IssueType::InsecureRsaExponent);
        assert!(issues[0].description.contains("exponent 1"));

        // Only exponent 1 is graded by SSL Labs; "e 17" must not match "e 1".
        for exponent in ["e 65537", "e 3", "e 17", "e 11"] {
            cert.rsa_exponent = Some(exponent.to_string());
            issues.clear();
            assert!(
                validator.check_key_strength(&cert, &mut issues),
                "{exponent}"
            );
            assert!(issues.is_empty(), "{exponent}");
        }
    }

    #[test]
    fn rsa_key_below_1024_bits_is_critical() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut cert = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        cert.public_key_size = Some(512);
        let mut issues = Vec::new();

        assert!(!validator.check_key_strength(&cert, &mut issues));
        assert_eq!(issues.len(), 1);
        assert!(matches!(issues[0].severity, IssueSeverity::Critical));
        assert!(matches!(issues[0].issue_type, IssueType::ShortKeyLength));
        assert!(issues[0].description.contains("512 bits"));
    }

    #[test]
    fn test_key_strength_skip_warnings_still_reports_high() {
        let validator = CertificateValidator::with_skip_warnings("example.com".to_string(), true);
        let mut issues = Vec::new();

        let mut cert = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        cert.public_key_size = Some(1024);

        validator.check_key_strength(&cert, &mut issues);
        // skip_warnings must NOT suppress High-severity key weakness findings
        assert!(!issues.is_empty());
        assert!(
            issues
                .iter()
                .any(|i| matches!(i.severity, IssueSeverity::High))
        );
    }

    #[test]
    fn test_ec_key_strength_boundaries_follow_warning_policy() {
        let mut weak_ec = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        weak_ec.public_key_algorithm = "id-ecPublicKey".to_string();
        weak_ec.public_key_size = Some(192);
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        assert!(!validator.check_key_strength(&weak_ec, &mut issues));
        assert!(issues.iter().any(|issue| {
            matches!(issue.severity, IssueSeverity::High)
                && matches!(issue.issue_type, IssueType::ShortKeyLength)
        }));

        let mut acceptable_ec = weak_ec.clone();
        acceptable_ec.public_key_size = Some(224);
        issues.clear();
        assert!(validator.check_key_strength(&acceptable_ec, &mut issues));
        assert!(issues.iter().any(|issue| {
            matches!(issue.severity, IssueSeverity::Low)
                && matches!(issue.issue_type, IssueType::ShortKeyLength)
        }));

        let quiet_validator =
            CertificateValidator::with_skip_warnings("example.com".to_string(), true);
        issues.clear();
        assert!(quiet_validator.check_key_strength(&acceptable_ec, &mut issues));
        assert!(issues.is_empty());
    }

    #[test]
    fn test_key_strength_skip_warnings_suppresses_low() {
        let validator = CertificateValidator::with_skip_warnings("example.com".to_string(), true);
        let mut issues = Vec::new();

        let mut cert = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        // 2048-bit RSA is acceptable but below the 3072 recommendation (Low severity)
        cert.public_key_size = Some(2048);

        validator.check_key_strength(&cert, &mut issues);
        assert!(issues.is_empty(), "Low-severity advisory should be skipped");
    }

    /// Real openssl-issued keys: an RSA-PSS key is held to the RSA
    /// thresholds (it used to have no size and escaped them), and EdDSA keys
    /// are curve-sized keys that need no advisory.
    #[test]
    fn pss_and_eddsa_keys_are_judged_by_their_family() {
        let parse = |der: &[u8]| {
            crate::certificates::parser::CertificateParser::parse_certificate(der).unwrap()
        };
        let validator = CertificateValidator::new("example.com".to_string());
        let pss = parse(include_bytes!(
            "../../../fixtures/certificates/public-key/rsa-pss-2048.der"
        ));
        let mut issues = Vec::new();
        assert!(validator.check_key_strength(&pss, &mut issues));
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].severity, IssueSeverity::Low);
        assert!(issues[0].description.contains("2048"), "{issues:?}");

        let mut weak_pss = pss.clone();
        weak_pss.public_key_size = Some(1024);
        let mut issues = Vec::new();
        validator.check_key_strength(&weak_pss, &mut issues);
        assert_eq!(issues[0].severity, IssueSeverity::High);

        for der in [
            &include_bytes!("../../../fixtures/certificates/signature/ed25519.der")[..],
            &include_bytes!("../../../fixtures/certificates/signature/ed448.der")[..],
        ] {
            let mut issues = Vec::new();
            assert!(validator.check_key_strength(&parse(der), &mut issues));
            assert!(issues.is_empty(), "{issues:?}");
        }
    }

    #[test]
    fn missing_key_size_does_not_create_a_strength_finding() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut cert = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        cert.public_key_size = None;
        let mut issues = Vec::new();

        assert!(validator.check_key_strength(&cert, &mut issues));
        assert!(issues.is_empty());
    }

    /// An X25519 certificate whose key OID is rewritten to the unassigned
    /// 1.3.101.127: it parses (f3e331cd) with the OID as its algorithm.
    fn unknown_key_certificate() -> CertificateInfo {
        use openssl::pkey::PKey;
        let key = PKey::generate_x25519().unwrap();
        let signer = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_pubkey(&key).unwrap();
        let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        builder.set_not_before(&now).unwrap();
        builder.set_not_after(&now).unwrap();
        builder
            .sign(&signer, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let mut der = builder.build().to_der().unwrap();
        let x25519_oid = [0x06, 0x03, 0x2b, 0x65, 0x6e];
        let offset = der
            .windows(x25519_oid.len())
            .position(|window| window == x25519_oid)
            .unwrap();
        der[offset + 4] = 0x7f;
        crate::certificates::parser::CertificateParser::parse_certificate(&der).unwrap()
    }

    /// GOST and unrecognised keys are unusable by every major browser, so
    /// they raise a Critical UnsupportedKeyAlgorithm issue on the leaf and on
    /// intermediates, even with --skip-warnings. Post-quantum keys (FIPS 204/
    /// 205) have no size and raise nothing.
    #[test]
    fn unsupported_key_algorithms_are_critical_and_post_quantum_keys_pass() {
        let validator = CertificateValidator::with_skip_warnings("example.com".to_string(), true);
        let unknown = unknown_key_certificate();
        assert_eq!(unknown.public_key_algorithm, "1.3.101.127");
        let gost = CertificateInfo {
            public_key_algorithm: "gost2012_256".to_string(),
            public_key_size: None,
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            )
        };
        let dsa = crate::certificates::parser::CertificateParser::parse_certificate(
            include_bytes!("../../../fixtures/certificates/public-key/dsa-2048.der"),
        )
        .unwrap();
        assert_eq!(dsa.public_key_size, Some(2048));
        for (cert, name) in [
            (&unknown, "1.3.101.127"),
            (&gost, "gost2012_256"),
            (&dsa, "dsaEncryption"),
        ] {
            let mut issues = Vec::new();
            assert!(!validator.check_key_strength(cert, &mut issues));
            assert_eq!(issues.len(), 1, "{issues:?}");
            assert_eq!(issues[0].severity, IssueSeverity::Critical);
            assert_eq!(issues[0].issue_type, IssueType::UnsupportedKeyAlgorithm);
            assert!(issues[0].description.contains(name), "{issues:?}");
            assert!(!issues[0].description.starts_with("Intermediate"));
        }

        let leaf = CertificateInfo {
            subject: "CN=leaf".to_string(),
            issuer: "CN=GOST CA".to_string(),
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            )
        };
        let gost_ca = CertificateInfo {
            subject: "CN=GOST CA".to_string(),
            issuer: "CN=Root".to_string(),
            ..gost.clone()
        };
        let chain = CertificateChain {
            certificates: vec![leaf, gost_ca],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();
        assert!(!validator.check_chain_key_strength(&chain, &mut issues));
        assert_eq!(issues[0].issue_type, IssueType::UnsupportedKeyAlgorithm);
        assert!(
            issues[0]
                .description
                .starts_with("Intermediate CA certificate 'CN=GOST CA': Unsupported"),
            "{issues:?}"
        );

        let mldsa = crate::certificates::parser::CertificateParser::parse_certificate(
            include_bytes!("../parser/testdata/mldsa65-leaf.der"),
        )
        .unwrap();
        let mut issues = Vec::new();
        assert!(validator.check_key_strength(&mldsa, &mut issues));
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn intermediate_keys_on_the_path_are_held_to_the_leaf_thresholds() {
        let cert = |subject: &str, issuer: &str, alg: &str, bits: usize| CertificateInfo {
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            public_key_algorithm: alg.to_string(),
            public_key_size: Some(bits),
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2035-01-01 00:00:00 +0000".to_string(),
            )
        };
        let chain = CertificateChain {
            certificates: vec![
                cert("CN=leaf", "CN=Weak RSA", "rsaEncryption", 2048),
                cert("CN=Weak RSA", "CN=Tiny RSA", "rsaEncryption", 1024),
                cert("CN=Tiny RSA", "CN=Small EC", "rsaEncryption", 512),
                cert("CN=Small EC", "CN=Fine", "id-ecPublicKey", 192),
                cert("CN=Fine", "CN=Root", "rsaEncryption", 2048),
                // A self-issued root is anchored by the store: never checked.
                cert("CN=Root", "CN=Root", "rsaEncryption", 512),
            ],
            chain_length: 6,
            chain_size_bytes: 0,
        };
        let validator = CertificateValidator::new("leaf".to_string());
        let mut issues = Vec::new();

        assert!(!validator.check_chain_key_strength(&chain, &mut issues));
        let found: Vec<(IssueSeverity, &str)> = issues
            .iter()
            .map(|issue| (issue.severity, issue.description.as_str()))
            .collect();
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(found[0].0, IssueSeverity::High);
        assert!(
            found[0].1.starts_with(
                "Intermediate CA certificate 'CN=Weak RSA': Weak public key: 1024 bits"
            )
        );
        assert_eq!(found[1].0, IssueSeverity::Critical);
        assert!(
            found[1]
                .1
                .contains("'CN=Tiny RSA': Insecure public key: 512 bits")
        );
        assert_eq!(found[2].0, IssueSeverity::High);
        assert!(
            found[2]
                .1
                .contains("'CN=Small EC': Weak EC public key: 192 bits")
        );
        assert!(
            issues
                .iter()
                .all(|i| i.issue_type == IssueType::ShortKeyLength)
        );

        // Strong intermediates pass without the leaf-only 3072/256 advisories.
        let strong = CertificateChain {
            certificates: vec![
                cert("CN=leaf", "CN=EC CA", "rsaEncryption", 4096),
                cert("CN=EC CA", "CN=RSA CA", "id-ecPublicKey", 224),
                cert("CN=RSA CA", "CN=Root", "rsaEncryption", 2048),
            ],
            chain_length: 3,
            chain_size_bytes: 0,
        };
        issues.clear();
        assert!(validator.check_chain_key_strength(&strong, &mut issues));
        assert!(issues.is_empty(), "{issues:?}");

        // validate_chain fails the certificate and carries the issue the
        // rating turns into the SSL Labs key cap.
        let result = validator.validate_chain(&chain).expect("validation");
        assert!(!result.valid);
        assert!(result.issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical && issue.description.contains("'CN=Tiny RSA'")
        }));
    }
}
