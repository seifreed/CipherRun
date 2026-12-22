use super::*;

impl CertificateValidator {
    /// Check key strength
    pub(crate) fn check_key_strength(
        &self,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        if let Some(key_size) = cert.public_key_size {
            let alg = cert.public_key_algorithm.to_lowercase();
            let is_ec = alg.starts_with("ec")
                || alg.contains("ecpublickey")
                || alg.contains("ecdsa")
                || alg == "id-ecpublickey"
                || alg.contains("ed25519")
                || alg.contains("ed448");

            if is_ec {
                // EC keys: below 224 is always a High severity finding regardless of skip_warnings
                if key_size < 224 {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::High,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "Weak EC public key: {} bits (minimum recommended: 224)",
                            key_size
                        ),
                    });
                    return false;
                } else if key_size < 256 && !self.skip_warnings {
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
                            "Insecure public key: {} bits (minimum recommended: 2048)",
                            key_size
                        ),
                    });
                    return false;
                } else if key_size < 2048 {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::High,
                        issue_type: IssueType::ShortKeyLength,
                        description: format!(
                            "Weak public key: {} bits (minimum recommended: 2048)",
                            key_size
                        ),
                    });
                    return false;
                } else if key_size < 3072 && !self.skip_warnings {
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
}
