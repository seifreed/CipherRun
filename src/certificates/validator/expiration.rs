use super::*;

/// Longest validity, in days, that Chrome and Apple platforms accept for a
/// publicly trusted TLS server certificate (CA/Browser Forum limit for
/// certificates issued on or after 2020-09-01). Chrome rejects a longer one
/// with ERR_CERT_VALIDITY_TOO_LONG.
const MAX_PUBLIC_LEAF_VALIDITY_DAYS: i64 = 398;

impl CertificateValidator {
    /// Flag a publicly trusted leaf whose validity period (notAfter minus
    /// notBefore) exceeds 398 days. Chrome applies the limit to every
    /// certificate chaining to a known root (older, longer limits can no
    /// longer matter: such certificates have all expired) and Apple to those
    /// issued since 2020-09-01, so a current one is rejected either way.
    /// Private roots (`--add-ca`) are exempt, as in both clients; an untrusted
    /// path is already reported. Returns `false` when the limit is exceeded.
    pub(crate) fn check_validity_period(
        &self,
        leaf: &CertificateInfo,
        public_anchor: Option<&str>,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        if public_anchor.is_none_or(|anchor| anchor.starts_with(ADDITIONAL_CA_ANCHOR_PREFIX)) {
            return true;
        }
        // Unparseable dates are already reported by `check_expiration`.
        let (Some(not_before), Some(not_after)) = (
            parse_cert_date(&leaf.not_before),
            parse_cert_date(&leaf.not_after),
        ) else {
            return true;
        };
        if not_after - not_before <= chrono::Duration::days(MAX_PUBLIC_LEAF_VALIDITY_DAYS) {
            return true;
        }
        issues.push(ValidationIssue {
            severity: IssueSeverity::High,
            issue_type: IssueType::ValidityTooLong,
            description: format!(
                "Certificate validity period is {} days; Chrome and Apple platforms reject publicly trusted TLS certificates valid for more than {MAX_PUBLIC_LEAF_VALIDITY_DAYS} days",
                (not_after - not_before).num_days()
            ),
        });
        false
    }

    /// Check the validity period of every intermediate certificate in the chain.
    ///
    /// The leaf is checked separately by [`Self::check_expiration`]. A self-signed
    /// root is skipped: its validity is governed by trust-store membership, not by
    /// the presented chain (mirroring how chain signature checks skip the root).
    /// So is a last certificate that is a cross-signed copy of a stored root
    /// (see [`Self::stored_root_copy_anchor`]): clients anchor at the stored
    /// root, which is why the expiry of AddTrust External CA Root (2020) or of
    /// ISRG Root X1 cross-signed by DST Root CA X3 (2024) did not break
    /// browsers that held the newer root.
    ///
    /// Browsers reject a path that contains an expired or not-yet-valid
    /// intermediate, so without this a chain anchored by an expired intermediate
    /// CA would be reported valid. Returns `false` if any intermediate is
    /// outside its validity window or carries an unparseable date (fail-closed).
    pub(crate) fn check_chain_expiration(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let now = Utc::now();
        let mut all_valid = true;

        for cert in self.path_certificates_above_leaf(chain) {
            let (Some(not_before), Some(not_after)) = (
                parse_cert_date(&cert.not_before),
                parse_cert_date(&cert.not_after),
            ) else {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::High,
                    issue_type: IssueType::InvalidDate,
                    description: format!(
                        "Intermediate CA certificate '{}' has an unparseable validity date \
                         (not_before: '{}', not_after: '{}') — treating as invalid.",
                        cert.subject, cert.not_before, cert.not_after
                    ),
                });
                all_valid = false;
                continue;
            };

            if now < not_before {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::NotYetValid,
                    description: format!(
                        "Intermediate CA certificate '{}' is not yet valid (valid from: {})",
                        cert.subject, cert.not_before
                    ),
                });
                all_valid = false;
            } else if now > not_after {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::Expired,
                    description: format!(
                        "Intermediate CA certificate '{}' has expired (valid until: {})",
                        cert.subject, cert.not_after
                    ),
                });
                all_valid = false;
            }
        }

        all_valid
    }

    /// Check certificate expiration
    pub(crate) fn check_expiration(
        &self,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let now = Utc::now();

        // Parse not_before date using the helper function
        // Fail-closed: unparseable dates are treated as invalid to prevent
        // bypassing expiration checks with malformed date formats.
        let Some(not_before) = parse_cert_date(&cert.not_before) else {
            issues.push(ValidationIssue {
                severity: IssueSeverity::High,
                issue_type: IssueType::InvalidDate,
                description: format!(
                    "Certificate date format could not be parsed (not_before: '{}'). \
                     Treating as invalid — unparseable dates cannot be trusted.",
                    cert.not_before
                ),
            });
            return false;
        };

        // Parse not_after date using the helper function
        let Some(not_after) = parse_cert_date(&cert.not_after) else {
            issues.push(ValidationIssue {
                severity: IssueSeverity::High,
                issue_type: IssueType::InvalidDate,
                description: format!(
                    "Certificate date format could not be parsed (not_after: '{}'). \
                     Treating as invalid — unparseable dates cannot be trusted.",
                    cert.not_after
                ),
            });
            return false;
        };

        // Check if certificate is not yet valid
        if now < not_before {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::NotYetValid,
                description: format!(
                    "Certificate not yet valid (valid from: {})",
                    cert.not_before
                ),
            });
            return false;
        }

        // Check if certificate has expired
        if now > not_after {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::Expired,
                description: format!("Certificate expired (valid until: {})", cert.not_after),
            });
            return false;
        }

        // Check if certificate expires soon (within 30 days)
        let days_until_expiry = (not_after - now).num_days();
        if days_until_expiry <= 30 && !self.skip_warnings {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Medium,
                issue_type: IssueType::ExpiringSoon,
                description: format!(
                    "Certificate expires soon ({} days remaining)",
                    days_until_expiry
                ),
            });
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
    fn test_expiration_checks() {
        let validator = CertificateValidator::new("example.com".to_string());

        for (case, start_days, end_days, expected) in [
            ("not yet valid", 10, 375, IssueType::NotYetValid),
            ("expired", -375, -10, IssueType::Expired),
        ] {
            let mut issues = Vec::new();
            let start = (Utc::now() + chrono::Duration::days(start_days))
                .format("%Y-%m-%d %H:%M:%S +0000")
                .to_string();
            let end = (Utc::now() + chrono::Duration::days(end_days))
                .format("%Y-%m-%d %H:%M:%S +0000")
                .to_string();
            let cert = base_cert(start, end);

            assert!(!validator.check_expiration(&cert, &mut issues), "{case}");
            assert!(issues.iter().any(|i| i.issue_type == expected), "{case}");
        }
    }

    #[test]
    fn test_chain_expiration_flags_expired_intermediate_but_not_self_signed_root() {
        use crate::certificates::parser::CertificateChain;

        let validator = CertificateValidator::new("example.com".to_string());

        // Leaf (index 0) is checked by check_expiration, not here.
        let leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2099-01-01 00:00:00 +0000".to_string(),
        );

        // Intermediate: expired (not_after in the past) — must be flagged.
        let mut intermediate = base_cert(
            "2020-01-01 00:00:00 +0000".to_string(),
            "2021-01-01 00:00:00 +0000".to_string(),
        );
        intermediate.subject = "CN=Intermediate CA".to_string();
        intermediate.issuer = "CN=Root CA".to_string();

        // Root: self-signed and also expired — must NOT be flagged (trust is by
        // store membership, mirroring the chain signature-algorithm check).
        let mut root = base_cert(
            "2020-01-01 00:00:00 +0000".to_string(),
            "2021-01-01 00:00:00 +0000".to_string(),
        );
        root.subject = "CN=Root CA".to_string();
        root.issuer = "CN=Root CA".to_string();

        let chain = CertificateChain {
            certificates: vec![leaf, intermediate, root],
            chain_length: 3,
            chain_size_bytes: 0,
        };

        let mut issues = Vec::new();
        let ok = validator.check_chain_expiration(&chain, &mut issues);

        assert!(!ok, "an expired intermediate must invalidate the chain");
        let expired: Vec<_> = issues
            .iter()
            .filter(|i| matches!(i.issue_type, IssueType::Expired))
            .collect();
        assert_eq!(
            expired.len(),
            1,
            "exactly the expired intermediate should be flagged, not the self-signed root"
        );
        assert!(expired[0].description.contains("Intermediate"));
    }

    #[test]
    fn test_chain_expiration_accepts_valid_intermediate_and_ignores_root_expiry() {
        use crate::certificates::parser::CertificateChain;

        let leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2099-01-01 00:00:00 +0000".to_string(),
        );
        let mut intermediate = base_cert(
            "2020-01-01 00:00:00 +0000".to_string(),
            "2030-01-01 00:00:00 +0000".to_string(),
        );
        intermediate.subject = "CN=Intermediate CA".to_string();
        intermediate.issuer = "CN=Root CA".to_string();
        let mut root = base_cert(
            "2020-01-01 00:00:00 +0000".to_string(),
            "2021-01-01 00:00:00 +0000".to_string(),
        );
        root.subject = "CN=Root CA".to_string();
        root.issuer = "CN=Root CA".to_string();
        let chain = CertificateChain {
            certificates: vec![leaf, intermediate, root],
            chain_length: 3,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        assert!(
            CertificateValidator::new("example.com".to_string())
                .check_chain_expiration(&chain, &mut issues)
        );
        assert!(issues.is_empty());
    }

    #[test]
    fn test_expiration_with_invalid_dates_returns_false() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        let cert = base_cert("invalid".to_string(), "also invalid".to_string());
        // Fail-closed: unparseable dates should return false (invalid)
        assert!(!validator.check_expiration(&cert, &mut issues));
        // Should have high-severity issues about unparseable dates
        assert!(!issues.is_empty());
        assert!(
            issues
                .iter()
                .any(|i| matches!(i.issue_type, IssueType::InvalidDate)
                    && i.description.contains("could not be parsed"))
        );
    }

    #[test]
    fn test_expiration_warns_soon_but_skip_warnings_suppresses_warning() {
        let soon = (Utc::now() + chrono::Duration::days(15))
            .format("%Y-%m-%d %H:%M:%S +0000")
            .to_string();
        let valid = (Utc::now() - chrono::Duration::days(365))
            .format("%Y-%m-%d %H:%M:%S +0000")
            .to_string();
        let cert = base_cert(valid, soon);

        let mut issues = Vec::new();
        assert!(
            CertificateValidator::new("example.com".to_string())
                .check_expiration(&cert, &mut issues)
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::ExpiringSoon)
        );

        let mut issues = Vec::new();
        assert!(
            CertificateValidator::with_skip_warnings("example.com".to_string(), true)
                .check_expiration(&cert, &mut issues)
        );
        assert!(issues.is_empty());
    }

    #[test]
    fn test_expiration_reports_each_unparseable_date_independently() {
        let validator = CertificateValidator::new("example.com".to_string());
        let valid_start = (Utc::now() - chrono::Duration::days(365))
            .format("%Y-%m-%d %H:%M:%S +0000")
            .to_string();
        let valid_end = (Utc::now() + chrono::Duration::days(365))
            .format("%Y-%m-%d %H:%M:%S +0000")
            .to_string();

        for cert in [
            base_cert("invalid".to_string(), valid_end),
            base_cert(valid_start, "invalid".to_string()),
        ] {
            let mut issues = Vec::new();
            assert!(!validator.check_expiration(&cert, &mut issues));
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].issue_type, IssueType::InvalidDate);
        }
    }

    #[test]
    fn test_chain_expiration_rejects_unparseable_and_future_intermediates() {
        use crate::certificates::parser::CertificateChain;

        let leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2099-01-01 00:00:00 +0000".to_string(),
        );
        let mut invalid = base_cert(
            "invalid".to_string(),
            "2099-01-01 00:00:00 +0000".to_string(),
        );
        invalid.subject = "CN=Invalid Intermediate".to_string();
        invalid.issuer = "CN=Root CA".to_string();
        let mut future = base_cert(
            "2099-01-01 00:00:00 +0000".to_string(),
            "2100-01-01 00:00:00 +0000".to_string(),
        );
        future.subject = "CN=Future Intermediate".to_string();
        future.issuer = "CN=Root CA".to_string();

        let chain = CertificateChain {
            certificates: vec![leaf, invalid, future],
            chain_length: 3,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();
        assert!(
            !CertificateValidator::new("example.com".to_string())
                .check_chain_expiration(&chain, &mut issues)
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::InvalidDate)
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::NotYetValid)
        );
    }

    #[test]
    fn publicly_trusted_leaf_valid_for_more_than_398_days_is_rejected() {
        let validator = CertificateValidator::new("example.com".to_string());
        let leaf = |days: i64| {
            let start = Utc::now() - chrono::Duration::days(10);
            base_cert(
                start.format("%Y-%m-%d %H:%M:%S +0000").to_string(),
                (start + chrono::Duration::days(days))
                    .format("%Y-%m-%d %H:%M:%S +0000")
                    .to_string(),
            )
        };
        let public = Some("Mozilla");
        let mut issues = Vec::new();

        // Exactly 398 days is the limit (Chrome: `duration > 398 days`).
        assert!(validator.check_validity_period(&leaf(398), public, &mut issues));
        assert!(issues.is_empty());

        assert!(!validator.check_validity_period(&leaf(399), public, &mut issues));
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].issue_type, IssueType::ValidityTooLong);
        assert_eq!(issues[0].severity, IssueSeverity::High);
        assert!(issues[0].description.contains("399 days"));

        // Private anchors and untrusted paths are exempt; bad dates are
        // reported by the expiration check instead.
        issues.clear();
        let private = Some("Additional CA (/etc/ca.pem)");
        assert!(validator.check_validity_period(&leaf(825), private, &mut issues));
        assert!(validator.check_validity_period(&leaf(825), None, &mut issues));
        let unparseable = base_cert("garbage".to_string(), "garbage".to_string());
        assert!(validator.check_validity_period(&unparseable, public, &mut issues));
        assert!(issues.is_empty());
    }
}
