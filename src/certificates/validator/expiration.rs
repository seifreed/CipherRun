use super::*;

/// Maximum validity, in days, of a publicly trusted TLS server certificate by
/// issuance date (notBefore): `(effective from, YYYY-MM-DD UTC, max days)`,
/// newest first. These are the CA/Browser Forum Baseline Requirements limits
/// (BR 6.3.2 and the Relevant Dates in BR 1.2.2, including the Ballot SC-081
/// schedule) with the day counts Chrome's `CertVerifyProc::HasTooLongValidity`
/// uses: month limits are read in their most permissive form (60 months =
/// 3 x 365 + 2 x 366 days; 39 months = 366 + 2 x 365 + 31 + 31 + 30 days) and
/// certificates issued before the BRs took effect get ten years. A
/// certificate is judged only by the limit in force when it was issued.
const PUBLIC_LEAF_VALIDITY_LIMITS: [(&str, i64); 7] = [
    ("2029-03-15", 47),
    ("2027-03-15", 100),
    ("2026-03-15", 200),
    ("2020-09-01", 398),
    ("2018-03-01", 825),
    ("2015-04-01", 366 + 365 + 365 + 31 + 31 + 30),
    ("2012-07-01", 365 * 3 + 366 * 2),
];

/// Ten years (eight of 365 days and two leap years): Chrome's limit for
/// certificates issued before the BR effective date of 2012-07-01.
const PRE_BR_MAX_VALIDITY_DAYS: i64 = 365 * 8 + 366 * 2;

/// The validity limit in force for a certificate issued at `not_before`:
/// `(effective date, max days)`, the date `None` before the BRs.
fn validity_limit_at(not_before: DateTime<Utc>) -> (Option<&'static str>, i64) {
    let issued = not_before.format("%Y-%m-%d").to_string();
    PUBLIC_LEAF_VALIDITY_LIMITS
        .iter()
        .find(|(effective, _)| issued.as_str() >= *effective)
        .map_or((None, PRE_BR_MAX_VALIDITY_DAYS), |(effective, days)| {
            (Some(*effective), *days)
        })
}

impl CertificateValidator {
    /// Flag a publicly trusted leaf whose validity period (notAfter minus
    /// notBefore) exceeds the CA/Browser Forum limit in force on its
    /// notBefore date (see [`PUBLIC_LEAF_VALIDITY_LIMITS`]): 398 days from
    /// 2020-09-01, 200 from 2026-03-15, 100 from 2027-03-15, 47 from
    /// 2029-03-15, and the older 825-day, 39- and 60-month limits before
    /// that, as Chrome and zlint judge them. A certificate issued under a
    /// longer, older limit is not reported. Private roots (`--add-ca`) are
    /// exempt, as in Chrome and Apple; an untrusted path is already reported.
    /// Returns `false` when the limit is exceeded.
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
        let (effective, max_days) = validity_limit_at(not_before);
        if not_after - not_before <= chrono::Duration::days(max_days) {
            return true;
        }
        let issued_under = effective.map_or_else(
            || "before 2012-07-01 (pre-Baseline Requirements)".to_string(),
            |date| format!("on or after {date}"),
        );
        issues.push(ValidationIssue {
            severity: IssueSeverity::High,
            issue_type: IssueType::ValidityTooLong,
            description: format!(
                "Certificate validity period is {} days; publicly trusted TLS certificates issued {issued_under} may be valid for at most {max_days} days (CA/Browser Forum Baseline Requirements 6.3.2), and Chrome rejects longer ones",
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
    fn publicly_trusted_leaf_valid_longer_than_its_issuance_limit_is_rejected() {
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

        // Issued now (after 2026-03-15): 200 days is the limit (Chrome:
        // `duration > 200 days`).
        assert!(validator.check_validity_period(&leaf(200), public, &mut issues));
        assert!(issues.is_empty());

        assert!(!validator.check_validity_period(&leaf(201), public, &mut issues));
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].issue_type, IssueType::ValidityTooLong);
        assert_eq!(issues[0].severity, IssueSeverity::High);
        assert!(issues[0].description.contains("201 days"));
        assert!(issues[0].description.contains("at most 200 days"));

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

    #[test]
    fn validity_limit_follows_the_notbefore_date() {
        let validator = CertificateValidator::new("example.com".to_string());
        let leaf = |not_before: &str, days: i64| {
            let start = parse_cert_date(not_before).expect("test date");
            base_cert(
                not_before.to_string(),
                (start + chrono::Duration::days(days))
                    .format("%Y-%m-%d %H:%M:%S +0000")
                    .to_string(),
            )
        };
        let public = Some("Mozilla");
        // (notBefore, longest accepted validity in days): each limit applies
        // from its effective date, and the day before keeps the older one.
        let cases = [
            ("2011-06-01 00:00:00 +0000", 3652),
            ("2012-07-01 00:00:00 +0000", 1827),
            ("2015-03-31 23:59:59 +0000", 1827),
            ("2015-04-01 00:00:00 +0000", 1188),
            ("2017-03-17 00:00:00 +0000", 1188),
            ("2018-03-01 00:00:00 +0000", 825),
            ("2020-08-31 23:59:59 +0000", 825),
            ("2020-09-01 00:00:00 +0000", 398),
            ("2026-03-14 23:59:59 +0000", 398),
            ("2026-03-15 00:00:00 +0000", 200),
            ("2027-03-15 00:00:00 +0000", 100),
            ("2029-03-15 00:00:00 +0000", 47),
        ];
        for (not_before, max_days) in cases {
            let mut issues = Vec::new();
            assert!(
                validator.check_validity_period(&leaf(not_before, max_days), public, &mut issues),
                "{not_before}: {max_days} days must be accepted"
            );
            assert!(issues.is_empty(), "{not_before}");
            assert!(
                !validator.check_validity_period(
                    &leaf(not_before, max_days + 1),
                    public,
                    &mut issues
                ),
                "{not_before}: {} days must be rejected",
                max_days + 1
            );
            assert_eq!(issues.len(), 1, "{not_before}");
            assert!(
                issues[0]
                    .description
                    .contains(&format!("at most {max_days} days")),
                "{not_before}: {}",
                issues[0].description
            );
        }

        // A pre-2020 certificate valid for two years, like badssl.com's
        // no-common-name leaf, was within the 825-day limit when issued.
        let mut issues = Vec::new();
        assert!(validator.check_validity_period(
            &leaf("2017-05-17 00:00:00 +0000", 730),
            public,
            &mut issues
        ));
        assert!(issues.is_empty());
        // Pre-Baseline-Requirements certificates name that era.
        assert!(!validator.check_validity_period(
            &leaf("2011-06-01 00:00:00 +0000", 3653),
            public,
            &mut issues
        ));
        assert!(issues[0].description.contains("before 2012-07-01"));
    }
}
