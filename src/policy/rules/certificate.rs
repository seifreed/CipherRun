// Certificate policy rules

use crate::Result;
use crate::certificates::parser::CertificateInfo;
use crate::certificates::revocation::RevocationStatus;
use crate::certificates::signature_algorithm::signature_algorithm_matches;
use crate::certificates::validator::parse_cert_date;
use crate::policy::CertificatePolicy;
use crate::policy::violation::PolicyViolation;
use crate::scanner::CertificateAnalysisResult;
use chrono::Utc;

pub struct CertificateRule<'a> {
    policy: &'a CertificatePolicy,
    cert_result: Option<&'a CertificateAnalysisResult>,
    backend_chains: &'a [(String, CertificateAnalysisResult)],
    key_type_chains: &'a [crate::scanner::KeyTypeCertificateChain],
}

impl<'a> CertificateRule<'a> {
    /// `backend_chains` are the other chains the backends of a multi-IP
    /// target served (see `ScanAssessment::backend_certificate_chains`).
    pub fn new(
        policy: &'a CertificatePolicy,
        cert_result: Option<&'a CertificateAnalysisResult>,
        backend_chains: &'a [(String, CertificateAnalysisResult)],
    ) -> Self {
        Self {
            policy,
            cert_result,
            backend_chains,
            key_type_chains: &[],
        }
    }

    /// Also judge the chains the server serves for its other key types
    /// (see `ScanAssessment::key_type_certificate_chains`), prefixed
    /// `RSA certificate: `.
    pub fn with_key_type_chains(
        mut self,
        key_type_chains: &'a [crate::scanner::KeyTypeCertificateChain],
    ) -> Self {
        self.key_type_chains = key_type_chains;
        self
    }

    /// A chain that could not be retrieved cannot pass the certificate
    /// rules; it is reported with the section's configured action, like
    /// every other certificate rule.
    fn missing_certificate_violation(&self) -> PolicyViolation {
        PolicyViolation::new(
            "certificates.missing",
            "Certificate Missing",
            self.policy.action,
            "No certificate information available",
        )
        .with_evidence("Certificate chain could not be retrieved")
        .with_remediation("Ensure the server presents a valid certificate")
    }

    fn check_key_size(
        &self,
        label: &str,
        cert: &CertificateInfo,
        violations: &mut Vec<PolicyViolation>,
    ) {
        let Some(min_key_size) = self.policy.min_key_size else {
            return;
        };
        // ML-DSA, SLH-DSA and composite ML-DSA are approved (FIPS 204/205)
        // with fixed parameter sets: an RSA-bits minimum does not apply.
        if crate::certificates::parser::PublicKeyFamily::of(&cert.public_key_algorithm)
            == crate::certificates::parser::PublicKeyFamily::PostQuantum
        {
            return;
        }
        // A Debian OpenSSL weak key (CVE-2008-0166) has a published private
        // key: its size gives no strength, like the compliance key-size rule.
        if cert.debian_weak_key == Some(true) {
            violations.push(
                PolicyViolation::new(
                    "certificates.min_key_size",
                    "Minimum Key Size Check",
                    self.policy.action,
                    format!(
                        "{label} key is a Debian OpenSSL weak key (CVE-2008-0166), so it has no effective strength"
                    ),
                )
                .with_evidence(format!("{label} key is listed in Debian's openssl-blacklist"))
                .with_remediation("Generate a new key pair and replace the certificate"),
            );
            return;
        }
        // An unknown key size cannot prove the minimum is met: fail closed,
        // like the compliance key-size rule.
        let Some(key_size) = cert.public_key_size else {
            violations.push(
                PolicyViolation::new(
                    "certificates.min_key_size",
                    "Minimum Key Size Check",
                    self.policy.action,
                    format!(
                        "{label} key size could not be determined, so the {min_key_size}-bit minimum cannot be verified"
                    ),
                )
                .with_evidence(format!(
                    "{label} has a {} key of unknown size",
                    cert.public_key_algorithm
                ))
                .with_remediation("Re-scan so the certificate key size can be read"),
            );
            return;
        };
        if key_size_below_minimum(key_size, &cert.public_key_algorithm, min_key_size) {
            violations.push(
                PolicyViolation::new(
                    "certificates.min_key_size",
                    "Minimum Key Size Check",
                    self.policy.action,
                    format!("{label} key size {key_size} is below minimum {min_key_size}"),
                )
                .with_evidence(format!(
                    "{label} has {key_size}-bit {} key",
                    cert.public_key_algorithm
                ))
                .with_remediation(format!(
                    "Replace certificate with at least {min_key_size}-bit key"
                )),
            );
        }
    }

    fn check_signature_algorithm(
        &self,
        label: &str,
        cert: &CertificateInfo,
        violations: &mut Vec<PolicyViolation>,
    ) {
        let Some(prohibited_sigs) = &self.policy.prohibited_signature_algorithms else {
            return;
        };
        for prohibited in prohibited_sigs {
            let prohibited = prohibited.trim();
            if prohibited.is_empty() {
                continue;
            }

            if signature_algorithm_matches(prohibited, &cert.signature_algorithm) {
                violations.push(
                    PolicyViolation::new(
                        "certificates.prohibited_signature_algorithms",
                        "Prohibited Signature Algorithm",
                        self.policy.action,
                        format!(
                            "{label} uses prohibited signature algorithm: {}",
                            cert.signature_algorithm
                        ),
                    )
                    .with_evidence(format!(
                        "{label} signature algorithm: {}",
                        cert.signature_algorithm
                    ))
                    .with_remediation(format!(
                        "Replace certificate with signature algorithm other than {prohibited}"
                    )),
                );
            }
        }
    }

    /// Violations of the displayed chain, then those found only in a chain
    /// served for another key type or by another backend, prefixed with the
    /// key type (`RSA certificate: `) or that backend's address.
    pub fn evaluate(&self, target: &str) -> Result<Vec<PolicyViolation>> {
        let Some(cert_result) = self.cert_result else {
            return Ok(vec![self.missing_certificate_violation()]);
        };
        let mut found = self.chain_violations(cert_result, target);
        let mut violations = found.clone();
        let key_types = self
            .key_type_chains
            .iter()
            .map(|chain| (chain.label(), &chain.analysis));
        let backends = self
            .backend_chains
            .iter()
            .map(|(ip, analysis)| (format!("Backend {ip}"), analysis));
        for (prefix, analysis) in key_types.chain(backends) {
            for violation in self.chain_violations(analysis, target) {
                if found.iter().any(|seen| {
                    seen.rule_path == violation.rule_path
                        && seen.description == violation.description
                        && seen.evidence == violation.evidence
                }) {
                    continue;
                }
                found.push(violation.clone());
                violations.push(PolicyViolation {
                    description: format!("{prefix}: {}", violation.description),
                    evidence: violation
                        .evidence
                        .map(|evidence| format!("{prefix}: {evidence}")),
                    ..violation
                });
            }
        }
        Ok(violations)
    }

    fn chain_violations(
        &self,
        cert_result: &CertificateAnalysisResult,
        target: &str,
    ) -> Vec<PolicyViolation> {
        let mut violations = Vec::new();

        let Some(leaf_cert) = cert_result.chain.leaf() else {
            violations.push(self.missing_certificate_violation());
            return violations;
        };

        // The leaf and every intermediate a client verifies: a short CA key
        // or a SHA-1 intermediate signature weakens the path like the leaf's.
        let path = cert_result.verified_path();
        for (index, cert) in path.iter().enumerate() {
            let label = if index == 0 {
                "Certificate".to_string()
            } else {
                format!("Intermediate CA certificate '{}'", cert.subject)
            };
            self.check_key_size(&label, cert, &mut violations);
            self.check_signature_algorithm(&label, cert, &mut violations);
        }

        // Check days until expiry
        if let Some(max_days) = self.policy.max_days_until_expiry {
            // Parse not_after date using the shared certificate date parser,
            // which supports OpenSSL format ("Jan 01 00:00:00 2024 GMT")
            // and ISO format ("2024-01-01 00:00:00 +00:00").
            match parse_cert_date(&leaf_cert.not_after) {
                Some(not_after) => {
                    let now = Utc::now();

                    if now > not_after {
                        let days_expired = (now - not_after).num_days();
                        violations.push(
                            PolicyViolation::new(
                                "certificates.max_days_until_expiry",
                                "Certificate Expiry Check",
                                self.policy.action,
                                format!("Certificate expired {} days ago", days_expired),
                            )
                            .with_evidence(format!("Valid until: {}", leaf_cert.not_after))
                            .with_remediation(
                                "Renew certificate immediately - it has already expired",
                            ),
                        );
                    } else {
                        let days_remaining = (not_after - now).num_days();
                        if days_remaining < max_days {
                            violations.push(
                                PolicyViolation::new(
                                    "certificates.max_days_until_expiry",
                                    "Certificate Expiry Check",
                                    self.policy.action,
                                    format!(
                                        "Certificate expires in {} days (threshold: {} days)",
                                        days_remaining, max_days
                                    ),
                                )
                                .with_evidence(format!("Valid until: {}", leaf_cert.not_after))
                                .with_remediation("Renew certificate before expiration"),
                            );
                        }
                    }
                }
                None => violations.push(
                    PolicyViolation::new(
                        "certificates.max_days_until_expiry",
                        "Certificate Expiry Check",
                        self.policy.action,
                        "Certificate expiry date could not be parsed",
                    )
                    .with_evidence(format!("Valid until: {}", leaf_cert.not_after))
                    .with_remediation(
                        "Replace or re-scan the certificate so expiry can be verified",
                    ),
                ),
            }
        }

        // Check valid trust chain
        if let Some(true) = self.policy.require_valid_trust_chain
            && !cert_result.validation.trust_chain_valid
        {
            violations.push(
                PolicyViolation::new(
                    "certificates.require_valid_trust_chain",
                    "Trust Chain Validation",
                    self.policy.action,
                    "Certificate trust chain is invalid",
                )
                .with_evidence("Trust chain validation failed")
                .with_remediation("Install valid certificate chain from trusted CA"),
            );
        }

        // Check revocation status. Only a Revoked status shows the
        // certificate is revoked; a status the scan could not confirm (OCSP
        // unknown, a lookup error, not checked) or no revocation data is not
        // a pass either, and is gated with the rule's action under its own
        // rule path, like an inconclusive vulnerability check.
        if let Some(true) = self.policy.require_revocation_check {
            match cert_result.revocation.as_ref() {
                Some(revocation) if revocation.status == RevocationStatus::Good => {}
                Some(revocation) if revocation.status == RevocationStatus::Revoked => {
                    violations.push(
                        PolicyViolation::new(
                            "certificates.require_revocation_check",
                            "Revocation Check",
                            self.policy.action,
                            "Certificate is revoked",
                        )
                        .with_evidence(revocation.summary())
                        .with_remediation("Replace the revoked certificate"),
                    );
                }
                Some(revocation) => {
                    violations.push(
                        PolicyViolation::new(
                            "certificates.revocation_unverified",
                            "Unverified Revocation Status",
                            self.policy.action,
                            "Certificate revocation status could not be verified, so policy gating cannot treat it as a pass",
                        )
                        .with_evidence(revocation.summary())
                        .with_remediation(
                            "Re-run the scan with --phone-out to confirm the certificate is not revoked",
                        ),
                    );
                }
                None => {
                    violations.push(
                        PolicyViolation::new(
                            "certificates.revocation_missing",
                            "Missing Revocation Status",
                            self.policy.action,
                            "Certificate revocation status is unavailable",
                        )
                        .with_evidence("Revocation was not checked (run with --phone-out)")
                        .with_remediation("Re-run the scan with --phone-out to check revocation"),
                    );
                }
            }
        }

        // Check SAN requirement
        if let Some(true) = self.policy.require_san
            && leaf_cert.san.is_empty()
        {
            violations.push(
                PolicyViolation::new(
                    "certificates.require_san",
                    "Subject Alternative Name Check",
                    self.policy.action,
                    "Certificate missing Subject Alternative Names (SAN)",
                )
                .with_evidence("No SAN extension found in certificate")
                .with_remediation("Replace certificate with SAN extension"),
            );
        }

        // Check hostname match
        if let Some(true) = self.policy.require_hostname_match
            && !cert_result.validation.hostname_match
        {
            violations.push(
                PolicyViolation::new(
                    "certificates.require_hostname_match",
                    "Hostname Match Check",
                    self.policy.action,
                    "Certificate hostname does not match target",
                )
                .with_evidence(format!("Certificate does not match hostname: {}", target))
                .with_remediation(
                    "Replace the certificate with one listing the hostname in its subjectAltName (the subject CN is not used)",
                ),
            );
        }

        violations
    }
}

/// `min_key_size` is expressed in RSA-equivalent bits (e.g. "2048-bit RSA or
/// 224-bit ECC"), so elliptic-curve and EdDSA keys are compared through their
/// NIST SP 800-57 Part 1 comparable RSA strength instead of their raw size.
fn key_size_below_minimum(key_size: usize, algorithm: &str, min_key_size: u32) -> bool {
    let effective_size = if is_elliptic_curve_algorithm(algorithm) {
        ec_rsa_equivalent_bits(key_size)
    } else {
        key_size
    };
    usize::try_from(min_key_size).map_or(true, |min_key_size| effective_size < min_key_size)
}

fn is_elliptic_curve_algorithm(algorithm: &str) -> bool {
    crate::certificates::parser::PublicKeyFamily::of(algorithm)
        == crate::certificates::parser::PublicKeyFamily::EllipticCurve
}

fn ec_rsa_equivalent_bits(ec_bits: usize) -> usize {
    match ec_bits {
        512.. => 15360,
        384.. => 7680,
        256.. => 3072,
        224.. => 2048,
        160.. => 1024,
        _ => 0,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::revocation::{RevocationMethod, RevocationResult, RevocationStatus};
    use crate::certificates::validator::ValidationResult;
    use crate::policy::PolicyAction;

    fn create_test_cert_result() -> CertificateAnalysisResult {
        let cert = CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            serial_number: "123456".to_string(),
            not_before: "2024-01-01 00:00:00 UTC".to_string(),
            not_after: "2025-01-01 00:00:00 UTC".to_string(),
            signature_algorithm: "SHA256-RSA".to_string(),
            public_key_algorithm: "RSA".to_string(),
            public_key_size: Some(2048),
            san: vec!["example.com".to_string()],
            certificate_transparency: Some("Yes (certificate)".to_string()),
            ..Default::default()
        };

        CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![cert],
                chain_length: 1,
                chain_size_bytes: 1000,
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
        }
    }

    fn create_revocation_result(status: RevocationStatus) -> RevocationResult {
        RevocationResult {
            status,
            method: RevocationMethod::OCSP,
            details: "test revocation result".to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        }
    }

    fn base_policy() -> CertificatePolicy {
        CertificatePolicy {
            min_key_size: None,
            max_days_until_expiry: None,
            prohibited_signature_algorithms: None,
            require_valid_trust_chain: None,
            require_san: None,
            require_hostname_match: None,
            require_revocation_check: None,
            action: PolicyAction::Fail,
        }
    }

    fn violations(
        policy: &CertificatePolicy,
        cert_result: Option<&CertificateAnalysisResult>,
    ) -> Vec<PolicyViolation> {
        CertificateRule::new(policy, cert_result, &[])
            .evaluate("example.com:443")
            .expect("test assertion should succeed")
    }

    fn prohibited_signature_violations(
        prohibited: &str,
        signature_algorithm: &str,
    ) -> Vec<PolicyViolation> {
        let policy = CertificatePolicy {
            prohibited_signature_algorithms: Some(vec![prohibited.to_string()]),
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].signature_algorithm = signature_algorithm.to_string();
        violations(&policy, Some(&cert_result))
    }

    /// Key-size and signature rules judge every intermediate a client
    /// verifies (a SHA-1 or 1024-bit intermediate weakens the whole path),
    /// but not the self-signed root, whose signature is never verified.
    #[test]
    fn key_size_and_signature_rules_judge_intermediates_but_not_the_root() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            prohibited_signature_algorithms: Some(vec!["sha1".to_string()]),
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        let mut intermediate = cert_result.chain.certificates[0].clone();
        intermediate.subject = "CN=Test CA".to_string();
        intermediate.issuer = "CN=Test Root".to_string();
        intermediate.signature_algorithm = "sha1WithRSAEncryption".to_string();
        intermediate.public_key_size = Some(1024);
        let mut root = intermediate.clone();
        root.subject = "CN=Test Root".to_string();
        cert_result.chain.certificates.extend([intermediate, root]);

        let found: Vec<(String, String)> = violations(&policy, Some(&cert_result))
            .into_iter()
            .map(|violation| (violation.rule_path, violation.description))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "certificates.min_key_size".to_string(),
                    "Intermediate CA certificate 'CN=Test CA' key size 1024 is below minimum 2048"
                        .to_string()
                ),
                (
                    "certificates.prohibited_signature_algorithms".to_string(),
                    "Intermediate CA certificate 'CN=Test CA' uses prohibited signature algorithm: sha1WithRSAEncryption"
                        .to_string()
                ),
            ]
        );
    }

    /// The rules judge the path the validator chose with the scan's trust
    /// store and `--add-ca` roots: a SHA-1 intermediate on that path is a
    /// violation although the sent chain shows only the leaf.
    #[test]
    fn signature_rule_judges_the_validator_path() {
        let policy = CertificatePolicy {
            prohibited_signature_algorithms: Some(vec!["sha1".to_string()]),
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        let mut intermediate = cert_result.chain.certificates[0].clone();
        intermediate.subject = "CN=Private CA".to_string();
        intermediate.signature_algorithm = "sha1WithRSAEncryption".to_string();
        cert_result.validation.verified_path = Some(vec![
            cert_result.chain.certificates[0].clone(),
            intermediate,
        ]);

        let found = violations(&policy, Some(&cert_result));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].description.contains("'CN=Private CA'"));
    }

    #[test]
    fn test_min_key_size_violation() {
        let policy = CertificatePolicy {
            min_key_size: Some(4096),
            ..base_policy()
        };

        let cert_result = create_test_cert_result();
        let violations = violations(&policy, Some(&cert_result));

        assert!(!violations.is_empty());
        assert_eq!(violations[0].rule_path, "certificates.min_key_size");
    }

    /// A 4096-bit Debian weak key met `min_key_size: 2048` although its
    /// private key is public (CVE-2008-0166).
    #[test]
    fn min_key_size_rejects_a_debian_weak_key_of_any_size() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].public_key_size = Some(4096);
        cert_result.chain.certificates[0].debian_weak_key = Some(true);

        let found = violations(&policy, Some(&cert_result));
        let weak: Vec<_> = found
            .iter()
            .filter(|violation| violation.rule_path == "certificates.min_key_size")
            .collect();
        assert_eq!(weak.len(), 1, "{found:?}");
        assert!(weak[0].description.contains("CVE-2008-0166"));

        cert_result.chain.certificates[0].debian_weak_key = Some(false);
        assert!(
            violations(&policy, Some(&cert_result))
                .iter()
                .all(|violation| violation.rule_path != "certificates.min_key_size")
        );
    }

    #[test]
    fn min_key_size_compares_ec_keys_by_rsa_equivalent_strength() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].public_key_algorithm = "id-ecPublicKey".to_string();
        cert_result.chain.certificates[0].public_key_size = Some(256);

        let accepted = violations(&policy, Some(&cert_result));
        assert!(
            accepted
                .iter()
                .all(|violation| violation.rule_path != "certificates.min_key_size"),
            "{accepted:?}"
        );

        cert_result.chain.certificates[0].public_key_size = Some(192);
        let rejected = violations(&policy, Some(&cert_result));
        assert!(
            rejected
                .iter()
                .any(|violation| violation.rule_path == "certificates.min_key_size")
        );
    }

    #[test]
    fn ec_rsa_equivalent_bits_follow_nist_comparable_strengths() {
        assert_eq!(ec_rsa_equivalent_bits(521), 15360);
        assert_eq!(ec_rsa_equivalent_bits(384), 7680);
        assert_eq!(ec_rsa_equivalent_bits(256), 3072);
        assert_eq!(ec_rsa_equivalent_bits(224), 2048);
        assert_eq!(ec_rsa_equivalent_bits(160), 1024);
        assert_eq!(ec_rsa_equivalent_bits(128), 0);
        assert!(is_elliptic_curve_algorithm("ED25519"));
        assert!(is_elliptic_curve_algorithm("ecdsa-with-SHA256"));
        assert!(!is_elliptic_curve_algorithm("rsaEncryption"));
        assert!(key_size_below_minimum(1024, "rsaEncryption", 2048));
        assert!(!key_size_below_minimum(384, "id-ecPublicKey", 4096));
    }

    #[test]
    fn test_missing_certificate_result() {
        let policy = base_policy();

        let violations = violations(&policy, None);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "certificates.missing");
    }

    #[test]
    fn test_missing_certificate_uses_configured_action() {
        for action in [PolicyAction::Warn, PolicyAction::Info, PolicyAction::Fail] {
            let policy = CertificatePolicy {
                action,
                ..base_policy()
            };
            let found = violations(&policy, None);
            assert_eq!(found[0].rule_path, "certificates.missing");
            assert_eq!(found[0].action, action);

            let mut empty = create_test_cert_result();
            empty.chain.certificates.clear();
            let found = violations(&policy, Some(&empty));
            assert_eq!(found[0].rule_path, "certificates.missing");
            assert_eq!(found[0].action, action);
        }
    }

    #[test]
    fn test_empty_certificate_chain_is_missing_certificate_violation() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            max_days_until_expiry: Some(30),
            prohibited_signature_algorithms: Some(vec!["SHA1".to_string()]),
            require_valid_trust_chain: Some(true),
            require_san: Some(true),
            require_hostname_match: Some(true),
            require_revocation_check: None,
            action: PolicyAction::Fail,
        };

        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates.clear();
        cert_result.chain.chain_length = 0;

        let violations = violations(&policy, Some(&cert_result));

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "certificates.missing");
    }

    #[test]
    fn test_san_requirement() {
        let policy = CertificatePolicy {
            require_san: Some(true),
            ..base_policy()
        };

        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].san.clear();

        let violations = violations(&policy, Some(&cert_result));

        assert!(!violations.is_empty());
        assert_eq!(violations[0].rule_path, "certificates.require_san");
    }

    #[test]
    fn test_invalid_expiry_dates_fail_expiry_policy() {
        let policy = CertificatePolicy {
            max_days_until_expiry: Some(30),
            ..base_policy()
        };

        for (case, not_after, expected_description) in [
            (
                "expired",
                (Utc::now() - chrono::Duration::hours(1))
                    .format("%Y-%m-%d %H:%M:%S %z")
                    .to_string(),
                Some("expired"),
            ),
            ("unparseable", "not a date".to_string(), None),
        ] {
            let mut cert_result = create_test_cert_result();
            cert_result.chain.certificates[0].not_after = not_after;

            let violations = violations(&policy, Some(&cert_result));

            assert_eq!(violations.len(), 1, "{case}");
            assert_eq!(
                violations[0].rule_path, "certificates.max_days_until_expiry",
                "{case}"
            );
            if let Some(expected) = expected_description {
                assert!(violations[0].description.contains(expected), "{case}");
            }
        }
    }

    #[test]
    fn test_certificate_expiring_within_threshold_is_reported() {
        let policy = CertificatePolicy {
            max_days_until_expiry: Some(30),
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].not_after = (Utc::now() + chrono::Duration::days(10))
            .format("%Y-%m-%d %H:%M:%S %z")
            .to_string();

        let violations = violations(&policy, Some(&cert_result));

        assert_eq!(violations.len(), 1);
        assert!(violations[0].description.contains("threshold: 30 days"));
    }

    #[test]
    fn empty_prohibited_signature_entries_are_ignored() {
        let policy = CertificatePolicy {
            prohibited_signature_algorithms: Some(vec![String::new(), "  ".to_string()]),
            ..base_policy()
        };

        assert!(violations(&policy, Some(&create_test_cert_result())).is_empty());
    }

    #[test]
    fn test_prohibited_signature_algorithm_matches_policy_values() {
        for (prohibited, signature_algorithm) in [
            ("SHA1", "SHA1-RSA"),
            (" sha1 ", "SHA1-RSA"),
            ("SHA1", "SHA-1-RSA"),
            // The parser's OID short names, as shipped policies spell them.
            ("SHA1", "sha1WithRSAEncryption"),
            ("MD5", "md5WithRSAEncryption"),
        ] {
            let violations = prohibited_signature_violations(prohibited, signature_algorithm);

            assert_eq!(violations.len(), 1);
            assert_eq!(
                violations[0].rule_path,
                "certificates.prohibited_signature_algorithms"
            );
        }
    }

    #[test]
    fn test_prohibited_signature_algorithm_rejects_partial_match() {
        let violations = prohibited_signature_violations("HA1", "SHA-1-RSA");

        assert!(violations.is_empty(), "{violations:?}");
    }

    #[test]
    fn signature_algorithm_matching_rejects_empty_policy_value() {
        assert!(!signature_algorithm_matches("", "SHA256-RSA"));
    }

    #[test]
    fn test_require_valid_trust_chain_violation() {
        let policy = CertificatePolicy {
            require_valid_trust_chain: Some(true),
            ..base_policy()
        };

        let mut cert_result = create_test_cert_result();
        cert_result.validation.trust_chain_valid = false;

        let violations = violations(&policy, Some(&cert_result));

        assert_eq!(
            violations[0].rule_path,
            "certificates.require_valid_trust_chain"
        );
    }

    #[test]
    fn test_require_hostname_match_violation() {
        let policy = CertificatePolicy {
            require_hostname_match: Some(true),
            ..base_policy()
        };

        let mut cert_result = create_test_cert_result();
        cert_result.validation.hostname_match = false;

        let violations = violations(&policy, Some(&cert_result));

        assert_eq!(violations.len(), 1);
        assert_eq!(
            violations[0].rule_path,
            "certificates.require_hostname_match"
        );
        assert!(
            violations[0]
                .evidence
                .as_deref()
                .is_some_and(|evidence| evidence.contains("example.com:443"))
        );
        // Browsers match only the subjectAltName: the remediation must not
        // suggest the CN.
        let remediation = violations[0].remediation.as_deref().expect("remediation");
        assert!(remediation.contains("subjectAltName"), "{remediation}");
        assert!(!remediation.contains("CN or SAN"), "{remediation}");
    }

    #[test]
    fn test_require_revocation_check_violation_for_revoked_certificate() {
        let policy = CertificatePolicy {
            require_revocation_check: Some(true),
            ..base_policy()
        };

        let mut cert_result = create_test_cert_result();
        cert_result.revocation = Some(create_revocation_result(RevocationStatus::Revoked));

        let violations = violations(&policy, Some(&cert_result));

        assert_eq!(violations.len(), 1);
        assert_eq!(
            violations[0].rule_path,
            "certificates.require_revocation_check"
        );
    }

    /// Only a Revoked status is reported as revoked: OCSP unknown, a lookup
    /// error or an unchecked status is an unverified revocation status, and
    /// no revocation data is a missing one, each gated with the rule's action.
    #[test]
    fn test_require_revocation_check_distinguishes_revoked_from_unverified() {
        let policy = CertificatePolicy {
            require_revocation_check: Some(true),
            action: PolicyAction::Warn,
            ..base_policy()
        };
        let outcome = |revocation: Option<RevocationResult>| {
            let mut cert_result = create_test_cert_result();
            cert_result.revocation = revocation;
            violations(&policy, Some(&cert_result))
                .into_iter()
                .map(|violation| {
                    (
                        violation.rule_path,
                        violation.rule_name,
                        violation.action,
                        violation.description,
                    )
                })
                .collect::<Vec<_>>()
        };

        assert!(outcome(Some(create_revocation_result(RevocationStatus::Good))).is_empty());
        assert_eq!(
            outcome(Some(create_revocation_result(RevocationStatus::Revoked))),
            [(
                "certificates.require_revocation_check".to_string(),
                "Revocation Check".to_string(),
                PolicyAction::Warn,
                "Certificate is revoked".to_string(),
            )]
        );
        for status in [
            RevocationStatus::Unknown,
            RevocationStatus::Error,
            RevocationStatus::NotChecked,
        ] {
            assert_eq!(
                outcome(Some(create_revocation_result(status))),
                [(
                    "certificates.revocation_unverified".to_string(),
                    "Unverified Revocation Status".to_string(),
                    PolicyAction::Warn,
                    "Certificate revocation status could not be verified, so policy gating cannot treat it as a pass".to_string(),
                )],
                "{status:?}"
            );
        }
        let mut cert_result = create_test_cert_result();
        cert_result.revocation = None;
        let missing = violations(&policy, Some(&cert_result));
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].rule_path, "certificates.revocation_missing");
        assert_eq!(missing[0].rule_name, "Missing Revocation Status");
        assert_eq!(missing[0].action, PolicyAction::Warn);
        assert_eq!(
            missing[0].evidence.as_deref(),
            Some("Revocation was not checked (run with --phone-out)")
        );
    }

    #[test]
    fn test_certificate_policy_accepts_values_at_or_above_thresholds() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            max_days_until_expiry: Some(30),
            prohibited_signature_algorithms: Some(vec!["SHA1".to_string()]),
            require_valid_trust_chain: Some(true),
            require_san: Some(true),
            require_hostname_match: Some(true),
            require_revocation_check: Some(true),
            action: PolicyAction::Fail,
        };
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].not_after = (Utc::now() + chrono::Duration::days(60))
            .format("%Y-%m-%d %H:%M:%S %z")
            .to_string();
        cert_result.revocation = Some(create_revocation_result(RevocationStatus::Good));

        assert!(violations(&policy, Some(&cert_result)).is_empty());
    }

    /// An unknown key size fails `min_key_size` closed, as compliance does:
    /// the policy minimum cannot be shown to hold.
    #[test]
    fn test_certificate_policy_fails_unknown_key_size_closed() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            require_revocation_check: Some(true),
            action: PolicyAction::Warn,
            ..base_policy()
        };
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].public_key_size = None;

        let violations = violations(&policy, Some(&cert_result));

        let rule_paths: Vec<&str> = violations.iter().map(|v| v.rule_path.as_str()).collect();
        assert_eq!(
            rule_paths,
            [
                "certificates.min_key_size",
                "certificates.revocation_missing"
            ]
        );
        assert_eq!(
            violations[0].description,
            "Certificate key size could not be determined, so the 2048-bit minimum cannot be verified"
        );
        assert_eq!(
            violations[0].evidence.as_deref(),
            Some("Certificate has a RSA key of unknown size")
        );
        assert_eq!(violations[0].action, PolicyAction::Warn);
    }

    /// Real openssl-issued keys: an RSA-PSS 2048 key meets a 2048-bit
    /// minimum (it used to fail closed as "size unknown"), a DSA key is held to
    /// it like RSA, and an Ed25519 key counts with its RSA-equivalent strength.
    #[test]
    fn pss_dsa_and_eddsa_keys_are_sized_for_the_minimum() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            ..base_policy()
        };
        let min_key_size_violations = |der: &[u8], minimum: u32| {
            let mut cert_result = create_test_cert_result();
            let leaf = crate::certificates::parser::CertificateParser::parse_certificate(der)
                .expect("fixture parses");
            cert_result.chain.certificates[0].public_key_algorithm = leaf.public_key_algorithm;
            cert_result.chain.certificates[0].public_key_size = leaf.public_key_size;
            let policy = CertificatePolicy {
                min_key_size: Some(minimum),
                ..policy.clone()
            };
            violations(&policy, Some(&cert_result))
                .into_iter()
                .filter(|violation| violation.rule_path == "certificates.min_key_size")
                .map(|violation| violation.description)
                .collect::<Vec<_>>()
        };
        let pss = include_bytes!("../../../fixtures/certificates/public-key/rsa-pss-2048.der");
        let dsa = include_bytes!("../../../fixtures/certificates/public-key/dsa-2048.der");
        let ed25519 = include_bytes!("../../../fixtures/certificates/signature/ed25519.der");
        assert!(min_key_size_violations(pss, 2048).is_empty());
        assert_eq!(
            min_key_size_violations(pss, 3072),
            ["Certificate key size 2048 is below minimum 3072"]
        );
        assert!(min_key_size_violations(dsa, 2048).is_empty());
        assert_eq!(min_key_size_violations(dsa, 3072).len(), 1);
        assert!(min_key_size_violations(ed25519, 3072).is_empty());
        assert_eq!(min_key_size_violations(ed25519, 4096).len(), 1);
        // An ML-DSA key (FIPS 204) has no size but meets any RSA-bits minimum.
        let mldsa = include_bytes!("../../certificates/parser/testdata/mldsa65-leaf.der");
        assert!(min_key_size_violations(mldsa, 4096).is_empty());
    }

    #[test]
    fn unknown_key_size_passes_when_no_minimum_is_set() {
        let mut cert_result = create_test_cert_result();
        cert_result.chain.certificates[0].public_key_size = None;

        assert!(violations(&base_policy(), Some(&cert_result)).is_empty());
    }

    #[test]
    fn test_prohibited_signature_algorithm_matches_combined_alias() {
        let violations = prohibited_signature_violations("SHA256RSA", "SHA-256-RSA");

        assert_eq!(violations.len(), 1);
        assert_eq!(
            violations[0].rule_path,
            "certificates.prohibited_signature_algorithms"
        );
    }

    /// The RSA chain of a server that also serves ECDSA is judged too, its
    /// violations prefixed with its key type.
    #[test]
    fn chains_of_other_key_types_are_judged() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            ..base_policy()
        };
        let displayed = create_test_cert_result();
        let mut weak = displayed.clone();
        weak.chain.certificates[0].public_key_size = Some(1024);
        let key_types = [crate::scanner::KeyTypeCertificateChain {
            key_type: "RSA".to_string(),
            analysis: weak,
        }];

        let found = CertificateRule::new(&policy, Some(&displayed), &[])
            .with_key_type_chains(&key_types)
            .evaluate("example.com:443")
            .expect("test assertion should succeed");

        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule_path, "certificates.min_key_size");
        assert!(
            found[0].description.starts_with("RSA certificate: "),
            "{}",
            found[0].description
        );
    }

    /// A weak or untrusted chain served by one backend of a multi-IP target
    /// fails the policy even when the displayed chain is fine; findings the
    /// displayed chain already produced are not repeated.
    #[test]
    fn chains_served_by_other_backends_are_judged() {
        let policy = CertificatePolicy {
            min_key_size: Some(2048),
            require_valid_trust_chain: Some(true),
            require_san: Some(true),
            ..base_policy()
        };
        let mut displayed = create_test_cert_result();
        displayed.chain.certificates[0].san.clear();
        let mut weak = displayed.clone();
        weak.chain.certificates[0].public_key_size = Some(1024);
        weak.validation.trust_chain_valid = false;
        let backend = "2001:db8::7".to_string();
        let backends = [(backend.clone(), weak)];

        let found = CertificateRule::new(&policy, Some(&displayed), &backends)
            .evaluate("example.com:443")
            .expect("test assertion should succeed");

        let paths: Vec<_> = found.iter().map(|v| v.rule_path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "certificates.require_san",
                "certificates.min_key_size",
                "certificates.require_valid_trust_chain"
            ]
        );
        assert!(!found[0].description.starts_with("Backend"));
        for violation in &found[1..] {
            assert!(
                violation.description.starts_with("Backend 2001:db8::7: "),
                "{}",
                violation.description
            );
            assert!(
                violation
                    .evidence
                    .as_deref()
                    .is_some_and(|evidence| evidence.starts_with("Backend 2001:db8::7: "))
            );
        }

        // A backend chain with no leaf is a missing certificate there.
        let mut empty = create_test_cert_result();
        empty.chain.certificates.clear();
        let backends = [(backend, empty)];
        let found = CertificateRule::new(&base_policy(), Some(&displayed), &backends)
            .evaluate("example.com:443")
            .expect("test assertion should succeed");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_path, "certificates.missing");
        assert!(found[0].description.starts_with("Backend 2001:db8::7: "));
    }
}
