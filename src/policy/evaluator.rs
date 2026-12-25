// Policy evaluator - Main policy enforcement engine

use crate::Result;
use crate::application::{ComplianceFrameworkSource, ScanAssessment};
use crate::compliance::BuiltinFrameworkSource;
use crate::policy::exceptions::ExceptionMatcher;
use crate::policy::rules::{certificate::*, cipher::*, protocol::*, vulnerability::*};
use crate::policy::violation::PolicyViolation;
use crate::policy::{Policy, PolicyResult};
use crate::rating::Grade;
use chrono::Utc;

/// A policy section whose input the scan did not collect.
struct NotCollected {
    section: &'static str,
    name: &'static str,
    /// What the scan did not do, after "the scan ...".
    gap: &'static str,
    remediation: &'static str,
}

impl NotCollected {
    const PROTOCOLS: Self = Self {
        section: "protocols",
        name: "Protocol",
        gap: "did not test protocol support",
        remediation: "Re-run the scan with protocol testing (-p, API test_protocols)",
    };
    const CIPHERS: Self = Self {
        section: "ciphers",
        name: "Cipher",
        gap: "did not enumerate cipher suites",
        remediation: "Re-run the scan with cipher suite enumeration (without --no-ciphersuites, API test_ciphers)",
    };
    const CERTIFICATES: Self = Self {
        section: "certificates",
        name: "Certificate",
        gap: "did not analyze the certificate",
        remediation: "Re-run the scan with certificate analysis (API analyze_certificates)",
    };
    const VULNERABILITIES: Self = Self {
        section: "vulnerabilities",
        name: "Vulnerability",
        gap: "did not run vulnerability checks",
        remediation: "Re-run the scan with vulnerability checks (-U, API test_vulnerabilities)",
    };
}

/// A section whose input was never collected cannot pass: it is reported
/// with the section's action under `<section>.not_evaluated`, like an
/// inconclusive check, and not judged on the absent data.
fn not_collected(gap: NotCollected, action: crate::policy::PolicyAction) -> PolicyViolation {
    PolicyViolation::new(
        format!("{}.not_evaluated", gap.section),
        format!("{} Rules Not Evaluated", gap.name),
        action,
        format!(
            "{} rules were not evaluated: the scan {}",
            gap.name, gap.gap
        ),
    )
    .with_evidence(format!("The scan {}", gap.gap))
    .with_remediation(gap.remediation)
}

/// Policy evaluator
pub struct PolicyEvaluator {
    policy: Policy,
    exception_matcher: ExceptionMatcher,
}

impl PolicyEvaluator {
    /// Create a new policy evaluator
    pub fn new(policy: Policy) -> Self {
        let exception_matcher = ExceptionMatcher::new(policy.exceptions.clone());
        Self {
            policy,
            exception_matcher,
        }
    }

    /// Evaluate scan results against the policy
    pub fn evaluate(&self, results: &ScanAssessment) -> Result<PolicyResult> {
        let mut violations = Vec::new();
        let mut exceptions_applied = Vec::new();
        let target = &results.target;

        // Check protocols
        if let Some(ref protocol_policy) = self.policy.protocols {
            let proto_violations = if results.collected.protocols {
                self.check_protocols(protocol_policy, results, target)?
            } else {
                vec![not_collected(
                    NotCollected::PROTOCOLS,
                    protocol_policy.action,
                )]
            };
            violations.extend(self.apply_exceptions(
                proto_violations,
                target,
                &mut exceptions_applied,
            ));
        }

        // Check ciphers
        if let Some(ref cipher_policy) = self.policy.ciphers {
            let cipher_violations = if results.collected.ciphers {
                self.check_ciphers(cipher_policy, results, target)?
            } else if CipherRule::new(cipher_policy, &results.ciphers, &[]).checks_configured() {
                vec![not_collected(NotCollected::CIPHERS, cipher_policy.action)]
            } else {
                Vec::new()
            };
            violations.extend(self.apply_exceptions(
                cipher_violations,
                target,
                &mut exceptions_applied,
            ));
        }

        // Check certificates
        if let Some(ref cert_policy) = self.policy.certificates {
            let cert_violations = if results.collected.certificates {
                self.check_certificates(cert_policy, results, target)?
            } else {
                vec![not_collected(
                    NotCollected::CERTIFICATES,
                    cert_policy.action,
                )]
            };
            violations.extend(self.apply_exceptions(
                cert_violations,
                target,
                &mut exceptions_applied,
            ));
        }

        // Check vulnerabilities
        if let Some(ref vuln_policy) = self.policy.vulnerabilities {
            let vuln_violations = if results.collected.vulnerabilities {
                self.check_vulnerabilities(vuln_policy, results, target)?
            } else {
                vec![not_collected(
                    NotCollected::VULNERABILITIES,
                    vuln_policy.action,
                )]
            };
            violations.extend(self.apply_exceptions(
                vuln_violations,
                target,
                &mut exceptions_applied,
            ));
        }

        // Check rating
        if let Some(ref rating_policy) = self.policy.rating {
            let rating_violations = self.check_rating(rating_policy, results, target)?;
            violations.extend(self.apply_exceptions(
                rating_violations,
                target,
                &mut exceptions_applied,
            ));
        }

        // Check compliance frameworks
        if let Some(ref compliance_policy) = self.policy.compliance {
            let compliance_violations =
                self.check_compliance(compliance_policy, results, &BuiltinFrameworkSource)?;
            violations.extend(self.apply_exceptions(
                compliance_violations,
                target,
                &mut exceptions_applied,
            ));
        }

        // Build result
        let mut result = PolicyResult::new(self.policy.clone(), violations);
        result.target = target.clone();
        result.evaluation_time = Utc::now();
        result.exceptions_applied = exceptions_applied;

        Ok(result)
    }

    /// Check protocol policy
    fn check_protocols(
        &self,
        policy: &crate::policy::ProtocolPolicy,
        results: &ScanAssessment,
        _target: &str,
    ) -> Result<Vec<PolicyViolation>> {
        let rule = ProtocolRule::new(policy, &results.protocols, &results.any_supported_protocols)
            .with_backends(&results.backend_protocols);
        rule.evaluate(&results.target)
    }

    /// Check cipher policy
    fn check_ciphers(
        &self,
        policy: &crate::policy::CipherPolicy,
        results: &ScanAssessment,
        _target: &str,
    ) -> Result<Vec<PolicyViolation>> {
        let mut accepted: Vec<_> = results
            .protocols
            .iter()
            .filter(|result| result.supported)
            .map(|result| result.protocol)
            .collect();
        accepted.extend(results.any_supported_protocols.iter().copied());
        let rule = CipherRule::new(policy, &results.ciphers, &accepted)
            .with_backends(&results.backend_ciphers);
        rule.evaluate(&results.target)
    }

    /// Check certificate policy
    fn check_certificates(
        &self,
        policy: &crate::policy::CertificatePolicy,
        results: &ScanAssessment,
        _target: &str,
    ) -> Result<Vec<PolicyViolation>> {
        let rule = CertificateRule::new(
            policy,
            results.certificate_chain.as_ref(),
            &results.backend_certificate_chains,
        )
        .with_key_type_chains(&results.key_type_certificate_chains);
        rule.evaluate(&results.target)
    }

    /// Check vulnerability policy
    fn check_vulnerabilities(
        &self,
        policy: &crate::policy::VulnerabilityPolicy,
        results: &ScanAssessment,
        _target: &str,
    ) -> Result<Vec<PolicyViolation>> {
        let rule = VulnerabilityRule::new(policy, &results.vulnerabilities);
        rule.evaluate(&results.target)
    }

    /// Check rating policy
    fn check_rating(
        &self,
        policy: &crate::policy::RatingPolicy,
        results: &ScanAssessment,
        _target: &str,
    ) -> Result<Vec<PolicyViolation>> {
        let mut violations = Vec::new();

        if let Some(rating) = results.ssl_rating() {
            // Check minimum grade
            if let Some(ref min_grade_str) = policy.min_grade {
                let min_grade =
                    self.parse_grade(min_grade_str)
                        .map_err(|_| crate::TlsError::ConfigError {
                            message: format!(
                                "Invalid min_grade '{}' in policy rating configuration",
                                min_grade_str
                            ),
                        })?;
                if rating.grade < min_grade {
                    violations.push(
                        PolicyViolation::new(
                            "rating.min_grade",
                            "Minimum SSL Labs Grade",
                            policy.action,
                            format!(
                                "SSL Labs grade {} is below minimum {}",
                                rating.grade, min_grade_str
                            ),
                        )
                        .with_evidence(format!(
                            "Current grade: {} (score: {})",
                            rating.grade, rating.score
                        ))
                        .with_remediation(format!(
                            "Improve TLS configuration to achieve grade {}",
                            min_grade_str
                        )),
                    );
                }
            }

            // Check minimum score
            if let Some(min_score) = policy.min_score
                && u32::from(rating.score) < min_score
            {
                violations.push(
                    PolicyViolation::new(
                        "rating.min_score",
                        "Minimum SSL Labs Score",
                        policy.action,
                        format!(
                            "SSL Labs score {} is below minimum {}",
                            rating.score, min_score
                        ),
                    )
                    .with_evidence(format!(
                        "Current score: {} (grade: {})",
                        rating.score, rating.grade
                    ))
                    .with_remediation(format!(
                        "Improve TLS configuration to achieve score {}",
                        min_score
                    )),
                );
            }
        } else {
            if let Some(ref min_grade_str) = policy.min_grade {
                violations.push(
                    PolicyViolation::new(
                        "rating.min_grade",
                        "Minimum SSL Labs Grade",
                        policy.action,
                        format!(
                            "SSL Labs grade is required but no rating result is available (minimum: {})",
                            min_grade_str
                        ),
                    )
                    .with_evidence("No SSL Labs rating result available")
                    .with_remediation("Run a scan mode that calculates SSL Labs rating"),
                );
            }

            if let Some(min_score) = policy.min_score {
                violations.push(
                    PolicyViolation::new(
                        "rating.min_score",
                        "Minimum SSL Labs Score",
                        policy.action,
                        format!(
                            "SSL Labs score is required but no rating result is available (minimum: {})",
                            min_score
                        ),
                    )
                    .with_evidence("No SSL Labs rating result available")
                    .with_remediation("Run a scan mode that calculates SSL Labs rating"),
                );
            }
        }

        Ok(violations)
    }

    /// Check compliance-framework policy.
    ///
    /// Each named framework is evaluated against the scan assessment via the
    /// compliance engine. Semantics:
    /// - `require_all` = true: every listed framework must be compliant; each
    ///   framework that hard-fails (overall status Fail) yields one violation.
    /// - `require_all` = false: the target passes as long as at least one
    ///   framework is compliant; a single aggregated violation is emitted only
    ///   when every listed framework hard-fails.
    ///
    /// A Warning status (only advisory requirements unmet) satisfies the gate.
    /// An unknown framework id is a configuration error (fail-closed).
    fn check_compliance(
        &self,
        policy: &crate::policy::CompliancePolicy,
        results: &ScanAssessment,
        source: &dyn ComplianceFrameworkSource,
    ) -> Result<Vec<PolicyViolation>> {
        use crate::compliance::ComplianceEngine;

        let mut evaluated = Vec::with_capacity(policy.frameworks.len());

        for framework_id in &policy.frameworks {
            let framework =
                source
                    .load_framework(framework_id)
                    .map_err(|e| crate::TlsError::ConfigError {
                        message: format!(
                            "Policy compliance framework '{}' could not be loaded: {}",
                            framework_id, e
                        ),
                    })?;
            let report = ComplianceEngine::new(framework).evaluate(results)?;
            evaluated.push((framework_id.as_str(), report));
        }

        let mut violations = Vec::new();

        if policy.require_all {
            for (framework_id, report) in &evaluated {
                if Self::compliance_report_hard_fails(report) {
                    violations.push(Self::compliance_violation(
                        framework_id,
                        report,
                        policy.action,
                    ));
                }
            }
        } else if !evaluated.is_empty()
            && evaluated
                .iter()
                .all(|(_, report)| Self::compliance_report_hard_fails(report))
        {
            let names = evaluated
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
                .join(", ");
            violations.push(
                PolicyViolation::new(
                    "compliance.frameworks",
                    "Compliance frameworks",
                    policy.action,
                    format!(
                        "Target does not comply with any of the required frameworks: {}",
                        names
                    ),
                )
                .with_remediation(
                    "Bring the TLS configuration into compliance with at least one required framework",
                ),
            );
        }

        Ok(violations)
    }

    fn compliance_report_hard_fails(report: &crate::compliance::ComplianceReport) -> bool {
        report.overall_status == crate::compliance::ComplianceStatus::Fail
    }

    fn compliance_violation(
        framework_id: &str,
        report: &crate::compliance::ComplianceReport,
        action: crate::policy::PolicyAction,
    ) -> PolicyViolation {
        PolicyViolation::new(
            format!("compliance.{}", framework_id),
            format!("Compliance: {}", report.framework.name),
            action,
            format!(
                "Target is not compliant with framework '{}' ({} of {} requirements failed)",
                framework_id, report.summary.failed, report.summary.total
            ),
        )
        .with_evidence(format!(
            "{} passed, {} failed, {} warnings, {} not applicable",
            report.summary.passed,
            report.summary.failed,
            report.summary.warnings,
            report.summary.not_applicable
        ))
        .with_remediation(format!(
            "Remediate the {} failed requirement(s) to achieve {} compliance",
            report.summary.failed, report.framework.name
        ))
    }

    /// Parse grade string to Grade enum
    fn parse_grade(&self, grade_str: &str) -> Result<Grade> {
        match grade_str {
            "A+" => Ok(Grade::APlus),
            "A" => Ok(Grade::A),
            "A-" => Ok(Grade::AMinus),
            "B" => Ok(Grade::B),
            "C" => Ok(Grade::C),
            "D" => Ok(Grade::D),
            "E" => Ok(Grade::E),
            "F" => Ok(Grade::F),
            "T" => Ok(Grade::T),
            "M" => Ok(Grade::M),
            _ => Err(crate::TlsError::ConfigError {
                message: format!("Invalid grade: {}", grade_str),
            }),
        }
    }

    /// Apply exceptions to violations
    fn apply_exceptions(
        &self,
        violations: Vec<PolicyViolation>,
        target: &str,
        exceptions_applied: &mut Vec<String>,
    ) -> Vec<PolicyViolation> {
        violations
            .into_iter()
            .filter(|violation| {
                if let Some(exception) = self
                    .exception_matcher
                    .is_exception(target, &violation.rule_path)
                {
                    // Exception applies - filter out this violation
                    let exception_msg = ExceptionMatcher::format_exception(exception);
                    exceptions_applied.push(format!("{}: {}", violation.rule_path, exception_msg));
                    false
                } else {
                    // No exception - keep the violation
                    true
                }
            })
            .collect()
    }
}

/// Default implementation of PolicyEvaluatorPort using PolicyEvaluator.
pub struct DefaultPolicyEvaluator;

impl crate::application::PolicyEvaluatorPort for DefaultPolicyEvaluator {
    fn evaluate(
        &self,
        policy: &Policy,
        assessment: &ScanAssessment,
    ) -> crate::Result<PolicyResult> {
        let evaluator = PolicyEvaluator::new(policy.clone());
        evaluator.evaluate(assessment)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::*;
    use crate::protocols::Protocol;
    use crate::protocols::test_support::supported_protocol_result as protocol_result;

    struct FixtureFrameworkSource(crate::compliance::ComplianceFramework);

    impl crate::application::ComplianceFrameworkSource for FixtureFrameworkSource {
        fn load_framework(
            &self,
            _framework_id: &str,
        ) -> crate::Result<crate::compliance::ComplianceFramework> {
            Ok(self.0.clone())
        }
    }

    fn base_policy() -> Policy {
        Policy {
            name: "Test Policy".to_string(),
            version: "1.0".to_string(),
            description: None,
            organization: None,
            effective_date: None,
            extends: None,
            protocols: None,
            ciphers: None,
            certificates: None,
            vulnerabilities: None,
            rating: None,
            compliance: None,
            exceptions: Vec::new(),
        }
    }

    fn assessment_with_protocol(protocol: Protocol) -> ScanAssessment {
        let mut results = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        results.protocols = vec![protocol_result(protocol)];
        results
    }

    #[test]
    fn test_evaluator_with_violations() {
        let policy = Policy {
            protocols: Some(ProtocolPolicy {
                required: Some(vec!["TLSv1.3".to_string()]),
                prohibited: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };

        let results = assessment_with_protocol(Protocol::TLS12);

        let evaluator = PolicyEvaluator::new(policy);
        let result = evaluator
            .evaluate(&results)
            .expect("test assertion should succeed");

        assert!(result.has_violations());
        assert!(!result.violations.is_empty());
    }

    #[test]
    fn test_evaluator_summary_counts_passing_configured_checks() {
        let policy = Policy {
            protocols: Some(ProtocolPolicy {
                required: Some(vec!["TLSv1.2".to_string()]),
                prohibited: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };

        let results = assessment_with_protocol(Protocol::TLS12);

        let evaluator = PolicyEvaluator::new(policy);
        let result = evaluator
            .evaluate(&results)
            .expect("test assertion should succeed");

        assert!(!result.has_violations());
        assert!(result.violations.is_empty());
        assert_eq!(result.summary.total_checks, 1);
        assert_eq!(result.summary.passed, 1);
        assert_eq!(result.summary.failed, 0);
    }

    #[test]
    fn test_evaluator_runs_empty_cipher_and_vulnerability_policies_and_reports_missing_certificate()
    {
        let policy = Policy {
            ciphers: Some(CipherPolicy {
                min_strength: None,
                require_forward_secrecy: None,
                require_aead: None,
                prohibited_patterns: None,
                required_patterns: None,
                action: PolicyAction::Fail,
            }),
            certificates: Some(CertificatePolicy {
                min_key_size: None,
                max_days_until_expiry: None,
                prohibited_signature_algorithms: None,
                require_valid_trust_chain: None,
                require_san: None,
                require_hostname_match: None,
                require_revocation_check: None,
                action: PolicyAction::Fail,
            }),
            vulnerabilities: Some(VulnerabilityPolicy {
                max_critical: None,
                max_high: None,
                max_medium: None,
                prohibited: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };

        let result = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect("empty configured policies should evaluate");

        assert_eq!(result.violations.len(), 1);
        assert_eq!(result.violations[0].rule_path, "certificates.missing");
    }

    /// A cipher policy sees the protocols the server accepts: one accepted
    /// without enumerated suites is gated, one it refuses is not.
    #[test]
    fn test_cipher_policy_gates_accepted_protocols_without_suites() {
        let policy = Policy {
            ciphers: Some(CipherPolicy {
                min_strength: None,
                require_forward_secrecy: Some(true),
                require_aead: None,
                prohibited_patterns: None,
                required_patterns: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let mut results = assessment_with_protocol(Protocol::TLS12);
        results
            .protocols
            .push(crate::protocols::test_support::protocol_result(
                Protocol::TLS10,
                false,
            ));

        let result = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect("cipher policy should evaluate");

        let descriptions: Vec<_> = result
            .violations
            .iter()
            .map(|violation| (violation.rule_path.as_str(), violation.description.as_str()))
            .collect();
        assert_eq!(
            descriptions,
            [(
                "ciphers.enumeration",
                "TLS 1.2 is accepted but its cipher suites could not be enumerated"
            )]
        );
    }

    /// A section whose input the scan was not asked to collect is reported
    /// as not evaluated with its action, never judged on the absent data
    /// (a cipher rule must not blame an enumeration that did not run, and a
    /// prohibited protocol or vulnerability must not pass vacuously).
    #[test]
    fn test_sections_whose_input_was_not_collected_are_not_evaluated() {
        let policy = Policy {
            protocols: Some(ProtocolPolicy {
                required: None,
                prohibited: Some(vec!["TLSv1.0".to_string()]),
                action: PolicyAction::Fail,
            }),
            ciphers: Some(CipherPolicy {
                min_strength: None,
                require_forward_secrecy: Some(true),
                require_aead: None,
                prohibited_patterns: None,
                required_patterns: None,
                action: PolicyAction::Warn,
            }),
            certificates: Some(CertificatePolicy {
                min_key_size: Some(2048),
                max_days_until_expiry: None,
                prohibited_signature_algorithms: None,
                require_valid_trust_chain: None,
                require_san: None,
                require_hostname_match: None,
                require_revocation_check: None,
                action: PolicyAction::Fail,
            }),
            vulnerabilities: Some(VulnerabilityPolicy {
                max_critical: Some(0),
                max_high: None,
                max_medium: None,
                prohibited: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = assessment_with_protocol(Protocol::TLS12).with_collected(
            crate::application::CollectedPhases {
                protocols: false,
                ciphers: false,
                certificates: false,
                vulnerabilities: false,
            },
        );

        let result = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect("policy should evaluate");

        let violations: Vec<_> = result
            .violations
            .iter()
            .map(|violation| {
                (
                    violation.rule_path.as_str(),
                    violation.action,
                    violation.description.as_str(),
                )
            })
            .collect();
        assert_eq!(
            violations,
            [
                (
                    "protocols.not_evaluated",
                    PolicyAction::Fail,
                    "Protocol rules were not evaluated: the scan did not test protocol support"
                ),
                (
                    "ciphers.not_evaluated",
                    PolicyAction::Warn,
                    "Cipher rules were not evaluated: the scan did not enumerate cipher suites"
                ),
                (
                    "certificates.not_evaluated",
                    PolicyAction::Fail,
                    "Certificate rules were not evaluated: the scan did not analyze the certificate"
                ),
                (
                    "vulnerabilities.not_evaluated",
                    PolicyAction::Fail,
                    "Vulnerability rules were not evaluated: the scan did not run vulnerability checks"
                ),
            ]
        );
        assert!(result.violations.iter().all(|violation| {
            !violation
                .remediation
                .as_deref()
                .unwrap_or("")
                .contains("--sleep")
        }));
    }

    /// A cipher section without a configured check judges nothing, so an
    /// enumeration that did not run is not reported either.
    #[test]
    fn test_empty_cipher_section_without_enumeration_reports_nothing() {
        let policy = Policy {
            ciphers: Some(CipherPolicy {
                min_strength: None,
                require_forward_secrecy: None,
                require_aead: None,
                prohibited_patterns: None,
                required_patterns: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = assessment_with_protocol(Protocol::TLS12).with_collected(
            crate::application::CollectedPhases {
                ciphers: false,
                ..Default::default()
            },
        );

        let result = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect("policy should evaluate");

        assert!(result.violations.is_empty());
    }

    #[test]
    fn test_evaluator_with_exceptions() {
        let policy = Policy {
            protocols: Some(ProtocolPolicy {
                required: Some(vec!["TLSv1.3".to_string()]),
                prohibited: None,
                action: PolicyAction::Fail,
            }),
            exceptions: vec![PolicyException {
                domain: Some("example.com".to_string()),
                rules: vec!["protocols.required".to_string()],
                reason: "Test exception".to_string(),
                expires: None,
                approved_by: "Admin".to_string(),
                ticket: None,
            }],
            ..base_policy()
        };

        let results = assessment_with_protocol(Protocol::TLS12);

        let evaluator = PolicyEvaluator::new(policy);
        let result = evaluator
            .evaluate(&results)
            .expect("test assertion should succeed");

        // Violation should be filtered out by exception
        assert!(!result.has_violations());
        assert!(!result.exceptions_applied.is_empty());
    }

    #[test]
    fn test_parse_grade_invalid() {
        let evaluator = PolicyEvaluator::new(base_policy());
        let result = evaluator.parse_grade("Z");
        assert!(result.is_err());
    }

    #[test]
    fn test_evaluator_rejects_invalid_min_grade_with_a_rating_result() {
        let policy = Policy {
            rating: Some(RatingPolicy {
                min_grade: Some("Z".to_string()),
                min_score: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = ScanAssessment {
            target: "example.com:443".to_string(),
            rating: Some(crate::rating::scoring::RatingResult {
                grade: Grade::B,
                score: 80,
                certificate_score: 80,
                protocol_score: 80,
                key_exchange_score: 80,
                cipher_strength_score: 80,
                warnings: vec![],
            }),
            ..Default::default()
        };

        let error = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect_err("invalid minimum grade should be a configuration error");

        assert!(error.to_string().contains("Invalid min_grade 'Z'"));
    }

    #[test]
    fn test_rating_min_score_violation() {
        let policy = Policy {
            rating: Some(crate::policy::RatingPolicy {
                min_grade: Some("A".to_string()),
                min_score: Some(90),
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };

        let mut results = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        results.rating = Some(crate::rating::scoring::RatingResult {
            grade: Grade::B,
            score: 70,
            certificate_score: 80,
            protocol_score: 70,
            key_exchange_score: 70,
            cipher_strength_score: 70,
            warnings: vec![],
        });

        let evaluator = PolicyEvaluator::new(policy);
        let result = evaluator
            .evaluate(&results)
            .expect("test assertion should succeed");

        assert!(result.has_violations());
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_path == "rating.min_score")
        );
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_path == "rating.min_grade")
        );
    }

    #[test]
    fn test_rating_thresholds_pass_and_empty_compliance_lists_do_not_fail() {
        let policy = Policy {
            rating: Some(RatingPolicy {
                min_grade: Some("A".to_string()),
                min_score: Some(80),
                action: PolicyAction::Fail,
            }),
            compliance: Some(CompliancePolicy {
                frameworks: Vec::new(),
                require_all: false,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = ScanAssessment {
            target: "example.com:443".to_string(),
            rating: Some(crate::rating::scoring::RatingResult {
                grade: Grade::A,
                score: 80,
                certificate_score: 80,
                protocol_score: 80,
                key_exchange_score: 80,
                cipher_strength_score: 80,
                warnings: vec![],
            }),
            ..Default::default()
        };

        let result = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect("passing thresholds and an empty framework list should succeed");

        assert!(result.violations.is_empty());

        let min_score_only = RatingPolicy {
            min_grade: None,
            min_score: Some(70),
            action: PolicyAction::Fail,
        };
        assert!(
            PolicyEvaluator::new(base_policy())
                .check_rating(&min_score_only, &results, "example.com:443")
                .expect("a score-only policy should evaluate")
                .is_empty()
        );

        let policy = Policy {
            rating: Some(RatingPolicy {
                min_grade: None,
                min_score: None,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        let result = PolicyEvaluator::new(policy)
            .evaluate(&results)
            .expect("unconfigured rating thresholds should not fail without a rating");
        assert!(result.violations.is_empty());
    }

    #[test]
    fn test_missing_rating_fails_configured_rating_checks() {
        let policy = Policy {
            rating: Some(crate::policy::RatingPolicy {
                min_grade: Some("A".to_string()),
                min_score: Some(90),
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        };
        let results = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };

        let evaluator = PolicyEvaluator::new(policy);
        let result = evaluator
            .evaluate(&results)
            .expect("test assertion should succeed");

        assert!(result.has_violations());
        assert_eq!(result.summary.total_checks, 2);
        assert_eq!(result.summary.failed, 2);
        assert_eq!(result.summary.passed, 0);
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_path == "rating.min_grade")
        );
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_path == "rating.min_score")
        );
    }

    fn policy_with_compliance(frameworks: Vec<String>, require_all: bool) -> Policy {
        Policy {
            compliance: Some(CompliancePolicy {
                frameworks,
                require_all,
                action: PolicyAction::Fail,
            }),
            ..base_policy()
        }
    }

    #[test]
    fn test_compliance_policy_flags_noncompliant_target() {
        let policy = policy_with_compliance(vec!["pci-dss-v4".to_string()], true);
        let evaluator = PolicyEvaluator::new(policy);

        let result = evaluator
            .evaluate(&assessment_with_protocol(Protocol::SSLv2))
            .expect("evaluation should succeed");

        assert!(result.has_violations());
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_path == "compliance.pci-dss-v4"),
            "expected a compliance violation for the non-compliant framework"
        );
    }

    #[test]
    fn check_compliance_propagates_framework_evaluation_errors() {
        let mut framework = crate::compliance::test_support::test_framework();
        framework.requirements.push(crate::compliance::Requirement {
            id: "invalid-rule".to_string(),
            name: "Invalid rule".to_string(),
            description: String::new(),
            category: String::new(),
            severity: crate::compliance::Severity::Critical,
            remediation: String::new(),
            rules: vec![crate::compliance::test_support::base_rule("Unknown")],
            rules_from: None,
        });
        let evaluator = PolicyEvaluator::new(base_policy());
        let policy = CompliancePolicy {
            frameworks: vec!["invalid-rule".to_string()],
            require_all: true,
            action: PolicyAction::Fail,
        };

        let error = evaluator
            .check_compliance(
                &policy,
                &ScanAssessment {
                    target: "example.com:443".to_string(),
                    ..Default::default()
                },
                &FixtureFrameworkSource(framework),
            )
            .expect_err("framework evaluation failures should propagate");

        assert!(error.to_string().contains("Unknown compliance rule type"));
    }

    #[test]
    fn check_compliance_require_all_accepts_passing_frameworks() {
        let evaluator = PolicyEvaluator::new(base_policy());
        let policy = CompliancePolicy {
            frameworks: vec!["empty-test-framework".to_string()],
            require_all: true,
            action: PolicyAction::Fail,
        };

        let violations = evaluator
            .check_compliance(
                &policy,
                &ScanAssessment {
                    target: "example.com:443".to_string(),
                    ..Default::default()
                },
                &FixtureFrameworkSource(crate::compliance::test_support::test_framework()),
            )
            .expect("a framework without failing requirements should pass");

        assert!(violations.is_empty());
    }

    #[test]
    fn test_compliance_policy_unknown_framework_is_config_error() {
        let policy = policy_with_compliance(vec!["does-not-exist".to_string()], true);
        let evaluator = PolicyEvaluator::new(policy);

        let err = evaluator
            .evaluate(&assessment_with_protocol(Protocol::SSLv2))
            .expect_err("unknown framework should be a configuration error");
        assert!(err.to_string().contains("does-not-exist"));
    }

    #[test]
    fn test_compliance_require_all_false_aggregates_when_all_fail() {
        let policy = policy_with_compliance(
            vec!["pci-dss-v4".to_string(), "nist-sp800-52r2".to_string()],
            false,
        );
        let evaluator = PolicyEvaluator::new(policy);

        let result = evaluator
            .evaluate(&assessment_with_protocol(Protocol::SSLv2))
            .expect("evaluation should succeed");

        assert!(result.has_violations());
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_path == "compliance.frameworks"),
            "expected a single aggregated violation when no framework passes"
        );
    }

    #[test]
    fn test_parse_grade_valid() {
        let evaluator = PolicyEvaluator::new(base_policy());
        for grade in ["A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"] {
            assert!(
                evaluator.parse_grade(grade).is_ok(),
                "grade {grade} should parse"
            );
        }
        assert_eq!(
            evaluator.parse_grade("A+").expect("A+ should parse"),
            Grade::APlus
        );
    }

    #[test]
    fn test_default_policy_evaluator_delegates_to_policy_evaluator() {
        let results = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };

        let result = crate::application::PolicyEvaluatorPort::evaluate(
            &DefaultPolicyEvaluator,
            &base_policy(),
            &results,
        )
        .expect("default policy evaluator should delegate successfully");

        assert!(result.violations.is_empty());
    }
}
