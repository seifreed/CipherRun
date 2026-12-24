// Cipher policy rules

use crate::Result;
use crate::application::assessment::{cipher_backend_note, suite_backend_note};
use crate::ciphers::tester::ProtocolCipherSummary;
use crate::policy::violation::PolicyViolation;
use crate::policy::{CipherPolicy, PolicyAction};
use crate::protocols::Protocol;
use regex::RegexBuilder;
use std::collections::HashMap;
use std::net::IpAddr;

pub struct CipherRule<'a> {
    policy: &'a CipherPolicy,
    /// Per-protocol summaries in protocol order, so violations come out in
    /// the same order on every run (HashMap iteration order is random).
    results: Vec<(&'a Protocol, &'a ProtocolCipherSummary)>,
    /// Protocols the server accepts (on any backend), whose suites the rules
    /// need to see.
    accepted_protocols: Vec<Protocol>,
    /// Each backend's own summaries on a multi-IP target (empty otherwise),
    /// so findings name the backends that offer the offending suites.
    backends: &'a [(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)],
}

impl<'a> CipherRule<'a> {
    pub fn new(
        policy: &'a CipherPolicy,
        results: &'a HashMap<Protocol, ProtocolCipherSummary>,
        accepted_protocols: &[Protocol],
    ) -> Self {
        let mut results: Vec<_> = results.iter().collect();
        results.sort_by_key(|(protocol, _)| **protocol);
        let mut accepted_protocols: Vec<_> = accepted_protocols
            .iter()
            .copied()
            .filter(|protocol| *protocol != Protocol::QUIC)
            .collect();
        accepted_protocols.sort();
        accepted_protocols.dedup();
        Self {
            policy,
            results,
            accepted_protocols,
            backends: &[],
        }
    }

    /// Name the backends of a multi-IP target in findings (see
    /// `ScanAssessment::backend_ciphers`).
    pub fn with_backends(
        mut self,
        backends: &'a [(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)],
    ) -> Self {
        self.backends = backends;
        self
    }

    /// The finding prefix of every scope whose `protocol` suites lack one
    /// matching `re`: "Backend <ip>: " for each backend of a multi-IP target
    /// that offers `protocol` (a client can land on any of them, and the
    /// aggregate holds every suite any backend offers), or "" when the
    /// single-address `summary` lacks it.
    fn scopes_missing(
        &self,
        protocol: &Protocol,
        summary: &ProtocolCipherSummary,
        re: &regex::Regex,
    ) -> Vec<String> {
        let offers = |summary: &ProtocolCipherSummary| {
            summary
                .supported_ciphers
                .iter()
                .any(|cipher| re.is_match(&cipher.openssl_name) || re.is_match(&cipher.iana_name))
        };
        if self.backends.is_empty() {
            return (!offers(summary)).then(String::new).into_iter().collect();
        }
        self.backends
            .iter()
            .filter(|(_, ciphers)| ciphers.get(protocol).is_some_and(|own| !offers(own)))
            .map(|(ip, _)| format!("Backend {ip}: "))
            .collect()
    }

    fn checks_configured(&self) -> bool {
        self.policy.min_strength.is_some()
            || self.policy.require_forward_secrecy == Some(true)
            || self.policy.require_aead == Some(true)
            || self
                .policy
                .prohibited_patterns
                .as_ref()
                .is_some_and(|patterns| !patterns.is_empty())
            || self
                .policy
                .required_patterns
                .as_ref()
                .is_some_and(|patterns| !patterns.is_empty())
    }

    /// An accepted protocol with no suite found (every probe failed, the
    /// enumeration errored or did not run) cannot pass a cipher rule: it is
    /// gated with the rule's action, like an inconclusive vulnerability
    /// check. Failed probes next to accepted suites may hide a suite and are
    /// a warning (never stricter than the rule's action).
    fn enumeration_violations(&self) -> Vec<PolicyViolation> {
        let mut violations = Vec::new();
        let lookup = |protocol: Protocol| {
            self.results
                .iter()
                .find(|(candidate, _)| **candidate == protocol)
                .map(|(_, summary)| *summary)
        };
        for protocol in &self.accepted_protocols {
            let summary = lookup(*protocol);
            let failed_probes = summary.map_or(0, |summary| summary.failed_probes);
            if summary.is_none_or(|summary| summary.supported_ciphers.is_empty()) {
                violations.push(
                    PolicyViolation::new(
                        "ciphers.enumeration",
                        "Cipher Enumeration",
                        self.policy.action,
                        format!(
                            "{protocol} is accepted but its cipher suites could not be enumerated"
                        ),
                    )
                    .with_evidence(format!(
                        "Protocol: {protocol}, failed cipher probes: {failed_probes}"
                    ))
                    .with_remediation("Re-run the scan (with --sleep for rate-limited servers)"),
                );
            } else if failed_probes > 0 {
                let action = match self.policy.action {
                    PolicyAction::Fail => PolicyAction::Warn,
                    action => action,
                };
                violations.push(
                    PolicyViolation::new(
                        "ciphers.enumeration",
                        "Cipher Enumeration",
                        action,
                        format!("{protocol} cipher list may be incomplete"),
                    )
                    .with_evidence(format!(
                        "Protocol: {protocol}, failed cipher probes: {failed_probes}"
                    ))
                    .with_remediation("Re-run the scan (with --sleep for rate-limited servers)"),
                );
            }
        }
        violations
    }

    pub fn evaluate(&self, _target: &str) -> Result<Vec<PolicyViolation>> {
        let mut violations = if self.checks_configured() {
            self.enumeration_violations()
        } else {
            Vec::new()
        };

        // Check minimum cipher strength
        if let Some(ref min_strength) = self.policy.min_strength {
            for &(protocol, summary) in &self.results {
                if !matches!(min_strength.as_str(), "HIGH" | "MEDIUM" | "LOW") {
                    return Err(crate::error::TlsError::ConfigError {
                        message: format!(
                            "Invalid min_strength: {}. Must be LOW, MEDIUM, or HIGH",
                            min_strength
                        ),
                    });
                }
                let weak_ciphers = weak_count(min_strength, summary);

                if weak_ciphers > 0 {
                    violations.push(
                        PolicyViolation::new(
                            "ciphers.min_strength",
                            "Minimum Cipher Strength Check",
                            self.policy.action,
                            format!(
                                "{} has {} cipher(s) below {} strength",
                                protocol, weak_ciphers, min_strength
                            ),
                        )
                        .with_evidence(format!(
                            "Protocol: {}, Weak ciphers: {}{}",
                            protocol,
                            weak_ciphers,
                            cipher_backend_note(self.backends, *protocol, &|backend| {
                                weak_count(min_strength, backend) > 0
                            })
                        ))
                        .with_remediation(format!(
                            "Remove weak cipher suites from {} configuration",
                            protocol
                        )),
                    );
                }
            }
        }

        // Check forward secrecy requirement
        if let Some(true) = self.policy.require_forward_secrecy {
            for &(protocol, summary) in &self.results {
                let non_fs_count = summary
                    .counts
                    .total
                    .saturating_sub(summary.counts.forward_secrecy);
                if non_fs_count > 0 {
                    violations.push(
                        PolicyViolation::new(
                            "ciphers.require_forward_secrecy",
                            "Forward Secrecy Requirement",
                            self.policy.action,
                            format!(
                                "{} has {} cipher(s) without forward secrecy",
                                protocol, non_fs_count
                            ),
                        )
                        .with_evidence(format!(
                            "Protocol: {}, Non-FS ciphers: {}/{}{}",
                            protocol,
                            non_fs_count,
                            summary.counts.total,
                            cipher_backend_note(self.backends, *protocol, &|backend| {
                                backend.counts.total > backend.counts.forward_secrecy
                            })
                        ))
                        .with_remediation(format!(
                            "Configure {} to prefer ECDHE/DHE cipher suites",
                            protocol
                        )),
                    );
                }
            }
        }

        // Check AEAD requirement
        if let Some(true) = self.policy.require_aead {
            for &(protocol, summary) in &self.results {
                let non_aead_count = summary.counts.total.saturating_sub(summary.counts.aead);
                if non_aead_count > 0 {
                    violations.push(
                        PolicyViolation::new(
                            "ciphers.require_aead",
                            "AEAD Cipher Requirement",
                            self.policy.action,
                            format!(
                                "{} has {} cipher(s) without AEAD",
                                protocol, non_aead_count
                            ),
                        )
                        .with_evidence(format!(
                            "Protocol: {}, Non-AEAD ciphers: {}/{}{}",
                            protocol,
                            non_aead_count,
                            summary.counts.total,
                            cipher_backend_note(self.backends, *protocol, &|backend| {
                                backend.counts.total > backend.counts.aead
                            })
                        ))
                        .with_remediation(format!(
                            "Configure {} to use only AEAD cipher suites (GCM, CCM, ChaCha20-Poly1305)",
                            protocol
                        )),
                    );
                }
            }
        }

        // Check prohibited cipher patterns
        if let Some(ref patterns) = self.policy.prohibited_patterns {
            for pattern in patterns {
                let re = match compile_cipher_pattern(pattern) {
                    Ok(re) => re,
                    Err(e) => {
                        // Fail closed: a misconfigured prohibited pattern must not silently
                        // allow forbidden ciphers to pass the policy. Surface it as a violation.
                        #[rustfmt::skip]
                        tracing::warn!(event_name = "policy.cipher_pattern.invalid", pattern_kind = "prohibited", error_code = "invalid_pattern", outcome = "fail_closed", "Invalid cipher policy pattern");
                        violations.push(
                            PolicyViolation::new(
                                "ciphers.prohibited_patterns",
                                "Prohibited Cipher Pattern",
                                self.policy.action,
                                format!("Invalid prohibited cipher pattern: {}", pattern),
                            )
                            .with_evidence(format!(
                                "Pattern '{}' failed to compile: {}",
                                pattern, e
                            ))
                            .with_remediation(
                                "Fix the invalid regex in the policy's prohibited_patterns"
                                    .to_string(),
                            ),
                        );
                        continue;
                    }
                };
                for &(protocol, summary) in &self.results {
                    for cipher in &summary.supported_ciphers {
                        // Check both OpenSSL and IANA names
                        if re.is_match(&cipher.openssl_name) || re.is_match(&cipher.iana_name) {
                            violations.push(
                                PolicyViolation::new(
                                    "ciphers.prohibited_patterns",
                                    "Prohibited Cipher Pattern",
                                    self.policy.action,
                                    format!("Prohibited cipher detected: {}", cipher.openssl_name),
                                )
                                .with_evidence(format!(
                                    "Protocol: {}, Cipher: {} (matches pattern: {}){}",
                                    protocol,
                                    cipher.openssl_name,
                                    pattern,
                                    suite_backend_note(self.backends, *protocol, &cipher.iana_name)
                                ))
                                .with_remediation(format!(
                                    "Remove {} from server configuration",
                                    cipher.openssl_name
                                )),
                            );
                        }
                    }
                }
            }
        }

        // Check required cipher patterns
        if let Some(ref patterns) = self.policy.required_patterns {
            for &(protocol, summary) in &self.results {
                for pattern in patterns {
                    let re = match compile_cipher_pattern(pattern) {
                        Ok(re) => re,
                        Err(e) => {
                            // Fail closed: an invalid required pattern means we cannot confirm
                            // the required cipher is present, so the requirement is unmet.
                            #[rustfmt::skip]
                            tracing::warn!(event_name = "policy.cipher_pattern.invalid", pattern_kind = "required", error_code = "invalid_pattern", outcome = "fail_closed", "Invalid cipher policy pattern");
                            violations.push(
                                PolicyViolation::new(
                                    "ciphers.required_patterns",
                                    "Required Cipher Pattern",
                                    self.policy.action,
                                    format!("Invalid required cipher pattern: {}", pattern),
                                )
                                .with_evidence(format!(
                                    "Pattern '{}' failed to compile: {}",
                                    pattern, e
                                ))
                                .with_remediation(
                                    "Fix the invalid regex in the policy's required_patterns"
                                        .to_string(),
                                ),
                            );
                            continue;
                        }
                    };
                    for prefix in self.scopes_missing(protocol, summary, &re) {
                        violations.push(
                            PolicyViolation::new(
                                "ciphers.required_patterns",
                                "Required Cipher Pattern",
                                self.policy.action,
                                format!(
                                    "{prefix}{} does not have cipher matching pattern: {}",
                                    protocol, pattern
                                ),
                            )
                            .with_evidence(format!(
                                "{prefix}Protocol: {}, Missing cipher pattern: {}",
                                protocol, pattern
                            ))
                            .with_remediation(format!(
                                "Add cipher suites matching '{}' to {} configuration",
                                pattern, protocol
                            )),
                        );
                    }
                }
            }
        }

        Ok(violations)
    }
}

/// Suites of `summary` below `min_strength` (LOW, MEDIUM or HIGH, already
/// validated).
fn weak_count(min_strength: &str, summary: &ProtocolCipherSummary) -> usize {
    let counts = &summary.counts;
    let below_low = counts.null_ciphers + counts.export_ciphers;
    match min_strength {
        "HIGH" => below_low + counts.low_strength + counts.medium_strength,
        "MEDIUM" => below_low + counts.low_strength,
        _ => below_low,
    }
}

fn compile_cipher_pattern(pattern: &str) -> std::result::Result<regex::Regex, regex::Error> {
    RegexBuilder::new(pattern).case_insensitive(true).build()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::CipherCounts;
    use crate::policy::PolicyAction;

    fn create_test_cipher(name: &str) -> CipherSuite {
        CipherSuite {
            hexcode: "0000".to_string(),
            openssl_name: name.to_string(),
            iana_name: name.to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "RSA".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AES".to_string(),
            mac: "SHA".to_string(),
            bits: 128,
            export: false,
        }
    }

    fn base_policy() -> CipherPolicy {
        CipherPolicy {
            min_strength: None,
            require_forward_secrecy: None,
            require_aead: None,
            prohibited_patterns: None,
            required_patterns: None,
            action: PolicyAction::Fail,
        }
    }

    fn test_summary(ciphers: Vec<CipherSuite>, counts: CipherCounts) -> ProtocolCipherSummary {
        ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: ciphers,
            counts,
            server_ordered: true,
            cipher_order: crate::ciphers::tester::CipherOrder::Server,
            server_preference: vec![],
            preferred_cipher: None,
            avg_handshake_time_ms: None,
            failed_probes: 0,
        }
    }

    fn tls12_results(summary: ProtocolCipherSummary) -> HashMap<Protocol, ProtocolCipherSummary> {
        HashMap::from([(Protocol::TLS12, summary)])
    }

    fn prohibited_pattern(pattern: &str) -> CipherPolicy {
        CipherPolicy {
            prohibited_patterns: Some(vec![pattern.to_string()]),
            ..base_policy()
        }
    }

    fn required_pattern(pattern: &str) -> CipherPolicy {
        CipherPolicy {
            required_patterns: Some(vec![pattern.to_string()]),
            ..base_policy()
        }
    }

    fn violations(
        policy: &CipherPolicy,
        results: &HashMap<Protocol, ProtocolCipherSummary>,
    ) -> Vec<PolicyViolation> {
        CipherRule::new(policy, results, &[])
            .evaluate("example.com:443")
            .expect("test assertion should succeed")
    }

    #[test]
    fn test_prohibited_cipher_pattern() {
        let policy = prohibited_pattern(".*_RC4_.*");

        let results = tls12_results(test_summary(
            vec![create_test_cipher("TLS_RSA_WITH_RC4_128_SHA")],
            CipherCounts::default(),
        ));

        let violations = violations(&policy, &results);

        assert!(!violations.is_empty());
        assert_eq!(violations[0].rule_path, "ciphers.prohibited_patterns");
    }

    #[test]
    fn test_nonmatching_prohibited_cipher_pattern_has_no_violation() {
        let policy = prohibited_pattern(".*_RC4_.*");
        let results = tls12_results(test_summary(
            vec![create_test_cipher("TLS_AES_128_GCM_SHA256")],
            CipherCounts::default(),
        ));

        assert!(violations(&policy, &results).is_empty());
    }

    #[test]
    fn test_invalid_patterns_fail_closed_with_violation() {
        for (case, policy, cipher, rule_path, description) in [
            (
                "prohibited",
                prohibited_pattern("RC4["),
                "TLS_RSA_WITH_RC4_128_SHA",
                "ciphers.prohibited_patterns",
                "Invalid prohibited cipher pattern",
            ),
            (
                "required",
                required_pattern("AES["),
                "TLS_AES_128_GCM_SHA256",
                "ciphers.required_patterns",
                "Invalid required cipher pattern",
            ),
        ] {
            let results = tls12_results(test_summary(
                vec![create_test_cipher(cipher)],
                CipherCounts::default(),
            ));

            let violations = violations(&policy, &results);

            assert_eq!(violations.len(), 1, "{case}");
            assert_eq!(violations[0].rule_path, rule_path, "{case}");
            assert!(violations[0].description.contains(description), "{case}");
        }
    }

    #[test]
    fn invalid_cipher_policy_logs_redact_patterns_and_parser_errors() {
        const CHILD_MODE: &str = "CIPHERRUN_CIPHER_POLICY_LOG_TEST_CHILD";

        if std::env::var_os(CHILD_MODE).is_some() {
            assert_cipher_policy_log_redaction();
            return;
        }

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "policy::rules::cipher::tests::invalid_cipher_policy_logs_redact_patterns_and_parser_errors",
            ])
            .env(CHILD_MODE, "1")
            .status()
            .expect("isolated logging test process should start");
        assert!(
            status.success(),
            "isolated logging test process should pass"
        );
    }

    fn assert_cipher_policy_log_redaction() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let sensitive_pattern = "[private.example secret=do-not-log\ninjected=true";
        let results = tls12_results(test_summary(
            vec![create_test_cipher("TLS_AES_128_GCM_SHA256")],
            CipherCounts::default(),
        ));
        let policies = [
            ("prohibited", prohibited_pattern(sensitive_pattern)),
            ("required", required_pattern(sensitive_pattern)),
        ];
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(Buffer(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            for (pattern_kind, policy) in &policies {
                assert_eq!(violations(policy, &results).len(), 1, "{pattern_kind}");
            }
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "captured events: {output:?}");
        for (event, (pattern_kind, _)) in events.iter().zip(&policies) {
            assert_eq!(event["level"], "WARN");
            assert_eq!(
                event["fields"]["event_name"],
                "policy.cipher_pattern.invalid"
            );
            assert_eq!(event["fields"]["pattern_kind"], *pattern_kind);
            assert_eq!(event["fields"]["error_code"], "invalid_pattern");
            assert_eq!(event["fields"]["outcome"], "fail_closed");
        }
        assert!(!output.contains("private.example"));
        assert!(!output.contains("do-not-log"));
        assert!(!output.contains("injected=true"));
    }

    #[test]
    fn test_prohibited_cipher_pattern_is_case_insensitive() {
        let policy = prohibited_pattern(".*_RC4_.*");

        let results = tls12_results(test_summary(
            vec![create_test_cipher("tls_rsa_with_rc4_128_sha")],
            CipherCounts::default(),
        ));

        let violations = violations(&policy, &results);

        assert!(!violations.is_empty());
        assert_eq!(violations[0].rule_path, "ciphers.prohibited_patterns");
    }

    #[test]
    fn test_minimum_strength() {
        let policy = CipherPolicy {
            min_strength: Some("HIGH".to_string()),
            ..base_policy()
        };

        let results = tls12_results(test_summary(
            vec![],
            CipherCounts {
                total: 10,
                high_strength: 5,
                medium_strength: 3,
                low_strength: 2,
                null_ciphers: 0,
                export_ciphers: 0,
                forward_secrecy: 8,
                aead: 5,
            },
        ));

        let violations = violations(&policy, &results);

        assert!(!violations.is_empty());
        assert_eq!(violations[0].rule_path, "ciphers.min_strength");
    }

    #[test]
    fn invalid_minimum_strength_fails_closed() {
        let policy = CipherPolicy {
            min_strength: Some("INVALID".to_string()),
            ..base_policy()
        };
        let results = tls12_results(test_summary(vec![], CipherCounts::default()));

        let error = CipherRule::new(&policy, &results, &[])
            .evaluate("example.com:443")
            .expect_err("unknown strength thresholds must not disable validation");

        assert!(error.to_string().contains("Must be LOW, MEDIUM, or HIGH"));
    }

    #[test]
    fn minimum_strength_passes_when_all_ciphers_are_high_strength() {
        let policy = CipherPolicy {
            min_strength: Some("HIGH".to_string()),
            ..base_policy()
        };
        let results = tls12_results(test_summary(
            vec![],
            CipherCounts {
                total: 4,
                high_strength: 4,
                ..Default::default()
            },
        ));

        assert!(violations(&policy, &results).is_empty());
    }

    #[test]
    fn medium_and_low_strength_thresholds_count_only_weaker_ciphers() {
        for (threshold, counts, expected) in [
            (
                "MEDIUM",
                CipherCounts {
                    total: 10,
                    null_ciphers: 1,
                    export_ciphers: 1,
                    low_strength: 2,
                    medium_strength: 3,
                    high_strength: 3,
                    ..Default::default()
                },
                4,
            ),
            (
                "LOW",
                CipherCounts {
                    total: 10,
                    null_ciphers: 2,
                    export_ciphers: 1,
                    ..Default::default()
                },
                3,
            ),
        ] {
            let policy = CipherPolicy {
                min_strength: Some(threshold.to_string()),
                ..base_policy()
            };
            let results = tls12_results(test_summary(vec![], counts));

            let violations = violations(&policy, &results);

            assert_eq!(violations.len(), 1, "{threshold}");
            assert!(
                violations[0]
                    .description
                    .contains(&format!("{expected} cipher(s)"))
            );
        }
    }

    #[test]
    fn test_require_forward_secrecy_violation() {
        let policy = CipherPolicy {
            require_forward_secrecy: Some(true),
            ..base_policy()
        };

        let results = tls12_results(test_summary(
            vec![],
            CipherCounts {
                total: 4,
                forward_secrecy: 2,
                ..Default::default()
            },
        ));

        let violations = violations(&policy, &results);

        assert_eq!(violations[0].rule_path, "ciphers.require_forward_secrecy");
    }

    #[test]
    fn test_require_aead_violation() {
        let policy = CipherPolicy {
            require_aead: Some(true),
            ..base_policy()
        };

        let results = tls12_results(test_summary(
            vec![],
            CipherCounts {
                total: 3,
                aead: 1,
                ..Default::default()
            },
        ));

        let violations = violations(&policy, &results);

        assert_eq!(violations[0].rule_path, "ciphers.require_aead");
    }

    #[test]
    fn cipher_requirements_pass_when_all_ciphers_meet_forward_secrecy_and_aead() {
        let policy = CipherPolicy {
            require_forward_secrecy: Some(true),
            require_aead: Some(true),
            ..base_policy()
        };
        let results = tls12_results(test_summary(
            vec![],
            CipherCounts {
                total: 4,
                forward_secrecy: 4,
                aead: 4,
                ..Default::default()
            },
        ));

        assert!(violations(&policy, &results).is_empty());
    }

    #[test]
    fn test_required_patterns_violation() {
        let policy = required_pattern("TLS_AES_128_GCM_SHA256");

        let results = tls12_results(test_summary(
            vec![create_test_cipher("TLS_RSA_WITH_AES_128_CBC_SHA")],
            CipherCounts::default(),
        ));

        let violations = violations(&policy, &results);

        assert_eq!(violations[0].rule_path, "ciphers.required_patterns");
    }

    #[test]
    fn test_required_patterns_satisfied() {
        let policy = required_pattern(".*GCM.*");

        let results = tls12_results(test_summary(
            vec![create_test_cipher("TLS_AES_128_GCM_SHA256")],
            CipherCounts::default(),
        ));

        let violations = violations(&policy, &results);

        assert!(violations.is_empty());
    }

    #[test]
    fn test_required_cipher_pattern_is_case_insensitive() {
        let policy = required_pattern(".*GCM.*");

        let results = tls12_results(test_summary(
            vec![create_test_cipher("tls_aes_128_gcm_sha256")],
            CipherCounts::default(),
        ));

        let violations = violations(&policy, &results);

        assert!(violations.is_empty(), "{violations:?}");
    }

    /// Violations follow protocol order on every run, not the random
    /// iteration order of the per-protocol HashMap.
    #[test]
    fn violations_come_out_in_protocol_order() {
        let protocols = [
            Protocol::SSLv3,
            Protocol::TLS10,
            Protocol::TLS11,
            Protocol::TLS12,
        ];
        let policy = prohibited_pattern("RC4");
        let expected: Vec<String> = protocols
            .iter()
            .map(|protocol| format!("Protocol: {protocol},"))
            .collect();
        for _ in 0..16 {
            let results: HashMap<_, _> = protocols
                .iter()
                .rev()
                .map(|protocol| {
                    let mut summary =
                        test_summary(vec![create_test_cipher("RC4-SHA")], CipherCounts::default());
                    summary.protocol = *protocol;
                    (*protocol, summary)
                })
                .collect();
            let found = violations(&policy, &results);
            assert_eq!(found.len(), expected.len());
            for (violation, prefix) in found.iter().zip(&expected) {
                let evidence = violation.evidence.as_deref().unwrap();
                assert!(
                    evidence.starts_with(prefix),
                    "{evidence} should start {prefix}"
                );
            }
        }
    }

    /// A cipher policy cannot pass on suites it never saw: an accepted
    /// protocol with no enumerated suite is gated with the rule's action,
    /// and failed probes next to accepted suites are a warning.
    #[test]
    fn cipher_policy_gates_protocols_whose_suites_were_not_enumerated() {
        let policy = prohibited_pattern("RC4");
        let accepted = [Protocol::TLS12, Protocol::TLS13, Protocol::QUIC];
        let mut tls12 = test_summary(
            vec![create_test_cipher("AES128-GCM-SHA256")],
            CipherCounts::default(),
        );
        tls12.failed_probes = 3;
        let mut tls13 = test_summary(Vec::new(), CipherCounts::default());
        tls13.protocol = Protocol::TLS13;
        tls13.failed_probes = 4;
        let results = HashMap::from([(Protocol::TLS12, tls12), (Protocol::TLS13, tls13)]);

        let found = CipherRule::new(&policy, &results, &accepted)
            .evaluate("example.com:443")
            .expect("test assertion should succeed");
        let summary: Vec<_> = found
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
            summary,
            [
                (
                    "ciphers.enumeration",
                    PolicyAction::Warn,
                    "TLS 1.2 cipher list may be incomplete"
                ),
                (
                    "ciphers.enumeration",
                    PolicyAction::Fail,
                    "TLS 1.3 is accepted but its cipher suites could not be enumerated"
                ),
            ]
        );

        // A protocol whose suites were all enumerated raises nothing.
        let complete = tls12_results(test_summary(
            vec![create_test_cipher("AES128-GCM-SHA256")],
            CipherCounts::default(),
        ));
        assert!(
            CipherRule::new(&policy, &complete, &[Protocol::TLS12])
                .evaluate("example.com:443")
                .expect("test assertion should succeed")
                .is_empty()
        );

        // An INFO rule stays INFO; nothing is checked without a configured rule.
        let info = CipherPolicy {
            action: PolicyAction::Info,
            ..prohibited_pattern("RC4")
        };
        let found = CipherRule::new(&info, &results, &accepted)
            .evaluate("example.com:443")
            .expect("test assertion should succeed");
        assert!(
            found
                .iter()
                .all(|violation| violation.action == PolicyAction::Info)
        );
        assert!(
            CipherRule::new(&base_policy(), &results, &accepted)
                .evaluate("example.com:443")
                .expect("test assertion should succeed")
                .is_empty()
        );

        // Every configured check opts in.
        for policy in [
            CipherPolicy {
                min_strength: Some("HIGH".to_string()),
                ..base_policy()
            },
            CipherPolicy {
                require_forward_secrecy: Some(true),
                ..base_policy()
            },
            CipherPolicy {
                require_aead: Some(true),
                ..base_policy()
            },
            required_pattern("GCM"),
        ] {
            let found = CipherRule::new(&policy, &HashMap::new(), &[Protocol::TLS12])
                .evaluate("example.com:443")
                .expect("test assertion should succeed");
            assert!(
                found
                    .iter()
                    .any(|violation| violation.rule_path == "ciphers.enumeration"),
                "{policy:?}"
            );
        }
    }

    /// On a multi-IP target the aggregate holds every suite any backend
    /// offers; findings name the backends behind them, as protocol and
    /// certificate findings do.
    #[test]
    fn multi_ip_cipher_findings_name_the_backends() {
        let weak = CipherCounts {
            total: 2,
            null_ciphers: 1,
            ..Default::default()
        };
        let strong = CipherCounts {
            total: 1,
            forward_secrecy: 1,
            aead: 1,
            ..Default::default()
        };
        let aggregate = tls12_results(test_summary(
            vec![
                create_test_cipher("ECDHE-RSA-AES128-GCM-SHA256"),
                create_test_cipher("NULL-SHA"),
            ],
            weak,
        ));
        let backends: Vec<(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)> = vec![
            (
                "192.0.2.1".parse().unwrap(),
                tls12_results(test_summary(
                    vec![create_test_cipher("ECDHE-RSA-AES128-GCM-SHA256")],
                    strong,
                )),
            ),
            ("2001:db8::1".parse().unwrap(), aggregate.clone()),
        ];
        let policy = CipherPolicy {
            min_strength: Some("LOW".to_string()),
            require_forward_secrecy: Some(true),
            require_aead: Some(true),
            prohibited_patterns: Some(vec!["NULL".to_string(), "ECDHE".to_string()]),
            ..base_policy()
        };
        let evidence: Vec<_> = CipherRule::new(&policy, &aggregate, &[])
            .with_backends(&backends)
            .evaluate("example.com")
            .unwrap()
            .into_iter()
            .map(|violation| violation.evidence.unwrap())
            .collect();
        assert_eq!(
            evidence,
            [
                "Protocol: TLS 1.2, Weak ciphers: 1 on backend 2001:db8::1",
                "Protocol: TLS 1.2, Non-FS ciphers: 2/2 on backend 2001:db8::1",
                "Protocol: TLS 1.2, Non-AEAD ciphers: 2/2 on backend 2001:db8::1",
                "Protocol: TLS 1.2, Cipher: NULL-SHA (matches pattern: NULL) on backend 2001:db8::1",
                "Protocol: TLS 1.2, Cipher: ECDHE-RSA-AES128-GCM-SHA256 (matches pattern: ECDHE)",
            ]
        );
    }

    /// A client can land on any backend of a multi-IP target, so each
    /// backend offering a protocol must offer a required suite of its own;
    /// backends without the protocol are left to the protocol rules.
    #[test]
    fn multi_ip_required_patterns_are_judged_on_each_backend() {
        let gcm = tls12_results(test_summary(
            vec![create_test_cipher("ECDHE-RSA-AES128-GCM-SHA256")],
            CipherCounts::default(),
        ));
        let cbc = tls12_results(test_summary(
            vec![create_test_cipher("ECDHE-RSA-AES128-SHA256")],
            CipherCounts::default(),
        ));
        let aggregate = tls12_results(test_summary(
            vec![
                create_test_cipher("ECDHE-RSA-AES128-GCM-SHA256"),
                create_test_cipher("ECDHE-RSA-AES128-SHA256"),
            ],
            CipherCounts::default(),
        ));
        let backends: Vec<(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)> = vec![
            ("127.0.0.1".parse().unwrap(), gcm),
            ("::1".parse().unwrap(), cbc),
            ("192.0.2.1".parse().unwrap(), HashMap::new()),
        ];
        let policy = required_pattern("GCM");
        let findings = |backends: &[(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)]| {
            CipherRule::new(&policy, &aggregate, &[])
                .with_backends(backends)
                .evaluate("example.com")
                .unwrap()
                .into_iter()
                .map(|violation| (violation.description, violation.evidence.unwrap()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            findings(&backends),
            [(
                "Backend ::1: TLS 1.2 does not have cipher matching pattern: GCM".to_string(),
                "Backend ::1: Protocol: TLS 1.2, Missing cipher pattern: GCM".to_string()
            )]
        );
        // The aggregate holds the suite, so a single-address view passes.
        assert!(findings(&[]).is_empty());
    }
}
