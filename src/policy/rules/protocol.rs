// Protocol policy rules

use crate::Result;
use crate::policy::ProtocolPolicy;
use crate::policy::violation::PolicyViolation;
use crate::protocols::{Protocol, ProtocolTestResult};
use std::str::FromStr;

pub struct ProtocolRule<'a> {
    policy: &'a ProtocolPolicy,
    results: &'a [ProtocolTestResult],
    any_supported_protocols: &'a [Protocol],
    /// Each backend's own rows on a multi-IP target (empty otherwise).
    backends: &'a [(String, Vec<ProtocolTestResult>)],
}

impl<'a> ProtocolRule<'a> {
    pub fn new(
        policy: &'a ProtocolPolicy,
        results: &'a [ProtocolTestResult],
        any_supported_protocols: &'a [Protocol],
    ) -> Self {
        Self {
            policy,
            results,
            any_supported_protocols,
            backends: &[],
        }
    }

    /// Judge required protocols on each backend of a multi-IP target and
    /// name the backends in findings (see
    /// `ScanAssessment::backend_protocols`).
    pub fn with_backends(mut self, backends: &'a [(String, Vec<ProtocolTestResult>)]) -> Self {
        self.backends = backends;
        self
    }

    /// The backends lacking `protocol`, or `[None]` when the single-address
    /// (or aggregate) rows lack it.
    fn backends_lacking(&self, protocol_name: &str, protocol: &Protocol) -> Vec<Option<&str>> {
        if self.backends.is_empty() {
            return (!self.protocol_supported_by_any_result(protocol_name, Some(protocol)))
                .then_some(None)
                .into_iter()
                .collect();
        }
        self.backends
            .iter()
            .filter(|(_, rows)| {
                !rows
                    .iter()
                    .any(|row| row.protocol == *protocol && row.supported)
            })
            .map(|(backend, _)| Some(backend.as_str()))
            .collect()
    }

    /// "Server accepts <protocol> connections", naming the backends that do
    /// when only some backends of a multi-IP target accept it.
    fn accepted_evidence(&self, protocol_name: &str, protocol: &Protocol) -> String {
        let accepting: Vec<String> = self
            .backends
            .iter()
            .filter(|(_, rows)| {
                rows.iter()
                    .any(|row| row.protocol == *protocol && row.supported)
            })
            .map(|(ip, _)| ip.to_string())
            .collect();
        if accepting.is_empty() || accepting.len() == self.backends.len() {
            format!("Server accepts {protocol_name} connections")
        } else {
            format!(
                "Server accepts {protocol_name} connections on backend {}",
                accepting.join(", ")
            )
        }
    }

    pub fn evaluate(&self, _target: &str) -> Result<Vec<PolicyViolation>> {
        let mut violations = Vec::new();

        // Check for required protocols
        if let Some(ref required) = self.policy.required {
            for protocol_name in required {
                // Parse the protocol name to handle different string formats
                let protocol_match = Self::parse_policy_protocol("required", protocol_name)?;

                for backend in self.backends_lacking(protocol_name, &protocol_match) {
                    let prefix = backend.map_or(String::new(), |ip| format!("Backend {ip}: "));
                    // A probe that could not finish does not show the
                    // protocol is missing; it still gates, as for prohibited.
                    let violation = if self.required_probe_inconclusive(backend, protocol_match) {
                        PolicyViolation::new(
                            "protocols.required",
                            "Required Protocol Check",
                            self.policy.action,
                            format!(
                                "{prefix}{protocol_name} is required, but whether the server accepts it could not be determined"
                            ),
                        )
                        .with_evidence(format!("{prefix}The {protocol_name} probe was inconclusive"))
                        .with_remediation(format!(
                            "Re-run the scan to confirm {protocol_name} is enabled"
                        ))
                    } else {
                        PolicyViolation::new(
                            "protocols.required",
                            "Required Protocol Check",
                            self.policy.action,
                            format!("{prefix}{protocol_name} is required but not supported"),
                        )
                        .with_evidence(format!(
                            "{prefix}Server does not support required protocol: {protocol_name}"
                        ))
                        .with_remediation(format!(
                            "Enable {} in server configuration",
                            protocol_name
                        ))
                    };
                    violations.push(violation);
                }
            }
        }

        // Check for prohibited protocols
        if let Some(ref prohibited) = self.policy.prohibited {
            for protocol_name in prohibited {
                // Parse the protocol name to handle different string formats
                let protocol_match = Self::parse_policy_protocol("prohibited", protocol_name)?;

                let is_supported =
                    self.protocol_supported_on_any_backend(protocol_name, Some(&protocol_match));

                if is_supported {
                    violations.push(
                        PolicyViolation::new(
                            "protocols.prohibited",
                            "Prohibited Protocol Check",
                            self.policy.action,
                            format!("{} is prohibited but enabled", protocol_name),
                        )
                        .with_evidence(self.accepted_evidence(protocol_name, &protocol_match))
                        .with_remediation(format!(
                            "Disable {} in server configuration",
                            protocol_name
                        )),
                    );
                } else if self.protocol_probe_inconclusive(protocol_match) {
                    // Not shown to be disabled: gate on it like an
                    // inconclusive vulnerability check instead of passing.
                    violations.push(
                        PolicyViolation::new(
                            "protocols.prohibited",
                            "Prohibited Protocol Check",
                            self.policy.action,
                            format!(
                                "{} is prohibited, but whether the server accepts it could not be determined",
                                protocol_name
                            ),
                        )
                        .with_evidence(format!("The {} probe was inconclusive", protocol_name))
                        .with_remediation(format!(
                            "Re-run the scan to confirm {} is disabled",
                            protocol_name
                        )),
                    );
                }
            }
        }

        Ok(violations)
    }

    fn parse_policy_protocol(field: &str, protocol_name: &str) -> Result<Protocol> {
        Protocol::from_str(protocol_name).map_err(|error| crate::TlsError::ConfigError {
            message: format!("Invalid protocol in {} list: {}", field, error),
        })
    }

    /// Check if a protocol is supported by checking if ANY result matches
    /// This is used for REQUIRED protocols - a protocol is "supported" if at least
    /// one result shows it working.
    fn protocol_supported_by_any_result(
        &self,
        protocol_name: &str,
        protocol_match: Option<&Protocol>,
    ) -> bool {
        self.results.iter().any(|r| {
            if let Some(expected_protocol) = protocol_match {
                r.protocol == *expected_protocol && r.supported
            } else {
                r.protocol.to_string() == protocol_name && r.supported
            }
        })
    }

    /// Whether the rows of `backend` (the aggregate rows for `None`) left
    /// `protocol` inconclusive.
    fn required_probe_inconclusive(&self, backend: Option<&str>, protocol: Protocol) -> bool {
        let rows = self
            .backends
            .iter()
            .find(|(ip, _)| Some(ip.as_str()) == backend)
            .map_or(self.results, |(_, rows)| rows.as_slice());
        rows.iter()
            .any(|row| row.protocol == protocol && row.inconclusive)
    }

    fn protocol_probe_inconclusive(&self, protocol: Protocol) -> bool {
        self.results
            .iter()
            .any(|result| result.protocol == protocol && result.inconclusive)
    }

    fn protocol_supported_on_any_backend(
        &self,
        protocol_name: &str,
        protocol_match: Option<&Protocol>,
    ) -> bool {
        if self.protocol_supported_by_any_result(protocol_name, protocol_match) {
            return true;
        }

        if let Some(expected_protocol) = protocol_match {
            self.any_supported_protocols
                .iter()
                .any(|protocol| protocol == expected_protocol)
        } else {
            self.any_supported_protocols
                .iter()
                .any(|protocol| protocol.to_string() == protocol_name)
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyAction;
    use crate::protocols::Protocol;
    use crate::protocols::test_support::protocol_result;

    fn base_policy() -> ProtocolPolicy {
        ProtocolPolicy {
            required: None,
            prohibited: None,
            action: PolicyAction::Fail,
        }
    }

    fn required(protocol: &str) -> ProtocolPolicy {
        ProtocolPolicy {
            required: Some(vec![protocol.to_string()]),
            ..base_policy()
        }
    }

    fn prohibited(protocol: &str) -> ProtocolPolicy {
        ProtocolPolicy {
            prohibited: Some(vec![protocol.to_string()]),
            ..base_policy()
        }
    }

    fn violations(
        policy: &ProtocolPolicy,
        results: &[ProtocolTestResult],
        any_supported_protocols: &[Protocol],
    ) -> Vec<PolicyViolation> {
        ProtocolRule::new(policy, results, any_supported_protocols)
            .evaluate("example.com:443")
            .expect("test assertion should succeed")
    }

    /// On a multi-IP target a required protocol is judged on each backend
    /// and a missing one names its backend; a prohibited protocol only some
    /// backends accept names them.
    #[test]
    fn multi_ip_protocol_findings_name_the_backend() {
        let policy = ProtocolPolicy {
            required: Some(vec!["TLSv1.2".to_string()]),
            prohibited: Some(vec!["TLSv1.0".to_string()]),
            ..base_policy()
        };
        let ip = |text: &str| text.to_string();
        let mut backends = vec![
            (
                ip("192.0.2.1"),
                vec![
                    protocol_result(Protocol::TLS10, false),
                    protocol_result(Protocol::TLS12, true),
                ],
            ),
            (
                ip("192.0.2.2"),
                vec![
                    protocol_result(Protocol::TLS10, true),
                    protocol_result(Protocol::TLS12, false),
                ],
            ),
        ];
        let aggregate = [
            protocol_result(Protocol::TLS10, false),
            protocol_result(Protocol::TLS12, false),
        ];
        let any_supported = [Protocol::TLS10, Protocol::TLS12];
        let findings = |backends: &[(String, Vec<ProtocolTestResult>)]| {
            ProtocolRule::new(&policy, &aggregate, &any_supported)
                .with_backends(backends)
                .evaluate("example.com:443")
                .expect("protocol policy evaluates")
                .into_iter()
                .map(|violation| (violation.description, violation.evidence.unwrap()))
                .collect::<Vec<_>>()
        };
        let pair =
            |description: &str, evidence: &str| (description.to_string(), evidence.to_string());
        assert_eq!(
            findings(&backends),
            [
                pair(
                    "Backend 192.0.2.2: TLSv1.2 is required but not supported",
                    "Backend 192.0.2.2: Server does not support required protocol: TLSv1.2"
                ),
                pair(
                    "TLSv1.0 is prohibited but enabled",
                    "Server accepts TLSv1.0 connections on backend 192.0.2.2"
                ),
            ]
        );

        // Every backend accepting both: nothing is required, no names.
        for (_, rows) in &mut backends {
            for row in rows {
                row.supported = true;
            }
        }
        assert_eq!(
            findings(&backends),
            [pair(
                "TLSv1.0 is prohibited but enabled",
                "Server accepts TLSv1.0 connections"
            )]
        );
    }

    #[test]
    fn test_protocol_rejects_invalid_names() {
        for (case, policy, expected) in [
            (
                "required",
                required("TLSv9.9"),
                "Invalid protocol in required list",
            ),
            (
                "prohibited",
                prohibited("TLSv9.9"),
                "Invalid protocol in prohibited list",
            ),
        ] {
            let rule = ProtocolRule::new(&policy, &[], &[]);
            let error = rule.evaluate("example.com:443").expect_err(case);

            assert!(error.to_string().contains(expected), "{case}");
        }
    }

    #[test]
    fn test_required_protocol_violation() {
        let policy = required("TLSv1.3");
        let results = vec![protocol_result(Protocol::TLS12, true)];
        let violations = violations(&policy, &results, &[Protocol::TLS12]);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "protocols.required");
    }

    #[test]
    fn test_prohibited_protocol_violation() {
        let policy = prohibited("TLSv1.0");
        let results = vec![protocol_result(Protocol::TLS10, true)];
        let violations = violations(&policy, &results, &[Protocol::TLS10]);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "protocols.prohibited");
    }

    #[test]
    fn test_prohibited_protocol_uses_direct_results_when_any_supported_list_is_empty() {
        let policy = prohibited("TLSv1.0");
        let results = vec![protocol_result(Protocol::TLS10, true)];
        let violations = violations(&policy, &results, &[]);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "protocols.prohibited");
    }

    #[test]
    fn test_required_protocol_satisfied() {
        let policy = required("TLS 1.2");
        let results = vec![protocol_result(Protocol::TLS12, true)];
        let violations = violations(&policy, &results, &[Protocol::TLS12]);

        assert!(violations.is_empty());
    }

    #[test]
    fn test_prohibited_protocol_with_spaces() {
        let policy = prohibited("TLS 1.2");
        let results = vec![protocol_result(Protocol::TLS12, true)];
        let violations = violations(&policy, &results, &[Protocol::TLS12]);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "protocols.prohibited");
    }

    #[test]
    fn test_required_protocol_with_underscore_alias_is_satisfied() {
        let policy = required("tls1_2");
        let results = vec![protocol_result(Protocol::TLS12, true)];
        let violations = violations(&policy, &results, &[Protocol::TLS12]);

        assert!(violations.is_empty());
    }

    #[test]
    fn test_prohibited_protocol_with_underscore_alias_is_detected() {
        let policy = prohibited("tls1_2");
        let results = vec![protocol_result(Protocol::TLS12, true)];
        let violations = violations(&policy, &results, &[Protocol::TLS12]);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "protocols.prohibited");
    }

    #[test]
    fn test_prohibited_protocol_not_supported_no_violation() {
        let policy = prohibited("TLSv1.3");
        let results = vec![protocol_result(Protocol::TLS13, false)];
        let violations = violations(&policy, &results, &[]);

        assert!(violations.is_empty());
    }

    #[test]
    fn test_prohibited_protocol_with_inconclusive_probe_is_not_a_pass() {
        let policy = prohibited("TLSv1.0");
        let mut tls10 = protocol_result(Protocol::TLS10, false);
        tls10.inconclusive = true;
        let found = violations(&policy, &[tls10], &[]);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_path, "protocols.prohibited");
        assert_eq!(found[0].action, PolicyAction::Fail);
        assert!(found[0].description.contains("could not be determined"));

        // An inconclusive probe of another protocol does not gate this one.
        let mut tls12 = protocol_result(Protocol::TLS12, false);
        tls12.inconclusive = true;
        let tls10 = protocol_result(Protocol::TLS10, false);
        assert!(violations(&policy, &[tls10, tls12], &[]).is_empty());
    }

    #[test]
    fn a_required_protocol_with_an_inconclusive_probe_is_not_called_unsupported() {
        let policy = required("TLSv1.2");
        let mut tls12 = protocol_result(Protocol::TLS12, false);
        tls12.inconclusive = true;
        let found = violations(&policy, &[tls12.clone()], &[]);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_path, "protocols.required");
        assert_eq!(found[0].action, PolicyAction::Fail);
        assert_eq!(
            found[0].description,
            "TLSv1.2 is required, but whether the server accepts it could not be determined"
        );
        assert_eq!(
            found[0].evidence.as_deref(),
            Some("The TLSv1.2 probe was inconclusive")
        );

        // Each backend is judged on its own rows.
        let backends = vec![
            ("192.0.2.1".to_string(), vec![tls12]),
            (
                "192.0.2.2".to_string(),
                vec![protocol_result(Protocol::TLS12, false)],
            ),
        ];
        let aggregate = [protocol_result(Protocol::TLS12, false)];
        let found: Vec<_> = ProtocolRule::new(&policy, &aggregate, &[])
            .with_backends(&backends)
            .evaluate("example.com:443")
            .expect("protocol policy evaluates")
            .into_iter()
            .map(|violation| violation.description)
            .collect();
        assert_eq!(
            found,
            [
                "Backend 192.0.2.1: TLSv1.2 is required, but whether the server accepts it could not be determined",
                "Backend 192.0.2.2: TLSv1.2 is required but not supported",
            ]
        );
    }

    #[test]
    fn test_prohibited_protocol_violation_when_supported_on_subset_of_backends() {
        let policy = prohibited("TLSv1.0");
        let results = vec![protocol_result(Protocol::TLS10, false)];
        let violations = violations(&policy, &results, &[Protocol::TLS10]);

        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_path, "protocols.prohibited");
    }

    #[test]
    fn helper_fallbacks_match_protocol_names_when_no_parsed_value_is_given() {
        let policy = base_policy();
        let results = vec![protocol_result(Protocol::TLS12, true)];
        let any_supported = [Protocol::TLS13];
        let rule = ProtocolRule::new(&policy, &results, &any_supported);
        let tls12_name = Protocol::TLS12.to_string();
        let tls13_name = Protocol::TLS13.to_string();

        assert!(rule.protocol_supported_by_any_result(&tls12_name, None));
        assert!(!rule.protocol_supported_by_any_result(&tls13_name, None));
        assert!(rule.protocol_supported_on_any_backend(&tls12_name, None));
        assert!(rule.protocol_supported_on_any_backend(&tls13_name, None));
        assert!(!rule.protocol_supported_on_any_backend("SSLv3", None));
    }
}
