use colored::Colorize;
use std::collections::HashMap;

use crate::protocols::intolerance::IntoleranceTestResult;

pub(crate) struct IntoleranceCheck<'a> {
    pub name: &'a str,
    pub is_intolerant: bool,
    pub inconclusive: bool,
    pub success_message: &'a str,
    pub failure_message: &'a str,
    pub detail_key: &'a str,
    /// A ClientHello the server mishandles, so some clients cannot connect.
    /// The common-DH-prime check is a key exchange weakness instead.
    pub connectivity: bool,
}

impl<'a> IntoleranceCheck<'a> {
    pub(crate) fn display(&self, details: &HashMap<String, String>) {
        for line in self.render(details) {
            println!("{line}");
        }
    }

    /// The check's terminal lines: a blank line, its verdict and name, and
    /// what it found.
    pub(crate) fn render(&self, details: &HashMap<String, String>) -> Vec<String> {
        let mut lines = vec![String::new()];
        if self.is_intolerant {
            let (name, message) = if self.connectivity {
                (self.name.red(), self.failure_message.yellow())
            } else {
                (self.name.red().bold(), self.failure_message.red().bold())
            };
            lines.push(format!("{} {}", "X".red().bold(), name));
            // The detail of a detected check restates this message.
            lines.push(format!("  {message}"));
        } else if self.inconclusive {
            lines.push(format!("{} {}", "?".yellow().bold(), self.name.yellow()));
            lines.push(format!("  {}", "Test inconclusive".yellow()));
            if let Some(detail) = details.get(self.detail_key) {
                lines.push(format!("  {}", detail.dimmed()));
            }
        } else {
            lines.push(format!("{} {}", "Y".green(), self.name.green()));
            lines.push(format!("  {}", self.success_message));
        }
        lines
    }
}

pub(crate) fn build_intolerance_checks(
    results: &IntoleranceTestResult,
) -> Vec<IntoleranceCheck<'_>> {
    vec![
        IntoleranceCheck {
            name: "Extension Intolerance",
            is_intolerant: results.extension_intolerance,
            inconclusive: results
                .inconclusive_checks
                .iter()
                .any(|check| check == "extension_intolerance"),
            success_message: "Server properly handles TLS extensions",
            failure_message: "Server rejects ClientHellos with certain extensions",
            detail_key: "extension_intolerance",
            connectivity: true,
        },
        IntoleranceCheck {
            name: "Version Intolerance",
            is_intolerant: results.version_intolerance,
            inconclusive: results
                .inconclusive_checks
                .iter()
                .any(|check| check == "version_intolerance"),
            success_message: "Server properly handles version negotiation",
            failure_message: "Server rejects a ClientHello offering a version above TLS 1.2 (client_version 0x0304 or record-layer version 0x0305)",
            detail_key: "version_intolerance",
            connectivity: true,
        },
        IntoleranceCheck {
            name: "Long Handshake Intolerance",
            is_intolerant: results.long_handshake_intolerance,
            inconclusive: results
                .inconclusive_checks
                .iter()
                .any(|check| check == "long_handshake_intolerance"),
            success_message: "Server accepts long ClientHello messages",
            failure_message: "Server rejects ClientHello messages > 256 bytes",
            detail_key: "long_handshake_intolerance",
            connectivity: true,
        },
        IntoleranceCheck {
            name: "Incorrect SNI Alerts",
            is_intolerant: results.incorrect_sni_alerts,
            inconclusive: results
                .inconclusive_checks
                .iter()
                .any(|check| check == "incorrect_sni_alerts"),
            success_message: "Server sends no unrecognized_name warning for the scanned name",
            failure_message: "Server completes the handshake but sends a warning-level unrecognized_name alert for the scanned name (breaks Java and some IE clients)",
            detail_key: "incorrect_sni_alerts",
            connectivity: true,
        },
        IntoleranceCheck {
            name: "Common DH Primes",
            is_intolerant: results.uses_common_dh_primes,
            inconclusive: results
                .inconclusive_checks
                .iter()
                .any(|check| check == "uses_common_dh_primes"),
            success_message: "Server does not use known weak DH primes",
            failure_message: "Server uses known weak DH primes (CRITICAL SECURITY ISSUE)",
            detail_key: "uses_common_dh_primes",
            connectivity: false,
        },
    ]
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{IntoleranceCheck, build_intolerance_checks};
    use crate::protocols::intolerance::IntoleranceTestResult;
    use std::collections::HashMap;

    #[test]
    fn a_detected_check_states_its_finding_once() {
        // The detail recorded for a detected check restates the failure
        // message; printing both showed the finding twice.
        colored::control::set_override(false);
        let results = IntoleranceTestResult {
            uses_common_dh_primes: true,
            details: HashMap::from([(
                "uses_common_dh_primes".to_string(),
                "Server uses known weak DH primes (critical security issue)".to_string(),
            )]),
            ..Default::default()
        };
        let checks = build_intolerance_checks(&results);
        let dh = checks
            .iter()
            .find(|check| check.detail_key == "uses_common_dh_primes")
            .expect("DH prime check");
        assert_eq!(
            dh.render(&results.details),
            [
                "",
                "X Common DH Primes",
                "  Server uses known weak DH primes (CRITICAL SECURITY ISSUE)",
            ]
        );
        // Only the DH prime check is not a connectivity check.
        assert_eq!(
            checks
                .iter()
                .filter(|check| !check.connectivity)
                .map(|check| check.detail_key)
                .collect::<Vec<_>>(),
            ["uses_common_dh_primes"]
        );
    }

    #[test]
    fn display_includes_available_details_for_failed_and_inconclusive_checks() {
        colored::control::set_override(false);
        let details = HashMap::from([("check".to_string(), "diagnostic detail".to_string())]);

        for (is_intolerant, inconclusive) in [(true, false), (false, true)] {
            IntoleranceCheck {
                name: "Test check",
                is_intolerant,
                inconclusive,
                success_message: "passed",
                failure_message: "failed",
                detail_key: "check",
                connectivity: true,
            }
            .display(&details);
        }
    }

    #[test]
    fn display_handles_missing_details_for_failed_and_inconclusive_checks() {
        colored::control::set_override(false);
        let details = HashMap::new();

        for (is_intolerant, inconclusive) in [(true, false), (false, true)] {
            IntoleranceCheck {
                name: "Test check",
                is_intolerant,
                inconclusive,
                success_message: "passed",
                failure_message: "failed",
                detail_key: "check",
                connectivity: true,
            }
            .display(&details);
        }
    }
}
