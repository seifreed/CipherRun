// Policy-as-Code Engine - Core module
//
// This module provides a complete policy-as-code implementation for
// enforcing TLS/SSL security policies in CI/CD pipelines and automated scans.

pub mod evaluator;
pub mod exceptions;
pub mod parser;
pub mod rules;
pub mod source;
pub mod violation;

use crate::utils::csv::formula_safe_csv_cell as policy_csv_cell;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use source::FilesystemPolicySource;
pub mod contract;
pub use contract::{
    CertificatePolicy, CipherPolicy, CompliancePolicy, Policy, PolicyAction, PolicyException,
    ProtocolPolicy, RatingPolicy, VulnerabilityPolicy,
};

/// Result of policy evaluation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyResult {
    pub policy_name: String,
    pub policy_version: String,
    pub target: String,
    pub evaluation_time: DateTime<Utc>,
    pub violations: Vec<violation::PolicyViolation>,
    pub exceptions_applied: Vec<String>,
    pub summary: PolicySummary,
}

/// Summary statistics of policy evaluation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySummary {
    pub total_checks: u32,
    pub passed: u32,
    pub failed: u32,
    pub warnings: u32,
    pub info: u32,
    pub overall_result: PolicyOverallResult,
}

/// Overall policy evaluation result
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyOverallResult {
    Pass,
    Fail,
    Warning,
}

impl Policy {
    fn configured_check_count(&self) -> u32 {
        let mut count = 0;

        if let Some(ref protocols) = self.protocols {
            count += count_items(&protocols.required);
            count += count_items(&protocols.prohibited);
        }

        if let Some(ref ciphers) = self.ciphers {
            count += u32::from(ciphers.min_strength.is_some());
            count += u32::from(ciphers.require_forward_secrecy == Some(true));
            count += u32::from(ciphers.require_aead == Some(true));
            count += count_items(&ciphers.prohibited_patterns);
            count += count_items(&ciphers.required_patterns);
        }

        if let Some(ref certificates) = self.certificates {
            count += u32::from(certificates.min_key_size.is_some());
            count += u32::from(certificates.max_days_until_expiry.is_some());
            count += count_items(&certificates.prohibited_signature_algorithms);
            count += u32::from(certificates.require_valid_trust_chain == Some(true));
            count += u32::from(certificates.require_san == Some(true));
            count += u32::from(certificates.require_hostname_match == Some(true));
            count += u32::from(certificates.require_revocation_check == Some(true));
        }

        if let Some(ref vulnerabilities) = self.vulnerabilities {
            count += 1; // Inconclusive vulnerability gate is always evaluated.
            count += u32::from(vulnerabilities.max_critical.is_some());
            count += u32::from(vulnerabilities.max_high.is_some());
            count += u32::from(vulnerabilities.max_medium.is_some());
            count += count_items(&vulnerabilities.prohibited);
        }

        if let Some(ref rating) = self.rating {
            count += u32::from(rating.min_grade.is_some());
            count += u32::from(rating.min_score.is_some());
        }

        if let Some(ref compliance) = self.compliance {
            count += u32::try_from(compliance.frameworks.len()).unwrap_or(u32::MAX);
        }

        count
    }
}

fn count_items<T>(items: &Option<Vec<T>>) -> u32 {
    items
        .as_ref()
        .map_or(0, |items| u32::try_from(items.len()).unwrap_or(u32::MAX))
}

impl PolicyResult {
    pub fn new(policy: Policy, violations: Vec<violation::PolicyViolation>) -> Self {
        let mut failed = 0_u32;
        let mut warnings = 0_u32;
        let mut info = 0_u32;

        for violation in &violations {
            match violation.action {
                PolicyAction::Fail => failed += 1,
                PolicyAction::Warn => warnings += 1,
                PolicyAction::Info => info += 1,
            }
        }

        let overall_result = if failed > 0 {
            PolicyOverallResult::Fail
        } else if warnings > 0 {
            PolicyOverallResult::Warning
        } else {
            PolicyOverallResult::Pass
        };

        let counted_outcomes = failed + warnings + info;
        let total_checks = policy.configured_check_count().max(counted_outcomes);
        let passed = total_checks.saturating_sub(counted_outcomes);

        Self {
            policy_name: policy.name,
            policy_version: policy.version,
            target: String::new(), // Set by evaluator
            evaluation_time: Utc::now(),
            violations,
            exceptions_applied: Vec::new(), // Set by evaluator
            summary: PolicySummary {
                total_checks,
                passed,
                failed,
                warnings,
                info,
                overall_result,
            },
        }
    }

    /// Check if there are any violations that should fail the check
    pub fn has_violations(&self) -> bool {
        self.summary.overall_result == PolicyOverallResult::Fail
    }

    /// Format the result for display
    pub fn format(&self, format: &str) -> crate::Result<String> {
        match format.trim().to_ascii_lowercase().as_str() {
            "json" => serde_json::to_string_pretty(self).map_err(|e| crate::TlsError::ParseError {
                message: format!("Failed to serialize policy result to JSON: {}", e),
            }),
            "csv" => self.to_csv(),
            "terminal" => self.to_terminal(),
            other => Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Invalid policy format '{}'. Supported values: terminal, json, csv",
                    other
                ),
            }),
        }
    }

    /// Format as terminal output
    fn to_terminal(&self) -> crate::Result<String> {
        use colored::Colorize;
        let mut output = String::new();

        output.push_str(&format!("{}\n", "=".repeat(60).cyan()));
        output.push_str(&format!(
            "Policy Evaluation: {} v{}\n",
            self.policy_name.bold(),
            self.policy_version
        ));
        output.push_str(&format!("{}\n", "=".repeat(60).cyan()));
        output.push_str(&format!("Target: {}\n", self.target.green()));
        output.push_str(&format!(
            "Evaluation Time: {}\n",
            self.evaluation_time.format("%Y-%m-%d %H:%M:%S UTC")
        ));

        let result_str = match self.summary.overall_result {
            PolicyOverallResult::Pass => format!(
                "Result: {} ({} violations)",
                "PASS".green().bold(),
                self.violations.len()
            ),
            PolicyOverallResult::Fail => format!(
                "Result: {} ({} violations)",
                "FAIL".red().bold(),
                self.violations.len()
            ),
            PolicyOverallResult::Warning => format!(
                "Result: {} ({} violations)",
                "WARNING".yellow().bold(),
                self.violations.len()
            ),
        };
        output.push_str(&format!("{}\n", result_str));

        if !self.violations.is_empty() {
            output.push_str(&format!("\n{}\n", "Violations:".yellow().bold()));
            output.push_str(&format!("{}\n", "-".repeat(60)));

            for violation in &self.violations {
                let action_str = match violation.action {
                    PolicyAction::Fail => "[FAIL]".red().bold(),
                    PolicyAction::Warn => "[WARN]".yellow(),
                    PolicyAction::Info => "[INFO]".cyan(),
                };

                output.push_str(&format!(
                    "\n{} {}\n",
                    action_str,
                    violation.rule_path.bold()
                ));
                output.push_str(&format!("  Rule: {}\n", violation.rule_name));
                output.push_str(&format!("  Description: {}\n", violation.description));
                if let Some(ref evidence) = violation.evidence {
                    output.push_str(&format!("  Evidence: {}\n", evidence.dimmed()));
                }
                if let Some(ref remediation) = violation.remediation {
                    output.push_str(&format!("  Remediation: {}\n", remediation.green()));
                }
            }
        }

        if !self.exceptions_applied.is_empty() {
            output.push_str(&format!("\n{}\n", "Exceptions Applied:".cyan()));
            output.push_str(&format!("{}\n", "-".repeat(60)));
            for exception in &self.exceptions_applied {
                output.push_str(&format!("  {}\n", exception));
            }
        } else {
            output.push_str(&format!("\n{}\n", "Exceptions Applied:".cyan()));
            output.push_str(&format!("{}\n", "-".repeat(60)));
            output.push_str("None\n");
        }

        output.push_str(&format!("\n{}\n", "Summary:".cyan()));
        output.push_str(&format!("  Total Checks: {}\n", self.summary.total_checks));
        output.push_str(&format!(
            "  {} Passed: {}\n",
            "✓".green(),
            self.summary.passed.to_string().green()
        ));
        output.push_str(&format!(
            "  {} Failed: {}\n",
            "✗".red(),
            self.summary.failed.to_string().red()
        ));
        output.push_str(&format!(
            "  {} Warnings: {}\n",
            "⚠".yellow(),
            self.summary.warnings.to_string().yellow()
        ));

        let exit_code_msg = if self.has_violations() {
            "Exit Code: 1 (FAIL)".red().bold()
        } else {
            "Exit Code: 0 (PASS)".green().bold()
        };
        output.push_str(&format!("\n{}\n", exit_code_msg));

        Ok(output)
    }

    /// Format as CSV
    fn to_csv(&self) -> crate::Result<String> {
        let mut output = String::new();
        output.push_str("Rule Path,Rule Name,Action,Description,Evidence,Remediation\n");

        for violation in &self.violations {
            output.push_str(&format!(
                "{},{},{},{},{},{}\n",
                policy_csv_cell(&violation.rule_path),
                policy_csv_cell(&violation.rule_name),
                policy_csv_cell(&format!("{:?}", violation.action)),
                policy_csv_cell(&violation.description),
                policy_csv_cell(violation.evidence.as_deref().unwrap_or("")),
                policy_csv_cell(violation.remediation.as_deref().unwrap_or(""))
            ));
        }

        Ok(output)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::violation::PolicyViolation;

    fn test_policy(name: &str) -> Policy {
        Policy {
            name: name.to_string(),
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

    #[test]
    fn test_policy_action_is_failure() {
        assert!(PolicyAction::Fail.is_failure());
        assert!(!PolicyAction::Warn.is_failure());
        assert!(!PolicyAction::Info.is_failure());
    }

    #[test]
    fn test_policy_result_has_violations() {
        let result = PolicyResult::new(test_policy("test"), Vec::new());
        assert!(!result.has_violations());
        let terminal = result
            .format("terminal")
            .expect("a passing empty policy result should render");
        assert!(terminal.contains("Result: PASS"));
        assert!(terminal.contains("Exceptions Applied"));
        assert!(terminal.contains("None"));
    }

    #[test]
    fn warning_and_info_actions_are_counted_and_rendered_without_failing_policy() {
        let violations = vec![
            PolicyViolation::new(
                "protocols.deprecated",
                "Deprecated protocol",
                PolicyAction::Warn,
                "A deprecated protocol is available",
            ),
            PolicyViolation::new(
                "scan.context",
                "Scan context",
                PolicyAction::Info,
                "Additional scan context",
            ),
        ];

        let result = PolicyResult::new(test_policy("Advisory Policy"), violations);

        assert_eq!(result.summary.overall_result, PolicyOverallResult::Warning);
        assert_eq!(result.summary.total_checks, 2);
        assert_eq!(result.summary.passed, 0);
        assert_eq!(result.summary.failed, 0);
        assert_eq!(result.summary.warnings, 1);
        assert_eq!(result.summary.info, 1);
        assert!(!result.has_violations());

        let terminal = result
            .format("terminal")
            .expect("warning and info results should render");
        assert!(terminal.contains("Result: WARNING"));
        assert!(terminal.contains("[WARN] protocols.deprecated"));
        assert!(terminal.contains("[INFO] scan.context"));
        assert!(terminal.contains("None"));
    }

    #[test]
    fn test_policy_result_formatters() {
        let violations = vec![
            PolicyViolation::new(
                "protocols.prohibited",
                "TLS 1.0 disabled",
                PolicyAction::Fail,
                "TLS 1.0 is enabled, which is not allowed",
            )
            .with_evidence("Protocol list includes TLS 1.0")
            .with_remediation("Disable TLS 1.0"),
            PolicyViolation::new(
                "ciphers.require_forward_secrecy",
                "Forward secrecy required",
                PolicyAction::Warn,
                "One cipher lacks forward secrecy",
            ),
        ];

        let mut result = PolicyResult::new(test_policy("Example Policy"), violations);
        result.target = "example.com:443".to_string();
        result.exceptions_applied = vec!["temp exception".to_string()];

        let json = result
            .format("json")
            .expect("test assertion should succeed");
        assert!(json.contains("Example Policy"));

        let csv = result.format("csv").expect("test assertion should succeed");
        assert!(csv.contains("Rule Path"));
        assert!(csv.contains("protocols.prohibited"));

        let terminal = result
            .format("terminal")
            .expect("test assertion should succeed");
        assert!(terminal.contains("Policy Evaluation"));
        assert!(terminal.contains("Violations"));
        assert!(terminal.contains("Exceptions Applied"));
    }

    #[test]
    fn test_policy_action_is_warning() {
        assert!(PolicyAction::Warn.is_warning());
        assert!(!PolicyAction::Fail.is_warning());
        assert!(!PolicyAction::Info.is_warning());
    }

    #[test]
    fn test_policy_result_csv_escapes_quotes() {
        let violations = vec![
            PolicyViolation::new(
                "rules.\"example\"",
                "Example \"Rule\"",
                PolicyAction::Fail,
                "Quote \"here\"",
            )
            .with_evidence("Evidence \"quoted\"")
            .with_remediation("Fix \"now\""),
        ];

        let result = PolicyResult::new(test_policy("CSV Policy"), violations);
        let csv = result.format("csv").expect("test assertion should succeed");
        assert!(csv.contains("\"rules.\"\"example\"\"\""));
        assert!(csv.contains("\"Example \"\"Rule\"\"\""));
        assert!(csv.contains("\"Quote \"\"here\"\"\""));
        assert!(csv.contains("\"Evidence \"\"quoted\"\"\""));
        assert!(csv.contains("\"Fix \"\"now\"\"\""));
    }

    #[test]
    fn test_policy_result_csv_neutralizes_formula_cells() {
        let violations = vec![
            PolicyViolation::new("=path", "+rule", PolicyAction::Fail, "@description")
                .with_evidence("-evidence")
                .with_remediation("=remediation"),
        ];

        let result = PolicyResult::new(test_policy("CSV Policy"), violations);
        let csv = result.format("csv").expect("test assertion should succeed");
        assert!(csv.contains("\"'=path\",\"'+rule\",\"Fail\",\"'@description\""));
        assert!(csv.contains("\"'-evidence\",\"'=remediation\""));
    }

    #[test]
    fn test_policy_result_csv_header_only_when_no_violations() {
        let result = PolicyResult::new(test_policy("Empty Policy"), Vec::new());
        let csv = result.format("csv").expect("test assertion should succeed");
        assert!(csv.starts_with("Rule Path,Rule Name,Action,Description,Evidence,Remediation"));
    }

    #[test]
    fn test_policy_result_rejects_invalid_format() {
        let result = PolicyResult::new(test_policy("Empty Policy"), Vec::new());
        assert!(result.format("yaml").is_err());
    }
}
