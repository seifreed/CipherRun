// Compliance framework configuration arguments
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use clap::Args;
use std::path::PathBuf;

use crate::TlsError;
use crate::compliance::Severity;

/// Compliance framework evaluation options
///
/// This struct contains all arguments related to compliance framework
/// evaluation (PCI-DSS, NIST, HIPAA, SOC2, Mozilla, GDPR) and
/// policy-as-code enforcement.
#[derive(Args, Debug, Clone, Default)]
pub struct ComplianceArgs {
    /// Compliance framework to evaluate against (pci-dss-v4, nist-sp800-52r2, hipaa, soc2, mozilla-modern, mozilla-intermediate, gdpr, nist-sp800-131a, nist-fips-pqc)
    #[arg(long = "compliance", value_name = "FRAMEWORK")]
    pub framework: Option<String>,

    /// Compliance report output format (terminal, json, csv, html)
    #[arg(
        long = "compliance-format",
        value_name = "FORMAT",
        default_value = "terminal"
    )]
    pub format: String,

    /// List available compliance frameworks and exit
    #[arg(long = "list-compliance")]
    pub list_frameworks: bool,

    /// Policy file to enforce (YAML format)
    #[arg(long = "policy", value_name = "FILE")]
    pub policy: Option<PathBuf>,

    /// Exit with non-zero code if policy violations found (for CI/CD)
    #[arg(long = "enforce", visible_alias = "fail-on-policy")]
    pub enforce: bool,

    /// Policy output format (terminal, json, csv)
    #[arg(
        long = "policy-format",
        value_name = "FORMAT",
        default_value = "terminal"
    )]
    pub policy_format: String,

    /// Filter compliance output by minimum requirement severity (low, medium, high, critical)
    #[arg(long = "severity", value_name = "LEVEL")]
    pub severity: Option<String>,
}

impl ComplianceArgs {
    pub const COMPLIANCE_OUTPUT_FORMATS: [&'static str; 4] = ["terminal", "json", "csv", "html"];
    pub const POLICY_OUTPUT_FORMATS: [&'static str; 3] = ["terminal", "json", "csv"];

    pub fn validate(&self) -> crate::Result<()> {
        Self::validate_format(
            "compliance format",
            &self.format,
            &Self::COMPLIANCE_OUTPUT_FORMATS,
        )?;
        Self::validate_format(
            "policy format",
            &self.policy_format,
            &Self::POLICY_OUTPUT_FORMATS,
        )?;
        let _ = self.minimum_severity()?;
        Ok(())
    }

    pub fn minimum_severity(&self) -> crate::Result<Option<Severity>> {
        self.severity
            .as_deref()
            .map(Self::parse_minimum_severity)
            .transpose()
    }

    fn parse_minimum_severity(value: &str) -> crate::Result<Severity> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(TlsError::InvalidInput {
                message: format!(
                    "Invalid compliance severity '{}'. Supported values: low, medium, high, critical",
                    other
                ),
            }),
        }
    }

    fn validate_format(label: &str, value: &str, allowed: &[&str]) -> crate::Result<()> {
        let normalized = value.trim().to_ascii_lowercase();
        if allowed.contains(&normalized.as_str()) {
            Ok(())
        } else {
            Err(TlsError::InvalidInput {
                message: format!(
                    "Invalid {} '{}'. Supported values: {}",
                    label,
                    value,
                    allowed.join(", ")
                ),
            })
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: ComplianceArgs,
    }

    #[test]
    fn test_compliance_args_defaults_from_clap() {
        let parsed = TestCli::parse_from(["test"]);
        let args = parsed.args;

        assert!(args.framework.is_none());
        assert_eq!(args.format, "terminal");
        assert!(!args.list_frameworks);
        assert!(args.policy.is_none());
        assert!(!args.enforce);
        assert_eq!(args.policy_format, "terminal");
        assert!(args.severity.is_none());
    }

    #[test]
    fn test_compliance_args_custom_values() {
        let parsed = TestCli::parse_from([
            "test",
            "--compliance",
            "pci-dss-v4",
            "--policy-format",
            "json",
            "--severity",
            "high",
        ]);
        let args = parsed.args;

        assert_eq!(args.framework.as_deref(), Some("pci-dss-v4"));
        assert_eq!(args.policy_format, "json");
        assert_eq!(args.severity.as_deref(), Some("high"));
    }

    #[test]
    fn test_fail_on_policy_alias_enables_enforcement() {
        let parsed = TestCli::parse_from(["test", "--fail-on-policy"]);
        assert!(parsed.args.enforce);
    }

    #[test]
    fn test_validate_accepts_supported_formats_and_severity() {
        let args = ComplianceArgs {
            format: "JSON".to_string(),
            policy_format: "csv".to_string(),
            severity: Some("critical".to_string()),
            ..Default::default()
        };

        args.validate().expect("validation should succeed");
        assert_eq!(
            args.minimum_severity().expect("severity should parse"),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn test_validate_accepts_omitted_severity_as_unfiltered() {
        let args = ComplianceArgs {
            format: "terminal".to_string(),
            policy_format: "terminal".to_string(),
            ..Default::default()
        };

        args.validate()
            .expect("omitting the severity filter should be valid");
        assert_eq!(args.minimum_severity().unwrap(), None);
    }

    #[test]
    fn test_minimum_severity_accepts_each_supported_level_case_insensitively() {
        for (value, expected) in [
            (" LOW ", Severity::Low),
            ("Medium", Severity::Medium),
            ("HIGH", Severity::High),
            ("critical", Severity::Critical),
        ] {
            let args = ComplianceArgs {
                severity: Some(value.to_string()),
                ..Default::default()
            };
            assert_eq!(args.minimum_severity().unwrap(), Some(expected));
        }
    }

    #[test]
    fn test_validate_rejects_unknown_values() {
        for args in [
            ComplianceArgs {
                format: "yaml".to_string(),
                ..Default::default()
            },
            ComplianceArgs {
                format: "terminal".to_string(),
                policy_format: "xml".to_string(),
                ..Default::default()
            },
            ComplianceArgs {
                format: "terminal".to_string(),
                policy_format: "terminal".to_string(),
                severity: Some("info".to_string()),
                ..Default::default()
            },
        ] {
            assert!(args.validate().is_err());
        }
    }

    #[test]
    fn test_validate_propagates_invalid_policy_format() {
        let args = ComplianceArgs {
            format: "terminal".to_string(),
            policy_format: "xml".to_string(),
            ..Default::default()
        };

        let error = args
            .validate()
            .expect_err("unsupported policy format must fail");
        assert!(matches!(
            error,
            TlsError::InvalidInput { message } if message.contains("policy format")
        ));
    }

    #[test]
    fn test_minimum_severity_rejects_unknown_value() {
        let args = ComplianceArgs {
            severity: Some("info".to_string()),
            ..Default::default()
        };

        let error = args
            .minimum_severity()
            .expect_err("unsupported severity should fail directly");
        assert!(error.to_string().contains("Invalid compliance severity"));
    }
}
