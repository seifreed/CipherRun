// ScanCommand - Single target TLS/SSL scanning
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::scan_diff::ScanDiffCommand;
use super::scan_presenter::ScanPresenter;
use super::{Command, CommandExit};
use crate::application::use_cases::{ScanWorkflow, ScanWorkflowInput, ScanWorkflowServices};
use crate::compliance::{BuiltinFrameworkSource, engine::DefaultComplianceEvaluator};
use crate::db::ConfigFileScanResultsStoreFactory;
use crate::policy::{FilesystemPolicySource, evaluator::DefaultPolicyEvaluator};
use crate::scanner::DefaultScannerPort;
use crate::{Args, Result};
use async_trait::async_trait;
use std::sync::Arc;

/// ScanCommand handles single target TLS/SSL security scanning
///
/// This command is responsible for:
/// - Scanning a single target (hostname:port)
/// - Running all requested security tests
/// - Evaluating compliance frameworks if requested
/// - Evaluating policy-as-code if requested
/// - Storing results in database if requested
/// - Exporting results to various formats (JSON, CSV, HTML, XML)
pub struct ScanCommand {
    args: Args,
}

impl ScanCommand {
    /// Create a new ScanCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }

    fn apply_fail_on_threshold(
        &self,
        exit: CommandExit,
        results: &crate::scanner::ScanResults,
    ) -> CommandExit {
        if exit.is_success()
            && self
                .args
                .output
                .fail_on
                .is_some_and(|threshold| threshold.is_met_by(results))
        {
            CommandExit::findings_failure()
        } else {
            exit
        }
    }

    fn baseline_exit(&self, current: &crate::scanner::ScanResults) -> Result<CommandExit> {
        let Some(path) = self.args.output.baseline.as_deref() else {
            return Ok(CommandExit::success());
        };
        let baseline = ScanDiffCommand::read_scan(path)?;
        let diff = crate::scanner::diff::ScanDiff::compare(&baseline, current)?;
        if !self.args.output.quiet {
            println!("{}", diff.to_terminal());
        }
        if diff.has_changes() {
            Ok(CommandExit::drift_failure())
        } else {
            Ok(CommandExit::success())
        }
    }
}

#[async_trait]
impl Command for ScanCommand {
    async fn execute(&self) -> Result<CommandExit> {
        crate::commands::scan_exporter::ScanExporter::new(&self.args).ensure_outputs_writable()?;
        let input = ScanWorkflowInput {
            request: self.args.to_scan_request()?,
            compliance_framework: self.args.compliance.framework.clone(),
            policy_path: self.args.compliance.policy.clone(),
            store_results: self.args.database.store_results,
            database_config_path: self.args.database.config.clone(),
        };
        let services = ScanWorkflowServices {
            scanner_port: Arc::new(DefaultScannerPort),
            compliance_framework_source: Some(Arc::new(BuiltinFrameworkSource)),
            compliance_evaluator: Some(Arc::new(DefaultComplianceEvaluator)),
            policy_source: Some(Arc::new(FilesystemPolicySource)),
            policy_evaluator: Some(Arc::new(DefaultPolicyEvaluator)),
            scan_results_store_factory: Some(Arc::new(ConfigFileScanResultsStoreFactory)),
        };
        let workflow_result = ScanWorkflow::execute(input, &services).await?;
        let presenter = ScanPresenter::new(&self.args);
        let mut exit = presenter.present(&workflow_result)?;
        let baseline_exit = self.baseline_exit(workflow_result.results())?;
        exit = self.apply_fail_on_threshold(exit, workflow_result.results());
        if exit.is_success() && !baseline_exit.is_success() {
            exit = baseline_exit;
        }

        Ok(exit)
    }

    fn name(&self) -> &'static str {
        "ScanCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;

    #[test]
    fn test_scan_command_name() {
        let args = Args::default();
        let cmd = ScanCommand::new(args);
        assert_eq!(cmd.name(), "ScanCommand");
    }

    #[test]
    fn baseline_exit_reports_drift() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("baseline.json");
        // The baseline measured TLS 1.3 as unsupported; the current scan finds it.
        let baseline = crate::scanner::ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::TLS13,
                supported: false,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ..Default::default()
        };
        std::fs::write(&path, baseline.to_json(false).unwrap()).unwrap();
        let command = ScanCommand::new(Args {
            output: crate::cli::OutputArgs {
                baseline: Some(path),
                quiet: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let mut current = baseline;
        current.protocols[0].supported = true;

        assert_eq!(
            command.baseline_exit(&current).unwrap().code(),
            CommandExit::DRIFT_FAILURE
        );
    }

    #[test]
    fn baseline_exit_without_a_path_succeeds() {
        let command = ScanCommand::new(Args::default());

        assert_eq!(
            command
                .baseline_exit(&crate::scanner::ScanResults::default())
                .unwrap()
                .code(),
            0
        );
    }

    #[test]
    fn baseline_exit_for_unchanged_scan_succeeds_and_prints_diff() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("baseline.json");
        let baseline = crate::scanner::ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        std::fs::write(&path, baseline.to_json(false).unwrap()).unwrap();
        let command = ScanCommand::new(Args {
            output: crate::cli::OutputArgs {
                baseline: Some(path),
                quiet: false,
                ..Default::default()
            },
            ..Default::default()
        });

        assert_eq!(command.baseline_exit(&baseline).unwrap().code(), 0);
    }

    #[test]
    fn baseline_exit_propagates_file_and_target_errors() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("baseline.json");
        let command = ScanCommand::new(Args {
            output: crate::cli::OutputArgs {
                baseline: Some(path.clone()),
                quiet: true,
                ..Default::default()
            },
            ..Default::default()
        });

        assert!(
            command
                .baseline_exit(&crate::scanner::ScanResults::default())
                .is_err()
        );
        let baseline = crate::scanner::ScanResults {
            target: "baseline.example.com:443".to_string(),
            ..Default::default()
        };
        std::fs::write(&path, baseline.to_json(false).unwrap()).unwrap();
        let current = crate::scanner::ScanResults {
            target: "current.example.com:443".to_string(),
            ..Default::default()
        };

        assert!(command.baseline_exit(&current).is_err());
    }

    #[test]
    fn fail_on_threshold_changes_only_successful_matching_results() {
        let finding = crate::vulnerabilities::VulnerabilityResult {
            vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
            vulnerable: true,
            inconclusive: false,
            details: "confirmed test finding".to_string(),
            cve: None,
            cwe: None,
            severity: crate::vulnerabilities::Severity::High,
        };
        let results = crate::scanner::ScanResults {
            vulnerabilities: vec![finding],
            ..Default::default()
        };
        let command = ScanCommand::new(Args {
            output: crate::cli::OutputArgs {
                fail_on: Some(crate::cli::FailOnSeverity::High),
                ..Default::default()
            },
            ..Default::default()
        });

        assert_eq!(
            command
                .apply_fail_on_threshold(CommandExit::success(), &results)
                .code(),
            CommandExit::FINDINGS_FAILURE
        );
        assert_eq!(
            command
                .apply_fail_on_threshold(CommandExit::failure(7), &results)
                .code(),
            7
        );
    }

    #[tokio::test]
    async fn execute_rejects_missing_target_before_scanning() {
        let command = ScanCommand::new(Args::default());

        assert!(command.execute().await.is_err());
    }

    #[tokio::test]
    async fn execute_refuses_an_existing_report_before_scanning() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let existing = directory.path().join("report.json");
        std::fs::write(&existing, "old").expect("existing report");
        let mut args = Args {
            target: Some("example.invalid".to_string()),
            ..Default::default()
        };
        args.output.json = Some(existing);
        let error = ScanCommand::new(args)
            .execute()
            .await
            .expect_err("an existing report must stop the scan up front");
        assert!(
            error.to_string().contains("Refusing to overwrite"),
            "{error}"
        );
    }
}
