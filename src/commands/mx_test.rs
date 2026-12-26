// MxTestCommand - MX record testing for mail servers
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::scan_exporter::{ExportKind, ScanExportOutcome, ScanExporter};
use super::scan_notice_presenter::ScanNoticePresenter;
use super::scan_post_presenter::ScanPostPresenter;
use super::{Command, CommandExit, exit_for_result_list};
use crate::application::use_cases::{EvaluateCompliance, EvaluatePolicy, StoreScanResults};
use crate::application::{CollectedPhases, ScanAssessment, ScanExecutionReport};
use crate::compliance::{BuiltinFrameworkSource, engine::DefaultComplianceEvaluator};
use crate::db::ConfigFileScanResultsStoreFactory;
use crate::mail_security::{MailSecurityReport, render_mail_security};
use crate::policy::{FilesystemPolicySource, evaluator::DefaultPolicyEvaluator};
use crate::scanner::ScanResults;
use crate::scanner::diff::mx::{MxHostScan, MxScan, MxScanDiff};
use crate::utils::mx::MxRecord;
use crate::utils::mx_pqc::{
    MxPqcSummary, has_pqc_data, render_mail_transport_pqc, summarize_mail_transport_pqc,
};
use crate::{Args, Result, TlsError};
use async_trait::async_trait;
use std::sync::Arc;

const MAIL_SECURITY_FAILED: &str = "mx.mail_security.skipped";

/// MxTestCommand handles MX record testing for mail servers
///
/// This command is responsible for:
/// - Resolving MX records for a domain
/// - Scanning all MX servers
/// - Generating summary reports
/// - Exporting results to JSON if requested
pub struct MxTestCommand {
    args: Args,
}

impl MxTestCommand {
    /// Create a new MxTestCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }

    fn workflow_dependencies(&self) -> MxWorkflowDependencies {
        MxWorkflowDependencies {
            compliance_framework_source: Arc::new(BuiltinFrameworkSource),
            compliance_evaluator: Arc::new(DefaultComplianceEvaluator),
            policy_source: Arc::new(FilesystemPolicySource),
            policy_evaluator: Arc::new(DefaultPolicyEvaluator),
            scan_results_store_factory: Arc::new(ConfigFileScanResultsStoreFactory),
        }
    }

    fn needs_aggregated_post_processing(&self) -> bool {
        self.args.compliance.framework.is_some()
            || self.args.compliance.policy.is_some()
            || self.args.database.store_results
            || self.args.output.csv.is_some()
            || self.args.output.html.is_some()
            || self.args.output.xml.is_some()
            || self.args.output.sarif.is_some()
            || self.args.output.junit.is_some()
            || self.args.output.fail_on.is_some()
    }

    fn findings_exit(&self, results: &ScanResults) -> CommandExit {
        if self
            .args
            .output
            .fail_on
            .is_some_and(|threshold| threshold.is_met_by(results))
        {
            CommandExit::findings_failure()
        } else {
            CommandExit::success()
        }
    }

    /// The mail transport PQC table is shown when PQC data was requested
    /// (`--pq-readiness`, `--show-groups`, `--full`) or is present.
    fn shows_mail_transport_pqc(&self, results: &[(MxRecord, Result<ScanResults>)]) -> bool {
        let scan = &self.args.scan;
        scan.pqc_readiness || scan.show_groups || scan.full || has_pqc_data(results)
    }

    /// The rendered table plus a blank line, or nothing when not shown.
    fn mail_transport_pqc_text(
        &self,
        results: &[(MxRecord, Result<ScanResults>)],
        pqc_summary: &[MxPqcSummary],
    ) -> String {
        if self.shows_mail_transport_pqc(results) {
            let port = crate::utils::mx::MxTester::mx_port(self.args.port);
            format!("{}\n", render_mail_transport_pqc(pqc_summary, port))
        } else {
            String::new()
        }
    }

    /// MTA-STS, TLS-RPT and DANE checks for the domain and its MX hosts;
    /// `None` (with a warning event) when the resolver cannot be built.
    async fn assess_mail_security(
        &self,
        mx_domain: &str,
        results: &[(MxRecord, Result<ScanResults>)],
    ) -> Option<MailSecurityReport> {
        let assessed = async {
            // `--allow-cidr` scopes the MTA-STS policy host like the MX hosts.
            let network = self.args.network.to_scan_request_network()?;
            let port = crate::utils::mx::MxTester::mx_port(self.args.port);
            crate::mail_security::assess_with_resolvers(mx_domain, port, results, &network).await
        }
        .await;
        match assessed {
            Ok(report) => Some(report),
            Err(error) => {
                let error_code = error.observability_code();
                #[rustfmt::skip]
                tracing::warn!(event_name = MAIL_SECURITY_FAILED, error_code, "Mail transport security checks skipped");
                None
            }
        }
    }

    /// Print the mail transport security tables unless `-q` is set.
    fn print_mail_security(&self, mail_security: Option<&MailSecurityReport>) {
        if self.args.output.quiet {
            return;
        }
        if let Some(report) = mail_security {
            print!("{}", render_mail_security(report));
        }
    }

    fn export_collection_json(
        &self,
        mx_domain: &str,
        results: &[(MxRecord, Result<ScanResults>)],
        pqc_summary: &[MxPqcSummary],
        mail_security: Option<&MailSecurityReport>,
    ) -> Result<bool> {
        let exporter = ScanExporter::new(&self.args);
        let json_path = exporter.collection_json_output_path()?;

        let Some(json_file) = json_path else {
            return Ok(false);
        };

        use serde_json::json;
        let json_results = collection_entries(results)?;
        let json_data = json!({
            "scan_type": "mx_records",
            "domain": mx_domain,
            "total_mx_servers": results.len(),
            "pqc_summary": pqc_summary,
            "mail_security": mail_security,
            "results": json_results,
        });

        let json_string = if self.args.output.json_pretty {
            serde_json::to_string_pretty(&json_data)?
        } else {
            serde_json::to_string(&json_data)?
        };

        exporter.write_text_file(&json_file, &json_string, "JSON", ExportKind::Json)?;
        Ok(true)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn build_execution_report(
        &self,
        mx_tester: &crate::utils::mx::MxTester,
        results: &[(MxRecord, Result<ScanResults>)],
        mail_security: Option<&MailSecurityReport>,
    ) -> Result<ScanExecutionReport> {
        let port = crate::utils::mx::MxTester::mx_port(self.args.port);
        let mut aggregated_results = mx_tester.aggregate_scan_results(port, results)?;
        aggregated_results.mail_security = mail_security.cloned();
        let dependencies = self.workflow_dependencies();
        let (compliance_report, policy_result) =
            if self.args.compliance.framework.is_some() || self.args.compliance.policy.is_some() {
                // Each MX host is an endpoint a sender can land on, judged
                // on its own results like the addresses of a multi-IP target.
                let hosts: Vec<(&str, &ScanResults)> = results
                    .iter()
                    .filter_map(|(mx, result)| {
                        result
                            .as_ref()
                            .ok()
                            .map(|scan| (mx.hostname.as_str(), scan))
                    })
                    .collect();
                let assessment = ScanAssessment::from_mx_results(&aggregated_results, &hosts)
                    .with_collected(CollectedPhases::of(&self.args.to_scan_request()?));
                let compliance_report = self
                    .args
                    .compliance
                    .framework
                    .as_deref()
                    .map(|framework_id| {
                        EvaluateCompliance::execute_with_provider(
                            dependencies.compliance_evaluator.as_ref(),
                            dependencies.compliance_framework_source.as_ref(),
                            framework_id,
                            &assessment,
                        )
                    })
                    .transpose()?;
                let policy_result = self
                    .args
                    .compliance
                    .policy
                    .as_deref()
                    .map(|policy_path| {
                        EvaluatePolicy::execute_with_provider(
                            dependencies.policy_evaluator.as_ref(),
                            dependencies.policy_source.as_ref(),
                            policy_path,
                            &assessment,
                        )
                    })
                    .transpose()?;
                (compliance_report, policy_result)
            } else {
                (None, None)
            };

        let stored_scan_id = if self.args.database.store_results {
            let config_path = self.args.database.config.as_deref().ok_or_else(|| {
                crate::TlsError::ConfigError {
                    message: "store_results=true requires a database_config_path so results can be persisted"
                        .to_string(),
                }
            })?;

            Some(
                StoreScanResults::execute_with_factory(
                    dependencies.scan_results_store_factory.as_ref(),
                    config_path,
                    &aggregated_results,
                )
                .await?,
            )
        } else {
            None
        };

        Ok(ScanExecutionReport::new(
            aggregated_results,
            compliance_report,
            policy_result,
            stored_scan_id,
        ))
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn export_aggregated_artifacts(
        &self,
        report: &ScanExecutionReport,
    ) -> Result<ScanExportOutcome> {
        let cli_view = report.cli_view(self.args.compliance.enforce);
        if !cli_view.should_export_artifacts() {
            return Ok(ScanExportOutcome::none());
        }

        let exporter = ScanExporter::new(&self.args);
        let mut plan = exporter.build_plan_from_view(cli_view.export_view())?;
        plan.json_file = None;
        plan.json_multi_ip = None;

        if !plan.has_export_targets() {
            return Ok(ScanExportOutcome::none());
        }

        exporter.export(plan)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn render_post_scan_notices(
        &self,
        report: &ScanExecutionReport,
        export_outcome: &ScanExportOutcome,
    ) {
        let cli_view = report.cli_view(self.args.compliance.enforce);
        let notices = ScanNoticePresenter::new();

        if let Some(scan_id) = cli_view.stored_scan_id_for_artifact_notices() {
            notices.render_storage_notice(Some(scan_id));
        }

        if cli_view.should_render_post_scan_export_spacing(export_outcome.exported()) {
            notices.render_export_spacing(true);
        }
    }
}

impl MxTestCommand {
    /// The `--baseline` `--mx` result, read before scanning so that a missing
    /// or invalid file stops the run up front.
    fn read_baseline(&self) -> Result<Option<MxScan>> {
        self.args
            .output
            .baseline
            .as_deref()
            .map(super::ScanDiffCommand::read_mx_scan)
            .transpose()
    }

    /// Drift of this run against the `--baseline` result, printed unless
    /// `-q`: exit 4 on drift.
    fn baseline_exit(
        &self,
        baseline: Option<&MxScan>,
        mx_domain: &str,
        results: &[(MxRecord, Result<ScanResults>)],
        mail_security: Option<&MailSecurityReport>,
    ) -> Result<CommandExit> {
        let Some(baseline) = baseline else {
            return Ok(CommandExit::success());
        };
        let diff = MxScanDiff::compare(
            baseline,
            &current_mx_scan(mx_domain, results, mail_security),
        )?;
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

/// This run's results as the `--mx` result `diff` compares.
fn current_mx_scan(
    mx_domain: &str,
    results: &[(MxRecord, Result<ScanResults>)],
    mail_security: Option<&MailSecurityReport>,
) -> MxScan {
    MxScan {
        domain: mx_domain.to_string(),
        hosts: results
            .iter()
            .map(|(mx, result)| MxHostScan {
                priority: mx.priority,
                hostname: mx.hostname.clone(),
                scan_results: result.as_ref().ok().cloned(),
            })
            .collect(),
        mail_security: mail_security.cloned(),
    }
}

/// The first exit that is not a success, in the documented precedence `1`
/// (a host failed), `3` (policy/compliance), `2` (`--fail-on`), `4` (drift).
fn first_failure(exits: Vec<CommandExit>) -> CommandExit {
    exits
        .into_iter()
        .find(|exit| !exit.is_success())
        .unwrap_or_else(CommandExit::success)
}

struct MxWorkflowDependencies {
    compliance_framework_source: Arc<BuiltinFrameworkSource>,
    compliance_evaluator: Arc<DefaultComplianceEvaluator>,
    policy_source: Arc<FilesystemPolicySource>,
    policy_evaluator: Arc<DefaultPolicyEvaluator>,
    scan_results_store_factory: Arc<ConfigFileScanResultsStoreFactory>,
}

/// One `mx_records` entry per MX host: each result as in `--json`, whose
/// findings name the endpoint they were observed on.
fn collection_entries(
    results: &[(MxRecord, Result<ScanResults>)],
) -> Result<Vec<serde_json::Value>> {
    results
        .iter()
        .map(|(mx, result)| {
            let scan_results = result
                .as_ref()
                .ok()
                .map(crate::output::json::scan_result_value)
                .transpose()?;
            Ok(serde_json::json!({
                "priority": mx.priority,
                "hostname": mx.hostname,
                "success": result.is_ok(),
                "scan_results": scan_results,
                "error": result.as_ref().err().map(|e| e.to_string()),
            }))
        })
        .collect()
}

#[async_trait]
impl Command for MxTestCommand {
    async fn execute(&self) -> Result<CommandExit> {
        use crate::utils::mx::MxTester;

        let mx_domain = self
            .args
            .mx_domain
            .as_ref()
            .ok_or_else(|| TlsError::InvalidInput {
                message: "MX domain is required".to_string(),
            })?;

        if self.args.database.store_results && self.args.database.config.is_none() {
            return Err(crate::TlsError::ConfigError {
                message:
                    "store_results=true requires a database_config_path so results can be persisted"
                        .to_string(),
            });
        }

        crate::commands::scan_exporter::ScanExporter::new(&self.args).ensure_outputs_writable()?;
        let baseline = self.read_baseline()?;
        let mx_tester =
            MxTester::with_resolvers(mx_domain.clone(), self.args.network.resolvers.clone());
        let base_request = self.args.to_scan_request()?;
        let results = mx_tester
            .scan_all_mx(
                &base_request,
                self.args.network.parallel,
                self.args.network.max_parallel,
            )
            .await?;
        let scan_exit = exit_for_result_list(&results);

        let pqc_summary = summarize_mail_transport_pqc(&results);
        if !self.args.output.quiet {
            println!("{}", MxTester::generate_mx_summary(&results));
            print!("{}", self.mail_transport_pqc_text(&results, &pqc_summary));
        }

        let mail_security = self.assess_mail_security(mx_domain, &results).await;
        self.print_mail_security(mail_security.as_ref());

        self.export_collection_json(mx_domain, &results, &pqc_summary, mail_security.as_ref())?;
        let drift_exit = self.baseline_exit(
            baseline.as_ref(),
            mx_domain,
            &results,
            mail_security.as_ref(),
        )?;

        if !self.needs_aggregated_post_processing() {
            return Ok(first_failure(vec![scan_exit, drift_exit]));
        }

        let report = self
            .build_execution_report(&mx_tester, &results, mail_security.as_ref())
            .await?;
        let findings_exit = self.findings_exit(report.results());
        let cli_view = report.cli_view(self.args.compliance.enforce);
        // Requested compliance/policy reports are printed even with -q.
        let post_exit = ScanPostPresenter::new(&self.args).render(&cli_view.post_view())?;
        let export_outcome = self.export_aggregated_artifacts(&report)?;
        if !self.args.output.quiet {
            self.render_post_scan_notices(&report, &export_outcome);
        }

        Ok(first_failure(vec![
            scan_exit,
            post_exit,
            findings_exit,
            drift_exit,
        ]))
    }

    fn name(&self) -> &'static str {
        "MxTestCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_json_export_includes_success_and_failure_results() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");

        for pretty in [false, true] {
            let path = directory.path().join(format!("mx-{pretty}.json"));
            let mut args = Args::default();
            args.output.json = Some(path.clone());
            args.output.json_pretty = pretty;
            let command = MxTestCommand::new(args);
            let results = vec![
                (
                    MxRecord {
                        priority: 10,
                        hostname: "mx1.example.com".to_string(),
                    },
                    Ok(ScanResults {
                        target: "mx1.example.com:25".to_string(),
                        vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                            vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                            vulnerable: false,
                            not_executed: false,
                            inconclusive: false,
                            details: "no memory leak".to_string(),
                            cve: None,
                            cwe: None,
                            severity: crate::vulnerabilities::Severity::Info,
                        }],
                        ..Default::default()
                    }),
                ),
                (
                    MxRecord {
                        priority: 20,
                        hostname: "mx2.example.com".to_string(),
                    },
                    Err(TlsError::ParseError {
                        message: "handshake failed".to_string(),
                    }),
                ),
            ];

            let pqc_summary = summarize_mail_transport_pqc(&results);
            assert!(
                command
                    .export_collection_json("example.com", &results, &pqc_summary, None)
                    .unwrap()
            );
            let serialized = std::fs::read_to_string(path).unwrap();
            let report: serde_json::Value = serde_json::from_str(&serialized).unwrap();

            assert_eq!(report["scan_type"], "mx_records");
            assert_eq!(report["domain"], "example.com");
            assert_eq!(report["total_mx_servers"], 2);
            assert_eq!(report["results"][0]["success"], true);
            assert_eq!(
                report["results"][0]["scan_results"]["target"],
                "mx1.example.com:25"
            );
            // Findings name their endpoint, as in a single-target --json file.
            let evidence = &report["results"][0]["scan_results"]["vulnerabilities"][0]["evidence"];
            assert_eq!(evidence["port"], 25);
            assert_eq!(evidence["sni"], "mx1.example.com");
            assert_eq!(report["results"][1]["success"], false);
            assert_eq!(
                report["results"][1]["error"],
                "Parse error: handshake failed"
            );
            assert_eq!(serialized.contains('\n'), pretty);
            assert_eq!(report["pqc_summary"][0]["hostname"], "mx1.example.com");
            assert_eq!(report["pqc_summary"][0]["status"], "unmeasured");
            assert_eq!(report["pqc_summary"][1]["status"], "error");
            assert!(report["mail_security"].is_null());
        }
    }

    #[test]
    fn mail_transport_pqc_is_shown_when_requested_or_present() {
        let without_data = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults::default()),
        )];
        assert!(!MxTestCommand::new(Args::default()).shows_mail_transport_pqc(&without_data));

        let enable_options: [fn(&mut Args); 3] = [
            |args| args.scan.pqc_readiness = true,
            |args| args.scan.show_groups = true,
            |args| args.scan.full = true,
        ];
        for enable in enable_options {
            let mut args = Args::default();
            enable(&mut args);
            assert!(MxTestCommand::new(args).shows_mail_transport_pqc(&without_data));
        }

        let with_data = vec![(
            without_data[0].0.clone(),
            Ok(ScanResults {
                advanced: Some(crate::scanner::AdvancedResults {
                    key_exchange_groups: Some(crate::protocols::groups::GroupEnumerationResult {
                        groups: Vec::new(),
                        measured: false,
                        details: String::new(),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        )];
        assert!(MxTestCommand::new(Args::default()).shows_mail_transport_pqc(&with_data));

        let summary = summarize_mail_transport_pqc(&with_data);
        let command = MxTestCommand::new(Args::default());
        assert!(
            command
                .mail_transport_pqc_text(&with_data, &summary)
                .contains("Mail Transport PQC (port 25)")
        );
        let on_port = Args {
            port: Some(2525),
            ..Args::default()
        };
        assert!(
            MxTestCommand::new(on_port)
                .mail_transport_pqc_text(&with_data, &summary)
                .contains("Mail Transport PQC (port 2525)")
        );
        assert!(
            command
                .mail_transport_pqc_text(&without_data, &summary)
                .is_empty()
        );
    }

    #[tokio::test]
    async fn mail_security_is_assessed_through_the_configured_resolvers() {
        use crate::mail_security::test_dns::{FakeZone, serve_fake_dns};
        let mut zone = FakeZone::default();
        zone.txt(
            "_smtp._tls.example.test",
            &["v=TLSRPTv1; rua=mailto:r@example.test"],
        );
        let (port, server) = serve_fake_dns(zone).await;
        let mut args = Args::default();
        args.network.resolvers = vec![format!("127.0.0.1:{port}")];
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mx.json");
        args.output.json = Some(path.clone());
        let command = MxTestCommand::new(args);
        let report = command
            .assess_mail_security("example.test", &[])
            .await
            .expect("resolver builds");
        server.abort();
        assert!(report.tls_rpt.published);
        assert!(
            command
                .export_collection_json("example.test", &[], &[], Some(&report))
                .unwrap()
        );
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(json["mail_security"]["tls_rpt"]["published"], true);
        assert_eq!(json["mail_security"]["mta_sts"]["status"], "not_published");
    }

    #[test]
    fn mail_security_tables_print_unless_quiet() {
        let mail = crate::output::mail_security_tables::tests::mail_report();
        for quiet in [false, true] {
            let mut args = Args::default();
            args.output.quiet = quiet;
            let command = MxTestCommand::new(args);
            command.print_mail_security(Some(&mail));
            command.print_mail_security(None);
        }
    }

    #[tokio::test]
    async fn mail_security_is_skipped_when_the_resolver_cannot_be_built() {
        let mut args = Args::default();
        args.network.resolvers = vec!["not-an-ip".to_string()];
        let command = MxTestCommand::new(args);
        assert!(
            command
                .assess_mail_security("example.test", &[])
                .await
                .is_none()
        );
    }

    #[test]
    fn collection_json_export_is_skipped_without_an_output_path() {
        let command = MxTestCommand::new(Args::default());
        assert!(
            !command
                .export_collection_json("example.com", &[], &[], None)
                .unwrap()
        );
    }

    #[test]
    fn aggregated_post_processing_is_enabled_by_each_supported_option() {
        let mut args = Args::default();
        assert!(!MxTestCommand::new(args.clone()).needs_aggregated_post_processing());

        let enable_options: [fn(&mut Args); 9] = [
            |args| args.compliance.framework = Some("pci-dss-v4".to_string()),
            |args| args.compliance.policy = Some("policy.yml".into()),
            |args| args.database.store_results = true,
            |args| args.output.csv = Some("report.csv".into()),
            |args| args.output.html = Some("report.html".into()),
            |args| args.output.xml = Some("report.xml".into()),
            |args| args.output.sarif = Some("report.sarif".into()),
            |args| args.output.junit = Some("report.xml".into()),
            |args| args.output.fail_on = Some(crate::cli::FailOnSeverity::High),
        ];

        for enable in enable_options {
            args = Args::default();
            enable(&mut args);
            assert!(MxTestCommand::new(args.clone()).needs_aggregated_post_processing());
        }
    }

    #[test]
    fn findings_exit_applies_the_configured_severity_threshold() {
        let results = ScanResults {
            vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed test finding".to_string(),
                cve: None,
                cwe: None,
                severity: crate::vulnerabilities::Severity::High,
            }],
            ..Default::default()
        };
        let command = MxTestCommand::new(Args {
            output: crate::cli::OutputArgs {
                fail_on: Some(crate::cli::FailOnSeverity::High),
                ..Default::default()
            },
            ..Default::default()
        });

        assert_eq!(
            command.findings_exit(&results),
            CommandExit::findings_failure()
        );
        assert_eq!(
            MxTestCommand::new(Args::default()).findings_exit(&results),
            CommandExit::success()
        );
    }

    #[tokio::test]
    async fn builds_aggregate_report_from_successful_mx_results() {
        let command = MxTestCommand::new(Args::default());
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        let results = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults {
                target: "mx1.example.com:25".to_string(),
                scan_time_ms: 17,
                ..Default::default()
            }),
        )];

        let mail = crate::output::mail_security_tables::tests::mail_report();
        let report = command
            .build_execution_report(&tester, &results, Some(&mail))
            .await
            .unwrap();

        assert_eq!(report.results().mail_security.as_ref(), Some(&mail));
        assert_eq!(report.results().target, "example.com:25");
        assert_eq!(report.results().scan_time_ms, 17);
        assert!(report.compliance_report().is_none());
        assert!(report.policy_result().is_none());
        assert!(report.stored_scan_id().is_none());
    }

    #[tokio::test]
    async fn aggregate_report_evaluates_requested_builtin_compliance() {
        let mut args = Args::default();
        args.compliance.framework = Some("pci-dss-v4".to_string());
        args.compliance.policy = Some(std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/policies/development.yaml"
        )));
        let command = MxTestCommand::new(args);
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        let results = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults {
                target: "mx1.example.com:25".to_string(),
                ..Default::default()
            }),
        )];

        let report = command
            .build_execution_report(&tester, &results, None)
            .await
            .unwrap();

        assert!(report.compliance_report().is_some());
        assert!(report.policy_result().is_some());
    }

    #[tokio::test]
    async fn aggregate_compliance_judges_each_mx_host_on_its_own_results() {
        let row = |protocol, supported| crate::protocols::ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let host = |name: &str, tls12, tls13| {
            (
                MxRecord {
                    priority: 10,
                    hostname: name.to_string(),
                },
                Ok(ScanResults {
                    target: format!("{name}:25"),
                    protocols: vec![
                        row(crate::protocols::Protocol::TLS12, tls12),
                        row(crate::protocols::Protocol::TLS13, tls13),
                    ],
                    ..Default::default()
                }),
            )
        };
        let mut args = Args::default();
        args.compliance.framework = Some("pci-dss-v4".to_string());
        let command = MxTestCommand::new(args);
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        async fn missing_protocol_violations(
            command: &MxTestCommand,
            tester: &crate::utils::mx::MxTester,
            results: &[(MxRecord, Result<ScanResults>)],
        ) -> Vec<String> {
            let report = command
                .build_execution_report(tester, results, None)
                .await
                .unwrap();
            report
                .compliance_report()
                .unwrap()
                .requirements
                .iter()
                .flat_map(|requirement| &requirement.violations)
                .filter(|violation| violation.violation_type == "Missing Required Protocol")
                .map(|violation| violation.description.clone())
                .collect()
        }

        // Each MX host accepts an allowed protocol, though not the same one.
        let split = [
            host("mx1.example.com", true, false),
            host("mx2.example.com", false, true),
        ];
        assert_eq!(
            missing_protocol_violations(&command, &tester, &split).await,
            Vec::<String>::new()
        );

        // A host accepting none is named.
        let lacking = [
            host("mx1.example.com", true, true),
            host("mx2.example.com", false, false),
        ];
        assert_eq!(
            missing_protocol_violations(&command, &tester, &lacking).await,
            [
                "Backend mx2.example.com: None of the required protocols are supported: TLS 1.2, TLS 1.3"
            ]
        );
    }

    #[tokio::test]
    async fn aggregate_report_evaluates_requested_policy_file() {
        let mut args = Args::default();
        args.compliance.policy = Some(std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/policies/development.yaml"
        )));
        let command = MxTestCommand::new(args);
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        let results = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults {
                target: "mx1.example.com:25".to_string(),
                ..Default::default()
            }),
        )];

        let report = command
            .build_execution_report(&tester, &results, None)
            .await
            .expect("valid policy should be evaluated");

        assert!(report.policy_result().is_some());
        assert!(report.compliance_report().is_none());
    }

    #[tokio::test]
    async fn aggregate_report_propagates_compliance_and_policy_load_errors() {
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        let results = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults {
                target: "mx1.example.com:25".to_string(),
                ..Default::default()
            }),
        )];

        let mut args = Args::default();
        args.compliance.framework = Some("missing-framework".to_string());
        let error = match MxTestCommand::new(args)
            .build_execution_report(&tester, &results, None)
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("unknown framework errors should propagate"),
        };
        assert!(error.to_string().contains("missing-framework"));

        let temp_dir = tempfile::tempdir().expect("temporary directory should exist");
        let mut args = Args::default();
        args.compliance.policy = Some(temp_dir.path().join("missing-policy.yaml"));
        let error = match MxTestCommand::new(args)
            .build_execution_report(&tester, &results, None)
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("policy load errors should propagate"),
        };
        assert!(matches!(error, crate::TlsError::FileSystemError { .. }));
        assert!(error.to_string().contains("missing-policy.yaml"));
    }

    #[tokio::test]
    async fn aggregate_report_requires_database_config_before_persisting() {
        let mut args = Args::default();
        args.database.store_results = true;
        let command = MxTestCommand::new(args);
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        let results = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults {
                target: "mx1.example.com:25".to_string(),
                ..Default::default()
            }),
        )];

        let error = match command
            .build_execution_report(&tester, &results, None)
            .await
        {
            Ok(_) => panic!("persistence without a database config path must fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("database_config_path"));
    }

    #[tokio::test]
    async fn aggregate_report_persists_results_to_sqlite() {
        let directory = tempfile::tempdir().expect("temporary database directory should exist");
        let config_path = directory.path().join("database.toml");
        let database_path = directory.path().join("scans.db");
        let config = crate::db::Config {
            database: crate::db::DatabaseConfig::sqlite(database_path.clone()),
            retention: None,
        };
        std::fs::write(&config_path, toml::to_string(&config).unwrap())
            .expect("temporary database config should be written");
        let args = Args {
            database: crate::cli::DatabaseArgs {
                store_results: true,
                config: Some(config_path),
                ..Default::default()
            },
            ..Default::default()
        };
        let command = MxTestCommand::new(args);
        let tester = crate::utils::mx::MxTester::new("example.com".to_string());
        let results = vec![(
            MxRecord {
                priority: 10,
                hostname: "mx1.example.com".to_string(),
            },
            Ok(ScanResults {
                target: "mx1.example.com:25".to_string(),
                ..Default::default()
            }),
        )];

        let report = command
            .build_execution_report(&tester, &results, None)
            .await
            .expect("successful scan results should persist");

        assert!(report.stored_scan_id().is_some());
        assert!(database_path.exists());
    }

    #[test]
    fn aggregate_export_skips_reports_without_exportable_results() {
        let command = MxTestCommand::new(Args::default());
        let report = ScanExecutionReport::new(ScanResults::default(), None, None, None);

        let outcome = command.export_aggregated_artifacts(&report).unwrap();
        command.render_post_scan_notices(&report, &outcome);

        assert!(!outcome.exported());
    }

    #[test]
    fn aggregate_export_skips_json_already_handled_by_collection_export() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let mut args = Args::default();
        args.output.json = Some(directory.path().join("scan.json"));
        let command = MxTestCommand::new(args);
        let report = ScanExecutionReport::new(
            ScanResults {
                protocols: vec![crate::protocols::ProtocolTestResult {
                    protocol: crate::protocols::Protocol::TLS12,
                    supported: true,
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
            },
            None,
            None,
            None,
        );

        let outcome = command
            .export_aggregated_artifacts(&report)
            .expect("JSON-only output should not produce a second export");

        assert!(!outcome.exported());
    }

    #[test]
    fn aggregate_csv_and_html_exports_carry_groups_and_pqc_readiness() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = |name: &str| directory.path().join(name);
        let mut args = Args::default();
        args.output.csv = Some(path("mx.csv"));
        args.output.html = Some(path("mx.html"));
        let command = MxTestCommand::new(args);
        let results = crate::output::pqc_tables::tests::full_pqc_results();
        let report = ScanExecutionReport::new(results, None, None, None);
        assert!(
            command
                .export_aggregated_artifacts(&report)
                .unwrap()
                .exported()
        );
        let read = |name: &str| std::fs::read_to_string(path(name)).unwrap();
        let (csv, html) = (read("mx.csv"), read("mx.html"));
        for title in ["Key Exchange Groups", "Post-Quantum Readiness"] {
            assert!(html.contains(title), "html {title}");
            assert!(csv.contains(&title.to_uppercase()), "csv {title}");
        }
    }

    #[test]
    fn aggregate_exports_carry_escaped_mail_security() {
        use crate::output::mail_security_tables::tests::{HOSTILE, mail_results};
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = |name: &str| directory.path().join(name);
        let mut args = Args::default();
        args.output.csv = Some(path("mx.csv"));
        args.output.html = Some(path("mx.html"));
        args.output.xml = Some(path("mx.xml"));
        let command = MxTestCommand::new(args);
        let mut results = mail_results();
        results.protocols = vec![crate::protocols::ProtocolTestResult {
            protocol: crate::protocols::Protocol::TLS12,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }];
        let report = ScanExecutionReport::new(results, None, None, None);
        assert!(
            command
                .export_aggregated_artifacts(&report)
                .unwrap()
                .exported()
        );
        let read = |name: &str| std::fs::read_to_string(path(name)).unwrap();
        let (csv, html, xml) = (read("mx.csv"), read("mx.html"), read("mx.xml"));
        assert!(csv.contains("=== DANE (TLSA PER MX HOST) ==="));
        // Commas and double quotes inside a cell are neutralized so the row
        // keeps its columns and no cell opens a quoted field.
        assert!(csv.contains("<script>a;'b'</script>,,TLSA lookup failed,N/A,N/A,N/A,servfail"));
        assert!(html.contains("<h2>Mail Transport Security (MTA-STS / TLS-RPT)</h2>"));
        assert!(
            html.contains("&lt;script&gt;a,&quot;b&quot;&lt;/script&gt;")
                && !html.contains(HOSTILE)
        );
        assert!(
            xml.contains("<mail_security>")
                && xml.contains("&lt;script&gt;")
                && !xml.contains(HOSTILE)
        );
    }

    #[test]
    fn aggregate_csv_is_written_when_export_is_requested() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = directory.path().join("aggregate.csv");
        let mut args = Args::default();
        args.output.csv = Some(path.clone());
        let command = MxTestCommand::new(args);
        let report = ScanExecutionReport::new(
            ScanResults {
                protocols: vec![crate::protocols::ProtocolTestResult {
                    protocol: crate::protocols::Protocol::TLS12,
                    supported: true,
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
            },
            None,
            None,
            Some(42),
        );

        let outcome = command.export_aggregated_artifacts(&report).unwrap();
        command.render_post_scan_notices(&report, &outcome);

        assert!(outcome.exported());
        assert!(std::fs::read_to_string(path).unwrap().contains("TLS 1.2"));
    }

    #[test]
    fn test_mx_test_command_name() {
        let cmd = MxTestCommand::new(Args::default());
        assert_eq!(cmd.name(), "MxTestCommand");
    }

    #[tokio::test]
    async fn test_mx_test_command_requires_domain() {
        let args = Args::default();
        let cmd = MxTestCommand::new(args);
        let err = cmd.execute().await.unwrap_err();
        assert!(format!("{err}").contains("MX domain is required"));
    }

    #[tokio::test]
    async fn execute_requires_database_config_before_scanning() {
        let args = Args {
            mx_domain: Some("example.com".to_string()),
            database: crate::cli::DatabaseArgs {
                store_results: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let command = MxTestCommand::new(args);

        let error = command.execute().await.unwrap_err();

        assert!(error.to_string().contains("database_config_path"));
    }

    #[tokio::test]
    async fn execute_refuses_an_existing_report_before_scanning() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let existing = directory.path().join("report.json");
        std::fs::write(&existing, "old").expect("existing report");
        let mut args = Args {
            mx_domain: Some("example.invalid".to_string()),
            ..Default::default()
        };
        args.output.json = Some(existing);
        let error = MxTestCommand::new(args)
            .execute()
            .await
            .expect_err("an existing report must stop the scan up front");
        assert!(
            error.to_string().contains("Refusing to overwrite"),
            "{error}"
        );
    }

    fn mx_results(tls13: bool) -> Vec<(MxRecord, Result<ScanResults>)> {
        vec![
            (
                MxRecord {
                    priority: 10,
                    hostname: "mx1.example.com".to_string(),
                },
                Ok(ScanResults {
                    target: "mx1.example.com:25".to_string(),
                    protocols: vec![crate::protocols::ProtocolTestResult {
                        protocol: crate::protocols::Protocol::TLS13,
                        supported: tls13,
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
                }),
            ),
            (
                MxRecord {
                    priority: 20,
                    hostname: "mx2.example.com".to_string(),
                },
                Err(TlsError::ParseError {
                    message: "handshake failed".to_string(),
                }),
            ),
        ]
    }

    #[test]
    fn baseline_compares_the_run_with_an_exported_mx_result() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let exported = directory.path().join("mx-baseline.json");
        let mut args = Args::default();
        args.output.json = Some(exported.clone());
        let baseline_results = mx_results(true);
        MxTestCommand::new(args)
            .export_collection_json("example.com", &baseline_results, &[], None)
            .unwrap();

        let mut args = Args::default();
        assert!(
            MxTestCommand::new(args.clone())
                .read_baseline()
                .unwrap()
                .is_none()
        );
        args.output.baseline = Some(exported);
        let command = MxTestCommand::new(args.clone());
        let baseline = command.read_baseline().unwrap();
        assert!(baseline.is_some());

        let unchanged = command
            .baseline_exit(baseline.as_ref(), "example.com", &baseline_results, None)
            .unwrap();
        assert!(unchanged.is_success());
        let drifted = command
            .baseline_exit(baseline.as_ref(), "example.com", &mx_results(false), None)
            .unwrap();
        assert_eq!(drifted.code(), CommandExit::DRIFT_FAILURE);
        args.output.quiet = true;
        let quiet = MxTestCommand::new(args)
            .baseline_exit(baseline.as_ref(), "example.com", &mx_results(false), None)
            .unwrap();
        assert_eq!(quiet.code(), CommandExit::DRIFT_FAILURE);
        let error = command
            .baseline_exit(baseline.as_ref(), "example.net", &baseline_results, None)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Cannot compare different MX domains")
        );
        assert!(
            command
                .baseline_exit(None, "example.com", &baseline_results, None)
                .unwrap()
                .is_success()
        );

        let current = current_mx_scan("example.com", &baseline_results, None);
        assert_eq!(current.hosts.len(), 2);
        assert!(current.hosts[1].scan_results.is_none());
    }

    #[tokio::test]
    async fn execute_reads_the_baseline_before_scanning() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let single = directory.path().join("single.json");
        std::fs::write(
            &single,
            ScanResults {
                target: "example.com:443".to_string(),
                ..Default::default()
            }
            .to_json(false)
            .unwrap(),
        )
        .unwrap();
        let mut args = Args {
            mx_domain: Some("example.invalid".to_string()),
            ..Default::default()
        };
        args.output.baseline = Some(single);
        let error = MxTestCommand::new(args)
            .execute()
            .await
            .expect_err("a single-target baseline must stop the --mx scan up front");
        assert!(
            error.to_string().contains("needs a --mx JSON result"),
            "{error}"
        );
    }

    #[test]
    fn exits_follow_the_documented_precedence() {
        let findings = CommandExit::findings_failure();
        let drift = CommandExit::drift_failure();
        assert!(first_failure(vec![CommandExit::success(), CommandExit::success()]).is_success());
        assert_eq!(
            first_failure(vec![CommandExit::success(), findings, drift]).code(),
            CommandExit::findings_failure().code()
        );
        assert_eq!(
            first_failure(vec![
                CommandExit::failure(CommandExit::OPERATIONAL_FAILURE),
                CommandExit::drift_failure(),
            ])
            .code(),
            CommandExit::OPERATIONAL_FAILURE
        );
        assert_eq!(
            first_failure(vec![CommandExit::success(), CommandExit::drift_failure()]).code(),
            CommandExit::DRIFT_FAILURE
        );
    }
}
