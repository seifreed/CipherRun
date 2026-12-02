use super::CommandExit;
use super::scan_exporter::{ScanExportOutcome, ScanExporter};
use super::scan_notice_presenter::ScanNoticePresenter;
use super::scan_post_presenter::ScanPostPresenter;
use super::scan_results_presenter::ScanResultsPresenter;
use crate::application::{ScanCliView, ScanExecutionReport};
use crate::{Args, Result};

struct ScanArtifactsOutcome {
    export_outcome: ScanExportOutcome,
}

struct ScanPresentationOutcome {
    exit: CommandExit,
    artifacts: ScanArtifactsOutcome,
}

pub(super) struct ScanPresenter<'a> {
    args: &'a Args,
}

impl<'a> ScanPresenter<'a> {
    pub(super) fn new(args: &'a Args) -> Self {
        Self { args }
    }

    pub(super) fn present(&self, report: &'a ScanExecutionReport) -> Result<CommandExit> {
        let cli_view = report.cli_view(self.args.compliance.enforce);
        self.render_scan_results(&cli_view);
        let outcome = self.present_post_scan_sections(&cli_view)?;
        self.render_post_scan_notices(&cli_view, &outcome.artifacts);
        self.export_hello_messages(report)?;

        Ok(outcome.exit)
    }

    /// Export captured raw Client/Server Hello bytes when `--export-hello` is set,
    /// delegating the filesystem write to the dedicated exporter.
    fn export_hello_messages(&self, report: &'a ScanExecutionReport) -> Result<()> {
        ScanExporter::new(self.args).export_hellos(report.results())
    }

    fn present_post_scan_sections(
        &self,
        cli_view: &'a ScanCliView<'_>,
    ) -> Result<ScanPresentationOutcome> {
        let exit = self.render_post_processing(cli_view)?;
        let artifacts = self.handle_artifacts(cli_view)?;
        Ok(ScanPresentationOutcome { exit, artifacts })
    }

    fn handle_artifacts(&self, cli_view: &'a ScanCliView<'_>) -> Result<ScanArtifactsOutcome> {
        let export_outcome = self.export_results(cli_view)?;
        Ok(ScanArtifactsOutcome { export_outcome })
    }

    pub(super) fn render_scan_results(&self, cli_view: &ScanCliView<'_>) {
        if self.args.output.quiet {
            return;
        }
        if cli_view.should_render_results() {
            ScanResultsPresenter::new(self.args).render(cli_view);
        }
    }

    fn render_post_processing(&self, cli_view: &ScanCliView<'_>) -> Result<CommandExit> {
        let post_view = cli_view.post_view();

        if self.args.output.quiet {
            return Ok(ScanPostPresenter::new(self.args).exit_for_post_view(&post_view));
        }
        if !cli_view.should_render_post_processing() {
            return Ok(CommandExit::success());
        }

        ScanPostPresenter::new(self.args).render(&post_view)
    }

    fn render_post_scan_notices(
        &self,
        cli_view: &ScanCliView<'_>,
        artifacts: &ScanArtifactsOutcome,
    ) {
        if self.args.output.quiet {
            return;
        }
        if !cli_view.should_render_post_scan_notices_for(true) {
            return;
        }

        let notices = ScanNoticePresenter::new();

        if let Some(scan_id) = cli_view.stored_scan_id_for_artifact_notices() {
            notices.render_storage_notice(Some(scan_id));
        }

        if cli_view.should_render_post_scan_export_spacing(artifacts.export_outcome.exported()) {
            notices.render_export_spacing(true);
        }
    }

    pub(super) fn export_results(
        &self,
        cli_view: &'a ScanCliView<'_>,
    ) -> Result<ScanExportOutcome> {
        if !cli_view.should_export_artifacts() {
            return Ok(ScanExportOutcome::none());
        }

        let export_view = cli_view.export_view();
        let exporter = ScanExporter::new(self.args);
        let plan = exporter.build_plan_from_view(export_view)?;
        if !plan.has_export_targets() {
            return Ok(ScanExportOutcome::none());
        }

        exporter.export(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::ScanPresenter;
    use crate::Args;
    use crate::application::{ScanExecutionReport, ScanResults};
    use crate::compliance::{
        ComplianceFramework, ComplianceReport, RequirementResult, RequirementStatus, Severity,
    };
    use crate::protocols::{Protocol, ProtocolTestResult};

    fn report(results: ScanResults, stored_scan_id: Option<i64>) -> ScanExecutionReport {
        ScanExecutionReport::new(results, None, None, stored_scan_id)
    }

    fn protocol_results() -> ScanResults {
        ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS12,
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
        }
    }

    fn compliance_report(failing: bool) -> ComplianceReport {
        let framework = ComplianceFramework {
            id: "test".to_string(),
            name: "Test".to_string(),
            version: "1".to_string(),
            description: String::new(),
            organization: String::new(),
            effective_date: None,
            requirements: Vec::new(),
        };
        let mut report = ComplianceReport::new(&framework, "example.com:443".to_string());
        if failing {
            report.add_requirement_result(RequirementResult {
                requirement_id: "TEST-1".to_string(),
                name: "Test requirement".to_string(),
                description: String::new(),
                category: "protocols".to_string(),
                severity: Severity::High,
                status: RequirementStatus::Fail,
                violations: Vec::new(),
                remediation: "Review the protocol configuration".to_string(),
            });
        }
        report.finalize();
        report
    }

    #[test]
    fn present_handles_a_local_scan_report_without_optional_sections() {
        let args = Args::default();
        let report = report(ScanResults::default(), None);

        let exit = ScanPresenter::new(&args).present(&report).unwrap();

        assert!(exit.is_success());
    }

    #[test]
    fn present_in_quiet_mode_skips_terminal_results_and_notices() {
        let mut args = Args::default();
        args.output.quiet = true;
        let report = report(ScanResults::default(), Some(42));

        let exit = ScanPresenter::new(&args).present(&report).unwrap();

        assert!(exit.is_success());
    }

    #[test]
    fn render_scan_results_displays_summary_when_not_quiet() {
        let args = Args::default();
        let report = report(ScanResults::default(), None);
        let cli_view = report.cli_view(args.compliance.enforce);

        assert!(cli_view.should_render_results());
        ScanPresenter::new(&args).render_scan_results(&cli_view);
    }

    #[test]
    fn present_exports_results_to_the_requested_json_file() {
        let directory = tempfile::tempdir().unwrap();
        let output_path = directory.path().join("scan.json");
        let mut args = Args::default();
        args.output.json = Some(output_path.clone());
        let report = report(protocol_results(), Some(42));

        let exit = ScanPresenter::new(&args).present(&report).unwrap();

        assert!(exit.is_success());
        let exported: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output_path).unwrap()).unwrap();
        assert_eq!(exported["target"], "example.com:443");
    }

    #[test]
    fn scan_notices_render_storage_and_export_spacing() {
        let directory = tempfile::tempdir().unwrap();
        let mut args = Args::default();
        args.output.json = Some(directory.path().join("scan.json"));
        let report = report(protocol_results(), Some(42));
        let cli_view = report.cli_view(args.compliance.enforce);
        let artifacts = ScanPresenter::new(&args)
            .handle_artifacts(&cli_view)
            .expect("JSON artifact should export successfully");

        ScanPresenter::new(&Args::default()).render_post_scan_notices(&cli_view, &artifacts);
    }

    #[test]
    fn scan_notices_skip_export_spacing_when_nothing_was_exported() {
        let args = Args::default();
        let report = report(ScanResults::default(), Some(42));
        let cli_view = report.cli_view(args.compliance.enforce);
        let artifacts = super::ScanArtifactsOutcome {
            export_outcome: super::ScanExportOutcome::none(),
        };

        assert!(cli_view.should_render_post_scan_notices());
        assert_eq!(cli_view.stored_scan_id_for_artifact_notices(), Some(42));
        assert!(!cli_view.should_render_post_scan_export_spacing_for(true, false));
        ScanPresenter::new(&args).render_post_scan_notices(&cli_view, &artifacts);
    }

    #[test]
    fn export_results_without_configured_targets_is_a_noop() {
        let args = Args::default();
        let report = report(protocol_results(), None);
        let cli_view = report.cli_view(args.compliance.enforce);

        let outcome = ScanPresenter::new(&args)
            .export_results(&cli_view)
            .expect("an absent export target should be a no-op");

        assert!(!outcome.exported());
    }

    #[test]
    fn present_renders_compliance_and_returns_policy_failure_for_failed_report() {
        let mut args = Args::default();
        args.compliance.format = "terminal".to_string();
        let passing = ScanExecutionReport::new(
            ScanResults::default(),
            Some(compliance_report(false)),
            None,
            None,
        );
        let failing = ScanExecutionReport::new(
            ScanResults::default(),
            Some(compliance_report(true)),
            None,
            None,
        );

        let success = ScanPresenter::new(&args).present(&passing).unwrap();
        let failure = ScanPresenter::new(&args).present(&failing).unwrap();

        assert!(success.is_success());
        assert_eq!(failure.code(), 3);
    }
}
