use super::CommandExit;
use crate::application::ScanPostView;
use crate::{Args, Result};
use std::borrow::Cow;

struct ScanPostProcessingOutcome {
    exit: CommandExit,
}

pub struct ScanPostPresenter<'a> {
    args: &'a Args,
}

impl<'a> ScanPostPresenter<'a> {
    pub(super) fn new(args: &'a Args) -> Self {
        Self { args }
    }

    pub(super) fn render(&self, post_view: &ScanPostView<'_>) -> Result<CommandExit> {
        if !post_view.should_render() {
            return Ok(CommandExit::success());
        }

        let outcome = self.render_outcome(post_view)?;
        if outcome.exit.code() != 0 {
            return Ok(outcome.exit);
        }

        Ok(self.exit_for_post_view(post_view))
    }

    pub(super) fn exit_for_post_view(&self, post_view: &ScanPostView<'_>) -> CommandExit {
        let mut exit = CommandExit::success();

        if post_view.compliance_failed() {
            exit = self.merge_non_zero_exit(exit, CommandExit::policy_failure());
        }

        if post_view.should_render_policy_failure_notice() {
            exit = self.merge_non_zero_exit(exit, CommandExit::policy_failure());
        }

        if post_view.should_return_failure_exit() {
            exit = self.merge_non_zero_exit(exit, CommandExit::policy_failure());
        }

        exit
    }

    fn render_outcome(&self, post_view: &ScanPostView<'_>) -> Result<ScanPostProcessingOutcome> {
        let mut exit = CommandExit::success();

        if let Some(section_exit) = self.render_compliance_section(post_view)? {
            exit = self.merge_non_zero_exit(exit, section_exit);
        }
        if let Some(section_exit) = self.render_policy_section(post_view)? {
            exit = self.merge_non_zero_exit(exit, section_exit);
        }

        Ok(ScanPostProcessingOutcome { exit })
    }

    fn merge_non_zero_exit(&self, current: CommandExit, candidate: CommandExit) -> CommandExit {
        if current.code() == 0 && candidate.code() != 0 {
            return candidate;
        }
        current
    }

    fn render_compliance_section(
        &self,
        post_view: &ScanPostView<'_>,
    ) -> Result<Option<CommandExit>> {
        use crate::compliance::{ComplianceStatus, Reporter};
        use colored::Colorize;

        let Some(compliance_report) = post_view.compliance_report() else {
            return Ok(None);
        };
        let compliance_report = self.filtered_compliance_report(compliance_report)?;

        // -q keeps stdout to the requested report itself (e.g. parseable JSON).
        if !self.args.output.quiet {
            println!("\n{}", "Evaluating Compliance...".cyan().bold());
        }

        match self
            .args
            .compliance
            .format
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "json" => {
                let json =
                    Reporter::to_json(compliance_report.as_ref(), self.args.output.json_pretty)?;
                println!("{}", json);
            }
            "csv" => {
                let csv = Reporter::to_csv(compliance_report.as_ref())?;
                println!("{}", csv);
            }
            "html" => {
                let html = Reporter::to_html(compliance_report.as_ref())?;
                println!("{}", html);
            }
            "terminal" => {
                let terminal_output = Reporter::to_terminal(compliance_report.as_ref());
                println!("{}", terminal_output);
            }
            other => {
                return Err(crate::TlsError::InvalidInput {
                    message: format!(
                        "Invalid compliance format '{}'. Supported values: terminal, json, csv, html",
                        other
                    ),
                });
            }
        }

        if compliance_report.overall_status == ComplianceStatus::Fail {
            return Ok(Some(CommandExit::policy_failure()));
        }

        Ok(None)
    }

    fn render_policy_section(&self, post_view: &ScanPostView<'_>) -> Result<Option<CommandExit>> {
        let Some(policy_result) = post_view.policy_result() else {
            return Ok(None);
        };

        if !self.args.output.quiet {
            println!("\nEvaluating Policy...");
        }

        let formatted_result = policy_result.format(&self.args.compliance.policy_format)?;
        println!("{}", formatted_result);

        if post_view.should_render_policy_failure_notice() {
            if !self.args.output.quiet {
                println!("\nPolicy evaluation failed - command will return exit code 3");
            }
            return Ok(Some(CommandExit::policy_failure()));
        }

        Ok(None)
    }

    fn filtered_compliance_report<'b>(
        &self,
        report: &'b crate::compliance::ComplianceReport,
    ) -> Result<Cow<'b, crate::compliance::ComplianceReport>> {
        if let Some(minimum) = self.args.compliance.minimum_severity()? {
            return Ok(Cow::Owned(report.filtered_by_minimum_severity(minimum)));
        }

        Ok(Cow::Borrowed(report))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use crate::Args;
    use crate::application::{ScanPostProcessingView, ScanPostView};
    use crate::commands::CommandExit;
    use crate::commands::scan_post_presenter::ScanPostPresenter;
    use crate::compliance::{
        ComplianceFramework, ComplianceReport, ComplianceStatus, ComplianceSummary, Requirement,
        Severity,
    };
    use crate::policy::{
        PolicyOverallResult, PolicyResult, PolicySummary, violation::PolicyViolation,
    };
    use chrono::Utc;

    #[test]
    fn test_merge_non_zero_exit_preserves_initial_zero_only_exit() {
        let args = Args::default();
        let presenter = ScanPostPresenter::new(&args);
        let merged = presenter.merge_non_zero_exit(CommandExit::success(), CommandExit::failure(1));

        assert_eq!(merged.code(), 1);
    }

    #[test]
    fn test_merge_non_zero_exit_keeps_existing_non_zero_exit() {
        let args = Args::default();
        let presenter = ScanPostPresenter::new(&args);
        let merged =
            presenter.merge_non_zero_exit(CommandExit::failure(2), CommandExit::failure(1));

        assert_eq!(merged.code(), 2);
    }

    #[test]
    fn test_exit_for_post_view_returns_failure_for_compliance_failure() {
        let args = Args::default();
        let presenter = ScanPostPresenter::new(&args);
        let compliance_report = compliance_report(ComplianceStatus::Fail);
        let post_processing = ScanPostProcessingView {
            compliance_report: Some(&compliance_report),
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: true,
        };
        let post_view = ScanPostView {
            post_processing: &post_processing,
        };

        let exit = presenter.exit_for_post_view(&post_view);

        assert_eq!(exit.code(), CommandExit::POLICY_FAILURE);
    }

    #[test]
    fn test_exit_for_post_view_returns_failure_for_policy_enforcement() {
        let args = Args::default();
        let presenter = ScanPostPresenter::new(&args);
        let policy_result = policy_result(PolicyOverallResult::Fail);
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: Some(&policy_result),
            stored_scan_id: None,
            should_fail_exit: true,
        };
        let post_view = ScanPostView {
            post_processing: &post_processing,
        };

        let exit = presenter.exit_for_post_view(&post_view);

        assert_eq!(exit.code(), CommandExit::POLICY_FAILURE);
    }

    #[test]
    fn render_dispatches_supported_compliance_formats_and_severity_filtering() {
        let report = compliance_report(ComplianceStatus::Pass);
        for format in ["terminal", "json", "csv", "html"] {
            let mut args = Args::default();
            args.compliance.format = format.to_string();
            if format == "json" {
                args.compliance.severity = Some("high".to_string());
            }
            let presenter = ScanPostPresenter::new(&args);
            let post_processing = ScanPostProcessingView {
                compliance_report: Some(&report),
                policy_result: None,
                stored_scan_id: None,
                should_fail_exit: false,
            };
            let post_view = ScanPostView {
                post_processing: &post_processing,
            };

            assert_eq!(presenter.render(&post_view).unwrap().code(), 0);
        }
    }

    #[test]
    fn quiet_mode_still_renders_requested_reports_and_exit_codes() {
        let mut args = Args::default();
        args.output.quiet = true;
        args.compliance.format = "json".to_string();
        args.compliance.policy_format = "terminal".to_string();
        let presenter = ScanPostPresenter::new(&args);
        let failed_report = compliance_report(ComplianceStatus::Fail);
        let failed_policy = policy_result(PolicyOverallResult::Fail);
        let post_processing = ScanPostProcessingView {
            compliance_report: Some(&failed_report),
            policy_result: Some(&failed_policy),
            stored_scan_id: None,
            should_fail_exit: true,
        };

        assert_eq!(
            presenter
                .render(&ScanPostView {
                    post_processing: &post_processing,
                })
                .unwrap()
                .code(),
            CommandExit::POLICY_FAILURE
        );
    }

    #[test]
    fn render_handles_skipped_invalid_and_failed_sections() {
        let mut args = Args::default();
        args.compliance.format = "terminal".to_string();
        args.compliance.policy_format = "terminal".to_string();
        let presenter = ScanPostPresenter::new(&args);
        let empty = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        assert_eq!(
            presenter
                .render(&ScanPostView {
                    post_processing: &empty,
                })
                .unwrap()
                .code(),
            0
        );

        let failed_report = compliance_report(ComplianceStatus::Fail);
        let failed = ScanPostProcessingView {
            compliance_report: Some(&failed_report),
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        assert_eq!(
            presenter
                .render(&ScanPostView {
                    post_processing: &failed,
                })
                .unwrap()
                .code(),
            CommandExit::POLICY_FAILURE
        );

        let failed_policy = policy_result(PolicyOverallResult::Fail);
        let policy_view = ScanPostProcessingView {
            compliance_report: None,
            policy_result: Some(&failed_policy),
            stored_scan_id: None,
            should_fail_exit: true,
        };
        assert_eq!(
            presenter
                .render(&ScanPostView {
                    post_processing: &policy_view,
                })
                .unwrap()
                .code(),
            CommandExit::POLICY_FAILURE
        );

        let passing_policy = policy_result(PolicyOverallResult::Warning);
        let policy_view = ScanPostProcessingView {
            compliance_report: None,
            policy_result: Some(&passing_policy),
            stored_scan_id: None,
            should_fail_exit: false,
        };
        assert_eq!(
            presenter
                .render(&ScanPostView {
                    post_processing: &policy_view,
                })
                .unwrap()
                .code(),
            0
        );

        let mut invalid_args = Args::default();
        invalid_args.compliance.format = "xml".to_string();
        let invalid_presenter = ScanPostPresenter::new(&invalid_args);
        let passing_report = compliance_report(ComplianceStatus::Pass);
        let passing = ScanPostProcessingView {
            compliance_report: Some(&passing_report),
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        assert!(
            invalid_presenter
                .render(&ScanPostView {
                    post_processing: &passing,
                })
                .is_err()
        );
    }

    fn compliance_report(status: ComplianceStatus) -> ComplianceReport {
        ComplianceReport {
            disclaimer: crate::compliance::COMPLIANCE_DISCLAIMER.to_string(),
            framework: ComplianceFramework {
                id: "test".to_string(),
                name: "Test".to_string(),
                version: "1.0".to_string(),
                description: "Test framework".to_string(),
                organization: "Test Org".to_string(),
                effective_date: None,
                requirements: vec![Requirement {
                    id: "REQ-1".to_string(),
                    name: "Requirement".to_string(),
                    description: "Requirement".to_string(),
                    category: "Security".to_string(),
                    severity: Severity::High,
                    remediation: "Fix it".to_string(),
                    rules: vec![],
                    rules_from: None,
                }],
            },
            target: "example.com:443".to_string(),
            scan_timestamp: Utc::now(),
            overall_status: status,
            requirements: vec![],
            summary: ComplianceSummary {
                total: 1,
                passed: 0,
                failed: usize::from(status == ComplianceStatus::Fail),
                warnings: usize::from(status == ComplianceStatus::Warning),
                not_applicable: 0,
            },
        }
    }

    fn policy_result(overall_result: PolicyOverallResult) -> PolicyResult {
        PolicyResult {
            policy_name: "test-policy".to_string(),
            policy_version: "1.0".to_string(),
            target: "example.com:443".to_string(),
            evaluation_time: Utc::now(),
            violations: vec![PolicyViolation::new(
                "protocols.prohibited",
                "Prohibited Protocol",
                crate::policy::PolicyAction::Fail,
                "TLS 1.0 is prohibited",
            )],
            exceptions_applied: Vec::new(),
            summary: PolicySummary {
                total_checks: 1,
                passed: 0,
                failed: u32::from(overall_result == PolicyOverallResult::Fail),
                warnings: u32::from(overall_result == PolicyOverallResult::Warning),
                info: 0,
                overall_result,
            },
        }
    }
}
