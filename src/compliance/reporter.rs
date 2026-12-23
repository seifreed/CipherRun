// Compliance reporter - Generates reports in various formats

use crate::Result;
use crate::compliance::{ComplianceReport, ComplianceStatus, RequirementStatus, Severity};
use crate::utils::csv::formula_safe_csv_cell as csv_report_cell;
use colored::Colorize;
/// Reporter for generating compliance reports in various formats
pub struct Reporter;

impl Reporter {
    /// Generate a terminal-friendly report
    pub fn to_terminal(report: &ComplianceReport) -> String {
        let mut output = String::new();

        // Header
        output.push_str(&format!("\n{}\n", "=".repeat(70).cyan()));
        output.push_str(&format!(
            "Compliance Report: {}\n",
            report.framework.name.cyan().bold()
        ));
        output.push_str(&format!("{}\n", "=".repeat(70).cyan()));

        // Metadata
        output.push_str(&format!("Framework:    {}\n", report.framework.name));
        output.push_str(&format!("Version:      {}\n", report.framework.version));
        output.push_str(&format!(
            "Organization: {}\n",
            report.framework.organization
        ));
        output.push_str(&format!("Target:       {}\n", report.target.green()));
        output.push_str(&format!(
            "Scan Time:    {}\n",
            report.scan_timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        ));

        // Overall status
        let status_str = match report.overall_status {
            ComplianceStatus::Pass => "PASS".green().bold(),
            ComplianceStatus::Fail => "FAIL".red().bold(),
            ComplianceStatus::Warning => "WARNING".yellow().bold(),
        };
        output.push_str(&format!("Overall Status: {}\n", status_str));
        output.push_str(&format!("Assessment Scope: {}\n", report.disclaimer));

        // Summary
        output.push_str(&format!("\n{}\n", "Summary:".cyan().bold()));
        output.push_str(&format!("  Total Requirements: {}\n", report.summary.total));
        output.push_str(&format!(
            "  {} Passed:  {}\n",
            "✓".green(),
            report.summary.passed
        ));
        output.push_str(&format!(
            "  {} Failed:  {}\n",
            "✗".red(),
            report.summary.failed
        ));
        output.push_str(&format!(
            "  {} Warnings: {}\n",
            "⚠".yellow(),
            report.summary.warnings
        ));
        if report.summary.not_applicable > 0 {
            output.push_str(&format!(
                "  - N/A:      {}\n",
                report.summary.not_applicable
            ));
        }

        // Failed requirements
        let failed_reqs = report.failed_requirements();
        if !failed_reqs.is_empty() {
            output.push_str(&format!("\n{}\n", "Failed Requirements:".red().bold()));
            output.push_str(&format!("{}\n", "-".repeat(70)));

            for req in failed_reqs {
                let severity_str = match req.severity {
                    Severity::Critical => "CRITICAL".red().bold(),
                    Severity::High => "HIGH".red(),
                    Severity::Medium => "MEDIUM".yellow(),
                    Severity::Low => "LOW".normal(),
                    Severity::Info => "INFO".cyan(),
                };

                output.push_str(&format!(
                    "\n[{}] {} - {}\n",
                    severity_str,
                    req.requirement_id.yellow(),
                    req.name
                ));
                output.push_str(&format!("  Category:    {}\n", req.category));
                output.push_str(&format!("  Status:      {}\n", "FAIL".red()));

                for violation in &req.violations {
                    output.push_str(&format!(
                        "\n  Violation:   {}\n",
                        violation.violation_type.red()
                    ));
                    output.push_str(&format!("  Description: {}\n", violation.description));
                    output.push_str(&format!("  Evidence:    {}\n", violation.evidence));
                }

                if !req.remediation.is_empty() {
                    output.push_str("\n  Remediation:\n");
                    for line in req.remediation.lines() {
                        output.push_str(&format!("    {}\n", line.green()));
                    }
                }
            }
        }

        // Warning requirements
        let warning_reqs = report.warning_requirements();
        if !warning_reqs.is_empty() {
            output.push_str(&format!(
                "\n{}\n",
                "Requirements with Warnings:".yellow().bold()
            ));
            output.push_str(&format!("{}\n", "-".repeat(70)));

            for req in warning_reqs {
                output.push_str(&format!(
                    "\n[{}] {} - {}\n",
                    "WARNING".yellow(),
                    req.requirement_id.yellow(),
                    req.name
                ));
                output.push_str(&format!("  Category: {}\n", req.category));

                for violation in &req.violations {
                    output.push_str(&format!("  Issue:    {}\n", violation.description.yellow()));
                    output.push_str(&format!("  Evidence: {}\n", violation.evidence));
                }
            }
        }

        // Passed requirements summary
        let passed_reqs: Vec<_> = report
            .requirements
            .iter()
            .filter(|r| r.status == RequirementStatus::Pass)
            .collect();
        if !passed_reqs.is_empty() {
            output.push_str(&format!("\n{}\n", "Passed Requirements:".green().bold()));

            for req in passed_reqs.iter().take(5) {
                output.push_str(&format!(
                    "  {} {} - {}\n",
                    "✓".green(),
                    req.requirement_id,
                    req.name
                ));
            }

            let extra = passed_reqs.len().saturating_sub(5);
            let _ = (extra > 0).then(|| output.push_str(&format!("  ... and {extra} more\n")));
        }

        output.push_str(&format!("\n{}\n", "=".repeat(70).cyan()));

        output
    }

    /// Generate JSON report
    pub fn to_json(report: &ComplianceReport, pretty: bool) -> Result<String> {
        if pretty {
            Ok(serde_json::to_string_pretty(report)?)
        } else {
            Ok(serde_json::to_string(report)?)
        }
    }

    /// Generate CSV report
    pub fn to_csv(report: &ComplianceReport) -> Result<String> {
        Ok(Self::to_csv_content(report))
    }

    pub(crate) fn to_csv_content(report: &ComplianceReport) -> String {
        let mut csv = String::new();

        // Header
        csv.push_str("Requirement ID,Name,Category,Severity,Status,Violations,Evidence\n");

        // Data rows
        for req in &report.requirements {
            let violations_summary = if req.violations.is_empty() {
                "None".to_string()
            } else {
                req.violations
                    .iter()
                    .map(|v| v.violation_type.clone())
                    .collect::<Vec<_>>()
                    .join("; ")
            };

            let evidence_summary = req
                .violations
                .iter()
                .map(|v| v.evidence.clone())
                .collect::<Vec<_>>()
                .join("; ");

            csv.push_str(&format!(
                "{},{},{},{:?},{},{},{}\n",
                csv_report_cell(&req.requirement_id),
                csv_report_cell(&req.name),
                csv_report_cell(&req.category),
                req.severity,
                req.status,
                csv_report_cell(&violations_summary),
                csv_report_cell(&evidence_summary)
            ));
        }

        csv
    }

    /// Generate HTML report
    pub fn to_html(report: &ComplianceReport) -> Result<String> {
        let mut html = String::new();

        // HTML header
        html.push_str("<!DOCTYPE html>\n<html>\n<head>\n");
        html.push_str("<meta charset=\"UTF-8\">\n");
        html.push_str(&format!(
            "<title>Compliance Report: {}</title>\n",
            escape_html(&report.framework.name)
        ));
        html.push_str("<style>\n");
        html.push_str(include_str!("../../data/compliance_report.css"));
        html.push_str("</style>\n");
        html.push_str("</head>\n<body>\n");

        // Report header
        html.push_str("<div class=\"container\">\n");
        html.push_str(&format!(
            "<h1>Compliance Report: {}</h1>\n",
            escape_html(&report.framework.name)
        ));

        // Metadata
        html.push_str("<div class=\"metadata\">\n");
        html.push_str(&format!(
            "<p><strong>Framework:</strong> {}</p>\n",
            escape_html(&report.framework.name)
        ));
        html.push_str(&format!(
            "<p><strong>Version:</strong> {}</p>\n",
            escape_html(&report.framework.version)
        ));
        html.push_str(&format!(
            "<p><strong>Organization:</strong> {}</p>\n",
            escape_html(&report.framework.organization)
        ));
        html.push_str(&format!(
            "<p><strong>Target:</strong> {}</p>\n",
            escape_html(&report.target)
        ));
        html.push_str(&format!(
            "<p><strong>Scan Time:</strong> {}</p>\n",
            report.scan_timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        ));

        let status_class = match report.overall_status {
            ComplianceStatus::Pass => "status-pass",
            ComplianceStatus::Fail => "status-fail",
            ComplianceStatus::Warning => "status-warning",
        };
        html.push_str(&format!(
            "<p><strong>Overall Status:</strong> <span class=\"{}\">{}</span></p>\n",
            status_class, report.overall_status
        ));
        html.push_str(&format!(
            "<p><strong>Assessment Scope:</strong> {}</p>\n",
            escape_html(&report.disclaimer)
        ));
        html.push_str("</div>\n");

        // Summary
        html.push_str("<div class=\"summary\">\n");
        html.push_str("<h2>Summary</h2>\n");
        html.push_str("<table>\n");
        html.push_str(&format!(
            "<tr><th>Total Requirements</th><td>{}</td></tr>\n",
            report.summary.total
        ));
        html.push_str(&format!(
            "<tr><th>Passed</th><td class=\"status-pass\">{}</td></tr>\n",
            report.summary.passed
        ));
        html.push_str(&format!(
            "<tr><th>Failed</th><td class=\"status-fail\">{}</td></tr>\n",
            report.summary.failed
        ));
        html.push_str(&format!(
            "<tr><th>Warnings</th><td class=\"status-warning\">{}</td></tr>\n",
            report.summary.warnings
        ));
        html.push_str("</table>\n");
        html.push_str("</div>\n");

        // Requirements
        html.push_str("<h2>Requirements</h2>\n");
        html.push_str("<table class=\"requirements\">\n");
        html.push_str("<thead>\n");
        html.push_str("<tr><th>ID</th><th>Name</th><th>Category</th><th>Severity</th><th>Status</th><th>Violations</th></tr>\n");
        html.push_str("</thead>\n");
        html.push_str("<tbody>\n");

        for req in &report.requirements {
            let status_class = match req.status {
                RequirementStatus::Pass => "status-pass",
                RequirementStatus::Fail => "status-fail",
                RequirementStatus::Warning => "status-warning",
                RequirementStatus::NotApplicable => "status-na",
            };

            html.push_str("<tr>\n");
            html.push_str(&format!("<td>{}</td>\n", escape_html(&req.requirement_id)));
            html.push_str(&format!("<td>{}</td>\n", escape_html(&req.name)));
            html.push_str(&format!("<td>{}</td>\n", escape_html(&req.category)));
            html.push_str(&format!("<td>{:?}</td>\n", req.severity));
            html.push_str(&format!(
                "<td class=\"{}\">{}</td>\n",
                status_class, req.status
            ));
            html.push_str("<td>\n");

            if req.violations.is_empty() {
                html.push_str("None");
            } else {
                html.push_str("<ul>\n");
                for violation in &req.violations {
                    html.push_str(&format!(
                        "<li><strong>{}:</strong> {} ({})</li>\n",
                        escape_html(&violation.violation_type),
                        escape_html(&violation.description),
                        escape_html(&violation.evidence)
                    ));
                }
                html.push_str("</ul>\n");
            }

            html.push_str("</td>\n");
            html.push_str("</tr>\n");
        }

        html.push_str("</tbody>\n");
        html.push_str("</table>\n");
        html.push_str("</div>\n");
        html.push_str("</body>\n</html>\n");

        Ok(html)
    }
}

/// Escape a string for safe interpolation into HTML text/attribute context.
///
/// Compliance reports embed server-controlled data (target name, cipher and
/// vulnerability detail strings via `violation.description`/`evidence`). Without
/// escaping, a target or certificate field containing markup would break the
/// document or inject script into the rendered report (stored XSS).
fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::compliance::test_support::test_framework;
    use crate::compliance::{
        ComplianceFramework, ComplianceReport, RequirementResult, RequirementStatus, Severity,
        Violation,
    };

    fn finalized_report(framework: &ComplianceFramework) -> ComplianceReport {
        let mut report = ComplianceReport::new(framework, "test.com:443".to_string());
        report.finalize();
        report
    }

    #[test]
    fn test_to_json() {
        let framework = test_framework();
        let report = finalized_report(&framework);

        let json = Reporter::to_json(&report, false).expect("test assertion should succeed");
        let pretty_json = Reporter::to_json(&report, true).expect("pretty JSON should render");
        assert!(json.contains("test.com:443"));
        assert!(json.contains("Test Framework"));
        assert!(json.contains("does not establish certification"));
        assert!(pretty_json.contains("\n  \"framework\""));
    }

    /// Each bundled pack names its framework once and carries the source's
    /// own edition as its version; the header prints them on separate lines
    /// (it used to read "PCI-DSS v4.0.1 v4.0.1", and HIPAA/GDPR "v1.0").
    #[test]
    fn bundled_framework_headers_show_the_source_edition_once() {
        use crate::compliance::FrameworkLoader;

        for (framework_id, name, version) in [
            ("pci-dss-v4", "PCI DSS", "4.0.1"),
            ("nist-sp800-52r2", "NIST SP 800-52", "Rev. 2"),
            (
                "nist-sp800-131a",
                "NIST SP 800-131A",
                "Rev. 3 Initial Public Draft",
            ),
            ("hipaa", "HIPAA Security Rule", "45 CFR 164.312, as amended"),
            (
                "gdpr",
                "GDPR Encryption Requirements",
                "Regulation (EU) 2016/679",
            ),
            (
                "soc2",
                "SOC 2 Type II",
                "2017 Trust Services Criteria (revised points of focus, 2022)",
            ),
            (
                "nist-fips-pqc",
                "NIST FIPS 203/204 Post-Quantum Readiness",
                "FIPS 203 and FIPS 204 (August 2024)",
            ),
            ("mozilla-modern", "Mozilla Modern TLS Configuration", "6.0"),
            (
                "mozilla-intermediate",
                "Mozilla Intermediate TLS Configuration",
                "6.0",
            ),
        ] {
            let framework = FrameworkLoader::load_builtin(framework_id).expect("builtin framework");
            assert_eq!(
                (framework.name.as_str(), framework.version.as_str()),
                (name, version)
            );
            let report = finalized_report(&framework);
            let terminal = Reporter::to_terminal(&report);
            assert!(
                terminal.contains(&format!("Framework:    {name}\nVersion:      {version}\n")),
                "{terminal}"
            );
            let html = Reporter::to_html(&report).expect("HTML report");
            assert!(
                html.contains(&format!(
                    "<p><strong>Framework:</strong> {name}</p>\n<p><strong>Version:</strong> {version}</p>"
                )),
                "{html}"
            );
        }
    }

    #[test]
    fn test_to_csv() {
        let framework = test_framework();
        let mut report = finalized_report(&framework);
        report.add_requirement_result(RequirementResult {
            requirement_id: "REQ-PASS".to_string(),
            name: "Passed requirement".to_string(),
            description: String::new(),
            category: "protocols".to_string(),
            severity: Severity::Low,
            status: RequirementStatus::Pass,
            violations: Vec::new(),
            remediation: String::new(),
        });

        let csv = Reporter::to_csv(&report).expect("CSV report generation is infallible");
        assert!(csv.contains("Requirement ID,Name,Category"));
        assert!(
            csv.contains(
                "\"REQ-PASS\",\"Passed requirement\",\"protocols\",Low,PASS,\"None\",\"\""
            )
        );
    }

    #[test]
    fn test_to_csv_neutralizes_formula_cells() {
        let framework = test_framework();

        let mut report = ComplianceReport::new(&framework, "test.com:443".to_string());
        report.add_requirement_result(RequirementResult {
            requirement_id: "=REQ".to_string(),
            name: "+Name".to_string(),
            description: String::new(),
            category: "@Category".to_string(),
            severity: Severity::High,
            status: RequirementStatus::Fail,
            violations: vec![Violation {
                violation_type: "-Weak Protocol".to_string(),
                description: String::new(),
                evidence: "=TLS 1.0 enabled".to_string(),
                severity: Severity::High,
            }],
            remediation: String::new(),
        });
        report.finalize();

        let csv = Reporter::to_csv(&report).expect("CSV report generation is infallible");
        assert!(csv.contains("\"'=REQ\",\"'+Name\",\"'@Category\""));
        assert!(csv.contains("\"'-Weak Protocol\""));
        assert!(csv.contains("\"'=TLS 1.0 enabled\""));
        assert!(csv_report_cell("\t=1+1").starts_with("\"'"));
        assert!(csv_report_cell("\r=1+1").starts_with("\"'"));
    }

    #[test]
    fn test_to_html_escapes_injected_markup_in_target() {
        let framework = test_framework();

        let report = ComplianceReport::new(
            &framework,
            "<script>alert(1)</script>.example.com:443".to_string(),
        );

        let html = Reporter::to_html(&report).expect("test assertion should succeed");
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "server-controlled target must be HTML-escaped, not emitted raw"
        );
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn html_report_renders_all_requirement_states_and_escapes_violations() {
        let framework = test_framework();
        let mut report = ComplianceReport::new(&framework, "test.com:443".to_string());
        for (requirement_id, status, violations) in [
            ("REQ-PASS", RequirementStatus::Pass, Vec::new()),
            (
                "REQ-FAIL",
                RequirementStatus::Fail,
                vec![Violation {
                    violation_type: "<script>".to_string(),
                    description: "unsafe <script>".to_string(),
                    evidence: "<script>alert(1)</script>".to_string(),
                    severity: Severity::High,
                }],
            ),
            ("REQ-WARN", RequirementStatus::Warning, Vec::new()),
            ("REQ-NA", RequirementStatus::NotApplicable, Vec::new()),
        ] {
            report.add_requirement_result(RequirementResult {
                requirement_id: requirement_id.to_string(),
                name: requirement_id.to_string(),
                description: String::new(),
                category: "protocols".to_string(),
                severity: Severity::Medium,
                status,
                violations,
                remediation: String::new(),
            });
        }
        report.finalize();

        let html = Reporter::to_html(&report).expect("all requirement states should render");

        for status_class in ["status-pass", "status-fail", "status-warning", "status-na"] {
            assert!(html.contains(status_class), "missing {status_class}");
        }
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));

        let mut warning_report = ComplianceReport::new(&framework, "test.com:443".to_string());
        warning_report.add_requirement_result(RequirementResult {
            requirement_id: "REQ-WARN".to_string(),
            name: "Warning requirement".to_string(),
            description: String::new(),
            category: "protocols".to_string(),
            severity: Severity::Medium,
            status: RequirementStatus::Warning,
            violations: Vec::new(),
            remediation: String::new(),
        });
        warning_report.finalize();
        let warning_html = Reporter::to_html(&warning_report)
            .expect("warning status should render in the overall summary");
        assert!(warning_html.contains("<span class=\"status-warning\">WARNING</span>"));
    }

    #[test]
    fn test_human_reports_include_scope_disclaimer() {
        let framework = test_framework();
        let report = finalized_report(&framework);

        assert!(Reporter::to_terminal(&report).contains(&report.disclaimer));
        assert!(
            Reporter::to_html(&report)
                .expect("HTML report should render")
                .contains(&report.disclaimer)
        );
    }

    #[test]
    fn terminal_report_renders_warning_na_and_every_failure_severity() {
        let framework = test_framework();
        let mut warning_report = ComplianceReport::new(&framework, "test.com:443".to_string());
        warning_report.add_requirement_result(RequirementResult {
            requirement_id: "REQ-WARN".to_string(),
            name: "Warning requirement".to_string(),
            description: String::new(),
            category: "Protocol Security".to_string(),
            severity: Severity::Medium,
            status: RequirementStatus::Warning,
            violations: vec![Violation {
                violation_type: "Partial support".to_string(),
                description: "A check was inconclusive".to_string(),
                evidence: "probe timed out".to_string(),
                severity: Severity::Medium,
            }],
            remediation: String::new(),
        });
        warning_report.finalize();
        let warning_output = Reporter::to_terminal(&warning_report);
        assert!(warning_output.contains("Overall Status: WARNING"));
        assert!(warning_output.contains("Requirements with Warnings:"));

        let mut report = ComplianceReport::new(&framework, "test.com:443".to_string());
        for (requirement_id, status, severity) in [
            ("REQ-NA", RequirementStatus::NotApplicable, Severity::Info),
            ("REQ-CRITICAL", RequirementStatus::Fail, Severity::Critical),
            ("REQ-MEDIUM", RequirementStatus::Fail, Severity::Medium),
            ("REQ-LOW", RequirementStatus::Fail, Severity::Low),
            ("REQ-INFO", RequirementStatus::Fail, Severity::Info),
            ("REQ-PASS-1", RequirementStatus::Pass, Severity::Low),
            ("REQ-PASS-2", RequirementStatus::Pass, Severity::Low),
            ("REQ-PASS-3", RequirementStatus::Pass, Severity::Low),
            ("REQ-PASS-4", RequirementStatus::Pass, Severity::Low),
            ("REQ-PASS-5", RequirementStatus::Pass, Severity::Low),
            ("REQ-PASS-6", RequirementStatus::Pass, Severity::Low),
        ] {
            report.add_requirement_result(RequirementResult {
                requirement_id: requirement_id.to_string(),
                name: requirement_id.to_string(),
                description: String::new(),
                category: "Protocol Security".to_string(),
                severity,
                status,
                violations: Vec::new(),
                remediation: String::new(),
            });
        }
        report.finalize();

        let output = Reporter::to_terminal(&report);
        assert!(output.contains("N/A:"));
        assert!(output.contains("CRITICAL"));
        assert!(output.contains("MEDIUM"));
        assert!(output.contains("LOW"));
        assert!(output.contains("INFO"));
        assert!(output.contains("... and 1 more"));
    }

    #[test]
    fn test_escape_html_encodes_all_dangerous_characters() {
        assert_eq!(
            escape_html("<a href=\"x\" data='y'>&"),
            "&lt;a href=&quot;x&quot; data=&#39;y&#39;&gt;&amp;"
        );
    }
}
