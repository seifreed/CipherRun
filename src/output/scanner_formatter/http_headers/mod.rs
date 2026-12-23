mod advanced;

use super::{ScannerFormatter, format_http_grade, format_http_issue_icon, format_http_status};
use crate::http::tester::HeaderAnalysisResult;
use colored::Colorize;
use std::collections::HashMap;

impl<'a> ScannerFormatter<'a> {
    pub fn display_http_headers_results(&self, result: &HeaderAnalysisResult) {
        self.print_section("HTTP Security Headers:", 50);

        self.display_http_response_metadata(result);

        let grade_colored = format_http_grade(&result.grade);
        println!("  {}", grade_colored);
        println!("  Score: {}/100", result.score);
        self.display_observatory_tests(result);
        println!("  Total Issues: {}", result.issues.len());

        if !result.issues.is_empty() {
            self.display_http_issues(result);
        } else if !has_score_deduction(result) {
            println!(
                "\n{}",
                "  Y All security headers properly configured!"
                    .green()
                    .bold()
            );
        }

        self.display_advanced_header_analysis(result);
    }

    fn display_http_response_metadata(&self, result: &HeaderAnalysisResult) {
        // Content headers below are graded on the final response; HSTS on the
        // first response of the scanned host.
        for hop in &result.redirect_chain {
            println!("  Redirect:    {}", hop.summary().yellow());
        }

        if let Some(status_code) = result.http_status_code {
            println!("  HTTP Status: {}", format_http_status(status_code));
        }

        if let Some(ref redirect_location) = result.redirect_location {
            println!("  Redirect To: {}", redirect_location.yellow());
        }

        if let Some(ref server) = result.server_hostname {
            println!("  Server:      {}", server.cyan());
        }

        if result.http_status_code.is_some()
            || !result.redirect_chain.is_empty()
            || result.redirect_location.is_some()
            || result.server_hostname.is_some()
        {
            println!();
        }
    }

    /// The Observatory tests behind the score, so a grade lowered by a test
    /// that raises no issue (subresource integrity, redirection, CORS) is
    /// explained.
    fn display_observatory_tests(&self, result: &HeaderAnalysisResult) {
        for line in observatory_test_lines(result) {
            println!("{line}");
        }
    }

    fn display_http_issues(&self, result: &HeaderAnalysisResult) {
        use crate::http::headers::IssueSeverity;

        println!("\n{}", self.section_header("  Issues:"));

        let mut by_severity: HashMap<IssueSeverity, Vec<_>> = HashMap::new();
        for issue in &result.issues {
            by_severity.entry(issue.severity).or_default().push(issue);
        }

        for severity in [
            IssueSeverity::Critical,
            IssueSeverity::High,
            IssueSeverity::Medium,
            IssueSeverity::Low,
            IssueSeverity::Info,
        ] {
            if let Some(issues) = by_severity.get(&severity) {
                for issue in issues {
                    let issue_icon = format_http_issue_icon(&issue.issue_type);

                    println!(
                        "\n    {} {} - {}",
                        issue_icon,
                        issue.header_name.cyan().bold(),
                        issue.severity.colored_display()
                    );
                    println!("      {}", issue.description);
                    println!("      Recommendation: {}", issue.recommendation.green());
                }
            }
        }
    }
}

/// Whether an Observatory test took points off the score.
fn has_score_deduction(result: &HeaderAnalysisResult) -> bool {
    result
        .observatory_tests
        .iter()
        .any(|test| test.modifier < 0)
}

/// "Observatory Tests:" and one line per test with its result and modifier,
/// deductions in red; nothing when no test ran.
fn observatory_test_lines(result: &HeaderAnalysisResult) -> Vec<String> {
    if result.observatory_tests.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["  Observatory Tests:".to_string()];
    for test in &result.observatory_tests {
        let modifier = format!("{:+}", test.modifier);
        let modifier = if test.modifier < 0 {
            modifier.red()
        } else {
            modifier.normal()
        };
        lines.push(format!(
            "    {:<30} {} ({})",
            test.test, test.result, modifier
        ));
    }
    lines
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::observatory::ObservatoryTest;

    fn test(name: &str, result: &str, modifier: i16) -> ObservatoryTest {
        ObservatoryTest {
            test: name.to_string(),
            result: result.to_string(),
            modifier,
        }
    }

    #[test]
    fn observatory_tests_explain_a_score_lowered_without_issues() {
        colored::control::set_override(false);
        let mut result = HeaderAnalysisResult {
            headers: HashMap::new(),
            issues: Vec::new(),
            score: 50,
            grade: crate::http::tester::SecurityGrade::C,
            hsts_analysis: None,
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        };
        assert!(observatory_test_lines(&result).is_empty());
        assert!(!has_score_deduction(&result));

        result.observatory_tests = vec![
            test(
                "subresource-integrity",
                "sri-not-implemented-and-external-scripts-not-loaded-securely",
                -50,
            ),
            test("referrer-policy", "referrer-policy-private", 5),
            test(
                "x-content-type-options",
                "x-content-type-options-nosniff",
                0,
            ),
        ];
        assert!(has_score_deduction(&result));
        assert_eq!(
            observatory_test_lines(&result),
            [
                "  Observatory Tests:",
                "    subresource-integrity          sri-not-implemented-and-external-scripts-not-loaded-securely (-50)",
                "    referrer-policy                referrer-policy-private (+5)",
                "    x-content-type-options         x-content-type-options-nosniff (+0)",
            ]
        );
        ScannerFormatter::new(&crate::Args::default()).display_http_headers_results(&result);
    }
}
