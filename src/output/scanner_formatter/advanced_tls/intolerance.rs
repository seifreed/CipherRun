use super::super::{
    IntoleranceCheck, IntoleranceTestResult, ScannerFormatter, build_intolerance_checks,
};
use colored::Colorize;
impl<'a> ScannerFormatter<'a> {
    pub fn display_intolerance_results(&self, results: &IntoleranceTestResult) {
        // The common-DH-prime check is a key exchange weakness, not a
        // ClientHello the server mishandles, so it has its own section.
        let (connectivity, key_exchange): (Vec<_>, Vec<_>) = build_intolerance_checks(results)
            .into_iter()
            .partition(|check| check.connectivity);

        self.print_section("TLS Intolerance Tests:", 50);
        for check in &connectivity {
            check.display(&results.details);
        }
        println!("\n{}", self.divider(50));
        for line in intolerance_summary(&connectivity) {
            println!("{line}");
        }

        self.print_section("DH Prime Check:", 50);
        for check in &key_exchange {
            check.display(&results.details);
        }
    }
}

/// Summary of the connectivity checks: issues found, else inconclusive
/// checks, else a clean result.
fn intolerance_summary(checks: &[IntoleranceCheck<'_>]) -> Vec<String> {
    let issues_found = checks.iter().filter(|c| c.is_intolerant).count();
    let inconclusive_count = checks.iter().filter(|c| c.inconclusive).count();
    if issues_found > 0 {
        vec![
            format!(
                "{} {} intolerance issue(s) detected",
                "!".yellow().bold(),
                issues_found.to_string().yellow().bold()
            ),
            "  These issues may cause connectivity problems with some clients".to_string(),
        ]
    } else if inconclusive_count > 0 {
        vec![format!(
            "{} {} TLS intolerance check(s) inconclusive",
            "?".yellow().bold(),
            inconclusive_count.to_string().yellow().bold()
        )]
    } else {
        vec![format!(
            "{}",
            "Y No TLS intolerance issues detected!".green().bold()
        )]
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Args;
    use std::collections::HashMap;

    fn result(extension_intolerance: bool, inconclusive: bool) -> IntoleranceTestResult {
        IntoleranceTestResult {
            extension_intolerance,
            version_intolerance: false,
            long_handshake_intolerance: false,
            incorrect_sni_alerts: false,
            uses_common_dh_primes: false,
            inconclusive,
            inconclusive_checks: if inconclusive {
                vec!["extension_intolerance".to_string()]
            } else {
                Vec::new()
            },
            details: HashMap::from([(
                "extension_intolerance".to_string(),
                "synthetic diagnostic detail".to_string(),
            )]),
        }
    }

    #[test]
    fn display_intolerance_results_handles_clean_inconclusive_and_issue_outcomes() {
        colored::control::set_override(false);
        let args = Args::default();
        let formatter = ScannerFormatter::new(&args);

        formatter.display_intolerance_results(&result(false, false));
        formatter.display_intolerance_results(&result(false, true));
        formatter.display_intolerance_results(&result(true, false));
    }

    #[test]
    fn common_dh_primes_are_not_counted_as_connectivity_problems() {
        colored::control::set_override(false);
        let results = IntoleranceTestResult {
            uses_common_dh_primes: true,
            ..result(false, false)
        };
        let (connectivity, _): (Vec<_>, Vec<_>) = build_intolerance_checks(&results)
            .into_iter()
            .partition(|check| check.connectivity);
        assert_eq!(
            intolerance_summary(&connectivity),
            ["Y No TLS intolerance issues detected!"]
        );
        let flagged = IntoleranceTestResult {
            extension_intolerance: true,
            ..results
        };
        let (connectivity, _): (Vec<_>, Vec<_>) = build_intolerance_checks(&flagged)
            .into_iter()
            .partition(|check| check.connectivity);
        assert_eq!(
            intolerance_summary(&connectivity),
            [
                "! 1 intolerance issue(s) detected",
                "  These issues may cause connectivity problems with some clients",
            ]
        );
        let args = Args::default();
        ScannerFormatter::new(&args).display_intolerance_results(&flagged);
    }
}
