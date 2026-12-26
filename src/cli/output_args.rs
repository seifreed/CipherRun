// Output format configuration arguments
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use clap::{Args, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOnSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOnSeverity {
    pub fn is_met_by(self, results: &crate::scanner::ScanResults) -> bool {
        let threshold = match self {
            Self::Info => crate::vulnerabilities::Severity::Info,
            Self::Low => crate::vulnerabilities::Severity::Low,
            Self::Medium => crate::vulnerabilities::Severity::Medium,
            Self::High => crate::vulnerabilities::Severity::High,
            Self::Critical => crate::vulnerabilities::Severity::Critical,
        };
        // Certificate, protocol and cipher findings gate the exit code like
        // vulnerabilities, so `--fail-on` fails exactly the scans whose
        // SARIF/JUnit reports carry a finding at the threshold.
        results.vulnerabilities.iter().any(|finding| {
            finding.status() == crate::vulnerabilities::FindingStatus::ConfirmedVulnerable
                && finding.severity >= threshold
        }) || crate::scanner::findings::configuration_findings(results)
            .iter()
            .any(|finding| finding.severity >= threshold)
    }
}

/// Output format and display options
///
/// This struct contains all arguments related to output formatting,
/// including JSON, CSV, HTML, XML formats, verbosity, colors, and logging.
#[derive(Args, Debug, Clone, Default)]
pub struct OutputArgs {
    /// Output to JSON file
    #[arg(long = "json", value_name = "FILE", id = "output_json")]
    pub json: Option<PathBuf>,

    /// Output full multi-IP report to JSON (when multi-IP scanning is used)
    #[arg(
        long = "json-multi-ip",
        value_name = "FILE",
        id = "output_json_multi_ip"
    )]
    pub json_multi_ip: Option<PathBuf>,

    /// Pretty print JSON output
    #[arg(long = "json-pretty")]
    pub json_pretty: bool,

    /// Output to CSV file
    #[arg(long = "csv", value_name = "FILE")]
    pub csv: Option<PathBuf>,

    /// Output to HTML file
    #[arg(long = "html", value_name = "FILE")]
    pub html: Option<PathBuf>,

    /// Output to XML file
    #[arg(long = "xml", value_name = "FILE")]
    pub xml: Option<PathBuf>,

    /// Output SARIF 2.1.0 for code scanning systems
    #[arg(long = "sarif", value_name = "FILE")]
    pub sarif: Option<PathBuf>,

    /// Output JUnit XML for CI test reporting
    #[arg(long = "junit", value_name = "FILE")]
    pub junit: Option<PathBuf>,

    /// Exit 2 when a confirmed finding (vulnerability, certificate issue,
    /// deprecated protocol or weak cipher) meets this severity threshold
    #[arg(long = "fail-on", value_name = "SEVERITY", value_enum)]
    pub fail_on: Option<FailOnSeverity>,

    /// Compare this scan with a previous versioned scan-result JSON (with
    /// --mx, a previous --mx JSON result); exit 4 on drift
    #[arg(long = "baseline", value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Output all supported formats with basename (like nmap -oA)
    #[arg(short = 'o', long = "output-all", value_name = "BASENAME")]
    pub output_all: Option<PathBuf>,

    /// Prefix for output filenames
    #[arg(long = "outprefix", value_name = "PREFIX")]
    pub outprefix: Option<String>,

    /// Quiet mode: print only the requested reports (no banner, progress or scan results)
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Wide output
    #[arg(long = "wide")]
    pub wide: bool,

    /// Log more on stderr: -v debug for CipherRun (info for dependencies), -vv trace everywhere; RUST_LOG takes precedence
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Color output mode (0-3); colour is off when stdout is not a terminal
    /// or NO_COLOR is set (CLICOLOR_FORCE=1 forces it)
    #[arg(
        long = "color",
        value_name = "MODE",
        default_value = "2",
        global = true
    )]
    pub color: u8,

    /// Disable colored output (alias for --color 0)
    #[arg(long = "no-colour", global = true)]
    pub no_colour: bool,

    /// Disable colored output (US spelling, alias for --color 0)
    #[arg(long = "no-color", global = true)]
    pub no_color: bool,

    /// Colorblind mode (adjust colors for accessibility)
    #[arg(long = "colorblind")]
    pub colorblind: bool,

    /// Daily-rotating log file prefix (retains up to seven daily files)
    #[arg(long = "logfile", value_name = "FILE", global = true)]
    pub logfile: Option<PathBuf>,

    /// Append to an existing CSV output file instead of overwriting (CSV exports only)
    #[arg(long = "append")]
    pub append: bool,

    /// Overwrite output files without prompting
    #[arg(long = "overwrite")]
    pub overwrite: bool,

    /// Show hints for findings
    #[arg(long = "hints")]
    pub hints: bool,

    /// Use IANA/RFC cipher names instead of OpenSSL names
    #[arg(long = "iana-names")]
    pub iana_names: bool,

    /// Show hexadecimal cipher IDs
    #[arg(long = "show-cipher-ids")]
    pub show_cipher_ids: bool,

    /// Show handshake times in milliseconds
    #[arg(long = "show-times")]
    pub show_times: bool,

    /// Warning control mode (batch, off, or default)
    #[arg(long = "warnings", value_name = "MODE")]
    pub warnings: Option<String>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: OutputArgs,
    }

    #[test]
    fn test_output_args_defaults_from_clap() {
        let parsed = TestCli::parse_from(["test"]);
        let args = parsed.args;

        assert!(args.json.is_none());
        assert!(args.json_multi_ip.is_none());
        assert!(!args.json_pretty);
        assert!(args.csv.is_none());
        assert!(args.html.is_none());
        assert!(args.xml.is_none());
        assert!(args.sarif.is_none());
        assert!(args.junit.is_none());
        assert!(args.fail_on.is_none());
        assert!(args.baseline.is_none());
        assert!(args.output_all.is_none());
        assert!(args.outprefix.is_none());
        assert!(!args.quiet);
        assert!(!args.wide);
        assert_eq!(args.verbose, 0);
        assert_eq!(args.color, 2);
        assert!(!args.no_colour);
        assert!(!args.no_color);
        assert!(!args.colorblind);
        assert!(args.logfile.is_none());
        assert!(!args.append);
        assert!(!args.overwrite);
        assert!(!args.hints);
        assert!(!args.iana_names);
        assert!(!args.show_cipher_ids);
        assert!(!args.show_times);
        assert!(args.warnings.is_none());
    }

    #[test]
    fn verbose_help_describes_the_log_levels_it_sets() {
        // The help promised levels 0-6, but -vv already sets trace and
        // every further -v changes nothing.
        use clap::CommandFactory;
        let command = TestCli::command();
        let verbose = command
            .get_arguments()
            .find(|argument| argument.get_id() == "verbose")
            .expect("verbose argument");
        let help = verbose.get_help().expect("verbose help").to_string();
        assert!(!help.contains("0-6"), "{help}");
        assert!(help.contains("-vv trace"), "{help}");
        assert_eq!(TestCli::parse_from(["test", "-vvv"]).args.verbose, 3);
    }

    #[test]
    fn test_output_args_no_color_aliases() {
        for (flag, no_color, no_colour) in
            [("--no-color", true, false), ("--no-colour", false, true)]
        {
            let parsed = TestCli::parse_from(["test", flag]);
            let args = parsed.args;

            assert_eq!(args.no_color, no_color);
            assert_eq!(args.no_colour, no_colour);
        }
    }

    #[test]
    fn fail_on_requires_confirmed_finding_at_threshold() {
        let finding =
            |severity, vulnerable, inconclusive| crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable,
                not_executed: false,
                inconclusive,
                details: "test".to_string(),
                cve: None,
                cwe: None,
                severity,
            };
        let mut results = crate::scanner::ScanResults {
            vulnerabilities: vec![finding(crate::vulnerabilities::Severity::High, true, true)],
            ..Default::default()
        };
        assert!(!FailOnSeverity::High.is_met_by(&results));

        results.vulnerabilities.push(finding(
            crate::vulnerabilities::Severity::Medium,
            true,
            false,
        ));
        assert!(!FailOnSeverity::High.is_met_by(&results));

        results.vulnerabilities.push(finding(
            crate::vulnerabilities::Severity::Critical,
            true,
            false,
        ));
        assert!(FailOnSeverity::High.is_met_by(&results));
    }

    #[test]
    fn fail_on_counts_certificate_protocol_and_cipher_findings() {
        let offered = |protocol| crate::protocols::ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let mut results = crate::scanner::ScanResults {
            protocols: vec![offered(crate::protocols::Protocol::TLS10)],
            ..Default::default()
        };
        assert!(FailOnSeverity::Low.is_met_by(&results));
        assert!(!FailOnSeverity::Medium.is_met_by(&results));

        results
            .protocols
            .push(offered(crate::protocols::Protocol::SSLv3));
        assert!(FailOnSeverity::High.is_met_by(&results));
        assert!(!FailOnSeverity::Critical.is_met_by(&results));
    }

    #[test]
    fn every_fail_on_severity_maps_to_its_threshold() {
        for (threshold, severity) in [
            (FailOnSeverity::Info, crate::vulnerabilities::Severity::Info),
            (FailOnSeverity::Low, crate::vulnerabilities::Severity::Low),
            (
                FailOnSeverity::Medium,
                crate::vulnerabilities::Severity::Medium,
            ),
            (
                FailOnSeverity::Critical,
                crate::vulnerabilities::Severity::Critical,
            ),
        ] {
            let results = crate::scanner::ScanResults {
                vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                    vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "confirmed test finding".to_string(),
                    cve: None,
                    cwe: None,
                    severity,
                }],
                ..Default::default()
            };
            assert!(threshold.is_met_by(&results));
        }
    }
}
