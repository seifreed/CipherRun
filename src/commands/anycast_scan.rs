// AnycastScanCommand - Scan every resolved IP of a target for Anycast detection
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::scan_exporter::{ExportKind, ScanExporter};
use super::{Command, CommandExit};
use crate::utils::anycast::{AnycastScanResults, AnycastScanner};
use crate::utils::network::split_target_host_port;
use crate::{Args, Result, TlsError};
use async_trait::async_trait;

/// AnycastScanCommand scans all A/AAAA addresses of a single target and compares
/// their certificates and behavior to detect Anycast deployments.
///
/// Triggered by `--scan-all-ips`. Unlike the default multi-IP path (which scans
/// resolved IPs but reports an aggregated view), this runs the dedicated
/// `AnycastScanner` and prints its per-IP comparison and Anycast verdict.
pub struct AnycastScanCommand {
    args: Args,
}

impl AnycastScanCommand {
    /// Create a new AnycastScanCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }

    /// Port that replaces the target's own: `--port` always, the STARTTLS
    /// default port only when the target names no port (`host:587` stays 587).
    fn port_override(args: &Args, embedded_port: Option<u16>) -> Option<u16> {
        args.port.or_else(|| {
            embedded_port
                .is_none()
                .then(|| args.starttls.starttls_port())
                .flatten()
        })
    }

    /// `1` when an address could not be scanned or its scan is incomplete
    /// (a phase that could not complete, probes a blocking backend turned
    /// away), as in single-target and mass scans.
    fn exit_for_results(results: &AnycastScanResults) -> CommandExit {
        if results.successful_scans < results.total_ips
            || results
                .ip_results
                .iter()
                .any(|result| result.results.is_incomplete())
        {
            CommandExit::failure(1)
        } else {
            CommandExit::success()
        }
    }

    fn has_fail_on_finding(&self, results: &AnycastScanResults) -> bool {
        self.args.output.fail_on.is_some_and(|threshold| {
            results
                .ip_results
                .iter()
                .any(|result| threshold.is_met_by(&result.results))
        })
    }

    fn export_results(&self, results: &AnycastScanResults) -> Result<()> {
        let exporter = ScanExporter::new(&self.args);
        let Some(json_path) = exporter.collection_json_output_path()? else {
            return Ok(());
        };
        // Each address's findings name their endpoint, as in `--json`.
        let mut value = serde_json::to_value(results)?;
        crate::output::json::attach_per_address_endpoints(
            value.get_mut("ip_results"),
            &results.ip_results,
        );
        let json = if self.args.output.json_pretty {
            serde_json::to_string_pretty(&value)?
        } else {
            serde_json::to_string(&value)?
        };
        exporter.write_text_file(&json_path, &json, "JSON", ExportKind::Json)
    }
}

#[async_trait]
impl Command for AnycastScanCommand {
    async fn execute(&self) -> Result<CommandExit> {
        let target_input = self.args.target.as_deref().ok_or(TlsError::InvalidInput {
            message: "--scan-all-ips requires a target".to_string(),
        })?;

        ScanExporter::new(&self.args).ensure_outputs_writable()?;
        let (hostname, embedded_port) = split_target_host_port(target_input)?;
        let port = Self::port_override(&self.args, embedded_port)
            .or(embedded_port)
            .unwrap_or(crate::constants::PORT_HTTPS);

        // The scanner resolves the name itself (with --resolvers and -4/-6) and
        // SSRF-checks every address, so no system DNS lookup happens here.
        let scanner = AnycastScanner::new(hostname, port, self.args.clone());
        let results = scanner.scan_all_ips().await?;
        if !self.args.output.quiet {
            results.display_summary();
        }
        self.export_results(&results)?;

        let exit = Self::exit_for_results(&results);
        if exit.is_success() && self.has_fail_on_finding(&results) {
            return Ok(CommandExit::findings_failure());
        }

        Ok(exit)
    }

    fn name(&self) -> &'static str {
        "AnycastScanCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::anycast::{AnycastDetection, IpScanResult};
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_anycast_scan_command_name() {
        let args = Args::default();
        let cmd = AnycastScanCommand::new(args);
        assert_eq!(cmd.name(), "AnycastScanCommand");
    }

    #[test]
    fn test_port_override_uses_starttls_default_port() {
        let args = Args {
            starttls: crate::cli::StarttlsArgs {
                smtp: true,
                ..Default::default()
            },
            ..Default::default()
        };

        assert_eq!(AnycastScanCommand::port_override(&args, None), Some(25));
        // A port in the target wins over the STARTTLS default.
        assert_eq!(AnycastScanCommand::port_override(&args, Some(587)), None);
    }

    #[test]
    fn test_port_override_uses_xmpp_server_port() {
        let args = Args {
            starttls: crate::cli::StarttlsArgs {
                xmpp_server: true,
                ..Default::default()
            },
            ..Default::default()
        };

        assert_eq!(AnycastScanCommand::port_override(&args, None), Some(5269));
    }

    #[test]
    fn test_explicit_port_overrides_starttls_default_port() {
        let args = Args {
            port: Some(8443),
            starttls: crate::cli::StarttlsArgs {
                smtp: true,
                ..Default::default()
            },
            ..Default::default()
        };

        assert_eq!(AnycastScanCommand::port_override(&args, None), Some(8443));
        assert_eq!(
            AnycastScanCommand::port_override(&args, Some(587)),
            Some(8443)
        );
    }

    fn anycast_results(total_ips: usize, successful_scans: usize) -> AnycastScanResults {
        AnycastScanResults {
            hostname: "example.test".to_string(),
            port: 443,
            total_ips,
            successful_scans,
            ip_results: vec![IpScanResult {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                results: Default::default(),
                error: (successful_scans < total_ips).then(|| "timeout".to_string()),
            }],
            anycast_detection: AnycastDetection {
                is_anycast: false,
                confidence: 0.0,
                reasons: Vec::new(),
                certificate_fingerprints: HashSet::new(),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            },
        }
    }

    #[test]
    fn test_anycast_scan_partial_failure_returns_failure() {
        let exit = AnycastScanCommand::exit_for_results(&anycast_results(2, 1));
        assert!(!exit.is_success());
    }

    #[test]
    fn test_anycast_scan_with_an_incomplete_address_scan_returns_failure() {
        let mut results = anycast_results(1, 1);
        results.ip_results[0]
            .results
            .add_failed_phase("Analyzing Certificate", "handshake failed");

        let exit = AnycastScanCommand::exit_for_results(&results);

        assert_eq!(exit.code(), CommandExit::OPERATIONAL_FAILURE);
    }

    #[test]
    fn test_anycast_scan_all_success_returns_success() {
        let exit = AnycastScanCommand::exit_for_results(&anycast_results(2, 2));
        assert!(exit.is_success());
    }

    #[test]
    fn test_anycast_json_export_writes_results() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = directory.path().join("anycast.json");
        let args = Args {
            output: crate::cli::OutputArgs {
                json: Some(path.clone()),
                overwrite: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let command = AnycastScanCommand::new(args);

        let mut results = anycast_results(1, 1);
        results.ip_results[0].results.target = "example.test:443".to_string();
        results.ip_results[0].results.vulnerabilities =
            vec![crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "no memory leak".to_string(),
                cve: None,
                cwe: None,
                severity: crate::vulnerabilities::Severity::Info,
            }];
        command
            .export_results(&results)
            .expect("Anycast JSON export should succeed");
        let written = std::fs::read_to_string(path).expect("JSON should be written");
        let exported: AnycastScanResults =
            serde_json::from_str(&written).expect("exported JSON should deserialize");
        assert_eq!(exported.total_ips, 1);
        assert_eq!(exported.successful_scans, 1);
        // Each address's findings name the endpoint they were observed on.
        let value: serde_json::Value = serde_json::from_str(&written).unwrap();
        let evidence = &value["ip_results"][0]["results"]["vulnerabilities"][0]["evidence"];
        assert_eq!(evidence["affected_ip"], "192.0.2.1");
        assert_eq!(evidence["port"], 443);
        assert_eq!(evidence["sni"], "example.test");
    }

    #[test]
    fn anycast_json_export_without_json_path_is_a_noop() {
        let command = AnycastScanCommand::new(Args::default());

        command
            .export_results(&anycast_results(1, 1))
            .expect("export without a JSON destination should be a no-op");
    }

    #[test]
    fn anycast_json_export_supports_pretty_output() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = directory.path().join("anycast-pretty.json");
        let command = AnycastScanCommand::new(Args {
            output: crate::cli::OutputArgs {
                json: Some(path.clone()),
                json_pretty: true,
                overwrite: true,
                ..Default::default()
            },
            ..Default::default()
        });

        command
            .export_results(&anycast_results(1, 1))
            .expect("pretty JSON export should succeed");
        let contents = std::fs::read_to_string(path).expect("JSON should be written");
        assert!(contents.starts_with("{\n"));
    }

    #[tokio::test]
    async fn anycast_execution_requires_a_target() {
        let command = AnycastScanCommand::new(Args::default());

        let error = command
            .execute()
            .await
            .expect_err("Anycast scan requires an explicit target");
        assert!(
            matches!(error, TlsError::InvalidInput { message } if message.contains("requires a target"))
        );
    }

    #[tokio::test]
    async fn anycast_execution_resolves_through_the_configured_resolvers() {
        // The name only exists on the loopback DNS server, whose A answer is a
        // loopback address: reaching the SSRF check proves the custom resolver
        // was used and the system resolver was never asked.
        let (address, server) =
            crate::utils::test_support::spawn_local_dns_server(Some([127, 0, 0, 1]), 0).await;
        let mut args = Args {
            target: Some("only-local.example.test:8443".to_string()),
            ..Default::default()
        };
        args.network.resolvers = vec![address.to_string()];

        let error = AnycastScanCommand::new(args)
            .execute()
            .await
            .expect_err("a loopback answer must be refused");
        server.abort();

        let message = error.to_string();
        assert!(message.contains("SSRF validation failed"), "{message}");
        assert!(message.contains("only-local.example.test"), "{message}");
    }

    #[test]
    fn fail_on_threshold_checks_confirmed_findings_across_ip_results() {
        let mut results = anycast_results(1, 1);
        results.ip_results[0].results.vulnerabilities.push(
            crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed test finding".to_string(),
                cve: None,
                cwe: None,
                severity: crate::vulnerabilities::Severity::Critical,
            },
        );
        let command = AnycastScanCommand::new(Args {
            output: crate::cli::OutputArgs {
                fail_on: Some(crate::cli::FailOnSeverity::High),
                ..Default::default()
            },
            ..Default::default()
        });

        assert!(command.has_fail_on_finding(&results));
        assert!(!command.has_fail_on_finding(&anycast_results(1, 1)));
        assert!(!AnycastScanCommand::new(Args::default()).has_fail_on_finding(&results));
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
        let error = AnycastScanCommand::new(args)
            .execute()
            .await
            .expect_err("an existing report must stop the scan up front");
        assert!(
            error.to_string().contains("Refusing to overwrite"),
            "{error}"
        );
    }
}
