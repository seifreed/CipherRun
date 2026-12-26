// MassScanCommand - Mass scanning from input file
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::scan_exporter::{ExportKind, ScanExporter};
use super::{Command, CommandExit, exit_for_result_list};
use crate::application::ScanRequest;
use crate::input::{AsnCidrParser, CidrExpansion};
use crate::scanner::mass::{MassScanConfig, MassScanner};
use crate::{Args, Result, TlsError};
use async_trait::async_trait;
use colored::Colorize;
use std::net::IpAddr;
use std::time::Instant;
use tracing::{info, warn};

/// Upper bound on the number of hosts a single `--asn`/`--cidr` expansion may
/// produce. This guards against accidentally launching millions of TLS
/// handshakes (e.g. `--cidr 10.0.0.0/8`). Narrow the range or split the run to
/// scan beyond this limit.
const MAX_EXPANDED_TARGETS: u64 = 65_536;

/// MassScanCommand handles mass scanning from an input file
///
/// This command is responsible for:
/// - Loading targets from an input file
/// - Scanning multiple targets in parallel or serial mode
/// - Applying certificate validation filters
/// - Generating summary reports
/// - Exporting collection results to JSON
pub struct MassScanCommand {
    args: Args,
}

impl MassScanCommand {
    /// Create a new MassScanCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }

    fn apply_fail_on_threshold(
        &self,
        exit: CommandExit,
        results: &[(String, Result<crate::scanner::ScanResults>)],
    ) -> CommandExit {
        if exit.is_success()
            && self.args.output.fail_on.is_some_and(|threshold| {
                results
                    .iter()
                    .filter_map(|(_, result)| result.as_ref().ok())
                    .any(|results| threshold.is_met_by(results))
            })
        {
            CommandExit::findings_failure()
        } else {
            exit
        }
    }

    /// Port applied to expanded CIDR/ASN host addresses.
    fn scan_port(&self) -> u16 {
        self.args
            .port
            .or_else(|| self.args.starttls.starttls_port())
            .unwrap_or(crate::constants::PORT_HTTPS)
    }

    /// Format an expanded host address as a scan target, bracketing IPv6.
    fn format_ip_target(ip: IpAddr, port: u16) -> String {
        match ip {
            IpAddr::V4(_) => format!("{ip}:{port}"),
            IpAddr::V6(_) => format!("[{ip}]:{port}"),
        }
    }

    /// Reject empty or oversized range expansions before scanning.
    fn guard_target_count(total: u64) -> Result<()> {
        if total == 0 {
            return Err(TlsError::InvalidInput {
                message: "Range expansion produced no targets to scan".to_string(),
            });
        }
        if total > MAX_EXPANDED_TARGETS {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Range expands to {total} hosts, above the safety limit of {MAX_EXPANDED_TARGETS}. Use a smaller CIDR prefix or split the scan across runs."
                ),
            });
        }
        Ok(())
    }

    /// Split announced prefixes into those small enough to enumerate (within the
    /// per-prefix host cap) and those that must be skipped, returning the skipped
    /// prefixes as strings for reporting.
    ///
    /// An ASN commonly announces IPv6 prefixes (a single /64 alone is
    /// `u64::MAX` hosts) or very large IPv4 blocks that cannot be enumerated; we
    /// scan the prefixes that fit and report the rest rather than failing the
    /// whole scan, so `--asn` remains usable for real-world ASNs.
    fn partition_prefixes(
        networks: &[ipnetwork::IpNetwork],
    ) -> Result<(Vec<CidrExpansion>, Vec<String>)> {
        let mut enumerable = Vec::new();
        let mut skipped = Vec::new();
        for network in networks {
            let expansion = AsnCidrParser::expand_cidr(&network.to_string())?;
            if expansion.total_ips() > MAX_EXPANDED_TARGETS {
                skipped.push(network.to_string());
            } else {
                enumerable.push(expansion);
            }
        }
        Ok((enumerable, skipped))
    }

    /// Build the mass scanner from the active target source (--file, --cidr, or
    /// --asn) and return the stable source kind for diagnostics.
    async fn build_mass_scanner(
        &self,
        request: ScanRequest,
        config: MassScanConfig,
    ) -> Result<(MassScanner, &'static str)> {
        self.build_mass_scanner_with_asn_api(request, config, "https://stat.ripe.net")
            .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn build_mass_scanner_with_asn_api(
        &self,
        request: ScanRequest,
        config: MassScanConfig,
        api_base_url: &str,
    ) -> Result<(MassScanner, &'static str)> {
        if let Some(input_file) = self.args.input_file.as_ref() {
            let scanner = MassScanner::from_file(request, config, input_file)?;
            return Ok((scanner, "file"));
        }

        if let Some(cidr) = self.args.cidr.as_deref() {
            let expansion = AsnCidrParser::expand_cidr(cidr)?;
            Self::guard_target_count(expansion.total_ips())?;
            let port = self.scan_port();
            let targets = expansion
                .iter()
                .map(|ip| Self::format_ip_target(ip, port))
                .collect();
            return Ok((MassScanner::new(request, config, targets), "cidr"));
        }

        if let Some(asn) = self.args.asn.as_deref() {
            let networks = AsnCidrParser::expand_asn_with_api(asn, api_base_url).await?;
            return self.build_mass_scanner_from_asn(asn, networks, request, config);
        }

        Err(TlsError::InvalidInput {
            message: "Mass scanning requires --file, --asn, or --cidr".to_string(),
        })
    }

    fn build_mass_scanner_from_asn(
        &self,
        asn: &str,
        networks: Vec<ipnetwork::IpNetwork>,
        request: ScanRequest,
        config: MassScanConfig,
    ) -> Result<(MassScanner, &'static str)> {
        let (enumerable, skipped) = Self::partition_prefixes(&networks)?;

        if !skipped.is_empty() {
            #[rustfmt::skip]
            tracing::warn!(event_name = "mass_scan.prefixes.skipped", skipped_prefix_count = skipped.len(), announced_prefix_count = networks.len(), max_hosts_per_prefix = MAX_EXPANDED_TARGETS, "Skipped announced prefixes that exceed the per-prefix enumeration limit");
        }

        if enumerable.is_empty() {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "All {} announced prefixes for {} exceed the {}-host per-prefix limit (typically IPv6 or very large IPv4 ranges) and cannot be enumerated. Scan a specific sub-range with --cidr instead.",
                    networks.len(),
                    asn,
                    MAX_EXPANDED_TARGETS
                ),
            });
        }

        let total = enumerable.iter().fold(0u64, |acc, expansion| {
            acc.saturating_add(expansion.total_ips())
        });
        Self::guard_target_count(total)?;
        let port = self.scan_port();
        let targets = enumerable
            .iter()
            .flat_map(|expansion| expansion.iter())
            .map(|ip| Self::format_ip_target(ip, port))
            .collect();
        Ok((MassScanner::new(request, config, targets), "asn"))
    }
}

#[async_trait]
impl Command for MassScanCommand {
    async fn execute(&self) -> Result<CommandExit> {
        ScanExporter::new(&self.args).ensure_outputs_writable()?;
        let scan_request = self.args.to_scan_request()?;
        let certificate_filters = self.args.to_certificate_filters();
        let config = MassScanConfig {
            max_parallel: self.args.network.max_parallel,
            certificate_filters: certificate_filters.clone(),
        };

        let (mass_scanner, source_type) = self.build_mass_scanner(scan_request, config).await?;

        info!(
            event_name = "mass_scan.targets.loaded",
            target_count = mass_scanner.targets.len(),
            source_type,
            "Loaded mass scan targets"
        );

        let started = Instant::now();
        let results = if self.args.network.parallel {
            mass_scanner.scan_parallel().await?
        } else {
            mass_scanner.scan_serial().await?
        };
        let successful_scans = results.iter().filter(|(_, result)| result.is_ok()).count();
        log_mass_scan_summary(
            source_type,
            self.args.network.parallel,
            results.len(),
            successful_scans,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        let exit = exit_for_result_list(&results);

        // Apply certificate filters if active
        let filtered_results = MassScanner::filter_results(&certificate_filters, results);

        // Display filter status if filters were applied
        if certificate_filters.has_filters() && !self.args.output.quiet {
            println!(
                "\n{} Applied certificate filters: {}",
                "".cyan(),
                certificate_filters.active_filter_names().join(", ")
            );
            println!(
                "{} Showing {} of {} targets that match filter criteria\n",
                "".cyan(),
                filtered_results.len(),
                mass_scanner.targets.len()
            );
        }

        if !self.args.output.quiet {
            println!("{}", MassScanner::generate_summary(&filtered_results));
        }

        // Export if requested (use filtered results)
        let exporter = ScanExporter::new(&self.args);
        if let Some(json_file) = exporter.collection_json_output_path()? {
            let json_data = MassScanner::collection_json(&filtered_results)?;

            let json = if self.args.output.json_pretty {
                serde_json::to_string_pretty(&json_data)?
            } else {
                serde_json::to_string(&json_data)?
            };
            exporter.write_text_file(&json_file, &json, "JSON", ExportKind::Json)?;
        }

        Ok(self.apply_fail_on_threshold(exit, &filtered_results))
    }

    fn name(&self) -> &'static str {
        "MassScanCommand"
    }
}

fn log_mass_scan_summary(
    source_type: &'static str,
    parallel: bool,
    total_targets: usize,
    successful_targets: usize,
    duration_ms: u64,
) {
    let failed_targets = total_targets.saturating_sub(successful_targets);
    if failed_targets == 0 {
        #[rustfmt::skip]
        info!(event_name = "mass_scan.completed", operation = "scan_targets", source_type, parallel, total_targets, successful_targets, failed_targets, duration_ms, outcome = "success", "Mass scan completed");
    } else {
        #[rustfmt::skip]
        warn!(event_name = "mass_scan.completed", operation = "scan_targets", source_type, parallel, total_targets, successful_targets, failed_targets, duration_ms, error_type = "partial_scan", error_code = "target_scan_failed", outcome = "partial_failure", "Mass scan completed with target failures");
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    struct CapturedLog(Arc<Mutex<Vec<u8>>>);

    struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = CapturedLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedLogWriter(self.0.clone())
        }
    }

    #[test]
    fn mass_scan_summary_logs_partial_outcome_without_target_names() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedLog(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            log_mass_scan_summary("file", true, 4, 3, 456);
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("mass_scan.completed"), "{output}");
        assert!(output.contains("source_type=\"file\""), "{output}");
        assert!(output.contains("total_targets=4"), "{output}");
        assert!(output.contains("successful_targets=3"), "{output}");
        assert!(output.contains("failed_targets=1"), "{output}");
        assert!(output.contains("duration_ms=456"), "{output}");
        assert!(output.contains("partial_failure"), "{output}");
        assert!(output.contains("WARN"), "{output}");
        assert!(!output.contains("private.example"), "{output}");
    }

    #[test]
    fn mass_scan_summary_logs_successful_outcome() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedLog(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            log_mass_scan_summary("cidr", false, 2, 2, 123);
        });

        let event: serde_json::Value = serde_json::from_slice(&output.lock().unwrap())
            .expect("success event should be valid JSON");
        assert_eq!(event["fields"]["event_name"], "mass_scan.completed");
        assert_eq!(event["fields"]["source_type"], "cidr");
        assert_eq!(event["fields"]["parallel"], false);
        assert_eq!(event["fields"]["total_targets"], 2);
        assert_eq!(event["fields"]["successful_targets"], 2);
        assert_eq!(event["fields"]["failed_targets"], 0);
        assert_eq!(event["fields"]["duration_ms"], 123);
        assert_eq!(event["fields"]["outcome"], "success");
        assert_eq!(event["level"], "INFO");
    }

    async fn build_scanner(args: Args) -> (MassScanner, &'static str) {
        MassScanCommand::new(args)
            .build_mass_scanner(ScanRequest::default(), MassScanConfig::default())
            .await
            .unwrap_or_else(|e| panic!("CIDR expansion should succeed: {e}"))
    }

    #[test]
    fn test_mass_scan_command_name() {
        let cmd = MassScanCommand::new(Args::default());
        assert_eq!(cmd.name(), "MassScanCommand");
    }

    #[test]
    fn fail_on_threshold_changes_only_successful_matching_results() {
        let results = vec![
            (
                "example.test:443".to_string(),
                Ok(crate::scanner::ScanResults {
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
                }),
            ),
            (
                "failed.test:443".to_string(),
                Err(TlsError::InvalidInput {
                    message: "expected test failure".to_string(),
                }),
            ),
        ];
        let command = MassScanCommand::new(Args {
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
    async fn test_mass_scan_requires_a_target_source() {
        let args = Args::default();
        let cmd = MassScanCommand::new(args);
        let err = cmd.execute().await.unwrap_err();
        assert!(format!("{err}").contains("requires --file, --asn, or --cidr"));
    }

    #[tokio::test]
    async fn test_execute_exports_failed_targets_as_json_in_serial_and_parallel_modes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let targets_path = directory.path().join("targets.txt");
        std::fs::write(&targets_path, "https://example.test/path\n")
            .expect("target file should be written");

        for (parallel, pretty) in [(false, false), (true, true)] {
            let json_path = directory.path().join(format!("mass-scan-{parallel}.json"));
            let mut args = Args {
                input_file: Some(targets_path.clone()),
                ..Default::default()
            };
            args.network.parallel = parallel;
            args.output.json = Some(json_path.clone());
            args.output.json_pretty = pretty;
            args.output.quiet = true;

            let exit = MassScanCommand::new(args)
                .execute()
                .await
                .expect("per-target errors should be reported in the result list");
            assert!(!exit.is_success());

            let json: serde_json::Value = serde_json::from_slice(
                &std::fs::read(&json_path).expect("JSON export should be written"),
            )
            .expect("JSON export should be valid");
            assert_eq!(json["scan_type"], "mass_scan");
            assert_eq!(json["total_targets"], 1);
            assert_eq!(json["successful_scans"], 0);
            assert_eq!(json["failed_scans"], 1);
            assert_eq!(json["results"][0]["success"], false);
            assert!(
                json["results"][0]["error"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
        }
    }

    #[test]
    fn test_format_ip_target_brackets_ipv6_only() {
        let v4: IpAddr = "192.0.2.7".parse().expect("valid v4");
        let v6: IpAddr = "2001:db8::1".parse().expect("valid v6");
        assert_eq!(MassScanCommand::format_ip_target(v4, 443), "192.0.2.7:443");
        assert_eq!(
            MassScanCommand::format_ip_target(v6, 8443),
            "[2001:db8::1]:8443"
        );
    }

    #[test]
    fn test_guard_target_count_rejects_empty_and_oversized() {
        assert!(MassScanCommand::guard_target_count(0).is_err());
        assert!(MassScanCommand::guard_target_count(MAX_EXPANDED_TARGETS).is_ok());
        assert!(MassScanCommand::guard_target_count(MAX_EXPANDED_TARGETS + 1).is_err());
    }

    #[tokio::test]
    async fn test_build_mass_scanner_expands_cidr_to_host_targets() {
        let args = Args {
            cidr: Some("192.0.2.0/30".to_string()),
            ..Default::default()
        };
        let (scanner, source_type) = build_scanner(args).await;

        assert_eq!(source_type, "cidr");
        assert_eq!(scanner.targets.len(), 4);
        assert!(
            scanner
                .targets
                .iter()
                .any(|i: &String| i == "192.0.2.0:443")
        );
        assert!(
            scanner
                .targets
                .iter()
                .any(|i: &String| i == "192.0.2.3:443")
        );
    }

    #[tokio::test]
    async fn test_build_mass_scanner_uses_file_source_kind_without_path() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("private-targets.txt");
        std::fs::write(&path, "192.0.2.7:443\n").expect("target file should be written");
        let args = Args {
            input_file: Some(path),
            ..Default::default()
        };

        let (scanner, source_type) = build_scanner(args).await;

        assert_eq!(source_type, "file");
        assert_eq!(scanner.targets, vec!["192.0.2.7:443"]);
    }

    #[tokio::test]
    async fn test_build_mass_scanner_honors_port_override_for_cidr() {
        let args = Args {
            cidr: Some("198.51.100.5/32".to_string()),
            port: Some(8443),
            ..Default::default()
        };
        let (scanner, _) = build_scanner(args).await;

        assert_eq!(scanner.targets, vec!["198.51.100.5:8443".to_string()]);
    }

    #[tokio::test]
    async fn test_build_mass_scanner_uses_starttls_default_port_for_cidr() {
        let args = Args {
            cidr: Some("198.51.100.5/32".to_string()),
            starttls: crate::cli::StarttlsArgs {
                smtp: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let (scanner, _) = build_scanner(args).await;

        assert_eq!(scanner.targets, vec!["198.51.100.5:25".to_string()]);
    }

    #[tokio::test]
    async fn test_build_mass_scanner_uses_telnet_and_rdp_default_ports_for_cidr() {
        let telnet = Args {
            cidr: Some("198.51.100.5/32".to_string()),
            starttls: crate::cli::StarttlsArgs {
                protocol: Some("telnet".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let (scanner, _) = build_scanner(telnet).await;
        assert_eq!(scanner.targets, vec!["198.51.100.5:23".to_string()]);

        let rdp = Args {
            cidr: Some("198.51.100.5/32".to_string()),
            starttls: crate::cli::StarttlsArgs {
                rdp: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let (scanner, _) = build_scanner(rdp).await;
        assert_eq!(scanner.targets, vec!["198.51.100.5:3389".to_string()]);
    }

    #[tokio::test]
    async fn test_build_mass_scanner_expands_asn_from_local_ripestat() {
        use axum::{Json, Router, routing::get};

        let app = Router::new().route(
            "/data/announced-prefixes/data.json",
            get(|| async {
                Json(serde_json::json!({
                    "data": {"prefixes": [{"prefix": "192.0.2.0/30"}]}
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local RIPEstat fixture should bind");
        let address = listener
            .local_addr()
            .expect("local RIPEstat fixture should have an address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("local RIPEstat server should run");
        });
        let command = MassScanCommand::new(Args {
            asn: Some("AS64496".to_string()),
            port: Some(8443),
            ..Default::default()
        });

        let (scanner, source_type) = command
            .build_mass_scanner_with_asn_api(
                ScanRequest::default(),
                MassScanConfig::default(),
                &format!("http://{address}"),
            )
            .await
            .expect("local ASN announcement should build a scanner");
        server.abort();

        assert_eq!(source_type, "asn");
        assert_eq!(
            scanner.targets,
            [
                "192.0.2.0:8443",
                "192.0.2.1:8443",
                "192.0.2.2:8443",
                "192.0.2.3:8443"
            ]
        );
    }

    #[test]
    fn test_partition_prefixes_splits_enumerable_from_oversized() {
        let networks: Vec<ipnetwork::IpNetwork> = [
            "192.0.2.0/24",  // 256 hosts — enumerable
            "198.51.0.0/16", // 65536 hosts (== cap) — enumerable
            "10.0.0.0/8",    // 16M hosts — skipped
            "2001:db8::/64", // u64::MAX hosts — skipped
        ]
        .iter()
        .map(|s| s.parse().expect("valid network"))
        .collect();

        let (enumerable, skipped) =
            MassScanCommand::partition_prefixes(&networks).expect("partition should succeed");

        assert_eq!(enumerable.len(), 2);
        assert_eq!(skipped.len(), 2);
        assert!(skipped.iter().any(|s| s.contains("10.0.0.0/8")));
        assert!(skipped.iter().any(|s| s.contains("2001:db8")));
    }

    #[test]
    fn test_build_mass_scanner_from_asn_handles_skipped_and_oversized_prefixes() {
        let cmd = MassScanCommand::new(Args {
            port: Some(8443),
            ..Default::default()
        });
        let networks = ["192.0.2.0/30", "10.0.0.0/8"]
            .map(|network| network.parse().expect("valid network"))
            .to_vec();

        let (scanner, source_type) = cmd
            .build_mass_scanner_from_asn(
                "AS64496",
                networks,
                ScanRequest::default(),
                MassScanConfig::default(),
            )
            .expect("enumerable prefixes should be scanned");
        assert_eq!(source_type, "asn");
        assert_eq!(
            scanner.targets,
            [
                "192.0.2.0:8443",
                "192.0.2.1:8443",
                "192.0.2.2:8443",
                "192.0.2.3:8443",
            ]
        );

        let only_oversized = ["10.0.0.0/8"]
            .map(|network| network.parse().expect("valid network"))
            .to_vec();
        let error = match cmd.build_mass_scanner_from_asn(
            "AS64496",
            only_oversized,
            ScanRequest::default(),
            MassScanConfig::default(),
        ) {
            Ok(_) => panic!("all oversized prefixes must be rejected"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("All 1 announced prefixes"));

        let too_many_hosts = ["192.0.0.0/16", "198.51.0.0/16"]
            .map(|network| network.parse().expect("valid network"))
            .to_vec();
        let error = match cmd.build_mass_scanner_from_asn(
            "AS64496",
            too_many_hosts,
            ScanRequest::default(),
            MassScanConfig::default(),
        ) {
            Ok(_) => panic!("aggregate target count must respect the safety limit"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("safety limit"));
    }

    #[tokio::test]
    async fn test_build_mass_scanner_rejects_oversized_cidr() {
        let args = Args {
            cidr: Some("10.0.0.0/8".to_string()),
            ..Default::default()
        };
        let cmd = MassScanCommand::new(args);

        let err = match cmd
            .build_mass_scanner(ScanRequest::default(), MassScanConfig::default())
            .await
        {
            Ok(_) => panic!("oversized CIDR must be rejected"),
            Err(e) => e,
        };
        assert!(format!("{err}").contains("safety limit"));
    }

    #[tokio::test]
    async fn execute_refuses_an_existing_report_before_scanning() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let existing = directory.path().join("report.json");
        std::fs::write(&existing, "old").expect("existing report");
        let mut args = Args {
            input_file: Some("missing-targets.txt".into()),
            ..Default::default()
        };
        args.output.json = Some(existing);
        let error = MassScanCommand::new(args)
            .execute()
            .await
            .expect_err("an existing report must stop the scan up front");
        assert!(
            error.to_string().contains("Refusing to overwrite"),
            "{error}"
        );
    }
}
