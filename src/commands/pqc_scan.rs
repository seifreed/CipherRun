use super::command::{Command, CommandExit};
use crate::cli::CipherRunSubcommand;
use crate::pqc::scanners::ssh_kex_probe::{DEFAULT_SSH_CONNECT_TIMEOUT, DEFAULT_SSH_IO_TIMEOUT};
use crate::pqc::scanners::{
    CodeScanResult, CodeScanner, SshHndlExposure, SshKexProbe, SshKexProbeResult, SshScanResult,
    SshScanner, VpnScanResult, VpnScanner,
};
use crate::{Result, TlsError};
use async_trait::async_trait;
use colored::Colorize;
use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tracing::info;

pub struct PqcScanCommand {
    ssh_path: Option<PathBuf>,
    vpn_path: Option<PathBuf>,
    code_path: Option<PathBuf>,
    ssh_probe: Option<SshKexProbe>,
    json: bool,
}

/// Everything one `cipherrun pqc` run produced (the `--json` document).
#[derive(Debug, Default, Serialize)]
pub struct PqcScanReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_config: Option<SshScanResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_config: Option<VpnScanResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_code: Option<CodeScanResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_host: Option<SshKexProbeResult>,
}

impl PqcScanReport {
    fn has_findings(&self) -> bool {
        self.ssh_config
            .as_ref()
            .is_some_and(|r| !r.quantum_vulnerable.is_empty())
            || self
                .vpn_config
                .as_ref()
                .is_some_and(|r| !r.quantum_vulnerable.is_empty())
            || self
                .source_code
                .as_ref()
                .is_some_and(|r| !r.findings.is_empty())
            || self.ssh_host.as_ref().is_some_and(|r| r.has_findings())
    }

    /// The CLI exit contract: an address that could not be probed is an
    /// operational failure (1), which outranks quantum-vulnerable findings
    /// (2), so scripts can tell a failed probe from a vulnerable server.
    fn exit(&self) -> CommandExit {
        if self.ssh_host.as_ref().is_some_and(|r| r.is_partial()) {
            CommandExit::failure(CommandExit::OPERATIONAL_FAILURE)
        } else if self.has_findings() {
            CommandExit::failure(CommandExit::FINDINGS_FAILURE)
        } else {
            CommandExit::success()
        }
    }
}

impl PqcScanCommand {
    pub fn new(
        ssh_path: Option<PathBuf>,
        vpn_path: Option<PathBuf>,
        code_path: Option<PathBuf>,
    ) -> Self {
        Self {
            ssh_path,
            vpn_path,
            code_path,
            ssh_probe: None,
            json: false,
        }
    }

    /// Build the command from parsed CLI arguments, including the live SSH
    /// probe, which honours `--allow-private`, `--allow-cidr`, `-4`/`-6`, `--resolvers`,
    /// `--proxy`, `--connect-timeout` and `--socket-timeout`.
    pub fn from_args(args: &crate::Args) -> Result<Self> {
        let Some(CipherRunSubcommand::Pqc {
            ssh,
            vpn,
            code,
            ssh_host,
            ssh_port,
            json,
        }) = &args.subcommand
        else {
            return Err(crate::TlsError::InvalidInput {
                message: "PqcScanCommand requires the pqc subcommand".to_string(),
            });
        };
        let ssh_probe = match ssh_host {
            Some(host) => Some(build_ssh_probe(args, host, *ssh_port)?),
            None => None,
        };
        Ok(Self {
            ssh_path: ssh.clone(),
            vpn_path: vpn.clone(),
            code_path: code.clone(),
            ssh_probe,
            json: *json,
        })
    }

    async fn collect(&self) -> Result<PqcScanReport> {
        let mut report = PqcScanReport::default();
        if let Some(path) = &self.ssh_path {
            let started = Instant::now();
            let result = SshScanner::scan(path)?;
            log_config_scan("ssh_config", started, result.quantum_vulnerable.len());
            report.ssh_config = Some(result);
        }
        if let Some(path) = &self.vpn_path {
            let started = Instant::now();
            let result = VpnScanner::scan(path)?;
            log_config_scan("vpn_config", started, result.quantum_vulnerable.len());
            report.vpn_config = Some(result);
        }
        if let Some(path) = &self.code_path {
            let started = Instant::now();
            let result = CodeScanner::scan(path)?;
            #[rustfmt::skip]
            info!(event_name = "pqc.scan.completed", operation = "source_code", duration_ms = elapsed_ms(started), files_scanned = result.files_scanned, findings_count = result.findings.len(), outcome = "success", "PQC source scan completed");
            report.source_code = Some(result);
        }
        if let Some(probe) = &self.ssh_probe {
            report.ssh_host = Some(
                probe
                    .run()
                    .await
                    .map_err(|error| ssh_probe_failure(probe.target_label(), error))?,
            );
        }
        Ok(report)
    }
}

/// Turn an SSH probe failure into an error whose message is safe to show:
/// fixed reasons, the target the user named, and SOCKS5 failure texts (built
/// from fixed strings and numeric reply codes). Raw server or proxy replies and
/// OS error texts are never included; the original error code is logged.
fn ssh_probe_failure(target: String, error: TlsError) -> TlsError {
    let reason = match &error {
        TlsError::ConnectionRefused { .. } => "connection refused".to_string(),
        TlsError::ConnectionTimeout { .. } | TlsError::Timeout { .. } => "timed out".to_string(),
        TlsError::ConnectionClosed { .. } => {
            "the server closed the connection before the SSH key exchange".to_string()
        }
        TlsError::ProtocolNotSupported { .. } => "the server does not speak SSH 2.0".to_string(),
        TlsError::UnexpectedResponse { details } if details.starts_with("SOCKS5 proxy:") => {
            details.clone()
        }
        TlsError::UnexpectedResponse { .. } => {
            "the server did not complete a valid SSH key exchange".to_string()
        }
        TlsError::Other(message) if message.contains("SOCKS5 proxy") => {
            "cannot connect to the SOCKS5 proxy".to_string()
        }
        TlsError::Other(message) if message.starts_with("Proxy connection failed") => {
            "cannot connect through the proxy".to_string()
        }
        TlsError::IoError { .. } => "network error".to_string(),
        _ => return error,
    };
    TlsError::ProbeFailed {
        probe: "SSH probe",
        target,
        reason,
    }
}

fn build_ssh_probe(args: &crate::Args, host: &str, port: Option<u16>) -> Result<SshKexProbe> {
    let network = args.network.to_scan_request_network()?;
    let connect_timeout = timeout_arg(
        args.connection.connect_timeout,
        "--connect-timeout",
        DEFAULT_SSH_CONNECT_TIMEOUT,
    )?;
    let io_timeout = timeout_arg(
        args.connection.socket_timeout,
        "--socket-timeout",
        DEFAULT_SSH_IO_TIMEOUT,
    )?;
    Ok(SshKexProbe::new(host, port, network).with_timeouts(connect_timeout, io_timeout))
}

fn timeout_arg(seconds: Option<u64>, flag: &str, default: Duration) -> Result<Duration> {
    match seconds {
        None => Ok(default),
        Some(0) => Err(crate::TlsError::InvalidInput {
            message: format!("{flag} must be greater than 0"),
        }),
        Some(seconds) => Ok(Duration::from_secs(seconds)),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn log_config_scan(operation: &'static str, started: Instant, findings_count: usize) {
    #[rustfmt::skip]
    info!(event_name = "pqc.scan.completed", operation, duration_ms = elapsed_ms(started), findings_count, outcome = "success", "PQC configuration scan completed");
}

fn print_list(label: &str, items: &[String]) {
    if items.is_empty() {
        println!("  {label}: (none)");
    } else {
        println!("  {label}: {}", items.join(", "));
    }
}

fn render_ssh_config(result: &SshScanResult) {
    println!("\n{}", "=== SSH Configuration Audit ===".bold());
    println!("  File:  {}", result.path);
    println!("  Score: {}/100", result.score);
    if !result.quantum_vulnerable.is_empty() {
        println!("\n  {} Quantum-vulnerable algorithms:", "!".red().bold());
        for alg in &result.quantum_vulnerable {
            println!("    - {}", alg.red());
        }
    }
    if !result.pqc_safe.is_empty() {
        println!("\n  {} PQC-safe algorithms:", "Y".green().bold());
        for alg in &result.pqc_safe {
            println!("    - {}", alg.green());
        }
    }
    render_recommendations(&result.recommendations);
}

fn render_vpn_config(result: &VpnScanResult) {
    println!("\n{}", "=== VPN Configuration Audit ===".bold());
    println!("  File:     {}", result.path);
    println!("  VPN type: {}", result.vpn_type);
    println!("  Score:    {}/100", result.score);
    if !result.quantum_vulnerable.is_empty() {
        println!("\n  {} Quantum-vulnerable:", "!".red().bold());
        for item in &result.quantum_vulnerable {
            println!("    - {}", item.red());
        }
    }
    if !result.pqc_safe.is_empty() {
        println!("\n  {} PQC-safe:", "Y".green().bold());
        for item in &result.pqc_safe {
            println!("    - {}", item.green());
        }
    }
    render_recommendations(&result.recommendations);
}

fn render_recommendations(recommendations: &[String]) {
    if !recommendations.is_empty() {
        println!("\n  Recommendations:");
        for rec in recommendations {
            println!("    - {}", rec.yellow());
        }
    }
}

fn render_source_code(result: &CodeScanResult) {
    println!("\n{}", "=== Source Code Audit ===".bold());
    println!("  Root:          {}", result.root);
    println!("  Files scanned: {}", result.files_scanned);
    println!("  Findings:      {}", result.findings.len());
    if !result.findings.is_empty() {
        println!();
        for finding in &result.findings {
            let severity_colored = if finding.severity == "High" {
                finding.severity.red().bold()
            } else {
                finding.severity.yellow().bold()
            };
            println!(
                "  [{}] {}:{} — {} ({})",
                severity_colored,
                finding.file,
                finding.line,
                finding.algorithm.cyan(),
                finding.pattern
            );
        }
    }
}

fn render_ssh_host(result: &SshKexProbeResult) {
    println!("\n{}", "=== SSH Key Exchange Probe (live) ===".bold());
    println!(
        "  Host:      {}:{} ({})",
        result.host, result.port, result.address
    );
    println!("  Banner:    {}", result.banner);
    println!("  Software:  {}", result.software);
    let offered = if result.pq_hybrid_offered {
        format!("yes ({})", result.pq_hybrid_kex.join(", ")).green()
    } else {
        "no".red().bold()
    };
    println!("  PQ hybrid KEX offered: {offered}");
    let preferred = match (&result.preferred_kex, result.preferred_kex_is_pq_hybrid) {
        (Some(alg), true) => format!("{alg} [PQ hybrid]").green(),
        (Some(alg), false) => format!("{alg} [classical]").yellow(),
        (None, _) => "(none)".normal(),
    };
    println!("  Preferred KEX (server order): {preferred}");
    let label = result.hndl_exposure.as_str();
    let exposure = match result.hndl_exposure {
        SshHndlExposure::Mitigated => label.green(),
        SshHndlExposure::Partial => label.yellow(),
        SshHndlExposure::High => label.red().bold(),
    };
    println!("  HNDL exposure: {exposure}");
    render_ssh_addresses(result);
    print_list("KEX algorithms", &result.kex_algorithms);
    print_list("Classical KEX", &result.classical_kex);
    print_list(
        "Host keys (quantum-vulnerable)",
        &result.quantum_vulnerable_host_keys,
    );
    print_list("PQ host keys", &result.pqc_host_keys);
    print_list("Ciphers c->s", &result.ciphers_client_to_server);
    print_list("Ciphers s->c", &result.ciphers_server_to_client);
    print_list("MACs c->s", &result.macs_client_to_server);
    print_list("MACs s->c", &result.macs_server_to_client);
    println!("\n  Notes:");
    for note in &result.notes {
        println!("    - {}", note.yellow());
    }
}

/// Per-address lines, shown when more than one address was probed.
fn render_ssh_addresses(result: &SshKexProbeResult) {
    if result.addresses.len() < 2 {
        return;
    }
    let agreement = if result.addresses_differ {
        "addresses DIFFER, worst shown above".yellow().bold()
    } else {
        "all answering addresses agree".normal()
    };
    println!(
        "  Addresses probed: {} ({agreement})",
        result.addresses.len()
    );
    for entry in &result.addresses {
        match (&entry.error, entry.hndl_exposure) {
            (None, Some(exposure)) => println!(
                "    - {}  HNDL {}  {}  preferred {}",
                entry.address,
                exposure.as_str(),
                entry.software.as_deref().unwrap_or("?"),
                entry.preferred_kex.as_deref().unwrap_or("(none)")
            ),
            (error, _) => {
                let status = if entry.family_unreachable {
                    "skipped (address family unreachable)".yellow()
                } else {
                    "not probed".red()
                };
                println!(
                    "    - {}  {status}  {}",
                    entry.address,
                    error.as_deref().unwrap_or("unknown error")
                );
            }
        }
    }
}

fn render_text(report: &PqcScanReport) {
    if let Some(result) = &report.ssh_config {
        render_ssh_config(result);
    }
    if let Some(result) = &report.vpn_config {
        render_vpn_config(result);
    }
    if let Some(result) = &report.source_code {
        render_source_code(result);
    }
    if let Some(result) = &report.ssh_host {
        render_ssh_host(result);
    }
}

#[async_trait]
impl Command for PqcScanCommand {
    fn name(&self) -> &'static str {
        "PqcScanCommand"
    }

    async fn execute(&self) -> Result<CommandExit> {
        if self.ssh_path.is_none()
            && self.vpn_path.is_none()
            && self.code_path.is_none()
            && self.ssh_probe.is_none()
        {
            // A usage error, like every other mode run without its required
            // input (`--scan-all-ips` without a target): explained on stderr,
            // exit 1. Exit 2 is the findings code, so clap's usage status
            // would tell scripts the scan found something.
            return Err(TlsError::InvalidInput {
                message: "pqc: nothing to scan; select --ssh, --vpn, --code or --ssh-host"
                    .to_string(),
            });
        }

        let report = self.collect().await?;
        if self.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            render_text(&report);
        }

        Ok(report.exit())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_probe_failures_get_safe_fixed_reasons() {
        let explain = |error: TlsError| ssh_probe_failure("host.test:22".into(), error).to_string();
        let addr = "192.0.2.1:22".parse().unwrap();
        let cases = [
            (TlsError::ConnectionRefused { addr }, "connection refused"),
            (
                TlsError::ConnectionTimeout {
                    duration: std::time::Duration::from_secs(1),
                    addr,
                },
                "timed out",
            ),
            (TlsError::Timeout { duration: None }, "timed out"),
            (
                TlsError::ConnectionClosed {
                    details: "raw".into(),
                },
                "closed the connection before the SSH key exchange",
            ),
            (
                TlsError::ProtocolNotSupported {
                    protocol: "SSH-<script>".into(),
                },
                "does not speak SSH 2.0",
            ),
            (
                TlsError::UnexpectedResponse {
                    details: "SOCKS5 proxy: proxy rejected the username/password".into(),
                },
                "SOCKS5 proxy: proxy rejected the username/password",
            ),
            (
                TlsError::UnexpectedResponse {
                    details: "Proxy CONNECT response: HTTP/1.1 407 secret-realm".into(),
                },
                "did not complete a valid SSH key exchange",
            ),
            (
                TlsError::Other("Failed to connect to SOCKS5 proxy: os detail".into()),
                "cannot connect to the SOCKS5 proxy",
            ),
            (
                TlsError::Other("Proxy connection failed: os detail".into()),
                "cannot connect through the proxy",
            ),
            (std::io::Error::other("os detail").into(), "network error"),
        ];
        for (error, reason) in cases {
            let message = explain(error);
            assert!(
                message.starts_with("SSH probe of host.test:22 failed: "),
                "{message}"
            );
            assert!(message.ends_with(reason), "{message}");
            for leaked in ["raw", "<script>", "secret-realm", "os detail"] {
                assert!(!message.contains(leaked), "{message}");
            }
        }
        let invalid = TlsError::InvalidInput {
            message: "bad".into(),
        };
        assert!(matches!(
            ssh_probe_failure("h".into(), invalid),
            TlsError::InvalidInput { .. }
        ));
        let other = ssh_probe_failure("h".into(), TlsError::Other("internal".into()));
        assert!(matches!(other, TlsError::Other(_)));
        let args = crate::Args::default();
        let label = |port| {
            build_ssh_probe(&args, "h.test", port)
                .unwrap()
                .target_label()
        };
        assert_eq!(label(Some(2222)), "h.test:2222");
        assert_eq!(label(None), "h.test");
    }

    #[test]
    fn multi_address_results_render_every_address() {
        let address = |address: &str, exposure: Option<&str>, error: Option<&str>| {
            serde_json::json!({
                "address": address, "software": "OpenSSH_9.9", "banner": "SSH-2.0-OpenSSH_9.9",
                "kex_algorithms": [], "pq_hybrid_kex": [], "hndl_exposure": exposure,
                "preferred_kex": null, "error": error, "duration_ms": 1
            })
        };
        let mut json = serde_json::json!({
            "host": "multi.example", "port": 22, "address": "192.0.2.2:22",
            "banner": "SSH-2.0-OpenSSH_9.9", "protocol_version": "2.0", "software": "OpenSSH_9.9",
            "comments": null, "pre_banner_lines": 0, "kex_algorithms": ["curve25519-sha256"],
            "server_host_key_algorithms": [], "ciphers_client_to_server": [],
            "ciphers_server_to_client": [], "macs_client_to_server": [], "macs_server_to_client": [],
            "compression_client_to_server": [], "compression_server_to_client": [],
            "pq_hybrid_kex": [], "classical_kex": ["curve25519-sha256"], "unrecognized_kex": [],
            "kex_extension_markers": [], "pq_hybrid_offered": false, "preferred_kex": null,
            "preferred_kex_is_pq_hybrid": false, "quantum_vulnerable_host_keys": [],
            "pqc_host_keys": [], "hndl_exposure": "high", "notes": ["n"], "duration_ms": 3,
            "addresses": [
                address("192.0.2.1:22", Some("partial"), None),
                address("192.0.2.2:22", Some("high"), None),
                address("[2001:db8::1]:22", None, Some("Connection refused")),
                address("[2001:db8::2]:22", None, None),
                serde_json::json!({"address": "[2001:db8::3]:22", "error": "No route to host",
                    "family_unreachable": true, "duration_ms": 0}),
            ],
            "addresses_differ": true, "failed_addresses": 2
        });
        for differ in [true, false] {
            json["addresses_differ"] = serde_json::Value::Bool(differ);
            let result: SshKexProbeResult = serde_json::from_value(json.clone()).unwrap();
            assert!(result.has_findings());
            let report = PqcScanReport {
                ssh_host: Some(result),
                ..PqcScanReport::default()
            };
            render_text(&report);
            // Unprobed addresses make the run an operational failure, which
            // outranks the findings of the addresses that answered.
            assert_eq!(report.exit().code(), CommandExit::OPERATIONAL_FAILURE);
        }
    }
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[test]
    fn ssh_config_audits_render_with_either_algorithm_list_empty() {
        for (quantum_vulnerable, pqc_safe) in [
            (
                vec!["diffie-hellman-group14-sha256".to_string()],
                Vec::new(),
            ),
            (Vec::new(), vec!["mlkem768x25519-sha256".to_string()]),
        ] {
            render_ssh_config(&SshScanResult {
                path: "sshd_config".to_string(),
                quantum_vulnerable,
                pqc_safe,
                score: 50,
                recommendations: Vec::new(),
            });
        }
    }

    #[test]
    fn empty_recommendations_print_nothing_and_do_not_panic() {
        render_recommendations(&[]);
        render_recommendations(&["rotate keys".to_string()]);
    }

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
    fn captured_log_writer_flushes_successfully() {
        let mut writer = CapturedLogWriter(Arc::new(Mutex::new(Vec::new())));

        writer
            .flush()
            .expect("in-memory writer flush should succeed");
    }

    #[test]
    fn configured_scans_log_duration_and_counts_without_recording_paths() {
        let directory = tempfile::tempdir().unwrap();
        let ssh_path = directory.path().join("private-ssh.conf");
        let vpn_path = directory.path().join("private-vpn.conf");
        let source_path = directory.path().join("private-source.rs");
        // A config without KexAlgorithms is judged against the OpenSSH
        // default list, whose classical exchanges are findings; this test is
        // about logging, so the config offers post-quantum exchanges only.
        std::fs::write(&ssh_path, "KexAlgorithms mlkem768x25519-sha256\n").unwrap();
        std::fs::write(&vpn_path, "").unwrap();
        std::fs::write(&source_path, "fn safe_example() {}\n").unwrap();
        let command = PqcScanCommand::new(
            Some(ssh_path.clone()),
            Some(vpn_path.clone()),
            Some(source_path.clone()),
        );
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedLog(output.clone()))
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        crate::test_tracing::with_subscriber(subscriber, || {
            assert!(
                runtime
                    .block_on(command.execute())
                    .expect("source scan should succeed")
                    .is_success()
            );
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(output.matches("pqc.scan.completed").count(), 3, "{output}");
        assert!(output.contains("ssh_config"), "{output}");
        assert!(output.contains("vpn_config"), "{output}");
        assert!(output.contains("source_code"), "{output}");
        assert!(output.contains("duration_ms"), "{output}");
        assert!(output.contains("findings_count"), "{output}");
        assert!(!output.contains(ssh_path.to_str().unwrap()), "{output}");
        assert!(!output.contains(vpn_path.to_str().unwrap()), "{output}");
        assert!(!output.contains(source_path.to_str().unwrap()), "{output}");
    }

    #[tokio::test]
    async fn test_pqc_scan_with_nothing_selected_is_a_usage_error() {
        let cmd = PqcScanCommand::new(None, None, None);
        let error = cmd
            .execute()
            .await
            .expect_err("nothing selected must not succeed");
        assert!(
            matches!(&error, TlsError::InvalidInput { message } if message.contains("--ssh-host")),
            "{error}"
        );
    }

    #[tokio::test]
    async fn test_pqc_scan_unreadable_path_returns_error() {
        let cmd = PqcScanCommand::new(
            Some(PathBuf::from("/nonexistent/cipherrun-pqc-test/ssh_config")),
            None,
            None,
        );
        cmd.execute()
            .await
            .expect_err("unreadable path should propagate scanner error");
    }

    fn pqc_args(ssh_host: Option<String>, json: bool) -> crate::Args {
        let mut args = crate::Args {
            subcommand: Some(CipherRunSubcommand::Pqc {
                ssh: None,
                vpn: None,
                code: None,
                ssh_host,
                ssh_port: None,
                json,
            }),
            ..Default::default()
        };
        args.network.allow_private = true;
        args
    }

    #[test]
    fn from_args_requires_the_pqc_subcommand() {
        let error = match PqcScanCommand::from_args(&crate::Args::default()) {
            Err(error) => error,
            Ok(_) => panic!("non-pqc args must be rejected"),
        };
        assert!(error.to_string().contains("pqc subcommand"));
    }

    #[test]
    fn from_args_validates_ssh_probe_network_and_timeouts() {
        let mut args = pqc_args(Some("127.0.0.1".to_string()), false);
        args.connection.connect_timeout = Some(3);
        args.connection.socket_timeout = Some(4);
        let command = PqcScanCommand::from_args(&args).expect("valid args");
        assert!(command.ssh_probe.is_some());

        for (mutate, needle) in [
            (
                (|args: &mut crate::Args| args.connection.connect_timeout = Some(0))
                    as fn(&mut crate::Args),
                "--connect-timeout",
            ),
            (
                |args: &mut crate::Args| args.connection.socket_timeout = Some(0),
                "--socket-timeout",
            ),
            (
                |args: &mut crate::Args| args.network.allow_cidrs = vec!["not-a-cidr".to_string()],
                "Invalid --allow-cidr",
            ),
        ] {
            let mut bad = pqc_args(Some("127.0.0.1".to_string()), false);
            mutate(&mut bad);
            let error = match PqcScanCommand::from_args(&bad) {
                Err(error) => error,
                Ok(_) => panic!("{needle} must be rejected"),
            };
            assert!(error.to_string().contains(needle), "{error}");
        }
    }

    async fn run_against(kex: &str, host_keys: &str, json: bool) -> CommandExit {
        use crate::pqc::scanners::ssh_kex_probe::tests::{fake_server, kexinit_server};
        let (port, _server) = fake_server(kexinit_server(kex, host_keys)).await;
        let args = pqc_args(Some(format!("127.0.0.1:{port}")), json);
        PqcScanCommand::from_args(&args)
            .unwrap()
            .execute()
            .await
            .expect("probe against fake server should succeed")
    }

    #[tokio::test]
    async fn ssh_host_probe_exit_code_follows_hndl_exposure() {
        use crate::pqc::scanners::ssh_kex_probe::tests::{HOST_KEYS, PQ_KEX};
        // A vulnerable server is a finding (2), not an operational failure
        // (1): exit 1 is kept for a probe that could not run.
        assert_eq!(
            run_against(PQ_KEX, HOST_KEYS, false).await.code(),
            CommandExit::FINDINGS_FAILURE
        );
        assert_eq!(
            run_against(PQ_KEX, HOST_KEYS, true).await.code(),
            CommandExit::FINDINGS_FAILURE
        );
        assert_eq!(
            run_against("curve25519-sha256", HOST_KEYS, false)
                .await
                .code(),
            CommandExit::FINDINGS_FAILURE
        );
        assert!(
            run_against("ext-info-s,mlkem768x25519-sha256", "ssh-mldsa65", false)
                .await
                .is_success()
        );
        assert!(
            !run_against("ext-info-s", "", false).await.is_success(),
            "no kex at all is High exposure"
        );
    }

    #[tokio::test]
    async fn ssh_host_probe_failure_propagates() {
        let mut args = pqc_args(Some("127.0.0.1:1".to_string()), false);
        args.network.allow_private = false;
        PqcScanCommand::from_args(&args)
            .unwrap()
            .execute()
            .await
            .expect_err("loopback without --allow-private must fail");
    }

    #[tokio::test]
    async fn findings_in_every_file_scanner_are_rendered_and_fail_the_run() {
        let directory = tempfile::tempdir().unwrap();
        let ssh_path = directory.path().join("sshd_config");
        let vpn_path = directory.path().join("wg0.conf");
        let code_path = directory.path().join("crypto.py");
        std::fs::write(
            &ssh_path,
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n",
        )
        .unwrap();
        std::fs::write(&vpn_path, "[Interface]\nPrivateKey = x\n").unwrap();
        std::fs::write(&code_path, "h = MD5(data)\nk = RSA.new(2048)\n").unwrap();
        for json in [false, true] {
            let mut command = PqcScanCommand::new(
                Some(ssh_path.clone()),
                Some(vpn_path.clone()),
                Some(code_path.clone()),
            );
            command.json = json;
            assert_eq!(
                command.execute().await.unwrap().code(),
                CommandExit::FINDINGS_FAILURE
            );
        }
    }

    #[tokio::test]
    async fn wireguard_with_preshared_keys_is_rendered_safe_and_passes() {
        let directory = tempfile::tempdir().unwrap();
        let vpn_path = directory.path().join("wg0.conf");
        std::fs::write(
            &vpn_path,
            "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nPresharedKey = z\n",
        )
        .unwrap();
        let command = PqcScanCommand::new(None, Some(vpn_path), None);
        assert!(command.execute().await.unwrap().is_success());
    }

    #[test]
    fn report_without_sections_has_no_findings() {
        assert!(!PqcScanReport::default().has_findings());
        assert!(PqcScanReport::default().exit().is_success());
    }

    #[test]
    fn test_pqc_scan_command_name() {
        let cmd = PqcScanCommand::new(None, None, None);
        assert_eq!(cmd.name(), "PqcScanCommand");
    }
}
