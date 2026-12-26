// MonitorCommand - Certificate monitoring daemon
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::{Command, CommandExit};
use crate::application::HostPortInput;
use crate::{Args, Result};
use async_trait::async_trait;
use tracing::info;

/// MonitorCommand handles certificate monitoring operations
///
/// This command is responsible for:
/// - Testing alert channels (--test-alert)
/// - Starting the monitoring daemon (--monitor)
/// - Loading monitoring configuration
/// - Loading domains to monitor from file or CLI
pub struct MonitorCommand {
    args: Args,
}

impl MonitorCommand {
    /// Create a new MonitorCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }

    fn load_monitor_config(&self) -> Result<crate::monitor::MonitorConfig> {
        use crate::monitor::MonitorConfig;

        if let Some(config_path) = &self.args.monitoring.config {
            MonitorConfig::from_file(config_path)
        } else {
            Ok(MonitorConfig::default())
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn print_alert_test_results(&self, results: Vec<(String, Result<()>)>) {
        println!("\nAlert Channel Tests:");
        println!("{}", "=".repeat(80));

        if results.is_empty() {
            println!("No alert channels configured");
        } else {
            for (channel_name, result) in results {
                let status = if result.is_ok() { "✓" } else { "✗" };
                let message = alert_test_message(&result);
                println!("  {} {} - {}", status, channel_name, message);
            }
        }
        println!();
    }

    async fn handle_test_alerts(
        &self,
        monitor_config: crate::monitor::MonitorConfig,
    ) -> Result<CommandExit> {
        use crate::monitor::MonitorDaemon;

        #[rustfmt::skip]
        info!(event_name = "monitor.alert_test.started", "Testing alert channels");
        let daemon = MonitorDaemon::new(monitor_config).await?;
        let results = daemon.test_alerts().await;
        // A failed channel is an operational failure, so scripts and service
        // pre-start checks can rely on the exit code, not on parsing output.
        let exit = if results.iter().any(|(_, result)| result.is_err()) {
            CommandExit::failure(CommandExit::OPERATIONAL_FAILURE)
        } else {
            CommandExit::success()
        };
        self.print_alert_test_results(results);

        Ok(exit)
    }

    async fn load_domains_from_file(&self, daemon: &crate::monitor::MonitorDaemon) -> Result<()> {
        if let Some(domains_file) = &self.args.monitoring.domains_file {
            daemon.load_domains(domains_file).await?;
        }

        Ok(())
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn add_single_domain(
        &self,
        daemon: &crate::monitor::MonitorDaemon,
        default_interval_seconds: u64,
    ) -> Result<()> {
        use crate::monitor::MonitoredDomain;

        if let Some(domain_str) = &self.args.monitoring.domain {
            let parsed = HostPortInput::parse_with_default_port_and_private(
                domain_str,
                443,
                daemon.permits_private_targets(),
            )?;
            let domain = MonitoredDomain::new(parsed.hostname, parsed.port)
                .with_interval(default_interval_seconds);
            daemon.add_domain(domain).await?;
        }

        Ok(())
    }

    async fn prepare_monitor(
        &self,
        monitor_config: crate::monitor::MonitorConfig,
    ) -> Result<crate::monitor::MonitorDaemon> {
        use crate::monitor::MonitorDaemon;

        let default_interval_seconds = monitor_config.monitor.default_interval_seconds;
        let daemon =
            configure_monitor_checks(MonitorDaemon::new(monitor_config).await?, &self.args)?;
        self.load_domains_from_file(&daemon).await?;
        self.add_single_domain(&daemon, default_interval_seconds)
            .await?;
        Ok(daemon)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn handle_monitor_start(
        &self,
        monitor_config: crate::monitor::MonitorConfig,
    ) -> Result<CommandExit> {
        #[rustfmt::skip]
        info!(event_name = "monitor.command.started", "Starting certificate monitoring daemon");

        let daemon = self.prepare_monitor(monitor_config).await?;
        // The inventory is fixed at startup, so an empty one would run a
        // daemon that never checks anything; like any mode without its
        // input, that is a usage error.
        if daemon.stats().await.total_domains == 0 {
            return Err(crate::TlsError::InvalidInput {
                message: "--monitor has no domain to monitor: pass --monitor-domain HOST[:PORT] or a --monitor-domains file with at least one entry".to_string(),
            });
        }
        daemon.start().await?;

        Ok(CommandExit::success())
    }
}

/// Apply the network and trust flags the monitor's certificate checks honour
/// (`-4`/`-6`, `--resolvers`, `--allow-private`, `--allow-cidr`, `--add-ca`,
/// `--phone-out`). `--monitor` and the CT-fed monitor (`--ct-logs
/// --ct-monitor-config`) both build their daemon through here, so their checks
/// follow the same settings.
pub(crate) fn configure_monitor_checks(
    daemon: crate::monitor::MonitorDaemon,
    args: &Args,
) -> Result<crate::monitor::MonitorDaemon> {
    let network = args.network.to_scan_request_network()?;
    daemon
        .with_target_network(network)
        .with_validation(crate::monitor::MonitorValidation {
            additional_ca: args.tls.add_ca.clone(),
            phone_out: args.tls.phone_out,
        })
}

fn alert_test_message(result: &Result<()>) -> String {
    match result {
        Ok(()) => "Success".to_string(),
        Err(error) => format!(
            "Failed: {} (error_code={})",
            alert_failure_reason(error),
            error.observability_code()
        ),
    }
}

/// Why a channel test failed, without the remote response body or the
/// request URL (a Slack/Teams webhook URL is itself the credential).
fn alert_failure_reason(error: &crate::TlsError) -> String {
    match error {
        crate::TlsError::HttpError { status, .. } => format!("HTTP {status}"),
        crate::TlsError::RequestError(error) if error.is_timeout() => {
            "request timed out".to_string()
        }
        crate::TlsError::RequestError(error) if error.is_connect() => {
            "connection failed".to_string()
        }
        crate::TlsError::RequestError(_) => "request failed".to_string(),
        // CipherRun's own text (SMTP errors with the relay's reply, webhook
        // target checks); escaped so a relay reply cannot drive the terminal.
        other => crate::certificates::parser::extraction::escape_control_chars(&other.to_string()),
    }
}

#[async_trait]
impl Command for MonitorCommand {
    async fn execute(&self) -> Result<CommandExit> {
        let monitor_config = self.load_monitor_config()?;

        if self.args.monitoring.test_alert {
            return self.handle_test_alerts(monitor_config).await;
        }

        if self.args.monitoring.enable {
            return self.handle_monitor_start(monitor_config).await;
        }

        Ok(CommandExit::success())
    }

    fn name(&self) -> &'static str {
        "MonitorCommand"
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
    fn test_monitor_command_name() {
        let cmd = MonitorCommand::new(Args::default());
        assert_eq!(cmd.name(), "MonitorCommand");
    }

    #[tokio::test]
    async fn monitor_start_reports_invalid_configuration() {
        use tracing::instrument::WithSubscriber;

        let config = crate::monitor::MonitorConfig {
            monitor: crate::monitor::config::MonitorSettings {
                max_concurrent_scans: 0,
                ..Default::default()
            },
        };
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedLog(output.clone()))
            .finish();

        let error = MonitorCommand::new(Args::default())
            .handle_monitor_start(config)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect_err("invalid monitor configuration must stop startup");

        assert!(error.to_string().contains("max_concurrent_scans"));

        let events: Vec<serde_json::Value> = String::from_utf8(output.lock().unwrap().clone())
            .expect("captured logs should be UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("log event should be valid JSON"))
            .collect();
        assert_eq!(events[0]["fields"]["event_name"], "monitor.command.started");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "monitor.initialization.failed"
        );
        assert_eq!(events[1]["fields"]["stage"], "configuration_validation");
    }

    #[test]
    fn alert_test_message_does_not_expose_remote_error_body() {
        let error = crate::TlsError::HttpError {
            status: 503,
            details: "token=do-not-print\ninjected=true".to_string(),
        };

        let message = alert_test_message(&Err(error));

        assert_eq!(message, "Failed: HTTP 503 (error_code=http_error)");
        assert!(!message.contains("do-not-print"));
        assert!(!message.contains("injected=true"));
    }

    #[tokio::test]
    async fn alert_test_message_explains_the_failure_without_the_url() {
        // Only "Failed (error_code=other)" was printed, so a relay without
        // AUTH, a refused webhook or a private webhook address all looked
        // the same.
        let smtp = crate::TlsError::Other(
            "Failed to send email: permanent error (535): bad credentials\x1b[2J".to_string(),
        );
        assert_eq!(
            alert_test_message(&Err(smtp)),
            "Failed: Failed to send email: permanent error (535): bad credentials\\1B[2J (error_code=other)"
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let refused = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!(
                "http://127.0.0.1:{closed_port}/services/T0/B0/secret-token"
            ))
            .send()
            .await
            .expect_err("nothing listens on the port");
        let message = alert_test_message(&Err(crate::TlsError::RequestError(refused)));
        assert_eq!(
            message,
            "Failed: connection failed (error_code=request_error)"
        );

        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_address = silent.local_addr().unwrap();
        let timed_out = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(200))
            .build()
            .unwrap()
            .post(format!("http://{silent_address}/secret-token"))
            .send()
            .await
            .expect_err("the server never answers");
        drop(silent);
        let message = alert_test_message(&Err(crate::TlsError::RequestError(timed_out)));
        assert_eq!(
            message,
            "Failed: request timed out (error_code=request_error)"
        );

        let invalid = reqwest::Client::new()
            .get("http://example.com/secret-token")
            .header("bad\nheader", "value")
            .build()
            .expect_err("invalid header name");
        let message = alert_test_message(&Err(crate::TlsError::RequestError(invalid)));
        assert!(message.starts_with("Failed: request failed"), "{message}");
    }

    #[test]
    fn alert_test_message_reports_success() {
        assert_eq!(alert_test_message(&Ok(())), "Success");
    }

    #[test]
    fn alert_test_results_print_success_and_safe_failure_messages() {
        let command = MonitorCommand::new(Args::default());
        let error = crate::TlsError::HttpError {
            status: 503,
            details: "secret response body".to_string(),
        };

        command.print_alert_test_results(vec![
            ("working".to_string(), Ok(())),
            ("unavailable".to_string(), Err(error)),
        ]);
    }

    #[tokio::test]
    async fn test_monitor_command_noop_without_flags() {
        let args = Args::default();
        let cmd = MonitorCommand::new(args);
        cmd.execute().await.expect("no-op should succeed");
    }

    #[tokio::test]
    async fn test_alert_mode_succeeds_without_configured_channels() {
        let mut args = Args::default();
        args.monitoring.test_alert = true;

        let exit = MonitorCommand::new(args)
            .execute()
            .await
            .expect("testing an empty alert configuration should succeed");
        assert!(exit.is_success());
    }

    #[tokio::test]
    async fn test_alert_mode_exits_with_operational_failure_when_a_channel_fails() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = crate::monitor::MonitorConfig::default();
        config.monitor.alerts.webhook = Some(crate::monitor::config::WebhookConfig {
            enabled: true,
            url: format!("http://127.0.0.1:{closed_port}/alerts"),
            headers: Default::default(),
            send_resolved: None,
        });
        let mut args = Args::default();
        args.monitoring.test_alert = true;

        let exit = MonitorCommand::new(args)
            .handle_test_alerts(config)
            .await
            .expect("a failed channel is reported, not raised");

        assert_eq!(exit.code(), CommandExit::OPERATIONAL_FAILURE);
    }

    #[tokio::test]
    async fn domain_sources_load_from_file_and_command_line() {
        let directory = tempfile::tempdir().unwrap();
        let domains_file = directory.path().join("domains.txt");
        std::fs::write(&domains_file, "mail.example.net 5m\n").unwrap();
        let mut args = Args::default();
        args.monitoring.domains_file = Some(domains_file);
        args.monitoring.domain = Some("example.com:8443".to_string());
        let command = MonitorCommand::new(args);
        let daemon = command
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .unwrap();

        assert_eq!(daemon.stats().await.total_domains, 2);
    }

    #[tokio::test]
    async fn domain_sources_allow_no_command_line_domain() {
        let command = MonitorCommand::new(Args::default());
        let daemon = command
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .expect("an empty domain inventory should be valid");

        assert_eq!(daemon.stats().await.total_domains, 0);
    }

    #[tokio::test]
    async fn monitor_start_refuses_an_empty_inventory() {
        let directory = tempfile::tempdir().unwrap();
        let domains_file = directory.path().join("domains.txt");
        std::fs::write(&domains_file, "# nothing yet\n").unwrap();
        for domains_file in [None, Some(domains_file)] {
            let mut args = Args::default();
            args.monitoring.enable = true;
            args.monitoring.domains_file = domains_file;
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                MonitorCommand::new(args).execute(),
            )
            .await
            .expect("an empty inventory must not start an idle daemon")
            .expect_err("an empty inventory is a usage error");
            assert!(
                matches!(&error, crate::TlsError::InvalidInput { message } if message.contains("no domain to monitor")),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn an_unreadable_add_ca_stops_the_monitor_before_it_starts() {
        let mut args = Args::default();
        args.tls.add_ca = Some(std::path::PathBuf::from(
            "/nonexistent/cipherrun-monitor-root.pem",
        ));
        let err = MonitorCommand::new(args)
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .err()
            .expect("an unreadable --add-ca must fail preparation");
        assert!(
            err.to_string().contains("Invalid additional CA path"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn domain_sources_propagate_file_and_input_errors() {
        let mut args = Args::default();
        args.monitoring.domains_file = Some(std::path::PathBuf::from("missing-domains.txt"));
        let command = MonitorCommand::new(args);
        assert!(
            command
                .prepare_monitor(crate::monitor::MonitorConfig::default())
                .await
                .is_err()
        );

        let mut args = Args::default();
        args.monitoring.domain = Some("invalid host".to_string());
        let command = MonitorCommand::new(args);
        let err = command
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .err()
            .expect("invalid domain input should fail preparation");
        assert!(err.to_string().contains("Invalid"));
    }

    #[tokio::test]
    async fn monitor_passes_network_options_to_the_daemon() {
        let mut args = Args::default();
        args.network.allow_private = true;
        args.network.allow_cidrs = vec!["10.0.0.0/8".to_string()];
        args.network.ipv6_only = true;
        args.network.resolvers = vec!["192.0.2.53".to_string()];
        let daemon = MonitorCommand::new(args)
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .expect("private opt-ins should be accepted");
        assert!(daemon.target_network().allow_private);
        assert_eq!(daemon.target_network().allow_cidrs.len(), 1);
        assert!(daemon.target_network().ipv6_only);
        assert_eq!(daemon.target_network().resolvers, ["192.0.2.53"]);

        let directory = tempfile::tempdir().unwrap();
        let domains_file = directory.path().join("domains.txt");
        std::fs::write(&domains_file, "files.corp.internal\n").unwrap();
        let mut args = Args::default();
        args.network.allow_cidrs = vec!["10.0.0.0/8".to_string()];
        args.monitoring.domains_file = Some(domains_file);
        args.monitoring.domain = Some("intranet.example.internal".to_string());
        let daemon = MonitorCommand::new(args)
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .expect("private opt-ins should admit private hostnames, like a scan");
        assert_eq!(daemon.stats().await.total_domains, 2);

        let mut args = Args::default();
        args.monitoring.domain = Some("intranet.example.internal".to_string());
        let err = MonitorCommand::new(args)
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .err()
            .expect("private hostnames still need an opt-in");
        assert!(err.to_string().contains("Private/local hostnames"));

        let mut args = Args::default();
        args.network.allow_cidrs = vec!["not-a-cidr".to_string()];
        let err = MonitorCommand::new(args)
            .prepare_monitor(crate::monitor::MonitorConfig::default())
            .await
            .err()
            .expect("an invalid --allow-cidr should fail preparation");
        assert!(err.to_string().contains("--allow-cidr"));
    }

    #[tokio::test]
    async fn monitor_start_propagates_domain_inventory_load_failure() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let mut args = Args::default();
        args.monitoring.enable = true;
        args.monitoring.domains_file = Some(directory.path().join("missing-domains.txt"));

        let error = MonitorCommand::new(args)
            .execute()
            .await
            .expect_err("monitor startup should propagate domain inventory failures");

        assert!(matches!(error, crate::TlsError::FileSystemError { .. }));
    }

    #[test]
    fn test_load_monitor_config_rejects_invalid_file() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        std::fs::write(
            &path,
            r#"
[monitor]
default_interval_seconds = 0
max_concurrent_scans = 1
"#,
        )
        .expect("test assertion should succeed");

        let mut args = Args::default();
        args.monitoring.config = Some(path);
        let cmd = MonitorCommand::new(args);
        let err = cmd
            .load_monitor_config()
            .expect_err("invalid monitor config should fail");

        assert!(err.to_string().contains("default_interval_seconds"));
    }

    #[test]
    fn test_load_monitor_config_reads_valid_file() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        std::fs::write(
            &path,
            "[monitor]\ndefault_interval_seconds = 600\nmax_concurrent_scans = 2\n",
        )
        .expect("test assertion should succeed");

        let mut args = Args::default();
        args.monitoring.config = Some(path);
        let config = MonitorCommand::new(args)
            .load_monitor_config()
            .expect("valid monitor config should load");

        assert_eq!(config.monitor.default_interval_seconds, 600);
        assert_eq!(config.monitor.max_concurrent_scans, 2);
    }
}
