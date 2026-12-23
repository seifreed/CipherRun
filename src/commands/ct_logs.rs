// CtLogsCommand - Certificate Transparency logs streaming
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::{Command, CommandExit};
use crate::{Args, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use tracing::info;

/// CtLogsCommand handles Certificate Transparency logs streaming
///
/// This command is responsible for:
/// - Configuring CT log sources and indices
/// - Starting the CT log streamer
/// - Streaming certificates from CT logs
pub struct CtLogsCommand {
    args: Args,
}

impl CtLogsCommand {
    /// Create a new CtLogsCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }
}

fn parse_custom_indices(index_args: &[String]) -> Result<HashMap<String, u64>> {
    let mut custom_indices = HashMap::new();
    for index_str in index_args {
        // Log IDs are base64 and end in `=` padding, so the index follows the
        // last `=`.
        let Some((source, index_value)) = index_str.rsplit_once('=') else {
            crate::tls_bail!(
                "Invalid --ct-index format: {}. Expected SOURCE=INDEX",
                index_str
            );
        };
        let source = source.trim();
        if source.is_empty() {
            crate::tls_bail!("Invalid --ct-index source: source cannot be empty");
        }
        let index_value = index_value.trim();
        let index = index_value
            .parse::<u64>()
            .map_err(|_| crate::TlsError::InvalidInput {
                message: format!("Invalid index value for source {source}: {index_value}"),
            })?;
        if custom_indices.insert(source.to_string(), index).is_some() {
            crate::tls_bail!("Duplicate --ct-index source: {}", source);
        }
    }
    Ok(custom_indices)
}

#[async_trait]
impl Command for CtLogsCommand {
    async fn execute(&self) -> Result<CommandExit> {
        use crate::ct_logs::{CtConfig, CtStreamer};

        info!(
            event_name = "ct_log.command.started",
            start_from_beginning = self.args.ct_logs.beginning,
            batch_size = self.args.ct_logs.batch_size,
            poll_interval_seconds = self.args.ct_logs.poll_interval,
            custom_index_count = self.args.ct_logs.index.len(),
            "Starting CT logs streaming mode"
        );

        let custom_indices = parse_custom_indices(&self.args.ct_logs.index)?;

        // Build configuration
        let config = CtConfig {
            start_from_beginning: self.args.ct_logs.beginning,
            custom_indices,
            poll_interval: std::time::Duration::from_secs(self.args.ct_logs.poll_interval),
            batch_size: self.args.ct_logs.batch_size,
            json_output: self.args.ct_logs.json,
            silent: self.args.ct_logs.silent,
        };

        // Create and start streamer
        let mut streamer = CtStreamer::new(config).await?;
        if let Some(monitor_config_path) = &self.args.ct_logs.monitor_config {
            #[cfg(not(feature = "monitoring"))]
            let _ = monitor_config_path;
            #[cfg(not(feature = "monitoring"))]
            return Err(crate::TlsError::ConfigError {
                message: "CT monitoring sink requires the `monitoring` feature".to_string(),
            });
            #[cfg(feature = "monitoring")]
            {
                use crate::monitor::{MonitorConfig, MonitorDaemon};
                let monitor_config = MonitorConfig::from_file(monitor_config_path)?;
                let daemon = std::sync::Arc::new(MonitorDaemon::new(monitor_config).await?);
                let sink: std::sync::Arc<dyn crate::ct_logs::CtEntrySink> = daemon.clone();
                tokio::select! {
                    result = streamer.start_with_sink(Some(sink)) => {
                        daemon.stop();
                        result?;
                    }
                    result = daemon.start() => {
                        streamer.stop();
                        result?;
                    }
                }
            }
        } else {
            streamer.start().await?;
        }

        Ok(CommandExit::success())
    }

    fn name(&self) -> &'static str {
        "CtLogsCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;

    #[test]
    fn test_ct_logs_command_name() {
        let args = Args::default();
        let cmd = CtLogsCommand::new(args);
        assert_eq!(cmd.name(), "CtLogsCommand");
    }

    #[test]
    fn test_parse_custom_indices() {
        let indices =
            parse_custom_indices(&[" google = 123 ".to_string(), "cloudflare=67890".to_string()])
                .expect("indices should parse");

        assert_eq!(indices.get("google"), Some(&123));
        assert_eq!(indices.get("cloudflare"), Some(&67890));

        let log_id = "yzj3FYl8hKFEX1vB3fvJbvKaWc1HCmkFhbDLFMMUWOc=";
        let indices = parse_custom_indices(&[format!("{log_id}=5")])
            .expect("a base64 log ID with padding should parse");
        assert_eq!(indices.get(log_id), Some(&5));
    }

    #[test]
    fn test_parse_custom_indices_rejects_invalid_inputs() {
        for (case, args, expected) in [
            ("invalid format", vec!["google:123"], "google:123"),
            ("empty source", vec!["=123"], "source cannot be empty"),
            ("invalid value", vec!["google=abc"], "Invalid index value"),
            (
                "duplicate source",
                vec!["google=1", "google=2"],
                "Duplicate --ct-index source",
            ),
        ] {
            let args = args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
            let err = parse_custom_indices(&args).expect_err(case);
            assert!(err.to_string().contains(expected), "{case}");
        }
    }

    #[tokio::test]
    async fn execute_rejects_invalid_index_before_starting_streamer() {
        let mut args = Args::default();
        args.ct_logs.index = vec!["invalid".to_string()];

        let error = CtLogsCommand::new(args)
            .execute()
            .await
            .expect_err("invalid indices should fail before network streaming starts");

        assert!(error.to_string().contains("Invalid --ct-index format"));
    }
}
