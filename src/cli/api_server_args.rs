// REST API server configuration arguments
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use clap::Args;
use std::path::PathBuf;

/// REST API server configuration
///
/// This struct contains all arguments related to the REST API server mode,
/// including host/port binding, concurrency limits, and OpenAPI/Swagger UI.
#[derive(Args, Debug, Clone, Default)]
pub struct ApiServerArgs {
    /// Start REST API server mode
    #[arg(long = "serve", id = "api_enable")]
    pub enable: bool,

    /// Run a standalone worker against the database-backed job queue
    #[arg(long = "worker", id = "worker_enable")]
    pub worker: bool,

    /// API server host address (overrides config file; default: 127.0.0.1)
    #[arg(long = "api-host", value_name = "HOST", id = "api_host")]
    pub host: Option<String>,

    /// API server port (overrides config file; default: 8080)
    #[arg(long = "api-port", value_name = "PORT", id = "api_port")]
    pub port: Option<u16>,

    /// API configuration file (TOML format)
    #[arg(long = "api-config", value_name = "FILE", id = "api_config")]
    pub config: Option<PathBuf>,

    /// Maximum concurrent scans (overrides config file; default: 10)
    #[arg(long = "api-max-concurrent", value_name = "NUM")]
    pub max_concurrent: Option<usize>,

    /// Enable Swagger UI documentation
    #[arg(long = "api-swagger")]
    pub swagger: bool,

    /// Generate example API configuration file
    #[arg(
        long = "api-config-example",
        value_name = "FILE",
        id = "api_config_example"
    )]
    pub config_example: Option<PathBuf>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: ApiServerArgs,
    }

    #[test]
    fn test_api_server_args_defaults_from_clap() {
        let parsed = TestCli::parse_from(["test"]);
        let args = parsed.args;

        assert!(!args.enable);
        assert!(!args.worker);
        // No flag => None, so the config file (or ApiConfig::default()) wins.
        assert_eq!(args.host, None);
        assert_eq!(args.port, None);
        assert!(args.config.is_none());
        assert_eq!(args.max_concurrent, None);
        assert!(!args.swagger);
        assert!(args.config_example.is_none());
    }

    #[test]
    fn test_api_server_args_custom_host_port() {
        let parsed = TestCli::parse_from(["test", "--api-host", "127.0.0.1", "--api-port", "9090"]);
        let args = parsed.args;

        assert_eq!(args.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(args.port, Some(9090));
    }
}
