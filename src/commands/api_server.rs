// ApiServerCommand - REST API server mode
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use super::{Command, CommandExit};
use crate::{Args, Result};
use async_trait::async_trait;
use tracing::info;

/// Default port when neither a config file nor `--api-port` is given.
const DEFAULT_API_PORT: u16 = 8080;
/// Default concurrency when neither a config file nor `--api-max-concurrent` is given.
const DEFAULT_API_MAX_CONCURRENT: usize = 10;

/// Apply CLI arguments on top of a loaded API config.
///
/// CLI flags override the config file, but only when the user actually
/// supplied them; otherwise the clap defaults would silently clobber the
/// host/port/concurrency read from `--api-config`. When no config file was
/// loaded, keep `ApiConfig::default()` for host so the common `--serve`
/// invocation binds to localhost unless the user explicitly exposes it.
fn apply_cli_overrides(
    config: &mut crate::api::ApiConfig,
    args: &crate::cli::ApiServerArgs,
    has_config_file: bool,
) {
    if let Some(host) = &args.host {
        config.host = host.clone();
    }
    if let Some(port) = args.port {
        config.port = port;
    } else if !has_config_file {
        config.port = DEFAULT_API_PORT;
    }
    if let Some(max_concurrent) = args.max_concurrent {
        config.max_concurrent_scans = max_concurrent;
    } else if !has_config_file {
        config.max_concurrent_scans = DEFAULT_API_MAX_CONCURRENT;
    }
    config.enable_swagger = args.swagger || config.enable_swagger;
}

fn load_effective_api_config(args: &Args) -> Result<crate::api::ApiConfig> {
    // A missing --api-config is the user's command line, so it is
    // InvalidInput: the CLI shows that message on stderr, while a ConfigError
    // only shows its error code and would hide how to get credentials.
    let Some(config_path) = &args.api_server.config else {
        return Err(crate::error::TlsError::InvalidInput {
            message: "Refusing to start: no API credentials configured. Generate a configuration with --api-config-example <FILE>, then start with --api-config <FILE>.".to_string(),
        });
    };
    let has_config_file = true;
    let mut config = crate::api::ApiConfig::from_file_unvalidated(config_path)?;

    apply_cli_overrides(&mut config, &args.api_server, has_config_file);
    config.validate()?;
    Ok(config)
}

/// ApiServerCommand handles REST API server mode
///
/// This command is responsible for:
/// - Loading API configuration from file or CLI arguments
/// - Creating and configuring the API server
/// - Starting the server and handling requests
pub struct ApiServerCommand {
    args: Args,
}

impl ApiServerCommand {
    /// Create a new ApiServerCommand with the given arguments
    pub fn new(args: Args) -> Self {
        Self { args }
    }

    /// Build the database pool from `--db-config`, running migrations so the
    /// schema is present, and start the `[retention]` sweep (at startup and
    /// then hourly). The pool is `None` when no database config was supplied,
    /// in which case the server runs without persistence.
    async fn load_db_pool(&self) -> Result<ServerDatabase> {
        let Some(db_config_path) = &self.args.database.config else {
            return Ok(ServerDatabase {
                pool: None,
                _retention: None,
            });
        };

        let config = crate::db::DatabaseConfig::from_file(db_config_path)?;
        let pool = crate::db::DatabasePool::new(&config.database).await?;
        crate::db::run_migrations(&pool).await?;
        let retention = crate::db::history::spawn_retention_task(
            crate::db::CipherRunDatabase::from_pool(pool.clone()),
            config.retention,
            crate::db::history::RETENTION_SWEEP_INTERVAL,
        );

        let event_name = "api_server.persistence.enabled";
        let message = "API server database persistence enabled";
        info!(event_name, "{message}");

        Ok(ServerDatabase {
            pool: Some(std::sync::Arc::new(pool)),
            _retention: retention,
        })
    }
}

/// Database attached to the API server. Keeping it alive keeps the
/// retention sweep running; dropping it stops the sweep.
struct ServerDatabase {
    pool: Option<std::sync::Arc<crate::db::DatabasePool>>,
    _retention: Option<crate::db::history::RetentionTask>,
}

#[async_trait]
impl Command for ApiServerCommand {
    async fn execute(&self) -> Result<CommandExit> {
        use crate::api::ApiServer;

        info!(
            event_name = "api_server.starting",
            "Starting CipherRun API server"
        );

        let config = load_effective_api_config(&self.args)?;

        // Attach a database pool when --db-config was supplied, so the
        // history/certificate-inventory/stats endpoints are backed by storage
        // instead of permanently returning 503.
        let database = self.load_db_pool().await?;

        // Create and run server
        let server = ApiServer::with_db_pool_and_config_path(
            config,
            database.pool.clone(),
            self.args.api_server.config.clone(),
        )?;
        server.run().await?;

        Ok(CommandExit::success())
    }

    fn name(&self) -> &'static str {
        "ApiServerCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    const INVALID_API_CONFIG: &str = r#"
host = "127.0.0.1"
port = 8080
max_concurrent_scans = 0
enable_cors = false
rate_limit_per_minute = 100
max_body_size = 1048576
request_timeout_seconds = 300
ws_ping_interval_seconds = 30
job_queue_capacity = 1000
enable_swagger = true

[[credentials]]
key_id = "test-key"
secret_hash = "sha256:62af8704764faf8ea82fc61ce9c4c3908b6cb97d463a634e9e587d7c885db0ef"
principal_id = "test-user"
tenant_id = "test-tenant"
permission = "User"
created_at = "2026-01-01T00:00:00Z"
active = true
"#;

    fn write_invalid_api_config(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("api.toml");
        std::fs::write(&path, INVALID_API_CONFIG).expect("config should be written");
        path
    }

    #[test]
    fn test_api_server_command_name() {
        let args = Args::default();
        let cmd = ApiServerCommand::new(args);
        assert_eq!(cmd.name(), "ApiServerCommand");
    }

    #[test]
    fn test_load_db_pool_enables_sqlite_persistence_and_migrations() {
        let dir = tempfile::tempdir().expect("temporary database directory should be created");
        let config_path = dir.path().join("db.toml");
        let database_path = dir.path().join("scans.db");
        std::fs::write(
            &config_path,
            format!(
                "[database]\ntype = \"sqlite\"\npath = {:?}\n",
                database_path.to_string_lossy()
            ),
        )
        .expect("database config should be written");

        let args = Args {
            database: crate::cli::DatabaseArgs {
                config: Some(config_path),
                ..Default::default()
            },
            ..Default::default()
        };
        let command = ApiServerCommand::new(args);
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime should be created");

        let pool = crate::test_tracing::with_subscriber(subscriber, || {
            runtime.block_on(command.load_db_pool())
        })
        .expect("SQLite database should initialize and migrate")
        .pool
        .expect("configured database should enable persistence");

        assert!(database_path.exists());
        assert!(matches!(pool.as_ref(), crate::db::DatabasePool::Sqlite(_)));
        CapturedWriter(output.clone())
            .flush()
            .expect("captured logs should flush");
        let output = String::from_utf8(output.lock().unwrap().clone())
            .expect("captured logs should be valid UTF-8");
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("log event should be valid JSON"))
            .collect();
        let event = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "api_server.persistence.enabled")
            .expect("persistence startup event should be captured");
        assert_eq!(
            event["fields"]["message"],
            "API server database persistence enabled"
        );
    }

    #[test]
    fn test_config_file_host_port_preserved_when_no_cli_flags() {
        let mut config = crate::api::ApiConfig {
            host: "192.168.1.5".to_string(),
            port: 18090,
            max_concurrent_scans: 3,
            ..crate::api::ApiConfig::default()
        };

        // No CLI flags => config-file values must survive (regression: clap
        // defaults used to overwrite them with 0.0.0.0:8080).
        let args = crate::cli::ApiServerArgs::default();
        apply_cli_overrides(&mut config, &args, true);

        assert_eq!(config.host, "192.168.1.5");
        assert_eq!(config.port, 18090);
        assert_eq!(config.max_concurrent_scans, 3);
    }

    #[test]
    fn test_cli_flags_override_config_file() {
        let mut config = crate::api::ApiConfig {
            host: "192.168.1.5".to_string(),
            port: 18090,
            ..crate::api::ApiConfig::default()
        };

        let args = crate::cli::ApiServerArgs {
            host: Some("10.0.0.1".to_string()),
            port: Some(9999),
            ..Default::default()
        };
        apply_cli_overrides(&mut config, &args, true);

        assert_eq!(config.host, "10.0.0.1");
        assert_eq!(config.port, 9999);
    }

    #[test]
    fn test_no_config_no_flags_keeps_secure_api_default_host() {
        let mut config = crate::api::ApiConfig::default();
        let args = crate::cli::ApiServerArgs::default();
        apply_cli_overrides(&mut config, &args, false);

        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, DEFAULT_API_PORT);
        assert_eq!(config.max_concurrent_scans, DEFAULT_API_MAX_CONCURRENT);
    }

    #[test]
    fn test_cli_overrides_apply_before_effective_config_validation() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = write_invalid_api_config(&dir);

        let args = Args {
            api_server: crate::cli::ApiServerArgs {
                config: Some(path),
                max_concurrent: Some(2),
                ..Default::default()
            },
            ..Default::default()
        };
        let config =
            load_effective_api_config(&args).expect("CLI override should make config valid");

        crate::api::ApiServer::new(config).expect("effective config should validate");
    }

    #[test]
    fn test_effective_api_config_rejects_invalid_config_before_server_start() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = write_invalid_api_config(&dir);

        let args = Args {
            api_server: crate::cli::ApiServerArgs {
                config: Some(path),
                ..Default::default()
            },
            ..Default::default()
        };
        let err =
            load_effective_api_config(&args).expect_err("invalid effective config should fail");

        assert!(err.to_string().contains("max_concurrent_scans"));
    }

    #[test]
    fn test_effective_api_config_requires_credentials_file() {
        let err = load_effective_api_config(&Args::default())
            .expect_err("server must not bootstrap an inaccessible random credential");

        assert!(err.to_string().contains("no API credentials configured"));
        assert!(err.to_string().contains("--api-config-example"));
        // InvalidInput is the variant the CLI explains on stderr; a
        // ConfigError would leave the user with only an error code.
        assert!(
            matches!(&err, crate::error::TlsError::InvalidInput { message } if message.contains("--api-config <FILE>")),
            "missing credentials must be a user-facing error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn execute_rejects_missing_credentials_before_server_startup() {
        let command = ApiServerCommand::new(Args::default());

        let error = command
            .execute()
            .await
            .expect_err("API server startup requires an explicit credentials file");

        assert!(error.to_string().contains("no API credentials configured"));
    }

    #[tokio::test]
    async fn database_pool_is_optional_when_no_database_config_is_supplied() {
        let command = ApiServerCommand::new(Args::default());

        assert!(
            command
                .load_db_pool()
                .await
                .expect("server should run without persistence")
                .pool
                .is_none()
        );
    }

    #[tokio::test]
    async fn database_pool_loads_sqlite_config_and_runs_migrations() {
        let directory = tempfile::tempdir().expect("temp directory should be created");
        let database_path = directory.path().join("api-server.sqlite");
        let config_path = directory.path().join("database.toml");
        let config = crate::db::Config {
            database: crate::db::DatabaseConfig::sqlite(database_path),
            retention: None,
        };
        std::fs::write(
            &config_path,
            toml::to_string(&config).expect("database config should serialize"),
        )
        .expect("database config should be written");
        let command = ApiServerCommand::new(Args {
            database: crate::cli::DatabaseArgs {
                config: Some(config_path),
                ..Default::default()
            },
            ..Args::default()
        });

        let pool = command
            .load_db_pool()
            .await
            .expect("SQLite database should initialize and migrate")
            .pool
            .expect("configured database should produce a pool");
        assert!(matches!(pool.as_ref(), crate::db::DatabasePool::Sqlite(_)));
    }

    #[tokio::test]
    async fn database_pool_rejects_malformed_config_before_connecting() {
        let directory = tempfile::tempdir().expect("temp directory should be created");
        let config_path = directory.path().join("database.toml");
        std::fs::write(&config_path, "[database]\ntype = \"sqlite\"\n")
            .expect("database config should be written");
        let command = ApiServerCommand::new(Args {
            database: crate::cli::DatabaseArgs {
                config: Some(config_path),
                ..Default::default()
            },
            ..Args::default()
        });

        assert!(command.load_db_pool().await.is_err());
    }
}
