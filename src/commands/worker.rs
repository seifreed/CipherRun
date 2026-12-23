// Standalone database-backed scan worker.

use super::{Command, CommandExit};
use crate::{Args, Result, TlsError};
use async_trait::async_trait;
#[cfg(feature = "api")]
use std::sync::Arc;
#[cfg(feature = "api")]
use tracing::{info, warn};

/// Processes jobs from the shared SQL queue without starting an HTTP server.
pub struct WorkerCommand {
    args: Args,
}

impl WorkerCommand {
    pub fn new(args: Args) -> Self {
        Self { args }
    }
}

/// Run the standalone database-backed worker with explicit API and database
/// configuration. The dedicated worker crate delegates to this function so
/// queue, lease, retry, and webhook behavior remain single-sourced.
#[cfg(feature = "api")]
pub async fn run_worker(args: &Args) -> Result<()> {
    run_worker_with_shutdown(args, crate::utils::shutdown::shutdown_signal()).await
}

#[cfg(feature = "api")]
async fn run_worker_with_shutdown(
    args: &Args,
    shutdown_signal: impl std::future::Future<Output = std::io::Result<&'static str>>,
) -> Result<()> {
    let startup_started = std::time::Instant::now();
    let api_config_path =
        args.api_server
            .config
            .as_deref()
            .ok_or_else(|| {
                TlsError::ConfigError {
            message:
                "--worker requires --api-config so worker limits and webhook settings are explicit"
                    .to_string(),
        }
            })?;
    let db_config_path = args
        .database
        .config
        .as_deref()
        .ok_or_else(|| TlsError::ConfigError {
            message: "--worker requires --db-config for a shared SQL job queue".to_string(),
        })?;

    let api_config = crate::api::ApiConfig::from_file(api_config_path)?;
    let database_config = crate::db::DatabaseConfig::from_file(db_config_path)?;
    let pool = Arc::new(crate::db::DatabasePool::new(&database_config.database).await?);
    crate::db::run_migrations(pool.as_ref()).await?;

    let executor = worker_executor(&api_config, pool)?;

    if api_config.local_executor {
        let event_name = "worker.local_executor.enabled";
        let message = "worker started with local_executor=true; disable it on the API server only when external workers should own all queue execution";
        warn!(event_name, message);
    }
    log_worker_started(
        u64::try_from(startup_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        api_config.max_concurrent_scans,
    );

    let runner = Arc::clone(&executor);
    let handle = crate::utils::task::spawn_with_current_span(async move { runner.start().await });
    wait_for_worker(handle, shutdown_signal, |handle, _signal| async move {
        executor.shutdown().await?;
        await_worker_shutdown(handle).await
    })
    .await?;

    Ok(())
}

/// The executor of a standalone worker. Like the API server's local
/// executor, it writes finished scans to the scan history database, which
/// `GET /api/v1/history`, `/certificates` and the stats' top domains read; a
/// worker that only updated the job queue left them empty in distributed
/// deployments.
#[cfg(feature = "api")]
fn worker_executor(
    api_config: &crate::api::ApiConfig,
    pool: Arc<crate::db::DatabasePool>,
) -> Result<Arc<crate::api::jobs::ScanExecutor>> {
    let results_store: Arc<dyn crate::application::ScanResultsStore> =
        Arc::new(pool.as_ref().clone());
    let queue = crate::api::jobs::DatabaseJobQueue::new(
        pool,
        api_config.job_queue_capacity,
        Some(api_config.job_retention()?),
    );
    Ok(Arc::new(
        crate::api::jobs::ScanExecutor::new(queue, api_config.max_concurrent_scans)
            .with_results_store(results_store)
            .with_webhook_signing_secret(api_config.webhook_signing_secret()?)
            .with_allow_loopback_webhooks(api_config.allow_loopback_webhooks)
            .with_worker_allowed_cidrs(api_config.worker_allowed_cidrs.clone())
            .with_shutdown_grace(std::time::Duration::from_secs(
                api_config.shutdown_grace_seconds,
            ))
            .with_max_scan_duration(std::time::Duration::from_secs(
                api_config.max_scan_duration_seconds,
            )),
    ))
}

#[cfg(feature = "api")]
async fn await_worker_shutdown(handle: tokio::task::JoinHandle<Result<()>>) -> Result<()> {
    handle
        .await
        .map_err(|error| TlsError::Other(format!("worker shutdown failed: {error}")))??;
    Ok(())
}

#[cfg(feature = "api")]
async fn wait_for_worker<F, Shutdown, ShutdownFuture>(
    mut handle: tokio::task::JoinHandle<Result<()>>,
    shutdown_signal: F,
    on_shutdown: Shutdown,
) -> Result<()>
where
    F: std::future::Future<Output = std::io::Result<&'static str>>,
    Shutdown: FnOnce(tokio::task::JoinHandle<Result<()>>, &'static str) -> ShutdownFuture,
    ShutdownFuture: std::future::Future<Output = Result<()>>,
{
    enum Selection {
        Worker(std::result::Result<Result<()>, tokio::task::JoinError>),
        Shutdown(std::io::Result<&'static str>),
    }

    let selection = tokio::select! {
        result = &mut handle => Selection::Worker(result),
        signal = shutdown_signal => Selection::Shutdown(signal),
    };

    match selection {
        Selection::Worker(result) => {
            result.map_err(|error| TlsError::Other(format!("worker task failed: {error}")))??;
        }
        Selection::Shutdown(signal) => {
            let signal =
                signal.map_err(|_| TlsError::Other("Worker signal handler failed".to_string()))?;
            info!(event_name = "worker.shutdown.requested", signal);
            on_shutdown(handle, signal).await?;
        }
    }

    Ok(())
}

#[cfg(feature = "api")]
fn log_worker_started(startup_duration_ms: u64, concurrency: usize) {
    let event_name = "worker.started";
    let message = "Starting standalone scan worker";
    info!(event_name, startup_duration_ms, concurrency, message);
}

#[cfg(not(feature = "api"))]
pub async fn run_worker(_args: &Args) -> Result<()> {
    Err(TlsError::ConfigError {
        message: "worker support requires the `api` feature".to_string(),
    })
}

#[async_trait]
impl Command for WorkerCommand {
    async fn execute(&self) -> Result<CommandExit> {
        run_worker(&self.args).await?;
        Ok(CommandExit::success())
    }

    fn name(&self) -> &'static str {
        "WorkerCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "api")]
    use std::io::Write;
    #[cfg(feature = "api")]
    use std::sync::{Arc, Mutex};
    #[cfg(feature = "api")]
    use tracing_subscriber::fmt::MakeWriter;

    #[cfg(feature = "api")]
    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    #[cfg(feature = "api")]
    struct CapturedOutputWriter(Arc<Mutex<Vec<u8>>>);

    #[cfg(feature = "api")]
    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedOutputWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedOutputWriter(self.0.clone())
        }
    }

    #[cfg(feature = "api")]
    impl Write for CapturedOutputWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn worker_command_name_is_stable() {
        assert_eq!(WorkerCommand::new(Args::default()).name(), "WorkerCommand");
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_requires_explicit_api_configuration() {
        let error = run_worker(&Args::default())
            .await
            .expect_err("worker without an API config must be rejected");
        assert!(error.to_string().contains("--worker requires --api-config"));
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_requires_explicit_database_configuration() {
        let mut args = Args::default();
        args.api_server.config = Some("unused-api.toml".into());

        let error = run_worker(&args)
            .await
            .expect_err("worker without a database config must be rejected");
        assert!(error.to_string().contains("--worker requires --db-config"));
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_rejects_invalid_api_configuration_before_database_setup() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let api_path = directory.path().join("api.toml");
        std::fs::write(&api_path, "invalid = [").expect("invalid API config should be written");
        let args = Args {
            api_server: crate::cli::ApiServerArgs {
                config: Some(api_path),
                ..Default::default()
            },
            database: crate::cli::DatabaseArgs {
                config: Some(directory.path().join("unused-db.toml")),
                ..Default::default()
            },
            ..Default::default()
        };

        let error = run_worker(&args)
            .await
            .expect_err("invalid API config should fail before opening a database");

        assert!(error.to_string().contains("Failed to parse API config"));
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_rejects_missing_database_configuration_file() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let api_path = directory.path().join("api.toml");
        crate::api::ApiConfig::create_example(&api_path)
            .expect("valid API config should be created");
        let mut args = Args::default();
        args.api_server.config = Some(api_path);
        args.database.config = Some(directory.path().join("missing-db.toml"));

        let error = run_worker(&args)
            .await
            .expect_err("missing database config should fail before connecting");

        assert!(error.to_string().contains("missing-db.toml"));
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_rejects_invalid_database_pool_configuration() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let api_path = directory.path().join("api.toml");
        crate::api::ApiConfig::create_example(&api_path)
            .expect("valid API config should be created");
        let database_path = directory.path().join("database.toml");
        let mut database = crate::db::DatabaseConfig::postgres(
            "127.0.0.1".to_string(),
            5432,
            "unused".to_string(),
            "unused".to_string(),
            "unused".to_string(),
        );
        database.max_connections = Some(0);
        let config = crate::db::Config {
            database,
            retention: None,
        };
        std::fs::write(
            &database_path,
            toml::to_string(&config).expect("database config should serialize"),
        )
        .expect("database config should be written");
        let mut args = Args::default();
        args.api_server.config = Some(api_path);
        args.database.config = Some(database_path);

        let error = run_worker(&args)
            .await
            .expect_err("invalid pool configuration should fail before connecting");

        assert!(
            error
                .to_string()
                .contains("max_connections must be greater than 0")
        );
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_starts_and_shuts_down_with_a_local_sqlite_queue() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);

        let directory = tempfile::tempdir().expect("test directory should be created");
        let api_path = directory.path().join("api.toml");
        crate::api::ApiConfig::create_example(&api_path)
            .expect("valid API config should be created");
        let mut api_config =
            crate::api::ApiConfig::from_file(&api_path).expect("example API config should load");
        api_config.local_executor = true;
        std::fs::write(
            &api_path,
            toml::to_string(&api_config).expect("API config should serialize"),
        )
        .expect("API config should be written");

        let database_path = directory.path().join("worker.sqlite");
        let database_config = crate::db::Config {
            database: crate::db::DatabaseConfig::sqlite(database_path),
            retention: None,
        };
        let database_config_path = directory.path().join("database.toml");
        std::fs::write(
            &database_config_path,
            toml::to_string(&database_config).expect("database config should serialize"),
        )
        .expect("database config should be written");

        let args = Args {
            api_server: crate::cli::ApiServerArgs {
                config: Some(api_path.clone()),
                ..Default::default()
            },
            database: crate::cli::DatabaseArgs {
                config: Some(database_config_path),
                ..Default::default()
            },
            ..Default::default()
        };

        run_worker_with_shutdown(&args, std::future::ready(Ok("test")))
            .await
            .expect("worker should initialize SQLite, start, and shut down cleanly");

        let events = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events = events
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let event_names = events
            .iter()
            .map(|event| event["fields"]["event_name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(event_names.contains(&"worker.local_executor.enabled"));
        assert!(event_names.contains(&"worker.started"));
        assert!(event_names.contains(&"worker.shutdown.requested"));
        let local_executor_event = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "worker.local_executor.enabled")
            .unwrap();
        assert_eq!(local_executor_event["level"], "WARN");
        assert_eq!(
            local_executor_event["fields"]["message"],
            "worker started with local_executor=true; disable it on the API server only when external workers should own all queue execution"
        );
        let started_event = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "worker.started")
            .unwrap();
        assert_eq!(
            started_event["fields"]["message"],
            "Starting standalone scan worker"
        );
        assert!(started_event["fields"]["startup_duration_ms"].is_number());
        assert!(started_event["fields"]["concurrency"].is_number());

        api_config.local_executor = false;
        api_config.job_backend = crate::api::contract::JobBackend::Database;
        std::fs::write(
            &api_path,
            toml::to_string(&api_config).expect("API config should serialize"),
        )
        .expect("API config should be written");
        output.0.lock().unwrap().clear();

        run_worker_with_shutdown(&args, std::future::ready(Ok("test")))
            .await
            .expect("worker should start with the local executor disabled");

        let events = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event_names = events
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .map(|event| event["fields"]["event_name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        assert!(event_names.iter().any(|i: &String| i == "worker.started"));
        assert!(
            event_names
                .iter()
                .any(|i: &String| i == "worker.shutdown.requested")
        );
        assert!(
            !event_names
                .iter()
                .any(|i: &String| i == "worker.local_executor.enabled")
        );
    }

    /// Scans a worker runs reach the scan history database that the API's
    /// history, certificate and stats routes read, as the API server's local
    /// executor's scans do.
    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_executor_persists_finished_scans() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let pool = crate::db::DatabasePool::new(&crate::db::DatabaseConfig::sqlite(
            directory.path().join("worker.sqlite"),
        ))
        .await
        .expect("SQLite pool should open");
        let executor = worker_executor(&crate::api::ApiConfig::default(), Arc::new(pool))
            .expect("default API config builds a worker executor");
        assert!(executor.persists_results());
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_rejects_retention_outside_chrono_range() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let api_path = directory.path().join("api.toml");
        crate::api::ApiConfig::create_example(&api_path)
            .expect("valid API config should be created");
        let mut api_config =
            crate::api::ApiConfig::from_file(&api_path).expect("example API config should load");
        api_config.job_retention_seconds = u64::MAX;
        std::fs::write(
            &api_path,
            toml::to_string(&api_config).expect("API config should serialize"),
        )
        .expect("API config should be written");

        let database_path = directory.path().join("worker.sqlite");
        let database_config_path = directory.path().join("database.toml");
        let database_config = crate::db::Config {
            database: crate::db::DatabaseConfig::sqlite(database_path.clone()),
            retention: None,
        };
        std::fs::write(
            &database_config_path,
            toml::to_string(&database_config).expect("database config should serialize"),
        )
        .expect("database config should be written");

        let args = Args {
            api_server: crate::cli::ApiServerArgs {
                config: Some(api_path),
                ..Default::default()
            },
            database: crate::cli::DatabaseArgs {
                config: Some(database_config_path),
                ..Default::default()
            },
            ..Default::default()
        };

        let error = run_worker_with_shutdown(&args, std::future::ready(Ok("test")))
            .await
            .expect_err("oversized retention must be rejected before starting");

        assert!(
            error
                .to_string()
                .contains("job_retention_seconds exceeds the supported range")
        );
        assert!(
            !database_path.exists(),
            "the API config is rejected before the database is opened"
        );
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_command_propagates_startup_configuration_errors() {
        let error = WorkerCommand::new(Args::default())
            .execute()
            .await
            .expect_err("worker command should reject missing configuration");

        assert!(error.to_string().contains("--worker requires --api-config"));
    }

    #[cfg(feature = "api")]
    #[test]
    fn worker_started_event_includes_startup_duration_and_concurrency() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || log_worker_started(27, 4));

        let logs: serde_json::Value =
            serde_json::from_slice(&output.0.lock().unwrap()).expect("event should be JSON");
        assert_eq!(logs["fields"]["event_name"], "worker.started");
        assert_eq!(logs["fields"]["startup_duration_ms"], 27);
        assert_eq!(logs["fields"]["concurrency"], 4);
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_task_completion_and_join_failure_are_reported() {
        let completed = wait_for_worker(
            tokio::spawn(async { Ok(()) }),
            std::future::pending(),
            |_, _| async { panic!("shutdown handler must not run") },
        )
        .await;
        assert!(completed.is_ok());

        let failed = wait_for_worker(
            tokio::spawn(async { panic!("worker task panic") }),
            std::future::pending(),
            |_, _| async { panic!("shutdown handler must not run") },
        )
        .await
        .expect_err("a failed worker task must be returned to the caller");
        assert!(failed.to_string().contains("worker task failed"));

        let shutdown_error =
            await_worker_shutdown(tokio::spawn(async { panic!("worker shutdown panic") }))
                .await
                .expect_err("a failed worker task during shutdown must be returned");
        assert!(
            shutdown_error
                .to_string()
                .contains("worker shutdown failed")
        );
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_reports_shutdown_signal_failure() {
        let error = wait_for_worker(
            tokio::spawn(std::future::pending()),
            std::future::ready(Err(std::io::Error::other("signal unavailable"))),
            |_, _| async { panic!("shutdown handler must not run after signal failure") },
        )
        .await
        .expect_err("failed shutdown signal must be returned to the caller");

        assert!(error.to_string().contains("Worker signal handler failed"));
    }

    /// One signal type and one shutdown-handler type for every outcome, so a
    /// single instantiation of `wait_for_worker` covers each branch.
    #[cfg(feature = "api")]
    async fn wait_scripted(
        handle: tokio::task::JoinHandle<Result<()>>,
        signal: Option<std::io::Result<&'static str>>,
        shutdown_result: Result<()>,
    ) -> Result<()> {
        let signal: std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<&'static str>> + Send>,
        > = match signal {
            Some(result) => Box::pin(std::future::ready(result)),
            None => Box::pin(std::future::pending()),
        };
        wait_for_worker(handle, signal, move |handle, _signal| async move {
            handle.abort();
            shutdown_result
        })
        .await
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn scripted_worker_wait_covers_completion_failure_and_shutdown_outcomes() {
        let pending_worker = || tokio::spawn(std::future::pending::<Result<()>>());

        wait_scripted(tokio::spawn(async { Ok(()) }), None, Ok(()))
            .await
            .expect("a completed worker ends the wait");

        let error = wait_scripted(
            tokio::spawn(async { Err(TlsError::Other("queue failed".to_string())) }),
            None,
            Ok(()),
        )
        .await
        .expect_err("a worker error is returned");
        assert!(error.to_string().contains("queue failed"));

        let error = wait_scripted(
            tokio::spawn(async { panic!("worker task panic") }),
            None,
            Ok(()),
        )
        .await
        .expect_err("a worker join failure is returned");
        assert!(error.to_string().contains("worker task failed"));

        let error = wait_scripted(
            pending_worker(),
            Some(Err(std::io::Error::other("signal unavailable"))),
            Ok(()),
        )
        .await
        .expect_err("a signal failure is returned");
        assert!(error.to_string().contains("Worker signal handler failed"));

        wait_scripted(pending_worker(), Some(Ok("SIGTERM")), Ok(()))
            .await
            .expect("a requested shutdown completes");

        let error = wait_scripted(
            pending_worker(),
            Some(Ok("SIGTERM")),
            Err(TlsError::Other("drain failed".to_string())),
        )
        .await
        .expect_err("a failed shutdown is returned");
        assert!(error.to_string().contains("drain failed"));
    }

    #[cfg(feature = "api")]
    #[tokio::test]
    async fn worker_configuration_checks_run_with_an_injected_shutdown_signal() {
        let error = run_worker_with_shutdown(&Args::default(), std::future::ready(Ok("test")))
            .await
            .expect_err("worker without an API config must be rejected");
        assert!(error.to_string().contains("--worker requires --api-config"));

        let mut args = Args::default();
        args.api_server.config = Some("unused-api.toml".into());
        let error = run_worker_with_shutdown(&args, std::future::ready(Ok("test")))
            .await
            .expect_err("worker without a database config must be rejected");
        assert!(error.to_string().contains("--worker requires --db-config"));
    }
}
