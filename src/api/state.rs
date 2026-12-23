// API State Management

use crate::Result;
use crate::api::{
    config::ApiConfig,
    jobs::{FileJobStorage, InMemoryJobQueue, JobQueue, ScanExecutor},
    middleware::rate_limit::PerKeyRateLimiter,
    models::response::ProgressMessage,
    ws::tickets::StreamTicketManager,
};
use crate::db::DatabasePool;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

/// Maximum number of timestamps to keep in memory
/// How often the per-key rate-limiter is swept to evict stale entries. Without
/// this the limiter's maps grow unbounded for the process lifetime.
const RATE_LIMITER_CLEANUP_INTERVAL_SECS: u64 = 300;
const JOB_RETENTION_CLEANUP_INTERVAL_SECS: u64 = 3600;
const MAX_WEBHOOK_SECRET_BYTES: u64 = 4096;

const MAX_TIMESTAMPS: usize = 100_000;

/// Maximum number of hourly stats entries
const MAX_HOURLY_ENTRIES: usize = 10_000;
const MAX_AUDIT_EVENTS: usize = 10_000;
const MAX_PRINCIPAL_STATS: usize = 10_000;
pub const HTTP_RESPONSE_DURATION_BUCKETS_MS: [u64; 10] =
    [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000];
pub const SCAN_DURATION_BUCKETS_MS: [u64; 9] = [
    1_000, 5_000, 10_000, 30_000, 60_000, 300_000, 600_000, 1_800_000, 3_600_000,
];

/// Shared application state
pub struct AppState {
    /// API configuration
    pub config: Arc<ApiConfig>,

    /// Runtime credential registry used by authentication and admin rotation.
    pub credential_store: Arc<crate::api::config::ApiCredentialStore>,

    /// Job queue
    pub job_queue: Arc<dyn JobQueue>,

    /// Scan executor
    pub executor: Arc<ScanExecutor>,

    /// Progress broadcaster
    pub progress_tx: broadcast::Sender<ProgressMessage>,

    /// Server start time
    pub start_time: Instant,

    /// Statistics
    pub stats: Arc<tokio::sync::RwLock<ApiStats>>,

    /// Rate limiter for per-key rate limiting
    pub rate_limiter: Arc<PerKeyRateLimiter>,

    /// Database pool (optional)
    pub db_pool: Option<Arc<DatabasePool>>,

    /// Policy directory (optional)
    pub policy_dir: Option<PathBuf>,

    /// Signed, one-use WebSocket stream tickets.
    pub stream_tickets: Arc<StreamTicketManager>,

    /// Optional durable analytics store for completed API scans.
    pub results_store: Option<Arc<dyn crate::application::ScanResultsStore>>,
}

pub struct ApiBackgroundTasks {
    shutdown: watch::Sender<bool>,
    executor: Arc<ScanExecutor>,
    tasks: Vec<(&'static str, JoinHandle<()>)>,
    stopped: bool,
}

impl ApiBackgroundTasks {
    pub async fn shutdown(mut self) -> Result<()> {
        let started = std::time::Instant::now();
        let task_count = self.tasks.len();
        let executor_result = self.executor.shutdown().await;
        let _ = self.shutdown.send(true);
        self.stopped = true;
        let mut task_failures = 0;
        for (component, task) in self.tasks.drain(..) {
            if let Err(error) = task.await {
                task_failures += 1;
                let (error_type, error_code) = if error.is_panic() {
                    ("panic", "task_panicked")
                } else {
                    ("cancelled", "task_cancelled")
                };
                #[rustfmt::skip]
                tracing::error!(event_name = "api_server.background_task.join_failed", component, error_type, error_code, outcome = "shutdown_incomplete", "API background task failed during shutdown");
            }
        }
        let outcome = if task_failures > 0 || executor_result.is_err() {
            "incomplete"
        } else {
            "complete"
        };
        let duration_ms = started.elapsed().as_millis() as u64;
        if outcome == "complete" {
            #[rustfmt::skip]
            tracing::info!(event_name = "api_server.background_tasks.shutdown", operation = "shutdown", task_count, task_failures, duration_ms, outcome, "API background tasks stopped");
        } else {
            #[rustfmt::skip]
            tracing::warn!(event_name = "api_server.background_tasks.shutdown", operation = "shutdown", task_count, task_failures, duration_ms, outcome, "API background task shutdown was incomplete");
        }
        if task_failures > 0 {
            return Err(crate::TlsError::Other(format!(
                "{task_failures} API background task(s) failed during shutdown"
            )));
        }
        executor_result
    }
}

impl Drop for ApiBackgroundTasks {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        let signal_sent = self.shutdown.send(true).is_ok();
        let task_count = self.tasks.len();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let executor = self.executor.clone();
            let outcome = if signal_sent {
                "shutdown_signaled"
            } else {
                "signal_failed"
            };
            runtime.spawn(async move {
                log_executor_shutdown_result(executor.shutdown().await);
            });
            #[rustfmt::skip]
            tracing::warn!(event_name = "api_server.background_tasks.drop_cleanup", operation = "shutdown_fallback", task_count, signal_sent, executor_shutdown_scheduled = true, outcome, "API background tasks dropped before graceful shutdown completed");
        } else {
            #[rustfmt::skip]
            tracing::warn!(event_name = "api_server.background_tasks.drop_cleanup", operation = "shutdown_fallback", task_count, signal_sent, executor_shutdown_scheduled = false, outcome = "runtime_unavailable", "API background tasks dropped without an active runtime");
        }
    }
}

fn log_executor_start_result(result: Result<()>) {
    if let Err(error) = result {
        #[rustfmt::skip]
        tracing::error!(event_name = "scan_executor.stopped_unexpectedly", error_type = "executor", error_code = error.observability_code(), "Scan executor stopped unexpectedly");
    }
}

pub(crate) fn log_executor_shutdown_result(result: Result<()>) {
    if result.is_err() {
        #[rustfmt::skip]
        tracing::warn!(event_name = "api_server.executor_shutdown.failed", error_type = "executor", "Failed to stop API scan executor");
    }
}

async fn run_job_retention_cleanup(
    job_queue: Arc<dyn JobQueue>,
    mut shutdown: watch::Receiver<bool>,
    interval: Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    loop {
        let should_stop = tokio::select! {
            changed = shutdown.changed() => {
                changed.is_err() || *shutdown.borrow()
            }
            _ = ticker.tick() => false,
        };
        if should_stop {
            break;
        }
        match job_queue.prune_expired().await {
            Ok(removed) if removed > 0 => {
                #[rustfmt::skip]
                tracing::info!(event_name = "scan_jobs.pruned", removed, "Expired scan jobs pruned");
            }
            Ok(_) => {}
            Err(error) => {
                #[rustfmt::skip]
                tracing::error!(event_name = "scan_jobs.prune_failed", error_type = "queue", error_code = error.observability_code(), "Failed to prune expired scan jobs");
            }
        }
    }
}

/// API statistics
#[derive(Debug, Clone, Default)]
pub struct ApiStats {
    /// Total requests received
    pub total_requests: u64,

    /// Total scans created
    pub total_scans: u64,

    /// Completed scans
    pub completed_scans: u64,

    /// Failed scans
    pub failed_scans: u64,

    /// Total scan duration (for averaging)
    pub total_scan_duration_ms: u64,

    /// Successful scan durations, grouped into fixed Prometheus buckets.
    pub scan_duration_buckets: [u64; SCAN_DURATION_BUCKETS_MS.len()],

    /// Requests in last hour (timestamp, count) - bounded collection
    pub requests_last_hour: VecDeque<(Instant, u64)>,

    /// Request timestamps for rolling-window stats - bounded collection
    pub request_timestamps: VecDeque<Instant>,

    /// Total response time for averaging
    pub total_response_time_ms: u64,

    /// Total responses counted for averaging
    pub total_responses: u64,

    /// Per-bucket HTTP response counts, in milliseconds.
    pub http_response_duration_buckets: [u64; HTTP_RESPONSE_DURATION_BUCKETS_MS.len()],

    /// HTTP responses with 4xx status.
    pub http_responses_4xx: u64,

    /// HTTP responses with 5xx status.
    pub http_responses_5xx: u64,

    /// HTTP authentication or authorization failures (401 and 403).
    pub http_auth_failures: u64,

    /// Scan timestamps for rolling-window stats - bounded collection
    pub scan_timestamps: VecDeque<Instant>,

    /// Bounded structured request audit trail kept for operational inspection.
    pub audit_events: VecDeque<AuditEvent>,

    /// Per-principal counters used by user-scoped statistics responses.
    pub principal_stats: HashMap<String, ScopedApiStats>,
}

#[derive(Debug, Clone, Default)]
pub struct ScopedApiStats {
    pub total_requests: u64,
    pub total_scans: u64,
    pub completed_scans: u64,
    pub failed_scans: u64,
    pub total_scan_duration_ms: u64,
    pub requests_last_hour: VecDeque<(Instant, u64)>,
    pub request_timestamps: VecDeque<Instant>,
    pub total_response_time_ms: u64,
    pub total_responses: u64,
    pub scan_timestamps: VecDeque<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub request_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub client_ip: Option<String>,
    pub recorded_at: chrono::DateTime<chrono::Utc>,
}

impl ApiStats {
    /// Increment request counter
    pub fn increment_requests(&mut self) {
        self.total_requests = self.total_requests.saturating_add(1);

        // Update hourly stats
        let now = Instant::now();
        self.requests_last_hour.push_back((now, 1));
        self.request_timestamps.push_back(now);

        // Clean up old entries (older than 1 hour). Guard against underflow on some platforms.
        let one_hour_ago = now.checked_sub(crate::constants::STATS_HOURLY_WINDOW);
        self.requests_last_hour
            .retain(|(timestamp, _)| one_hour_ago.is_none_or(|cutoff| *timestamp > cutoff));
        self.prune_request_timestamps(now);

        // Enforce memory bounds
        self.enforce_bounds();
    }

    /// Increment scan counter
    pub fn increment_scans(&mut self) {
        self.total_scans = self.total_scans.saturating_add(1);
        let now = Instant::now();
        self.scan_timestamps.push_back(now);
        self.prune_scan_timestamps(now);
        self.enforce_bounds();
    }

    /// Record completed scan
    pub fn record_completed_scan(&mut self, duration_ms: u64) {
        self.completed_scans = self.completed_scans.saturating_add(1);
        self.total_scan_duration_ms = self.total_scan_duration_ms.saturating_add(duration_ms);
        let bucket =
            SCAN_DURATION_BUCKETS_MS.partition_point(|upper_bound| duration_ms > *upper_bound);
        if let Some(count) = self.scan_duration_buckets.get_mut(bucket) {
            *count = count.saturating_add(1);
        }
    }

    /// Record failed scan
    pub fn record_failed_scan(&mut self) {
        self.failed_scans = self.failed_scans.saturating_add(1);
    }

    pub fn record_response(&mut self, response_time_ms: u64) {
        self.total_response_time_ms = self.total_response_time_ms.saturating_add(response_time_ms);
        self.total_responses = self.total_responses.saturating_add(1);
        let first_matching_bucket = HTTP_RESPONSE_DURATION_BUCKETS_MS
            .partition_point(|upper_bound| response_time_ms > *upper_bound);
        if let Some(bucket) = self
            .http_response_duration_buckets
            .get_mut(first_matching_bucket)
        {
            *bucket = bucket.saturating_add(1);
        }
    }

    pub fn record_http_response(&mut self, response_time_ms: u64, status: u16) {
        self.record_response(response_time_ms);
        match status / 100 {
            4 => self.http_responses_4xx = self.http_responses_4xx.saturating_add(1),
            5 => self.http_responses_5xx = self.http_responses_5xx.saturating_add(1),
            _ => {}
        }
        if matches!(status, 401 | 403) {
            self.http_auth_failures = self.http_auth_failures.saturating_add(1);
        }
    }

    pub fn record_audit(&mut self, event: AuditEvent) {
        self.audit_events.push_back(event);
        if self.audit_events.len() > MAX_AUDIT_EVENTS {
            let excess = self.audit_events.len() - MAX_AUDIT_EVENTS;
            self.audit_events.drain(0..excess);
        }
    }

    fn scope_key(principal_id: &str, tenant_id: Option<&str>) -> String {
        match tenant_id {
            Some(tenant_id) => format!("tenant:{tenant_id}\0principal:{principal_id}"),
            None => principal_id.to_string(),
        }
    }

    fn principal_mut_for(
        &mut self,
        principal_id: &str,
        tenant_id: Option<&str>,
    ) -> Option<&mut ScopedApiStats> {
        if principal_id.is_empty() {
            return None;
        }
        let scope_key = Self::scope_key(principal_id, tenant_id);
        if !self.principal_stats.contains_key(&scope_key) {
            if self.principal_stats.len() >= MAX_PRINCIPAL_STATS {
                // ponytail: bounded map drops new principals at the ceiling; replace with
                // an evicting LRU only if deployments exceed 10k active principals.
                return None;
            }
            self.principal_stats
                .insert(scope_key.clone(), ScopedApiStats::default());
        }
        self.principal_stats.get_mut(&scope_key)
    }

    pub fn increment_requests_for(&mut self, principal_id: &str) {
        self.increment_requests_for_owner(principal_id, None);
    }

    pub fn increment_requests_for_owner(&mut self, principal_id: &str, tenant_id: Option<&str>) {
        let Some(stats) = self.principal_mut_for(principal_id, tenant_id) else {
            return;
        };
        stats.total_requests = stats.total_requests.saturating_add(1);
        let now = Instant::now();
        stats.requests_last_hour.push_back((now, 1));
        stats.request_timestamps.push_back(now);
        let cutoff = now.checked_sub(crate::constants::STATS_HOURLY_WINDOW);
        stats
            .requests_last_hour
            .retain(|(timestamp, _)| cutoff.is_none_or(|cutoff| *timestamp > cutoff));
        stats
            .request_timestamps
            .retain(|timestamp| now.duration_since(*timestamp).as_secs() <= 24 * 60 * 60);
        while stats.requests_last_hour.len() > MAX_HOURLY_ENTRIES {
            stats.requests_last_hour.pop_front();
        }
        while stats.request_timestamps.len() > MAX_TIMESTAMPS {
            stats.request_timestamps.pop_front();
        }
    }

    pub fn record_response_for(&mut self, principal_id: &str, response_time_ms: u64) {
        self.record_response_for_owner(principal_id, None, response_time_ms);
    }

    pub fn record_response_for_owner(
        &mut self,
        principal_id: &str,
        tenant_id: Option<&str>,
        response_time_ms: u64,
    ) {
        let Some(stats) = self.principal_mut_for(principal_id, tenant_id) else {
            return;
        };
        stats.total_response_time_ms = stats
            .total_response_time_ms
            .saturating_add(response_time_ms);
        stats.total_responses = stats.total_responses.saturating_add(1);
    }

    pub fn increment_scans_for(&mut self, principal_id: &str) {
        self.increment_scans_for_owner(principal_id, None);
    }

    pub fn increment_scans_for_owner(&mut self, principal_id: &str, tenant_id: Option<&str>) {
        let Some(stats) = self.principal_mut_for(principal_id, tenant_id) else {
            return;
        };
        stats.total_scans = stats.total_scans.saturating_add(1);
        stats.scan_timestamps.push_back(Instant::now());
        while stats.scan_timestamps.len() > MAX_TIMESTAMPS {
            stats.scan_timestamps.pop_front();
        }
    }

    pub fn record_completed_scan_for(&mut self, principal_id: &str, duration_ms: u64) {
        self.record_completed_scan_for_owner(principal_id, None, duration_ms);
    }

    pub fn record_completed_scan_for_owner(
        &mut self,
        principal_id: &str,
        tenant_id: Option<&str>,
        duration_ms: u64,
    ) {
        let Some(stats) = self.principal_mut_for(principal_id, tenant_id) else {
            return;
        };
        stats.completed_scans = stats.completed_scans.saturating_add(1);
        stats.total_scan_duration_ms = stats.total_scan_duration_ms.saturating_add(duration_ms);
    }

    pub fn record_failed_scan_for(&mut self, principal_id: &str) {
        self.record_failed_scan_for_owner(principal_id, None);
    }

    pub fn record_failed_scan_for_owner(&mut self, principal_id: &str, tenant_id: Option<&str>) {
        if let Some(stats) = self.principal_mut_for(principal_id, tenant_id) {
            stats.failed_scans = stats.failed_scans.saturating_add(1);
        }
    }

    pub fn scoped_snapshot(&self, principal_id: &str) -> Self {
        self.scoped_snapshot_for(principal_id, None)
    }

    pub fn scoped_snapshot_for(&self, principal_id: &str, tenant_id: Option<&str>) -> Self {
        let scope_key = Self::scope_key(principal_id, tenant_id);
        let Some(scoped) = self.principal_stats.get(&scope_key) else {
            return Self::default();
        };
        let mut snapshot = Self {
            total_requests: scoped.total_requests,
            total_scans: scoped.total_scans,
            completed_scans: scoped.completed_scans,
            failed_scans: scoped.failed_scans,
            total_scan_duration_ms: scoped.total_scan_duration_ms,
            scan_duration_buckets: [0; SCAN_DURATION_BUCKETS_MS.len()],
            requests_last_hour: scoped.requests_last_hour.clone(),
            request_timestamps: scoped.request_timestamps.clone(),
            total_response_time_ms: scoped.total_response_time_ms,
            total_responses: scoped.total_responses,
            http_response_duration_buckets: [0; HTTP_RESPONSE_DURATION_BUCKETS_MS.len()],
            http_responses_4xx: 0,
            http_responses_5xx: 0,
            http_auth_failures: 0,
            scan_timestamps: scoped.scan_timestamps.clone(),
            audit_events: VecDeque::new(),
            principal_stats: HashMap::new(),
        };
        snapshot.enforce_bounds();
        snapshot
    }

    /// Get average scan duration
    pub fn avg_scan_duration(&self) -> f64 {
        if self.completed_scans > 0 {
            self.total_scan_duration_ms as f64 / self.completed_scans as f64
        } else {
            0.0
        }
    }

    /// Get requests in last hour
    ///
    /// Filters by time to avoid counting stale entries that haven't been pruned yet
    pub fn requests_in_last_hour(&self) -> u64 {
        let now = Instant::now();
        self.requests_last_hour
            .iter()
            .filter(|(t, _)| *t <= now && now.duration_since(*t).as_secs() <= 3600)
            .map(|(_, c)| c)
            .fold(0u64, |total, count| total.saturating_add(*count))
    }

    /// Get average response time in milliseconds
    pub fn avg_response_time_ms(&self) -> f64 {
        if self.total_responses > 0 {
            self.total_response_time_ms as f64 / self.total_responses as f64
        } else {
            0.0
        }
    }

    pub fn requests_in_last_day(&self) -> u64 {
        let now = Instant::now();
        self.request_timestamps
            .iter()
            .filter(|ts| now.duration_since(**ts).as_secs() <= 24 * 60 * 60)
            .count() as u64
    }

    /// Get scans in last 24 hours
    pub fn scans_last_24h(&self) -> u64 {
        let now = Instant::now();
        self.scan_timestamps
            .iter()
            .filter(|ts| now.duration_since(**ts).as_secs() <= 24 * 60 * 60)
            .count() as u64
    }

    /// Get scans in last 7 days
    pub fn scans_last_7d(&self) -> u64 {
        let now = Instant::now();
        self.scan_timestamps
            .iter()
            .filter(|ts| now.duration_since(**ts).as_secs() <= 7 * 24 * 60 * 60)
            .count() as u64
    }

    fn prune_scan_timestamps(&mut self, now: Instant) {
        self.scan_timestamps
            .retain(|ts| now.duration_since(*ts).as_secs() <= 7 * 24 * 60 * 60);
    }

    fn prune_request_timestamps(&mut self, now: Instant) {
        self.request_timestamps
            .retain(|ts| now.duration_since(*ts).as_secs() <= 24 * 60 * 60);
    }

    /// Enforce memory bounds on timestamp collections
    fn enforce_bounds(&mut self) {
        // Prune by time first, then enforce size limits
        if self.requests_last_hour.len() > MAX_HOURLY_ENTRIES {
            let drain_count = self.requests_last_hour.len() - MAX_HOURLY_ENTRIES;
            self.requests_last_hour.drain(0..drain_count);
        }
        if self.request_timestamps.len() > MAX_TIMESTAMPS {
            let drain_count = self.request_timestamps.len() - MAX_TIMESTAMPS;
            self.request_timestamps.drain(0..drain_count);
        }
        if self.scan_timestamps.len() > MAX_TIMESTAMPS {
            let drain_count = self.scan_timestamps.len() - MAX_TIMESTAMPS;
            self.scan_timestamps.drain(0..drain_count);
        }
    }
}

impl AppState {
    /// Create new application state
    pub fn new(config: ApiConfig) -> Result<Self> {
        Self::new_with_config_path(config, None)
    }

    pub fn new_with_config_path(config: ApiConfig, config_path: Option<PathBuf>) -> Result<Self> {
        config.validate()?;

        let webhook_signing_secret = config
            .webhook_signing_secret_file
            .as_deref()
            .map(load_webhook_signing_secret)
            .transpose()?;

        let credential_store =
            crate::api::config::ApiCredentialStore::new_with_persist_path(&config, config_path);
        let config = Arc::new(config);
        let stats = Arc::new(tokio::sync::RwLock::new(ApiStats::default()));

        // Create job queue
        let retention = config.job_retention()?;
        let storage = config
            .job_storage_dir
            .as_ref()
            .map(|path| FileJobStorage::new(path).map(|storage| Arc::new(storage) as Arc<_>))
            .transpose()?;
        let job_queue: Arc<dyn JobQueue> = Arc::new(InMemoryJobQueue::with_options(
            config.job_queue_capacity,
            storage,
            Some(retention),
        )?);

        // Create executor
        let executor = Arc::new(
            ScanExecutor::new(job_queue.clone(), config.max_concurrent_scans)
                .with_webhook_signing_secret(webhook_signing_secret)
                .with_allow_loopback_webhooks(config.allow_loopback_webhooks)
                .with_worker_allowed_cidrs(config.worker_allowed_cidrs.clone())
                .with_shutdown_grace(Duration::from_secs(config.shutdown_grace_seconds))
                .with_max_scan_duration(Duration::from_secs(config.max_scan_duration_seconds))
                .with_stats(stats.clone()),
        );

        // Get progress broadcaster
        let progress_tx = executor.progress_broadcaster();

        // Create rate limiter
        let rate_limiter = Arc::new(PerKeyRateLimiter::new(config.rate_limit_per_minute));

        // Policy storage directory comes from the API config; when unset the
        // policy endpoints report 503 Service Unavailable.
        let policy_dir = config.policy_dir.clone();
        if let Some(policy_dir) = &policy_dir {
            crate::api::routes::migrate_legacy_tenant_policies(policy_dir);
        }

        Ok(Self {
            config,
            credential_store,
            job_queue,
            executor,
            progress_tx,
            start_time: Instant::now(),
            stats,
            rate_limiter,
            db_pool: None,
            policy_dir,
            stream_tickets: Arc::new(StreamTicketManager::new()?),
            results_store: None,
        })
    }

    pub fn replace_job_queue(&mut self, job_queue: Arc<dyn JobQueue>) {
        let executor = Arc::new(
            ScanExecutor::new(job_queue.clone(), self.config.max_concurrent_scans)
                .with_webhook_signing_secret(self.executor.webhook_signing_secret())
                .with_allow_loopback_webhooks(self.config.allow_loopback_webhooks)
                .with_worker_allowed_cidrs(self.config.worker_allowed_cidrs.clone())
                .with_shutdown_grace(Duration::from_secs(self.config.shutdown_grace_seconds))
                .with_max_scan_duration(Duration::from_secs(self.config.max_scan_duration_seconds))
                .with_stats(self.stats.clone()),
        );
        let executor = if let Some(store) = &self.results_store {
            Arc::new(executor.as_ref().clone().with_results_store(store.clone()))
        } else {
            executor
        };
        self.progress_tx = executor.progress_broadcaster();
        self.job_queue = job_queue;
        self.executor = executor;
    }

    pub fn replace_results_store(&mut self, store: Arc<dyn crate::application::ScanResultsStore>) {
        self.results_store = Some(store.clone());
        let executor = Arc::new(
            ScanExecutor::new(self.job_queue.clone(), self.config.max_concurrent_scans)
                .with_webhook_signing_secret(self.executor.webhook_signing_secret())
                .with_allow_loopback_webhooks(self.config.allow_loopback_webhooks)
                .with_worker_allowed_cidrs(self.config.worker_allowed_cidrs.clone())
                .with_shutdown_grace(Duration::from_secs(self.config.shutdown_grace_seconds))
                .with_max_scan_duration(Duration::from_secs(self.config.max_scan_duration_seconds))
                .with_stats(self.stats.clone())
                .with_results_store(store),
        );
        self.progress_tx = executor.progress_broadcaster();
        self.executor = executor;
    }

    /// Start the executor
    pub async fn start_executor(self: Arc<Self>) -> Result<ApiBackgroundTasks> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(3);
        let executor = self.executor.clone();
        let scan_executor_task = crate::utils::task::spawn_with_current_span(async move {
            log_executor_start_result(executor.start().await);
        });
        tasks.push(("scan_executor", scan_executor_task));

        let job_queue = self.job_queue.clone();
        let queue_shutdown = shutdown_rx.clone();
        let job_retention_task = crate::utils::task::spawn_with_current_span(async move {
            run_job_retention_cleanup(
                job_queue,
                queue_shutdown,
                Duration::from_secs(JOB_RETENTION_CLEANUP_INTERVAL_SECS),
            )
            .await;
        });
        tasks.push(("job_retention_cleanup", job_retention_task));

        // Periodically evict stale rate-limiter entries. cleanup() is the only
        // mechanism that bounds the limiter's maps; without this sweeper they
        // grow for the lifetime of the process (one entry per distinct API key,
        // never freed) — a slow memory leak.
        let rate_limiter = self.rate_limiter.clone();
        let mut rate_limit_shutdown = shutdown_rx;
        let rate_limit_cleanup_task = crate::utils::task::spawn_with_current_span(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
                RATE_LIMITER_CLEANUP_INTERVAL_SECS,
            ));
            ticker.tick().await; // first tick fires immediately; skip it
            loop {
                // Stop on a true shutdown signal or a dropped sender; a
                // `false` update is not a shutdown and keeps the sweeper running.
                tokio::select! {
                    _ = rate_limit_shutdown.wait_for(|stop| *stop) => break,
                    _ = ticker.tick() => rate_limiter.cleanup(),
                }
            }
        });
        tasks.push(("rate_limiter_cleanup", rate_limit_cleanup_task));

        Ok(ApiBackgroundTasks {
            shutdown: shutdown_tx,
            executor: self.executor.clone(),
            tasks,
            stopped: false,
        })
    }

    /// Get uptime in seconds
    pub fn uptime_seconds(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    /// Get active scans count
    pub async fn active_scans(&self) -> Result<usize> {
        self.job_queue.active_jobs_count().await
    }

    /// Get queued scans count
    pub async fn queued_scans(&self) -> Result<usize> {
        self.job_queue.queue_length().await
    }

    /// Subscribe to scan progress
    pub fn subscribe_progress(&self) -> broadcast::Receiver<ProgressMessage> {
        self.progress_tx.subscribe()
    }

    /// Increment request counter
    pub async fn record_request(&self) {
        let mut stats = self.stats.write().await;
        stats.increment_requests();
    }

    pub async fn record_request_for(&self, principal_id: Option<&str>) {
        self.record_request_for_owner(principal_id, None).await;
    }

    pub async fn record_request_for_owner(
        &self,
        principal_id: Option<&str>,
        tenant_id: Option<&str>,
    ) {
        let mut stats = self.stats.write().await;
        stats.increment_requests();
        if let Some(principal_id) = principal_id {
            stats.increment_requests_for_owner(principal_id, tenant_id);
        }
    }

    /// Count a request against its owner only; the global request counter is
    /// recorded separately when the request arrives, before authentication.
    pub async fn record_owner_request(&self, principal_id: &str, tenant_id: Option<&str>) {
        let mut stats = self.stats.write().await;
        stats.increment_requests_for_owner(principal_id, tenant_id);
    }

    pub async fn record_response(&self, response_time_ms: u64) {
        let mut stats = self.stats.write().await;
        stats.record_response(response_time_ms);
    }

    pub async fn record_response_for(&self, principal_id: Option<&str>, response_time_ms: u64) {
        self.record_response_for_owner(principal_id, None, response_time_ms)
            .await;
    }

    pub async fn record_response_for_owner(
        &self,
        principal_id: Option<&str>,
        tenant_id: Option<&str>,
        response_time_ms: u64,
    ) {
        let mut stats = self.stats.write().await;
        stats.record_response(response_time_ms);
        if let Some(principal_id) = principal_id {
            stats.record_response_for_owner(principal_id, tenant_id, response_time_ms);
        }
    }

    pub async fn record_http_response_for_owner(
        &self,
        principal_id: Option<&str>,
        tenant_id: Option<&str>,
        response_time_ms: u64,
        status: u16,
    ) {
        let mut stats = self.stats.write().await;
        stats.record_http_response(response_time_ms, status);
        if let Some(principal_id) = principal_id {
            stats.record_response_for_owner(principal_id, tenant_id, response_time_ms);
        }
    }

    /// Record new scan
    pub async fn record_scan(&self) {
        let mut stats = self.stats.write().await;
        stats.increment_scans();
    }

    pub async fn record_scan_for(&self, principal_id: &str) {
        self.record_scan_for_owner(principal_id, None).await;
    }

    pub async fn record_scan_for_owner(&self, principal_id: &str, tenant_id: Option<&str>) {
        let mut stats = self.stats.write().await;
        stats.increment_scans();
        stats.increment_scans_for_owner(principal_id, tenant_id);
    }

    /// Record completed scan
    pub async fn record_completed(&self, duration_ms: u64) {
        let mut stats = self.stats.write().await;
        stats.record_completed_scan(duration_ms);
    }

    pub async fn record_completed_for(&self, principal_id: &str, duration_ms: u64) {
        self.record_completed_for_owner(principal_id, None, duration_ms)
            .await;
    }

    pub async fn record_completed_for_owner(
        &self,
        principal_id: &str,
        tenant_id: Option<&str>,
        duration_ms: u64,
    ) {
        let mut stats = self.stats.write().await;
        stats.record_completed_scan(duration_ms);
        stats.record_completed_scan_for_owner(principal_id, tenant_id, duration_ms);
    }

    /// Record failed scan
    pub async fn record_failed(&self) {
        let mut stats = self.stats.write().await;
        stats.record_failed_scan();
    }

    pub async fn record_failed_for(&self, principal_id: &str) {
        self.record_failed_for_owner(principal_id, None).await;
    }

    pub async fn record_failed_for_owner(&self, principal_id: &str, tenant_id: Option<&str>) {
        let mut stats = self.stats.write().await;
        stats.record_failed_scan();
        stats.record_failed_scan_for_owner(principal_id, tenant_id);
    }

    /// Get statistics snapshot
    pub async fn get_stats(&self) -> ApiStats {
        self.stats.read().await.clone()
    }

    pub async fn get_stats_for(&self, principal_id: &str) -> ApiStats {
        self.stats.read().await.scoped_snapshot(principal_id)
    }

    pub async fn get_stats_for_owner(
        &self,
        principal_id: &str,
        tenant_id: Option<&str>,
    ) -> ApiStats {
        self.stats
            .read()
            .await
            .scoped_snapshot_for(principal_id, tenant_id)
    }
}

pub(crate) fn load_webhook_signing_secret(path: &std::path::Path) -> Result<Vec<u8>> {
    let metadata = std::fs::metadata(path).map_err(|source| crate::TlsError::FileSystemError {
        path: path.display().to_string(),
        source,
    })?;
    if metadata.len() > MAX_WEBHOOK_SECRET_BYTES {
        return Err(crate::TlsError::ConfigError {
            message: format!(
                "webhook signing secret exceeds {} bytes",
                MAX_WEBHOOK_SECRET_BYTES
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(crate::TlsError::ConfigError {
                message: "webhook signing secret file must use owner-only permissions".to_string(),
            });
        }
    }
    let mut secret = std::fs::read(path).map_err(|source| crate::TlsError::FileSystemError {
        path: path.display().to_string(),
        source,
    })?;
    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    if secret.len() < 32 {
        return Err(crate::TlsError::ConfigError {
            message: "webhook signing secret must contain at least 32 bytes".to_string(),
        });
    }
    Ok(secret)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_task_join_failure_is_logged_and_remaining_tasks_are_joined() {
        use std::io::Write;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Clone)]
        struct CapturedOutput(Arc<std::sync::Mutex<Vec<u8>>>);

        struct CapturedOutputWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl Write for CapturedOutputWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
            type Writer = CapturedOutputWriter;

            fn make_writer(&'a self) -> Self::Writer {
                CapturedOutputWriter(self.0.clone())
            }
        }

        let state = AppState::new(ApiConfig::default()).unwrap();
        let executor = Arc::new(ScanExecutor::new(state.job_queue.clone(), 1));
        let (shutdown, _shutdown_rx) = watch::channel(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let remaining_task_joined = Arc::new(AtomicBool::new(false));
        let task_joined = remaining_task_joined.clone();
        let (cancelled, panicked, remaining) = runtime.block_on(async move {
            let cancelled = tokio::spawn(std::future::pending::<()>());
            cancelled.abort();
            let panicked = tokio::spawn(async { panic!("synthetic background task panic") });
            let remaining = tokio::spawn(async move {
                task_joined.store(true, Ordering::SeqCst);
            });
            (cancelled, panicked, remaining)
        });
        let background_tasks = ApiBackgroundTasks {
            shutdown,
            executor,
            tasks: vec![
                ("cancelled_test_task", cancelled),
                ("panicked_test_task", panicked),
                ("remaining_test_task", remaining),
            ],
            stopped: false,
        };
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let (result, successful_shutdown) =
            crate::test_tracing::with_subscriber(subscriber, || {
                let result = runtime.block_on(background_tasks.shutdown());
                let successful_shutdown = ApiBackgroundTasks {
                    shutdown: watch::channel(false).0,
                    executor: Arc::new(ScanExecutor::new(state.job_queue.clone(), 1)),
                    tasks: Vec::new(),
                    stopped: false,
                };
                let successful_shutdown = runtime.block_on(successful_shutdown.shutdown());
                runtime.block_on(async {
                    drop(ApiBackgroundTasks {
                        shutdown: watch::channel(false).0,
                        executor: Arc::new(ScanExecutor::new(state.job_queue.clone(), 1)),
                        tasks: Vec::new(),
                        stopped: false,
                    });
                    let (shutdown, receiver) = watch::channel(false);
                    drop(receiver);
                    drop(ApiBackgroundTasks {
                        shutdown,
                        executor: Arc::new(ScanExecutor::new(state.job_queue.clone(), 1)),
                        tasks: Vec::new(),
                        stopped: false,
                    });
                    tokio::task::yield_now().await;
                });
                drop(ApiBackgroundTasks {
                    shutdown: watch::channel(false).0,
                    executor: Arc::new(ScanExecutor::new(state.job_queue.clone(), 1)),
                    tasks: Vec::new(),
                    stopped: false,
                });
                (result, successful_shutdown)
            });

        assert!(result.is_err());
        assert!(successful_shutdown.is_ok());
        assert!(remaining_task_joined.load(Ordering::SeqCst));
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let event = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "api_server.background_task.join_failed")
            .unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "api_server.background_task.join_failed"
        );
        assert_eq!(event["fields"]["component"], "cancelled_test_task");
        assert_eq!(event["fields"]["error_type"], "cancelled");
        assert_eq!(event["fields"]["error_code"], "task_cancelled");
        assert_eq!(event["fields"]["outcome"], "shutdown_incomplete");
        let panic_event = events
            .iter()
            .find(|event| {
                event["fields"]["event_name"] == "api_server.background_task.join_failed"
                    && event["fields"]["component"] == "panicked_test_task"
            })
            .expect("panicked background task should be observable");
        assert_eq!(panic_event["fields"]["error_type"], "panic");
        assert_eq!(panic_event["fields"]["error_code"], "task_panicked");
        assert_eq!(panic_event["fields"]["outcome"], "shutdown_incomplete");
        let summary = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "api_server.background_tasks.shutdown")
            .unwrap();
        assert_eq!(summary["fields"]["operation"], "shutdown");
        assert_eq!(summary["fields"]["task_count"], 3);
        assert_eq!(summary["fields"]["task_failures"], 2);
        assert!(summary["fields"]["duration_ms"].as_u64().is_some());
        assert_eq!(summary["fields"]["outcome"], "incomplete");
        let successful_summary = events
            .iter()
            .find(|event| {
                event["fields"]["event_name"] == "api_server.background_tasks.shutdown"
                    && event["fields"]["outcome"] == "complete"
            })
            .unwrap_or_else(|| panic!("missing completed shutdown event: {output}"));
        assert_eq!(successful_summary["fields"]["task_count"], 0);
        assert_eq!(successful_summary["fields"]["task_failures"], 0);
        assert!(
            successful_summary["fields"]["duration_ms"]
                .as_u64()
                .is_some()
        );
        let drop_events: Vec<_> = events
            .iter()
            .filter(|event| {
                event["fields"]["event_name"] == "api_server.background_tasks.drop_cleanup"
            })
            .collect();
        assert_eq!(drop_events.len(), 3);
        let scheduled_cleanup = drop_events
            .iter()
            .find(|event| event["fields"]["outcome"] == "shutdown_signaled")
            .unwrap();
        assert_eq!(
            scheduled_cleanup["fields"]["operation"],
            "shutdown_fallback"
        );
        assert_eq!(scheduled_cleanup["fields"]["task_count"], 0);
        assert!(
            scheduled_cleanup["fields"]["signal_sent"]
                .as_bool()
                .unwrap()
        );
        assert_eq!(scheduled_cleanup["fields"]["outcome"], "shutdown_signaled");
        let failed_signal = drop_events
            .iter()
            .find(|event| event["fields"]["outcome"] == "signal_failed")
            .unwrap();
        assert!(!failed_signal["fields"]["signal_sent"].as_bool().unwrap());
        assert!(
            failed_signal["fields"]["executor_shutdown_scheduled"]
                .as_bool()
                .unwrap()
        );
        let unavailable_cleanup = drop_events
            .iter()
            .find(|event| event["fields"]["executor_shutdown_scheduled"] == false)
            .unwrap();
        assert_eq!(
            unavailable_cleanup["fields"]["outcome"],
            "runtime_unavailable"
        );
    }

    #[tokio::test]
    async fn local_background_tasks_stop_and_join() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let tasks = state.clone().start_executor().await.unwrap();
        tokio::task::yield_now().await;
        tasks.shutdown.send_replace(false);
        tokio::time::sleep(Duration::from_millis(10)).await;
        tasks.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn executors_use_the_configured_lifecycle_limits() {
        let directory = tempfile::tempdir().unwrap();
        let pool = crate::db::DatabasePool::new(&crate::db::DatabaseConfig::sqlite(
            directory.path().join("scans.db"),
        ))
        .await
        .unwrap();
        let expected = (Duration::from_secs(7), Duration::from_secs(11));
        let mut state = AppState::new(ApiConfig {
            shutdown_grace_seconds: 7,
            max_scan_duration_seconds: 11,
            ..ApiConfig::default()
        })
        .unwrap();
        assert_eq!(state.executor.lifecycle_limits(), expected);
        state.replace_job_queue(Arc::new(crate::api::jobs::InMemoryJobQueue::new(1)));
        assert_eq!(state.executor.lifecycle_limits(), expected);
        state.replace_results_store(Arc::new(pool));
        assert_eq!(state.executor.lifecycle_limits(), expected);
    }

    #[tokio::test]
    async fn app_state_records_global_and_owner_scoped_metrics() {
        let state = AppState::new(ApiConfig::default()).unwrap();

        state.record_request().await;
        state.record_request_for(None).await;
        state.record_request_for(Some("alice")).await;
        state.record_request_for_owner(None, Some("tenant-a")).await;
        state
            .record_request_for_owner(Some("alice"), Some("tenant-a"))
            .await;

        state.record_response(1).await;
        state.record_response_for(None, 2).await;
        state.record_response_for(Some("alice"), 3).await;
        state
            .record_response_for_owner(None, Some("tenant-a"), 4)
            .await;
        state
            .record_response_for_owner(Some("alice"), Some("tenant-a"), 5)
            .await;
        state
            .record_http_response_for_owner(None, Some("tenant-a"), 6, 200)
            .await;
        state
            .record_http_response_for_owner(Some("alice"), Some("tenant-a"), 7, 401)
            .await;

        state.record_scan().await;
        state.record_scan_for("alice").await;
        state.record_scan_for_owner("alice", Some("tenant-a")).await;
        state.record_completed(10).await;
        state.record_completed_for("alice", 20).await;
        state
            .record_completed_for_owner("alice", Some("tenant-a"), 30)
            .await;
        state.record_failed().await;
        state.record_failed_for("alice").await;
        state
            .record_failed_for_owner("alice", Some("tenant-a"))
            .await;

        let global = state.get_stats().await;
        assert_eq!(global.total_requests, 5);
        assert_eq!(global.total_responses, 7);
        assert_eq!(global.total_response_time_ms, 28);
        assert_eq!(global.http_responses_4xx, 1);
        assert_eq!(global.http_auth_failures, 1);
        assert_eq!(global.total_scans, 3);
        assert_eq!(global.completed_scans, 3);
        assert_eq!(global.total_scan_duration_ms, 60);
        assert_eq!(global.failed_scans, 3);

        let principal = state.get_stats_for("alice").await;
        assert_eq!(principal.total_requests, 1);
        assert_eq!(principal.total_responses, 1);
        assert_eq!(principal.total_scans, 1);
        assert_eq!(principal.completed_scans, 1);
        assert_eq!(principal.failed_scans, 1);

        let owner = state.get_stats_for_owner("alice", Some("tenant-a")).await;
        assert_eq!(owner.total_requests, 1);
        assert_eq!(owner.total_responses, 2);
        assert_eq!(owner.total_response_time_ms, 12);
        assert_eq!(owner.total_scans, 1);
        assert_eq!(owner.completed_scans, 1);
        assert_eq!(owner.total_scan_duration_ms, 30);
        assert_eq!(owner.failed_scans, 1);
    }

    fn owner_only(path: &std::path::Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    #[test]
    fn webhook_secret_loader_trims_newline_and_enforces_minimum_length() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("webhook.secret");
        std::fs::write(&path, [vec![b's'; 32], b"\r\n".to_vec()].concat()).unwrap();
        owner_only(&path);
        assert_eq!(load_webhook_signing_secret(&path).unwrap(), vec![b's'; 32]);

        std::fs::write(&path, vec![b's'; 31]).unwrap();
        owner_only(&path);
        assert!(
            load_webhook_signing_secret(&path)
                .unwrap_err()
                .to_string()
                .contains("at least 32 bytes")
        );
    }

    #[test]
    fn webhook_secret_loader_rejects_missing_and_oversized_files() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing.secret");
        assert!(matches!(
            load_webhook_signing_secret(&missing),
            Err(crate::TlsError::FileSystemError { .. })
        ));

        let oversized = directory.path().join("oversized.secret");
        std::fs::write(
            &oversized,
            vec![b's'; MAX_WEBHOOK_SECRET_BYTES as usize + 1],
        )
        .unwrap();
        owner_only(&oversized);
        assert!(matches!(
            load_webhook_signing_secret(&oversized),
            Err(crate::TlsError::ConfigError { message }) if message.contains("exceeds")
        ));
    }

    #[test]
    #[cfg(unix)]
    fn webhook_secret_loader_reports_read_errors_for_directories() {
        let directory = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = load_webhook_signing_secret(directory.path())
            .expect_err("a directory is not a webhook signing secret");

        assert!(
            matches!(error, crate::TlsError::FileSystemError { .. }),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn webhook_secret_loader_rejects_group_or_world_readable_files() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("insecure.secret");
        std::fs::write(&path, vec![b's'; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            load_webhook_signing_secret(&path),
            Err(crate::TlsError::ConfigError { message }) if message.contains("owner-only")
        ));
    }

    #[tokio::test]
    async fn app_state_configures_webhook_secret_and_file_job_storage() {
        let directory = tempfile::tempdir().unwrap();
        let secret_path = directory.path().join("webhook.secret");
        std::fs::write(&secret_path, vec![b's'; 32]).unwrap();
        owner_only(&secret_path);
        let storage_path = directory.path().join("jobs");
        let config = ApiConfig {
            webhook_signing_secret_file: Some(secret_path),
            job_storage_dir: Some(storage_path.clone()),
            ..ApiConfig::default()
        };

        let state = AppState::new(config).unwrap();

        assert!(state.executor.has_webhook_signing_secret());
        assert_eq!(
            state.executor.webhook_signing_secret(),
            Some(vec![b's'; 32])
        );
        assert!(storage_path.is_dir());
        let job = crate::api::jobs::ScanJob::new(
            "example.com:443".to_string(),
            crate::api::models::request::ScanOptions::full(),
            None,
        );
        let job_id = state.job_queue.enqueue(job).await.unwrap();
        assert!(storage_path.join(format!("{job_id}.json")).is_file());
    }

    #[test]
    fn app_state_reports_job_storage_initialization_failures() {
        let directory = tempfile::tempdir().unwrap();
        let file_path = directory.path().join("not-a-directory");
        std::fs::write(&file_path, b"file").unwrap();
        let error = match AppState::new(ApiConfig {
            job_storage_dir: Some(file_path),
            ..ApiConfig::default()
        }) {
            Ok(_) => panic!("a regular file cannot be used as job storage directory"),
            Err(error) => error,
        };

        assert!(matches!(error, crate::TlsError::IoError { .. }), "{error}");
    }

    #[tokio::test]
    async fn app_state_subscribes_to_scan_progress() {
        let state = AppState::new(ApiConfig::default()).unwrap();

        assert!(matches!(
            state.subscribe_progress().try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn test_api_stats_request_tracking() {
        let mut stats = ApiStats::default();
        stats.increment_requests();

        assert_eq!(stats.total_requests, 1);
        assert_eq!(stats.requests_last_hour.len(), 1);
        assert_eq!(stats.requests_in_last_hour(), 1);
        stats.record_audit(AuditEvent {
            request_id: "request-1".to_string(),
            method: "GET".to_string(),
            path: "/health".to_string(),
            status: 200,
            duration_ms: 1,
            client_ip: None,
            recorded_at: chrono::Utc::now(),
        });
        assert_eq!(stats.audit_events.len(), 1);
    }

    #[test]
    fn api_stats_enforce_bounds_trim_oldest_entries() {
        let now = Instant::now();
        let mut stats = ApiStats::default();
        stats
            .requests_last_hour
            .extend((0..=MAX_HOURLY_ENTRIES).map(|index| (now, index as u64)));
        stats
            .request_timestamps
            .extend(std::iter::repeat_n(now, MAX_TIMESTAMPS + 1));
        stats
            .scan_timestamps
            .extend(std::iter::repeat_n(now, MAX_TIMESTAMPS + 1));

        stats.enforce_bounds();

        assert_eq!(stats.requests_last_hour.len(), MAX_HOURLY_ENTRIES);
        assert_eq!(stats.requests_last_hour.front(), Some(&(now, 1)));
        assert_eq!(stats.request_timestamps.len(), MAX_TIMESTAMPS);
        assert_eq!(stats.scan_timestamps.len(), MAX_TIMESTAMPS);
    }

    #[test]
    fn api_stats_bound_audit_history_and_keep_newest_event() {
        let mut stats = ApiStats::default();
        for index in 0..=MAX_AUDIT_EVENTS {
            stats.record_audit(AuditEvent {
                request_id: format!("request-{index}"),
                method: "GET".to_string(),
                path: "/health".to_string(),
                status: 200,
                duration_ms: 1,
                client_ip: None,
                recorded_at: chrono::Utc::now(),
            });
        }

        assert_eq!(stats.audit_events.len(), MAX_AUDIT_EVENTS);
        assert_eq!(
            stats
                .audit_events
                .front()
                .map(|event| event.request_id.as_str()),
            Some("request-1")
        );
        assert_eq!(
            stats
                .audit_events
                .back()
                .map(|event| event.request_id.as_str()),
            Some("request-10000")
        );
    }

    #[test]
    fn legacy_unscoped_principal_metric_helpers_update_only_unscoped_stats() {
        let mut stats = ApiStats::default();

        stats.record_response_for("alice", 25);
        stats.record_failed_scan_for("alice");

        let alice = stats.scoped_snapshot("alice");
        let tenant_alice = stats.scoped_snapshot_for("alice", Some("tenant-a"));
        assert_eq!(alice.total_responses, 1);
        assert_eq!(alice.total_response_time_ms, 25);
        assert_eq!(alice.failed_scans, 1);
        assert_eq!(tenant_alice.total_responses, 0);
        assert_eq!(tenant_alice.failed_scans, 0);
    }

    #[test]
    fn empty_principal_ids_do_not_create_scoped_metrics() {
        let mut stats = ApiStats::default();

        stats.increment_requests_for_owner("", Some("tenant-a"));
        stats.record_response_for_owner("", Some("tenant-a"), 25);
        stats.increment_scans_for_owner("", Some("tenant-a"));
        stats.record_completed_scan_for_owner("", Some("tenant-a"), 100);
        stats.record_failed_scan_for_owner("", Some("tenant-a"));

        assert!(stats.principal_stats.is_empty());
    }

    #[test]
    fn principal_stats_stop_growing_at_the_configured_limit() {
        let mut stats = ApiStats::default();
        for index in 0..MAX_PRINCIPAL_STATS {
            let principal_id = format!("principal-{index}");
            assert!(stats.principal_mut_for(&principal_id, None).is_some());
        }

        assert_eq!(stats.principal_stats.len(), MAX_PRINCIPAL_STATS);
        assert!(
            stats
                .principal_mut_for("overflow-principal", None)
                .is_none()
        );
        assert_eq!(stats.principal_stats.len(), MAX_PRINCIPAL_STATS);
    }

    #[test]
    fn scoped_stats_enforce_memory_bounds_after_recording() {
        let now = Instant::now();
        let mut stats = ApiStats::default();
        let scoped = stats.principal_mut_for("alice", None).unwrap();
        scoped
            .requests_last_hour
            .extend(std::iter::repeat_n((now, 1), MAX_HOURLY_ENTRIES));
        scoped
            .request_timestamps
            .extend(std::iter::repeat_n(now, MAX_TIMESTAMPS));
        scoped
            .scan_timestamps
            .extend(std::iter::repeat_n(now, MAX_TIMESTAMPS));

        stats.increment_requests_for_owner("alice", None);
        stats.increment_scans_for_owner("alice", None);

        let scoped = stats.principal_mut_for("alice", None).unwrap();
        assert_eq!(scoped.requests_last_hour.len(), MAX_HOURLY_ENTRIES);
        assert_eq!(scoped.request_timestamps.len(), MAX_TIMESTAMPS);
        assert_eq!(scoped.scan_timestamps.len(), MAX_TIMESTAMPS);
    }

    #[test]
    fn api_stats_increment_prunes_expired_timestamps() {
        let now = Instant::now();
        let expired = now - std::time::Duration::from_secs(8 * 24 * 60 * 60);
        let mut stats = ApiStats::default();
        stats.requests_last_hour.push_back((expired, 1));
        stats.request_timestamps.push_back(expired);
        stats.scan_timestamps.push_back(expired);

        stats.increment_requests();
        stats.increment_scans();

        assert_eq!(stats.requests_last_hour.len(), 1);
        assert_eq!(stats.request_timestamps.len(), 1);
        assert_eq!(stats.scan_timestamps.len(), 1);
    }

    #[test]
    fn test_api_stats_requests_in_last_hour_saturates() {
        let now = Instant::now();
        let mut stats = ApiStats::default();
        stats.requests_last_hour.push_back((now, u64::MAX));
        stats.requests_last_hour.push_back((now, 1));

        assert_eq!(stats.requests_in_last_hour(), u64::MAX);
    }

    #[test]
    fn test_api_stats_scan_and_response_metrics() {
        let mut stats = ApiStats::default();
        stats.record_completed_scan(100);
        stats.record_completed_scan(200);
        stats.record_failed_scan();

        assert_eq!(stats.completed_scans, 2);
        assert_eq!(stats.failed_scans, 1);
        assert!((stats.avg_scan_duration() - 150.0).abs() < f64::EPSILON);
        assert_eq!(stats.scan_duration_buckets[0], 2);

        assert_eq!(stats.avg_response_time_ms(), 0.0);
        stats.total_response_time_ms = 250;
        stats.total_responses = 10;
        assert!((stats.avg_response_time_ms() - 25.0).abs() < f64::EPSILON);
    }

    #[test]
    fn api_stats_record_extreme_durations_without_overflowing_histograms() {
        let mut stats = ApiStats::default();
        let beyond_scan_bucket = SCAN_DURATION_BUCKETS_MS.last().unwrap() + 1;
        let beyond_response_bucket = HTTP_RESPONSE_DURATION_BUCKETS_MS.last().unwrap() + 1;

        stats.record_completed_scan(beyond_scan_bucket);
        stats.record_response(beyond_response_bucket);

        assert_eq!(stats.completed_scans, 1);
        assert_eq!(stats.total_scan_duration_ms, beyond_scan_bucket);
        assert_eq!(
            stats.scan_duration_buckets,
            [0; SCAN_DURATION_BUCKETS_MS.len()]
        );
        assert_eq!(stats.total_responses, 1);
        assert_eq!(stats.total_response_time_ms, beyond_response_bucket);
        assert_eq!(
            stats.http_response_duration_buckets,
            [0; HTTP_RESPONSE_DURATION_BUCKETS_MS.len()]
        );
    }

    #[test]
    fn tenant_scoped_stats_do_not_cross_contaminate_same_principal() {
        let mut stats = ApiStats::default();
        stats.increment_scans_for_owner("shared-principal", Some("tenant-a"));
        stats.record_completed_scan_for_owner("shared-principal", Some("tenant-a"), 120);
        stats.increment_scans_for_owner("shared-principal", Some("tenant-b"));

        let tenant_a = stats.scoped_snapshot_for("shared-principal", Some("tenant-a"));
        let tenant_b = stats.scoped_snapshot_for("shared-principal", Some("tenant-b"));
        assert_eq!(tenant_a.total_scans, 1);
        assert_eq!(tenant_a.completed_scans, 1);
        assert_eq!(tenant_b.total_scans, 1);
        assert_eq!(tenant_b.completed_scans, 0);
    }

    #[test]
    fn test_api_stats_counters_saturate() {
        let mut stats = ApiStats {
            total_requests: u64::MAX,
            total_scans: u64::MAX,
            completed_scans: u64::MAX,
            failed_scans: u64::MAX,
            total_scan_duration_ms: u64::MAX - 5,
            scan_duration_buckets: [u64::MAX; SCAN_DURATION_BUCKETS_MS.len()],
            total_response_time_ms: u64::MAX - 5,
            total_responses: u64::MAX,
            http_response_duration_buckets: [u64::MAX; HTTP_RESPONSE_DURATION_BUCKETS_MS.len()],
            http_responses_4xx: u64::MAX,
            http_responses_5xx: u64::MAX,
            http_auth_failures: u64::MAX,
            ..Default::default()
        };

        stats.increment_requests();
        stats.increment_scans();
        stats.record_completed_scan(10);
        stats.record_failed_scan();
        stats.record_http_response(10, 500);

        assert_eq!(stats.total_requests, u64::MAX);
        assert_eq!(stats.total_scans, u64::MAX);
        assert_eq!(stats.completed_scans, u64::MAX);
        assert_eq!(stats.failed_scans, u64::MAX);
        assert_eq!(stats.total_scan_duration_ms, u64::MAX);
        assert!(
            stats
                .scan_duration_buckets
                .iter()
                .all(|bucket| *bucket == u64::MAX)
        );
        assert_eq!(stats.total_response_time_ms, u64::MAX);
        assert_eq!(stats.total_responses, u64::MAX);
        assert!(
            stats
                .http_response_duration_buckets
                .iter()
                .all(|bucket| *bucket == u64::MAX)
        );
        assert_eq!(stats.http_responses_4xx, u64::MAX);
        assert_eq!(stats.http_responses_5xx, u64::MAX);
        assert_eq!(stats.http_auth_failures, u64::MAX);
    }

    #[test]
    fn test_api_stats_defaults_and_scan_counts() {
        let stats = ApiStats::default();
        assert_eq!(stats.avg_scan_duration(), 0.0);
        assert_eq!(stats.scans_last_24h(), 0);
        assert_eq!(stats.scans_last_7d(), 0);
    }

    #[test]
    fn scoped_stats_do_not_leak_between_principals() {
        let mut stats = ApiStats::default();
        stats.increment_requests_for("alice");
        stats.increment_scans_for("alice");
        stats.record_completed_scan_for("alice", 120);
        stats.increment_scans_for("bob");

        let alice = stats.scoped_snapshot("alice");
        let bob = stats.scoped_snapshot("bob");
        assert_eq!(alice.total_requests, 1);
        assert_eq!(alice.total_scans, 1);
        assert_eq!(alice.completed_scans, 1);
        assert_eq!(bob.total_requests, 0);
        assert_eq!(bob.total_scans, 1);
        assert_eq!(bob.completed_scans, 0);
    }

    fn assert_state_config_rejected(config: ApiConfig, expected_message: &str) {
        let err = match AppState::new(config) {
            Ok(_) => panic!("invalid API config should fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains(expected_message));
    }

    #[test]
    fn app_state_rejects_job_retention_outside_chrono_range() {
        // u64::MAX does not fit i64; 10^16 s fits i64 but not chrono's
        // millisecond range (Duration::seconds panicked); 10^14 s is a valid
        // duration but completion time + retention leaves the calendar.
        for job_retention_seconds in [u64::MAX, 10_000_000_000_000_000, 100_000_000_000_000] {
            let config = ApiConfig {
                job_retention_seconds,
                ..Default::default()
            };

            let error = match AppState::new(config) {
                Ok(_) => panic!("out-of-range job retention must be rejected"),
                Err(error) => error,
            };

            assert!(error.to_string().contains("job_retention_seconds exceeds"));
        }
    }

    #[test]
    fn app_state_accepts_a_century_of_job_retention() {
        let config = ApiConfig {
            job_retention_seconds: 100 * 366 * 24 * 3600,
            ..Default::default()
        };

        assert!(AppState::new(config).is_ok());
    }

    #[test]
    fn test_app_state_rejects_zero_rate_limit() {
        let config = ApiConfig {
            rate_limit_per_minute: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "rate_limit_per_minute");
    }

    #[test]
    fn test_app_state_rejects_zero_port() {
        let config = ApiConfig {
            port: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "port");
    }

    #[test]
    fn test_app_state_rejects_zero_max_concurrent_scans() {
        let config = ApiConfig {
            max_concurrent_scans: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "max_concurrent_scans");
    }

    #[test]
    fn test_app_state_rejects_zero_job_queue_capacity() {
        let config = ApiConfig {
            job_queue_capacity: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "job_queue_capacity");
    }

    #[test]
    fn test_app_state_rejects_zero_ws_ping_interval() {
        let config = ApiConfig {
            ws_ping_interval_seconds: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "ws_ping_interval_seconds");
    }

    #[test]
    fn test_app_state_rejects_zero_request_timeout() {
        let config = ApiConfig {
            request_timeout_seconds: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "request_timeout_seconds");
    }

    #[test]
    fn test_app_state_rejects_zero_max_body_size() {
        let config = ApiConfig {
            max_body_size: 0,
            ..Default::default()
        };

        assert_state_config_rejected(config, "max_body_size");
    }

    #[test]
    fn test_app_state_rejects_empty_api_key_set() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();

        assert_state_config_rejected(config, "credentials");
    }

    #[test]
    fn test_app_state_rejects_empty_api_key_entry() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config
            .api_keys
            .insert(String::new(), crate::api::config::Permission::Admin);

        assert_state_config_rejected(config, "empty keys");
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_tests {
    use super::*;

    struct RetentionQueue(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl JobQueue for RetentionQueue {
        async fn enqueue(&self, _job: crate::api::jobs::ScanJob) -> Result<String> {
            unreachable!("retention cleanup does not enqueue jobs")
        }

        async fn dequeue(&self) -> Result<Option<crate::api::jobs::ScanJob>> {
            Ok(None)
        }

        async fn get_job(&self, _id: &str) -> Result<Option<crate::api::jobs::ScanJob>> {
            Ok(None)
        }

        async fn update_job(&self, _job: &crate::api::jobs::ScanJob) -> Result<()> {
            Ok(())
        }

        async fn update_job_preserving_cancelled(
            &self,
            _job: &crate::api::jobs::ScanJob,
        ) -> Result<bool> {
            Ok(true)
        }

        async fn cancel_job(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }

        async fn queue_length(&self) -> Result<usize> {
            Ok(0)
        }

        async fn list_jobs(&self) -> Result<Vec<crate::api::jobs::ScanJob>> {
            Ok(Vec::new())
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }

        async fn prune_expired(&self) -> Result<usize> {
            match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Ok(2),
                1 => Ok(0),
                2 => Err(crate::TlsError::Other("private queue detail".into())),
                _ => Ok(0),
            }
        }
    }

    #[tokio::test]
    async fn app_state_background_tasks_start_and_shutdown_cleanly() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        assert_eq!(state.active_scans().await.unwrap(), 0);
        assert_eq!(state.queued_scans().await.unwrap(), 0);

        state
            .record_request_for_owner(Some("coverage-test"), Some("tenant-a"))
            .await;
        state
            .record_http_response_for_owner(Some("coverage-test"), Some("tenant-a"), 7, 401)
            .await;
        let stats = state.stats.read().await;
        assert_eq!(stats.total_requests, 1);
        assert_eq!(stats.http_auth_failures, 1);
        drop(stats);

        state
            .start_executor()
            .await
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    }

    #[test]
    fn executor_start_and_shutdown_failures_emit_safe_events() {
        use std::io::Write;

        #[derive(Clone)]
        struct CapturedOutput(Arc<std::sync::Mutex<Vec<u8>>>);

        struct CapturedOutputWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl Write for CapturedOutputWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
            type Writer = CapturedOutputWriter;

            fn make_writer(&'a self) -> Self::Writer {
                CapturedOutputWriter(self.0.clone())
            }
        }

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            log_executor_start_result(Err(crate::TlsError::Other(
                "private executor start detail".into(),
            )));
            log_executor_shutdown_result(Err(crate::TlsError::Other(
                "private executor shutdown detail".into(),
            )));
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let start = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "scan_executor.stopped_unexpectedly")
            .expect("executor start failure should emit an event");
        assert_eq!(start["level"], "ERROR");
        assert_eq!(start["fields"]["error_type"], "executor");
        assert!(start["fields"]["error_code"].as_str().is_some());

        let shutdown = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "api_server.executor_shutdown.failed")
            .expect("executor shutdown failure should emit an event");
        assert_eq!(shutdown["level"], "WARN");
        assert_eq!(shutdown["fields"]["error_type"], "executor");
        assert!(!output.contains("private executor"));
    }

    #[test]
    fn request_tracking_prunes_expired_global_and_scoped_timestamps() {
        let expired = Instant::now() - Duration::from_secs(8 * 24 * 60 * 60);
        let mut stats = ApiStats::default();
        stats.requests_last_hour.push_back((expired, 1));
        stats.request_timestamps.push_back(expired);

        stats.increment_requests();
        assert_eq!(stats.requests_last_hour.len(), 1);
        assert_eq!(stats.request_timestamps.len(), 1);

        let scoped = stats.principal_mut_for("coverage-user", None).unwrap();
        scoped.requests_last_hour.push_back((expired, 1));
        scoped.request_timestamps.push_back(expired);

        stats.increment_requests_for_owner("coverage-user", None);

        let scoped = stats.principal_mut_for("coverage-user", None).unwrap();
        assert_eq!(scoped.requests_last_hour.len(), 1);
        assert_eq!(scoped.request_timestamps.len(), 1);
    }

    #[tokio::test]
    async fn job_retention_cleanup_logs_removals_and_safe_failures() {
        use tracing::instrument::WithSubscriber;

        let queue = Arc::new(RetentionQueue(std::sync::atomic::AtomicUsize::new(0)));
        let queue_trait: Arc<dyn JobQueue> = queue.clone();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer({
                #[derive(Clone)]
                struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);
                struct Guard(Arc<std::sync::Mutex<Vec<u8>>>);

                impl std::io::Write for Guard {
                    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                        self.0.lock().unwrap().extend_from_slice(bytes);
                        Ok(bytes.len())
                    }

                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }

                impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Writer {
                    type Writer = Guard;

                    fn make_writer(&'a self) -> Self::Writer {
                        Guard(self.0.clone())
                    }
                }

                Writer(output.clone())
            })
            .finish();
        let task = tokio::spawn(
            run_job_retention_cleanup(queue_trait, shutdown_rx, Duration::from_millis(1))
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while queue.0.load(std::sync::atomic::Ordering::SeqCst) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retention cleanup should exercise success, no-op, and failure results");
        shutdown_tx
            .send(true)
            .expect("cleanup task should be listening");
        task.await.expect("cleanup task should stop after shutdown");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(events[0]["fields"]["event_name"], "scan_jobs.pruned");
        assert_eq!(events[0]["fields"]["removed"], 2);
        assert_eq!(events[1]["fields"]["event_name"], "scan_jobs.prune_failed");
        assert_eq!(events[1]["fields"]["error_code"], "other");
        assert!(!output.contains("private queue detail"));
    }

    #[tokio::test]
    async fn job_retention_cleanup_exits_when_shutdown_sender_is_dropped() {
        let queue = Arc::new(RetentionQueue(std::sync::atomic::AtomicUsize::new(0)));
        let queue_trait: Arc<dyn JobQueue> = queue.clone();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);

        run_job_retention_cleanup(queue_trait, shutdown_rx, Duration::from_secs(60)).await;

        assert_eq!(
            queue.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "closed shutdown channels should stop cleanup before pruning"
        );
    }
}
