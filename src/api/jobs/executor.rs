// Scan Executor - Background job processor

use super::queue::MAX_SCAN_ATTEMPTS;
use crate::Result;
use crate::api::jobs::{JobQueue, JobUpdate, RetryDisposition, ScanJob};
use crate::api::models::request::ScanOptions;
use crate::api::models::response::{ProgressMessage, ScanStatus};
use crate::api::presenters::target_input::scan_request_from_target_and_options;
use crate::api::state::ApiStats;
use crate::application::{PersistedScan, ScanRequest, ScanResultsStore};
use crate::error::TlsError;
use crate::scanner::{ScanResults, Scanner};
use crate::security::webhook::{validate_webhook_url, webhook_http_client};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, Semaphore, broadcast};
use tracing::{Instrument, error, info, info_span, warn};
#[cfg(feature = "otel")]
use tracing_opentelemetry::OpenTelemetrySpanExt;

const WEBHOOK_MAX_ATTEMPTS: u8 = 3;
const WEBHOOK_RETRY_DELAY: Duration = Duration::from_millis(250);
/// Wait before the second attempt of a failed scan; it doubles for every
/// further failure up to `MAX_RETRY_BACKOFF`, Kubernetes Job's pod failure
/// back-off (10 s, 20 s, 40 s ... capped at six minutes).
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_secs(10);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(6 * 60);
/// Each wait is spread by up to 20% either way (gRPC connection backoff
/// jitter), so jobs that failed together are not all retried together.
const RETRY_BACKOFF_JITTER: f64 = 0.2;
const JOB_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// How long shutdown waits for running scans before it cancels them and
/// returns their jobs to the queue: Kubernetes' default
/// `terminationGracePeriodSeconds`.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// Longest one scan attempt may run before it is cancelled and fails with a
/// timeout: one hour.
pub const DEFAULT_MAX_SCAN_DURATION: Duration = Duration::from_secs(60 * 60);

/// The wait before the next attempt of a scan that has failed
/// `failed_attempts` times, scaled by `1 + jitter`.
fn retry_backoff(initial: Duration, failed_attempts: u32, jitter: f64) -> Duration {
    let doublings = failed_attempts.saturating_sub(1).min(31);
    let base = initial
        .saturating_mul(1 << doublings)
        .min(MAX_RETRY_BACKOFF);
    base.mul_f64(1.0 + jitter)
}

/// `now` plus a backoff, which never exceeds a few minutes.
fn retry_time(
    now: chrono::DateTime<chrono::Utc>,
    delay: Duration,
) -> chrono::DateTime<chrono::Utc> {
    let millis = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX);
    now + chrono::TimeDelta::milliseconds(i64::from(millis))
}

/// Whether a failed scan would fail the same way if run again, so it is not
/// retried. Like Google AIP-194 (do not retry INVALID_ARGUMENT or NOT_FOUND,
/// retry UNAVAILABLE) and Kubernetes Job `podFailurePolicy` `FailJob`: a
/// rejected request (invalid target or options, a target outside the network
/// scope) and an authoritative "no such name" DNS answer (NXDOMAIN or no
/// address records, RFC 2308) are permanent; timeouts, refused or reset
/// connections, failed handshakes and resolver failures (SERVFAIL, no answer)
/// are transient and retried up to `MAX_SCAN_ATTEMPTS`.
fn scan_failure_is_permanent(error: &TlsError) -> bool {
    match error {
        TlsError::InvalidInput { .. } | TlsError::NoSocketAddresses => true,
        TlsError::DnsResolutionFailed { source, .. } => {
            source.kind() == std::io::ErrorKind::NotFound
        }
        _ => false,
    }
}

#[async_trait::async_trait]
trait ScanSession: Send + Sync {
    async fn initialize(&self) -> Result<()>;
    async fn run(&self) -> Result<ScanResults>;
}

trait ScanSessionFactory: Send + Sync {
    fn create(&self, request: ScanRequest) -> Result<Box<dyn ScanSession>>;
}

struct DefaultScanSessionFactory;

impl ScanSessionFactory for DefaultScanSessionFactory {
    fn create(&self, request: ScanRequest) -> Result<Box<dyn ScanSession>> {
        Ok(Box::new(Scanner::new(request)?))
    }
}

#[async_trait::async_trait]
impl ScanSession for Scanner {
    async fn initialize(&self) -> Result<()> {
        Scanner::initialize(self).await
    }

    async fn run(&self) -> Result<ScanResults> {
        Scanner::run(self).await
    }
}

/// Scan executor for processing background jobs
pub struct ScanExecutor {
    job_queue: Arc<dyn JobQueue>,
    max_concurrent: usize,
    semaphore: Arc<Semaphore>,
    progress_tx: broadcast::Sender<ProgressMessage>,
    stats: Option<Arc<RwLock<ApiStats>>>,
    webhook_signing_secret: Option<Arc<Vec<u8>>>,
    allow_loopback_webhooks: bool,
    worker_allowed_cidrs: Arc<Vec<ipnetwork::IpNetwork>>,
    results_store: Option<Arc<dyn ScanResultsStore>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    /// Raised when the shutdown grace period ends: running scans stop and
    /// their jobs go back to the queue.
    release_tx: tokio::sync::watch::Sender<bool>,
    shutdown_grace: Duration,
    max_scan_duration: Duration,
    retry_backoff: Duration,
    scan_factory: Arc<dyn ScanSessionFactory>,
}

impl ScanExecutor {
    /// Create new scan executor
    pub fn new(job_queue: Arc<dyn JobQueue>, max_concurrent: usize) -> Self {
        let semaphore = Arc::new(Semaphore::new(max_concurrent));
        let (progress_tx, _) = broadcast::channel(1000);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (release_tx, _) = tokio::sync::watch::channel(false);

        Self {
            job_queue,
            max_concurrent,
            semaphore,
            progress_tx,
            stats: None,
            webhook_signing_secret: None,
            allow_loopback_webhooks: false,
            worker_allowed_cidrs: Arc::new(Vec::new()),
            results_store: None,
            shutdown_tx,
            shutdown_rx,
            release_tx,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            max_scan_duration: DEFAULT_MAX_SCAN_DURATION,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            scan_factory: Arc::new(DefaultScanSessionFactory),
        }
    }

    /// How long shutdown waits for running scans before cancelling them and
    /// returning their jobs to the queue without spending an attempt.
    pub fn with_shutdown_grace(mut self, grace: Duration) -> Self {
        self.shutdown_grace = grace;
        self
    }

    /// Longest one scan attempt may run before it is cancelled and fails
    /// with a timeout.
    pub fn with_max_scan_duration(mut self, limit: Duration) -> Self {
        self.max_scan_duration = limit;
        self
    }

    /// Wait before the second attempt of a failed scan (doubling for each
    /// further attempt, capped at six minutes).
    pub fn with_retry_backoff(mut self, initial: Duration) -> Self {
        self.retry_backoff = initial;
        self
    }

    /// When the next attempt of `job`, which just failed, may start.
    fn next_retry_at(&self, job: &ScanJob) -> chrono::DateTime<chrono::Utc> {
        let jitter = rand::random_range(-RETRY_BACKOFF_JITTER..=RETRY_BACKOFF_JITTER);
        let delay = retry_backoff(self.retry_backoff, job.attempts, jitter);
        retry_time(chrono::Utc::now(), delay)
    }

    pub fn with_stats(mut self, stats: Arc<RwLock<ApiStats>>) -> Self {
        self.stats = Some(stats);
        self
    }

    pub fn with_webhook_signing_secret(mut self, secret: Option<Vec<u8>>) -> Self {
        self.webhook_signing_secret = secret.map(Arc::new);
        self
    }

    /// Opt in to loopback webhook targets (local development only). The
    /// warning is logged when the executor starts, once, however many times
    /// the API state rebuilds it before that.
    pub fn with_allow_loopback_webhooks(mut self, allow: bool) -> Self {
        self.allow_loopback_webhooks = allow;
        self
    }

    pub(crate) fn allow_loopback_webhooks(&self) -> bool {
        self.allow_loopback_webhooks
    }

    pub fn with_worker_allowed_cidrs(mut self, cidrs: Vec<ipnetwork::IpNetwork>) -> Self {
        self.worker_allowed_cidrs = Arc::new(cidrs);
        self
    }

    pub fn with_results_store(mut self, store: Arc<dyn ScanResultsStore>) -> Self {
        self.results_store = Some(store);
        self
    }

    /// Whether finished scans are written to the scan history database.
    #[cfg(test)]
    pub(crate) fn persists_results(&self) -> bool {
        self.results_store.is_some()
    }

    /// The shutdown grace period and the maximum scan duration.
    #[cfg(test)]
    pub(crate) fn lifecycle_limits(&self) -> (Duration, Duration) {
        (self.shutdown_grace, self.max_scan_duration)
    }

    pub fn has_webhook_signing_secret(&self) -> bool {
        self.webhook_signing_secret.is_some()
    }

    pub(crate) fn webhook_signing_secret(&self) -> Option<Vec<u8>> {
        self.webhook_signing_secret
            .as_deref()
            .map(ToOwned::to_owned)
    }

    /// Get progress broadcaster
    pub fn progress_broadcaster(&self) -> broadcast::Sender<ProgressMessage> {
        self.progress_tx.clone()
    }

    /// Subscribe to progress updates
    pub fn subscribe_progress(&self) -> broadcast::Receiver<ProgressMessage> {
        self.progress_tx.subscribe()
    }

    /// Start the executor
    pub async fn start(self: Arc<Self>) -> Result<()> {
        #[rustfmt::skip]
        info!(event_name = "scan_executor.started", concurrency = self.max_concurrent, "Scan executor started");
        if self.allow_loopback_webhooks {
            #[rustfmt::skip]
            warn!(event_name = "scan_job.webhook.loopback_allowed", "allow_loopback_webhooks is enabled: scan webhooks may target loopback services; use only for local development");
        }

        let mut shutdown_rx = self.shutdown_rx.clone();
        let mut active_tasks = tokio::task::JoinSet::new();
        let mut dequeue_failure_reported = false;

        loop {
            // Check for shutdown signal
            if *shutdown_rx.borrow() {
                self.drain_active_tasks(&mut active_tasks).await;
                #[rustfmt::skip]
                info!(event_name = "scan_executor.shutdown", "Scan executor stopped");
                break;
            }

            // Take an execution slot FIRST and claim a job only with one in
            // hand. A job claimed while every slot is busy is marked running
            // (with a start time) although nothing runs it, gets no lease
            // heartbeat, and is out of reach of idle executors and workers
            // sharing the queue until a slot here frees up.
            let permit = tokio::select! {
                permit = Arc::clone(&self.semaphore).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => {
                        #[rustfmt::skip]
                        error!(event_name = "scan_job.execution_slot.unavailable", error_type = "semaphore_closed", outcome = "stopping", "Cannot acquire scan execution slot");
                        break;
                    }
                },
                _ = shutdown_rx.changed() => continue,
            };

            // The dequeue is never dropped half-way: by then it may already
            // have claimed a job (marked it running) that nobody would
            // execute. Finished tasks are reaped while it runs, and on
            // shutdown an in-flight claim gets a short grace period to
            // complete.
            let dequeue = self.job_queue.dequeue();
            tokio::pin!(dequeue);
            let result = loop {
                tokio::select! {
                    result = &mut dequeue => break Some(result),
                    _ = shutdown_rx.changed() => {
                        break tokio::time::timeout(DEQUEUE_SHUTDOWN_GRACE, &mut dequeue).await.ok();
                    }
                    result = active_tasks.join_next(), if !active_tasks.is_empty() => log_join_set_result(result),
                }
            };
            let Some(result) = result else {
                continue;
            };
            let mut job = match result {
                Ok(Some(job)) => {
                    dequeue_failure_reported = false;
                    job
                }
                Ok(None) => {
                    dequeue_failure_reported = false;
                    tokio::select! {
                        _ = shutdown_rx.changed() => {},
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {},
                        result = active_tasks.join_next(), if !active_tasks.is_empty() => {
                            log_join_set_result(result);
                        }
                    }
                    continue;
                }
                Err(error) => {
                    if !dequeue_failure_reported {
                        #[rustfmt::skip]
                        error!(event_name = "scan_job.dequeue_failed", error_type = "queue", error_code = error.observability_code(), "Failed to dequeue scan job");
                        dequeue_failure_reported = true;
                    }
                    tokio::select! {
                        _ = shutdown_rx.changed() => {},
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                    }
                    continue;
                }
            };

            // A shutdown requested while the job was being claimed returns it.
            if *shutdown_rx.borrow() {
                job.release_claim();
                if let Err(error) = self.job_queue.requeue(job).await {
                    #[rustfmt::skip]
                    error!(event_name = "scan_job.requeue_failed", error_type = "queue", error_code = error.observability_code(), "Failed to requeue scan job during shutdown");
                }
                continue;
            }

            let executor = Arc::clone(&self);
            let queue = Arc::clone(&self.job_queue);
            #[rustfmt::skip]
            let job_span = info_span!("scan.job", component = "api.jobs", operation = "scan", job_id = %job.id);
            #[cfg(feature = "otel")]
            Self::apply_scan_job_trace_parent(&job_span, &job.id, job.traceparent.as_deref());

            active_tasks.spawn(
                async move {
                    executor.execute_scan(queue, job).await;
                    drop(permit);
                }
                .instrument(job_span),
            );
        }

        Ok(())
    }

    /// Waits up to the shutdown grace period for running scans, like a
    /// Kubernetes pod between SIGTERM and SIGKILL. Scans still running then
    /// are cancelled and their jobs returned to the queue, so a hung scan
    /// cannot hold shutdown until the supervisor kills the process and
    /// leaves its job running until the lease expires.
    async fn drain_active_tasks(&self, active_tasks: &mut tokio::task::JoinSet<()>) {
        let grace_ms = u64::try_from(self.shutdown_grace.as_millis()).unwrap_or(u64::MAX);
        #[rustfmt::skip]
        info!(event_name = "scan_executor.draining", active_jobs = active_tasks.len(), grace_ms, "Waiting for active scan jobs to finish");
        if tokio::time::timeout(self.shutdown_grace, join_active_tasks(active_tasks))
            .await
            .is_err()
        {
            #[rustfmt::skip]
            warn!(event_name = "scan_executor.grace_period_expired", active_jobs = active_tasks.len(), grace_ms, outcome = "releasing", "Shutdown grace period expired; cancelling running scans and returning their jobs to the queue");
            self.release_tx.send_replace(true);
            join_active_tasks(active_tasks).await;
        }
    }

    #[cfg(feature = "otel")]
    fn apply_scan_job_trace_parent(span: &tracing::Span, job_id: &str, traceparent: Option<&str>) {
        if let Some(parent) = traceparent.and_then(crate::telemetry::context_from_traceparent)
            && span.set_parent(parent).is_err()
        {
            #[rustfmt::skip]
            warn!(event_name = "trace_context.rejected", job_id, "Failed to apply scan job trace parent");
        }
    }

    /// Execute a scan job
    async fn execute_scan(&self, queue: Arc<dyn JobQueue>, job: ScanJob) {
        self.execute_scan_with_factory(queue, job, Arc::clone(&self.scan_factory))
            .await;
    }

    async fn execute_scan_with_factory(
        &self,
        queue: Arc<dyn JobQueue>,
        mut job: ScanJob,
        scan_factory: Arc<dyn ScanSessionFactory>,
    ) {
        match queue.get_job(&job.id).await {
            Ok(Some(current)) if matches!(current.status, ScanStatus::Cancelled) => {
                info!(event_name = "scan_job.cancelled_before_start", job_id = %job.id, outcome = "skipped", "Skipping cancelled scan job");
                return;
            }
            Err(error) => {
                #[rustfmt::skip]
                warn!(event_name = "scan_job.status_check.failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to read scan job status before starting");
            }
            _ => {}
        }

        info!(event_name = "scan_job.started", job_id = %job.id, "Starting scan job");

        // Mark job as started. Use update_job_preserving_cancelled so that a
        // cancellation arriving between the check above and this write is not
        // silently overwritten by the Started status. A job claimed by
        // dequeue is already running and its attempt already counted.
        if !matches!(job.status, ScanStatus::Running) {
            job.mark_started();
        }
        match queue.update_job_preserving_cancelled(&job).await {
            Ok(update) => {
                if !startup_write_continues(
                    &job,
                    update,
                    ("scan_job.cancelled_before_start", "skipped"),
                ) {
                    return;
                }
            }
            Err(error) => {
                // The claim is returned, not left running with no executor.
                #[rustfmt::skip]
                error!(event_name = "scan_job.start_persist_failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), outcome = "requeue_attempted", "Failed to persist scan job start");
                job.release_claim();
                if let Err(error) = queue.requeue(job).await {
                    #[rustfmt::skip]
                    error!(event_name = "scan_job.requeue_failed", error_type = "queue", error_code = error.observability_code(), "Failed to requeue scan job after its start could not be saved");
                }
                return;
            }
        }

        // Send the initial progress update. If a cancellation raced in during
        // start-up, the preserving persist reports it and we abort rather than
        // resurrecting the job.
        let update = self
            .send_progress(queue.clone(), &mut job, 0, "Starting scan")
            .await;
        if !startup_write_continues(
            &job,
            update,
            ("scan_job.cancelled_during_startup", "cancelled"),
        ) {
            return;
        }

        let progress_tx = self.progress_tx.clone();
        let queue_for_scan = queue.clone();
        let job_for_scan = job.clone();
        let worker_allowed_cidrs = self.worker_allowed_cidrs.clone();
        let factory_for_scan = Arc::clone(&scan_factory);
        let mut scan_task = crate::utils::task::spawn_with_current_span(async move {
            Self::run_scan_with_factory(
                &job_for_scan,
                &queue_for_scan,
                &progress_tx,
                &worker_allowed_cidrs,
                factory_for_scan.as_ref(),
            )
            .await
        });
        let mut heartbeat = tokio::time::interval(JOB_HEARTBEAT_INTERVAL);
        let mut status_check_failure_reported = false;
        let deadline = tokio::time::sleep(self.max_scan_duration);
        tokio::pin!(deadline);
        let mut release = self.release_tx.subscribe();

        let scan_result = loop {
            tokio::select! {
                joined = &mut scan_task => {
                    break match joined {
                        Ok(result) => result,
                        Err(error) => {
                            log_scan_job_task_join_failed(&error);
                            Err(TlsError::Other("Scan task join error".to_string()))
                        }
                    };
                }
                _ = tokio::time::sleep(Duration::from_millis(200)) => {
                    let current = match queue.get_job(&job.id).await {
                        Ok(current) => {
                            status_check_failure_reported = false;
                            current
                        }
                        Err(error) => {
                            if !status_check_failure_reported {
                                #[rustfmt::skip]
                                warn!(event_name = "scan_job.status_check.failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to poll scan job status");
                                status_check_failure_reported = true;
                            }
                            None
                        }
                    };
                    if let Some(current) = current.filter(|current| matches!(current.status, ScanStatus::Cancelled)) {
                        info!(event_name = "scan_job.cancellation_requested", job_id = %job.id, outcome = "aborting", "Aborting scan after cancellation request");
                        scan_task.abort();
                        self
                            .finalize_cancelled_scan_task(&mut job, current, (&mut scan_task).await)
                            .await;
                        return;
                    }
                }
                _ = &mut deadline => {
                    stop_scan_task(&mut scan_task).await;
                    let max_scan_duration_ms = u64::try_from(self.max_scan_duration.as_millis()).unwrap_or(u64::MAX);
                    #[rustfmt::skip]
                    warn!(event_name = "scan_job.deadline_exceeded", job_id = %job.id, max_scan_duration_ms, error_code = "timeout", outcome = "cancelled", "Scan exceeded the maximum scan duration and was cancelled");
                    break Err(TlsError::Timeout { duration: Some(self.max_scan_duration) });
                }
                // The executor owns the sender, so the channel stays open.
                _ = async { release.wait_for(|release| *release).await.is_ok() } => {
                    stop_scan_task(&mut scan_task).await;
                    self.release_running_job(queue.as_ref(), job).await;
                    return;
                }
                _ = heartbeat.tick() => {
                    match queue.renew_lease(&job).await {
                        Ok(true) => {}
                        // The job is another executor's now: this attempt
                        // stops instead of scanning the target twice.
                        Ok(false) => {
                            stop_scan_task(&mut scan_task).await;
                            log_lease_lost(&job, "heartbeat");
                            return;
                        }
                        Err(error) => warn!(event_name = "scan_job.lease_renewal.failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to renew scan lease"),
                    }
                }
            }
        };

        self.finalize_scan(queue, job, scan_result).await;
    }

    /// Returns a job whose scan was stopped at the end of the shutdown grace
    /// period to the queue, without spending its attempt, for the next
    /// executor or worker to run. A job cancelled meanwhile stays cancelled.
    async fn release_running_job(&self, queue: &dyn JobQueue, mut job: ScanJob) {
        job.release_claim();
        let job_id = job.id.clone();
        match queue.requeue(job).await {
            Ok(()) => {
                #[rustfmt::skip]
                warn!(event_name = "scan_job.released_on_shutdown", job_id = %job_id, outcome = "requeued", "Running scan cancelled at shutdown; job returned to the queue");
                let _ = self
                    .progress_tx
                    .send(ProgressMessage::new(&job_id, 0, "requeued"));
            }
            Err(error) => {
                #[rustfmt::skip]
                error!(event_name = "scan_job.requeue_failed", job_id = %job_id, error_type = "queue", error_code = error.observability_code(), "Failed to requeue a scan job cancelled at shutdown");
            }
        }
    }

    /// Finishes a scan whose job was found cancelled while it ran.
    ///
    /// The cancellation is authoritative whatever the aborted task produced: the
    /// cancel API already answered that the scan was cancelled and the queue
    /// already stores it as cancelled, and `finalize_scan` keeps a cancellation
    /// that wins against a finished scan the same way. A result or failure that
    /// raced in is discarded: no completion, results, stats or webhook.
    async fn finalize_cancelled_scan_task(
        &self,
        job: &mut ScanJob,
        current: ScanJob,
        result: std::result::Result<Result<ScanResults>, tokio::task::JoinError>,
    ) {
        match &result {
            Ok(Ok(_)) => {
                #[rustfmt::skip]
                info!(event_name = "scan_job.cancelled", job_id = %job.id, late_outcome = "completed", outcome = "cancelled", "Scan completed as it was cancelled; discarding results");
            }
            Ok(Err(error)) => {
                #[rustfmt::skip]
                info!(event_name = "scan_job.cancelled", job_id = %job.id, late_outcome = "failed", error_code = error.observability_code(), outcome = "cancelled", "Scan failed as it was cancelled; preserving cancelled status");
            }
            Err(error) if error.is_panic() => log_scan_job_task_join_failed(error),
            Err(_) => {}
        }
        *job = current;
        let _ = self
            .progress_tx
            .send(ProgressMessage::cancelled(&job.id, job.progress));
        let duration_ms = job.started_at.map_or(0, |started| {
            u64::try_from((chrono::Utc::now() - started).num_milliseconds()).unwrap_or_default()
        });
        #[rustfmt::skip]
        info!(event_name = "scan_job.finished", job_id = %job.id, duration_ms, outcome = "cancelled", "Scan job finished");
    }

    async fn finalize_scan(
        &self,
        queue: Arc<dyn JobQueue>,
        mut job: ScanJob,
        scan_result: Result<ScanResults>,
    ) {
        // Resolve the scan outcome and the in-queue job state, but defer
        // recording completed/failed stats until the authoritative final update
        // below. A cancellation racing in between the check here and that update
        // must not leave the stats counting a completion/failure that the queue
        // records as Cancelled.
        let mut completed_duration: Option<u64> = None;
        let mut outcome_error_code = "unknown";
        let mut failed = false;
        let mut final_status_persisted = true;
        let mut webhook_allowed = true;

        let mut terminal_progress = match scan_result {
            Ok(results) => {
                // A lease that expired while the scan ran (the executor
                // stalled) belongs to another attempt: its results are not
                // stored twice. A failed check is no evidence of that.
                if matches!(queue.renew_lease(&job).await, Ok(false)) {
                    log_lease_lost(&job, "results");
                    return;
                }
                if let Err(error) = self.persist_results(&job, &results).await {
                    outcome_error_code = error.observability_code();
                    error!(event_name = "scan_job.result_persist_failed", job_id = %job.id, error_type = "results_store", error_code = error.observability_code(), "Failed to persist scan results");
                    // Like a final status that cannot be saved, the
                    // store's own error text (SQL, column names) stays out
                    // of the job, its stream and its webhook.
                    job.mark_failed(format!(
                        "Failed to store the scan results ({})",
                        error.observability_code()
                    ));
                    failed = true;
                }
                let duration_ms = job
                    .started_at
                    .map(|started| {
                        u64::try_from((chrono::Utc::now() - started).num_milliseconds().max(0))
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                let mut cancelled = false;

                let current =
                    get_job_for_status_check(queue.as_ref(), &job.id, "success_finalization").await;
                if let Some(current) = current
                    && matches!(current.status, ScanStatus::Cancelled)
                {
                    cancelled = true;
                    job = current;
                    info!(event_name = "scan_job.cancelled", job_id = %job.id, outcome = "cancelled", "Scan finished after cancellation; preserving cancelled status");
                }
                if !cancelled && !failed {
                    job.mark_completed(results);
                }

                let msg = if cancelled {
                    ProgressMessage::cancelled(&job.id, job.progress)
                } else if failed {
                    ProgressMessage::failed(&job.id, job.error.clone().unwrap_or_default())
                } else {
                    ProgressMessage::completed_with(&job.id, job.completeness.as_ref())
                };
                if !cancelled && !failed {
                    completed_duration = Some(duration_ms);
                }
                Some(msg)
            }
            Err(e) => {
                outcome_error_code = e.observability_code();
                let permanent = scan_failure_is_permanent(&e);
                let error_msg = e.to_string();
                let mut cancelled = false;
                let current =
                    get_job_for_status_check(queue.as_ref(), &job.id, "failure_finalization").await;
                if let Some(current) =
                    current.filter(|current| matches!(current.status, ScanStatus::Cancelled))
                {
                    cancelled = true;
                    job = current;
                    info!(event_name = "scan_job.cancelled", job_id = %job.id, outcome = "cancelled", "Scan failed after cancellation; preserving cancelled status");
                } else {
                    // A permanent failure is dead-lettered on its first attempt.
                    let max_attempts = if permanent { 0 } else { MAX_SCAN_ATTEMPTS };
                    let retry_at = self.next_retry_at(&job);
                    match queue
                        .retry_or_dead_letter(&job, &error_msg, max_attempts, retry_at)
                        .await
                    {
                        Ok(RetryDisposition::Requeued { retry_at }) => {
                            info!(event_name = "scan_job.retry.scheduled", job_id = %job.id, attempt = job.attempts, max_attempts = MAX_SCAN_ATTEMPTS, retry_at = %retry_at.to_rfc3339(), error_code = outcome_error_code, outcome = "requeued", "Scan retry scheduled");
                            let _ = self
                                .progress_tx
                                .send(ProgressMessage::retrying(&job.id, error_msg, retry_at));
                            return;
                        }
                        Ok(RetryDisposition::DeadLettered) if permanent => {
                            #[rustfmt::skip]
                            warn!(event_name = "scan_job.failed_permanently", job_id = %job.id, attempt = job.attempts, error_code = outcome_error_code, outcome = "failed", "Scan job failed with a non-retryable error");
                            job.mark_dead_letter(error_msg);
                            failed = true;
                        }
                        Ok(RetryDisposition::DeadLettered) => {
                            error!(event_name = "scan_job.dead_lettered", job_id = %job.id, error_code = outcome_error_code, outcome = "failed", "Scan job exhausted retry attempts");
                            job.mark_dead_letter(error_msg);
                            failed = true;
                        }
                        Ok(RetryDisposition::Cancelled) => {
                            cancelled = true;
                            job.mark_cancelled();
                            info!(event_name = "scan_job.cancelled", job_id = %job.id, outcome = "cancelled", "Scan failed after cancellation; preserving cancelled status");
                        }
                        Ok(RetryDisposition::LeaseLost) => {
                            log_lease_lost(&job, "retry");
                            return;
                        }
                        Err(error) => {
                            error!(event_name = "scan_job.retry.schedule_failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to schedule scan retry");
                            job.mark_failed(error_msg);
                            failed = true;
                        }
                    }
                }
                let msg = if cancelled {
                    ProgressMessage::cancelled(&job.id, job.progress)
                } else {
                    ProgressMessage::failed(&job.id, job.error.clone().unwrap_or_default())
                };
                Some(msg)
            }
        };

        // Authoritative final update. Use update_job_preserving_cancelled to
        // prevent the race where a cancellation request arrives between scan
        // completion and this update. Only record completed/failed stats when
        // the update actually took (Ok(true)); if a cancellation raced in
        // (Ok(false)) the job is Cancelled and must not be counted.
        match queue.update_job_preserving_cancelled(&job).await {
            Ok(JobUpdate::Saved) => {
                if let Some(duration_ms) = completed_duration {
                    if let Some(stats) = &self.stats {
                        stats.write().await.record_completed_scan(duration_ms);
                    }
                } else if failed {
                    self.record_failed_scan().await;
                }
            }
            // The outcome belongs to the attempt that holds the job now.
            Ok(JobUpdate::LeaseLost) => {
                log_lease_lost(&job, "finalize");
                return;
            }
            Ok(JobUpdate::Cancelled) => {
                // Job was cancelled while we were processing - this is expected.
                webhook_allowed = false;
                job.mark_cancelled();
                terminal_progress = Some(ProgressMessage::cancelled(&job.id, job.progress));
                #[rustfmt::skip]
                tracing::info!(event_name = "scan_job.cancelled", job_id = %job.id, "Preserving cancelled job status");
            }
            Err(error) => {
                final_status_persisted = false;
                error!(event_name = "scan_job.final_status_persist_failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to persist final scan status");
                terminal_progress = self
                    .retry_unsaved_final_status(queue.as_ref(), &mut job, &error)
                    .await;
                // Only a dead-lettered job reached a final state to announce.
                webhook_allowed =
                    terminal_progress.is_some() && matches!(job.status, ScanStatus::Failed);
                if webhook_allowed {
                    self.record_failed_scan().await;
                }
            }
        }

        if let Some(progress) = terminal_progress {
            let _ = self.progress_tx.send(progress);
        }

        // Call webhook if configured
        if let (Some(webhook_url), Some(secret)) =
            (&job.webhook_url, self.webhook_signing_secret.as_deref())
            && webhook_allowed
            && !matches!(job.status, ScanStatus::Cancelled)
        {
            let started = Instant::now();
            if let Err(error) =
                Self::send_webhook(webhook_url, &job, secret, self.allow_loopback_webhooks).await
            {
                log_scan_job_webhook_failed(&job.id, &error, started.elapsed());
            }
        }

        let duration_ms = job
            .started_at
            .map(|started| {
                u64::try_from((chrono::Utc::now() - started).num_milliseconds().max(0))
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        let failed_outcome = if final_status_persisted {
            "failed"
        } else {
            "persistence_failed"
        };
        let completed_outcome = if final_status_persisted {
            "complete"
        } else {
            "persistence_failed"
        };
        match &job.status {
            ScanStatus::Failed => {
                #[rustfmt::skip]
                info!(event_name = "scan_job.finished", job_id = %job.id, duration_ms, error_code = outcome_error_code, outcome = failed_outcome, "Scan job finished");
            }
            ScanStatus::Cancelled => {
                #[rustfmt::skip]
                info!(event_name = "scan_job.finished", job_id = %job.id, duration_ms, outcome = "cancelled", "Scan job finished");
            }
            _ => {
                #[rustfmt::skip]
                info!(event_name = "scan_job.finished", job_id = %job.id, duration_ms, incomplete = job.completeness.as_ref().is_some_and(|c| c.incomplete), outcome = completed_outcome, "Scan job finished");
            }
        }
    }

    /// A finished scan whose final status could not be saved is still
    /// claimed (running) in the queue. It goes through the retry policy, so
    /// it is rerun or dead-lettered instead of staying running, and holding
    /// queue capacity, until a database lease expires or, with in-memory and
    /// file job storage, forever.
    async fn retry_unsaved_final_status(
        &self,
        queue: &dyn JobQueue,
        job: &mut ScanJob,
        error: &TlsError,
    ) -> Option<ProgressMessage> {
        let error_code = error.observability_code();
        let message = format!("Failed to save the final scan status ({error_code})");
        let retry_at = self.next_retry_at(job);
        match queue
            .retry_or_dead_letter(job, &message, MAX_SCAN_ATTEMPTS, retry_at)
            .await
        {
            Ok(RetryDisposition::Requeued { retry_at }) => {
                #[rustfmt::skip]
                info!(event_name = "scan_job.retry.scheduled", job_id = %job.id, attempt = job.attempts, max_attempts = MAX_SCAN_ATTEMPTS, retry_at = %retry_at.to_rfc3339(), error_code, outcome = "requeued", "Scan retry scheduled");
                job.results = None;
                job.schedule_retry(&message, retry_at);
                Some(ProgressMessage::retrying(&job.id, message, retry_at))
            }
            Ok(RetryDisposition::DeadLettered) => {
                #[rustfmt::skip]
                error!(event_name = "scan_job.dead_lettered", job_id = %job.id, error_code, outcome = "failed", "Scan job exhausted retry attempts");
                job.results = None;
                job.mark_dead_letter(message.clone());
                Some(ProgressMessage::failed(&job.id, message))
            }
            Ok(RetryDisposition::Cancelled) => {
                job.mark_cancelled();
                Some(ProgressMessage::cancelled(&job.id, job.progress))
            }
            Ok(RetryDisposition::LeaseLost) => {
                log_lease_lost(job, "retry");
                None
            }
            Err(error) => {
                #[rustfmt::skip]
                error!(event_name = "scan_job.retry.schedule_failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to schedule scan retry");
                None
            }
        }
    }

    async fn record_failed_scan(&self) {
        if let Some(stats) = &self.stats {
            stats.write().await.record_failed_scan();
        }
    }

    /// Run the actual scan
    async fn persist_results(&self, job: &ScanJob, results: &ScanResults) -> Result<()> {
        let Some(store) = &self.results_store else {
            return Ok(());
        };
        let persisted = PersistedScan::try_from_scan_results(results)?.with_owner(
            job.principal_id.clone(),
            job.tenant_id.clone(),
            job.created_by_key_id.clone(),
        );
        store.store_scan(&persisted).await.map(|_| ())
    }

    /// Run the actual scan
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    async fn run_scan(
        job: &ScanJob,
        queue: &Arc<dyn JobQueue>,
        progress_tx: &broadcast::Sender<ProgressMessage>,
        worker_allowed_cidrs: &[ipnetwork::IpNetwork],
    ) -> Result<ScanResults> {
        Self::run_scan_with_factory(
            job,
            queue,
            progress_tx,
            worker_allowed_cidrs,
            &DefaultScanSessionFactory,
        )
        .await
    }

    async fn run_scan_with_factory(
        job: &ScanJob,
        queue: &Arc<dyn JobQueue>,
        progress_tx: &broadcast::Sender<ProgressMessage>,
        worker_allowed_cidrs: &[ipnetwork::IpNetwork],
        factory: &dyn ScanSessionFactory,
    ) -> Result<ScanResults> {
        let request = Self::options_to_request_with_worker_scope(
            &job.target,
            &job.options,
            worker_allowed_cidrs,
        )?;

        Self::report_running_progress(job, queue, progress_tx, 5, "Initializing scanner").await;

        // Create scanner
        let scanner = factory.create(request)?;

        Self::report_running_progress(job, queue, progress_tx, 10, "Resolving target").await;

        // Initialize scanner (DNS resolution)
        scanner.initialize().await?;

        Self::report_running_progress(job, queue, progress_tx, 15, "Starting TLS scan").await;

        // Run the scan
        let results = scanner.run().await?;

        Self::report_running_progress(job, queue, progress_tx, 95, "Finalizing results").await;

        Ok(results)
    }

    /// Broadcast a running-phase progress milestone and persist it to the job
    /// record.
    ///
    /// Persisting (not just broadcasting) is what lets clients polling
    /// `GET /scan/{id}` observe live progress; without it the stored record
    /// stays frozen at the initial "Starting scan" until the scan reaches a
    /// terminal state, and only WebSocket subscribers see intermediate updates.
    /// The cancellation-preserving persist ensures a concurrent cancellation is
    /// never overwritten back to Running.
    async fn report_running_progress(
        job: &ScanJob,
        queue: &Arc<dyn JobQueue>,
        progress_tx: &broadcast::Sender<ProgressMessage>,
        progress: u8,
        stage: &str,
    ) {
        let _ = progress_tx.send(ProgressMessage::new(&job.id, progress, stage));
        let mut snapshot = job.clone();
        snapshot.update_progress(progress, stage.to_string());
        if let Err(error) = queue.update_job_preserving_cancelled(&snapshot).await {
            #[rustfmt::skip]
            error!(event_name = "scan_job.progress.persist_failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to persist running progress");
        }
    }

    #[cfg(test)]
    fn options_to_request(target: &str, options: &ScanOptions) -> Result<ScanRequest> {
        Self::options_to_request_with_worker_scope(target, options, &[])
    }

    fn options_to_request_with_worker_scope(
        target: &str,
        options: &ScanOptions,
        worker_allowed_cidrs: &[ipnetwork::IpNetwork],
    ) -> Result<ScanRequest> {
        // A request the API would refuse is invalid input, not a scanner
        // failure, so it is not retried.
        scan_request_from_target_and_options(target, options, worker_allowed_cidrs).map_err(
            |error| TlsError::InvalidInput {
                message: error.to_string(),
            },
        )
    }

    /// Broadcast a progress update and persist it.
    ///
    /// Returns how the queue took the write: the caller stops unless it was
    /// saved (the job was cancelled, or its lease passed to another executor).
    /// Persistence uses the cancellation-preserving variant: a plain `update_job`
    /// here could clobber a cancellation that raced with the start-up sequence
    /// and resurrect the job back to Running, the exact TOCTOU the surrounding
    /// `mark_started` write guards against.
    async fn send_progress(
        &self,
        queue: Arc<dyn JobQueue>,
        job: &mut ScanJob,
        progress: u8,
        stage: &str,
    ) -> JobUpdate {
        job.update_progress(progress, stage.to_string());
        let msg = ProgressMessage::new(&job.id, progress, stage);
        let _ = self.progress_tx.send(msg);
        // A persistence error is not evidence of cancellation; keep going
        // (saved), matching the previous fire-and-forget behaviour.
        match queue.update_job_preserving_cancelled(job).await {
            Ok(update) => update,
            Err(error) => {
                #[rustfmt::skip]
                error!(event_name = "scan_job.progress.persist_failed", job_id = %job.id, error_type = "queue", error_code = error.observability_code(), "Failed to persist scan progress");
                JobUpdate::Saved
            }
        }
    }

    /// Send webhook notification.
    /// Re-validates the URL against SSRF at send time (DNS may have changed
    /// since enqueue) and pins the vetted addresses for the signed requests.
    async fn send_webhook(
        webhook_url: &str,
        job: &ScanJob,
        secret: &[u8],
        allow_loopback: bool,
    ) -> Result<()> {
        let validated = validate_webhook_url(webhook_url, allow_loopback).await?;
        let client = webhook_http_client(&validated)?;

        Self::send_webhook_attempts(
            &client,
            webhook_url,
            job,
            secret,
            WEBHOOK_MAX_ATTEMPTS,
            WEBHOOK_RETRY_DELAY,
        )
        .await
    }

    async fn send_webhook_attempts(
        client: &reqwest::Client,
        webhook_url: &str,
        job: &ScanJob,
        secret: &[u8],
        max_attempts: u8,
        retry_delay: Duration,
    ) -> Result<()> {
        let started = Instant::now();
        let event = match job.status {
            ScanStatus::Completed => "scan.completed",
            ScanStatus::Failed => "scan.failed",
            _ => "scan.finished",
        };
        let delivery_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::Utc::now().timestamp().to_string();

        let payload = serde_json::json!({
            "event": event,
            "delivery_id": delivery_id,
            "job_id": job.id,
            "target": job.target,
            "status": job.status,
            "completed_at": job.completed_at,
            "error": job.error,
            "incomplete": job.completeness.as_ref().map(|c| c.incomplete),
            "failed_phases": job.completeness.as_ref().map(|c| &c.failed_phases),
            "failed_endpoints": job.completeness.as_ref().map(|c| &c.failed_endpoints),
        });
        let payload = serde_json::to_vec(&payload)?;
        let signature = webhook_signature(secret, &timestamp, &payload);
        let max_attempts = max_attempts.max(1);

        let mut attempt = 1;
        loop {
            let response = client
                .post(webhook_url)
                .header("Content-Type", "application/json")
                .header("X-CipherRun-Event", event)
                .header("X-CipherRun-Delivery", &delivery_id)
                .header("X-CipherRun-Timestamp", &timestamp)
                .header("X-CipherRun-Signature", &signature)
                .body(payload.clone())
                .send()
                .await;

            match response {
                Ok(response) if response.status().is_success() => {
                    #[rustfmt::skip]
                    info!(event_name = "scan_job.webhook.delivered", job_id = %job.id, attempt, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "delivered", "Delivered scan webhook");
                    return Ok(());
                }
                Ok(response)
                    if attempt == max_attempts
                        || !is_retryable_webhook_status(response.status()) =>
                {
                    return Err(TlsError::HttpError {
                        status: response.status().as_u16(),
                        details: format!(
                            "Webhook delivery {} failed after {} attempt(s)",
                            delivery_id, attempt
                        ),
                    });
                }
                Ok(response) => {
                    #[rustfmt::skip]
                    warn!(event_name = "scan_job.webhook.retry", job_id = %job.id, attempt, status = response.status().as_u16(), "Scan webhook returned retryable status");
                }
                Err(error) if attempt == max_attempts => return Err(error.into()),
                Err(_) => {
                    #[rustfmt::skip]
                    warn!(event_name = "scan_job.webhook.retry", job_id = %job.id, attempt, error_type = "transport", "Scan webhook transport failed");
                }
            }

            let multiplier = 1u32
                .checked_shl(u32::from(attempt.saturating_sub(1)))
                .unwrap_or(u32::MAX);
            tokio::time::sleep(retry_delay.saturating_mul(multiplier)).await;
            attempt += 1;
        }
    }

    /// Shutdown the executor gracefully
    pub async fn shutdown(&self) -> Result<()> {
        // The API server asks once on the signal, so the grace period starts
        // then, and again when it stops its background tasks; only the first
        // request starts a shutdown.
        if *self.shutdown_tx.borrow() {
            return Ok(());
        }
        #[rustfmt::skip]
        info!(event_name = "scan_executor.shutdown_requested", "Initiating executor shutdown");
        self.shutdown_tx
            .send(true)
            .map_err(|e| TlsError::Other(format!("Failed to send shutdown signal: {e}")))?;
        Ok(())
    }
}

fn log_scan_job_webhook_failed(job_id: &str, error: &TlsError, duration: Duration) {
    #[rustfmt::skip]
    warn!(event_name = "scan_job.webhook.failed", job_id, error_type = "webhook", error_code = error.observability_code(), duration_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX), outcome = "failed", "Failed to deliver scan webhook");
}

fn webhook_signature(secret: &[u8], timestamp: &str, payload: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut context = ring::hmac::Context::with_key(&key);
    context.update(timestamp.as_bytes());
    context.update(b".");
    context.update(payload);
    format!("v1={}", hex::encode(context.sign().as_ref()))
}

fn is_retryable_webhook_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            reqwest::StatusCode::REQUEST_TIMEOUT
                | reqwest::StatusCode::TOO_EARLY
                | reqwest::StatusCode::TOO_MANY_REQUESTS
        )
}

fn scan_task_join_error_code(error: &tokio::task::JoinError) -> &'static str {
    if error.is_panic() {
        "task_panicked"
    } else {
        "task_cancelled"
    }
}

fn log_scan_job_task_join_failed(error: &tokio::task::JoinError) {
    #[rustfmt::skip]
    error!(event_name = "scan_job.task.join_failed", error_type = if error.is_panic() { "panic" } else { "cancelled" }, error_code = scan_task_join_error_code(error), outcome = "failed", "Scan job task failed");
}

async fn join_active_tasks(active_tasks: &mut tokio::task::JoinSet<()>) {
    while let Some(result) = active_tasks.join_next().await {
        log_join_set_result(Some(result));
    }
}

/// Whether a scan attempt goes on after the queue answered one of its
/// start-up writes; a cancelled job is logged with the `cancelled` event name
/// and outcome.
fn startup_write_continues(
    job: &ScanJob,
    update: JobUpdate,
    (event_name, outcome): (&str, &str),
) -> bool {
    match update {
        JobUpdate::Saved => true,
        JobUpdate::Cancelled => {
            info!(event_name, job_id = %job.id, outcome, "Scan job cancelled during startup");
            false
        }
        JobUpdate::LeaseLost => {
            log_lease_lost(job, "startup");
            false
        }
    }
}

/// An attempt whose lease expired (the executor stalled past it, or lost the
/// database) and whose job was recovered or claimed by another executor
/// stops without writing anything: the job is no longer this attempt's.
fn log_lease_lost(job: &ScanJob, stage: &'static str) {
    #[rustfmt::skip]
    warn!(event_name = "scan_job.lease_lost", job_id = %job.id, attempt = job.attempts, stage, outcome = "abandoned", "Scan job's lease expired and the job passed to another executor; stopping this attempt without saving it");
}

/// Aborts a scan task and waits until it has stopped, so its sockets and
/// futures are dropped before the job is finalised or released. Blocking
/// OpenSSL probes already handed to the blocking pool run until their own
/// socket timeouts. Whatever the task produced is discarded: the deadline or
/// the release decides the job's outcome.
async fn stop_scan_task(scan_task: &mut tokio::task::JoinHandle<Result<ScanResults>>) {
    scan_task.abort();
    log_stopped_scan_task(scan_task.await);
}

fn log_stopped_scan_task(result: std::result::Result<Result<ScanResults>, tokio::task::JoinError>) {
    if let Err(error) = result
        && error.is_panic()
    {
        log_scan_job_task_join_failed(&error);
    }
}

fn log_join_set_result(result: Option<std::result::Result<(), tokio::task::JoinError>>) {
    if let Some(Err(error)) = result {
        log_scan_job_task_join_failed(&error);
    }
}

/// How long shutdown waits for an in-flight dequeue, so a job it already
/// claimed can be returned to the queue; a dequeue still waiting for work
/// after that is abandoned.
const DEQUEUE_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

async fn get_job_for_status_check(
    queue: &dyn JobQueue,
    job_id: &str,
    operation: &'static str,
) -> Option<ScanJob> {
    match queue.get_job(job_id).await {
        Ok(job) => job,
        Err(error) => {
            #[rustfmt::skip]
            warn!(event_name = "scan_job.status_check.failed", operation, job_id, error_type = "queue", error_code = error.observability_code(), outcome = "continue_without_status", "Failed to read scan job status during finalization");
            None
        }
    }
}

impl Clone for ScanExecutor {
    fn clone(&self) -> Self {
        Self {
            job_queue: self.job_queue.clone(),
            max_concurrent: self.max_concurrent,
            semaphore: self.semaphore.clone(),
            progress_tx: self.progress_tx.clone(),
            stats: self.stats.clone(),
            shutdown_tx: self.shutdown_tx.clone(),
            shutdown_rx: self.shutdown_rx.clone(),
            webhook_signing_secret: self.webhook_signing_secret.clone(),
            allow_loopback_webhooks: self.allow_loopback_webhooks,
            worker_allowed_cidrs: self.worker_allowed_cidrs.clone(),
            results_store: self.results_store.clone(),
            release_tx: self.release_tx.clone(),
            shutdown_grace: self.shutdown_grace,
            retry_backoff: self.retry_backoff,
            max_scan_duration: self.max_scan_duration,
            scan_factory: self.scan_factory.clone(),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Bytes,
        extract::State as AxumState,
        http::{HeaderMap, StatusCode},
        routing::post,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[test]
    fn webhook_retry_policy_retries_transient_statuses_only() {
        for status in [
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_EARLY,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(is_retryable_webhook_status(status), "{status}");
        }

        for status in [
            StatusCode::OK,
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::NOT_FOUND,
        ] {
            assert!(!is_retryable_webhook_status(status), "{status}");
        }
    }

    #[tokio::test]
    async fn shutdown_reports_a_closed_signal_channel() {
        let mut executor = ScanExecutor::new(Arc::new(super::super::InMemoryJobQueue::new(1)), 1);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        executor.shutdown_tx = shutdown_tx;
        drop(shutdown_rx);

        let error = executor
            .shutdown()
            .await
            .expect_err("closed shutdown channel should be observable");

        assert!(error.to_string().contains("Failed to send shutdown signal"));
    }

    #[tokio::test]
    async fn executor_start_stops_immediately_when_shutdown_is_requested() {
        use tracing::instrument::WithSubscriber;

        let executor = Arc::new(ScanExecutor::new(
            Arc::new(super::super::InMemoryJobQueue::new(1)),
            1,
        ));
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        executor
            .shutdown_tx
            .send(true)
            .expect("executor retains the shutdown receiver");

        executor
            .start()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("shutdown before startup should stop cleanly");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3, "{output}");
        assert_eq!(events[0]["fields"]["event_name"], "scan_executor.started");
        assert_eq!(events[1]["fields"]["event_name"], "scan_executor.draining");
        assert_eq!(events[2]["fields"]["event_name"], "scan_executor.shutdown");
    }

    #[tokio::test]
    async fn dequeue_failure_is_logged_once_and_shutdown_remains_responsive() {
        use tracing::instrument::WithSubscriber;

        let job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            dequeue_error: true,
            renew_lease_error: false,
            lease_held: true,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let worker = Arc::clone(&executor)
            .start()
            .with_subscriber(crate::test_tracing::dispatch(subscriber));
        let worker = tokio::spawn(worker);

        tokio::time::timeout(Duration::from_secs(1), async {
            while queue.dequeue_calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("executor should attempt to dequeue");
        executor
            .shutdown()
            .await
            .expect("shutdown should interrupt the retry delay");
        worker
            .await
            .expect("executor task should stop cleanly")
            .expect("shutdown should not fail");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["fields"]["event_name"], "scan_job.dequeue_failed");
        assert_eq!(events[0]["fields"]["error_type"], "queue");
        assert_eq!(events[0]["fields"]["error_code"], "other");
        assert!(!output.contains("queue unavailable"));
    }

    #[tokio::test]
    async fn executor_logs_panicked_job_task_from_its_join_set() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(PanickingExecutorQueue {
            queued_job: tokio::sync::Mutex::new(Some(job)),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue, 1));
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let worker = tokio::spawn(
            Arc::clone(&executor)
                .start()
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if String::from_utf8_lossy(&output.lock().unwrap())
                    .contains("scan_job.task.join_failed")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("executor should log the failed job task");
        executor
            .shutdown()
            .await
            .expect("shutdown should stop the idle executor");
        worker
            .await
            .expect("executor task should stop cleanly")
            .expect("shutdown should not fail");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .find_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .expect("join failure should be a structured event");
        assert_eq!(event["fields"]["event_name"], "scan_job.task.join_failed");
        assert_eq!(event["fields"]["error_code"], "task_panicked");
        assert_eq!(event["fields"]["error_type"], "panic");
    }

    #[cfg(feature = "otel")]
    #[test]
    fn scan_job_trace_parent_preserves_the_request_trace() {
        use opentelemetry::trace::TraceContextExt;
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        use tracing_subscriber::prelude::*;

        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(crate::test_tracing::otel_tracer()));

        crate::test_tracing::with_subscriber(subscriber, || {
            let request_span = info_span!("http.request");
            request_span.in_scope(|| {
                let expected_trace_id = request_span.context().span().span_context().trace_id();
                let traceparent = crate::telemetry::current_traceparent().unwrap();
                let job_span = info_span!("scan.job");

                ScanExecutor::apply_scan_job_trace_parent(&job_span, "job-1", Some(&traceparent));

                assert_eq!(
                    job_span.context().span().span_context().trace_id(),
                    expected_trace_id
                );
            });
        });
    }

    #[cfg(feature = "otel")]
    #[test]
    fn scan_job_trace_parent_rejection_is_observable() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            let job_span = info_span!("scan.job");
            ScanExecutor::apply_scan_job_trace_parent(
                &job_span,
                "job-1",
                Some("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
            );
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "trace_context.rejected");
        assert_eq!(event["fields"]["job_id"], "job-1");
    }

    #[tokio::test]
    async fn cloned_executor_shares_progress_and_shutdown_channels() {
        let executor = ScanExecutor::new(Arc::new(super::super::InMemoryJobQueue::new(1)), 1);
        let clone = executor.clone();
        let mut progress = executor.subscribe_progress();

        clone
            .progress_broadcaster()
            .send(ProgressMessage::new("scan-1", 25, "certificate"))
            .expect("clone should broadcast through the shared channel");
        let message = progress
            .recv()
            .await
            .expect("original executor should receive clone progress");
        assert_eq!(message.scan_id, "scan-1");
        assert_eq!(message.progress, 25);

        clone
            .shutdown_tx
            .send(true)
            .expect("clone should retain the shared shutdown sender");
        assert!(*executor.shutdown_rx.borrow());
    }

    #[test]
    fn default_scan_factory_propagates_invalid_scan_requests() {
        assert!(matches!(
            DefaultScanSessionFactory.create(ScanRequest::default()),
            Err(TlsError::InvalidInput { .. })
        ));
    }

    /// An executor whose slots are all busy used to claim the next job and
    /// hold it, marked running, until a slot freed up: no scan ran it, its
    /// lease got no heartbeat, and idle workers sharing the queue could not
    /// take it. It now leaves the job queued, and stops cleanly at shutdown.
    #[tokio::test]
    async fn a_busy_executor_leaves_jobs_queued_for_other_workers() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            crate::db::DatabasePool::new(&crate::db::DatabaseConfig::sqlite(
                directory.path().join("jobs.db"),
            ))
            .await
            .unwrap(),
        );
        let queues: [Arc<dyn JobQueue>; 2] = [
            Arc::new(crate::api::jobs::InMemoryJobQueue::new(10)),
            crate::api::jobs::DatabaseJobQueue::new(pool, 10, None),
        ];
        for queue in queues {
            let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
            let id = queue.enqueue(job).await.unwrap();
            let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
            let permit = Arc::clone(&executor.semaphore)
                .acquire_owned()
                .await
                .unwrap();
            let worker = tokio::spawn(Arc::clone(&executor).start());
            tokio::time::sleep(Duration::from_millis(300)).await;
            let stored = queue.get_job(&id).await.unwrap().unwrap();
            assert_eq!(stored.status, ScanStatus::Queued);
            assert_eq!((stored.attempts, stored.started_at), (0, None));

            executor.shutdown().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), worker)
                .await
                .expect("executor should stop")
                .unwrap()
                .unwrap();
            drop(permit);
            let again = queue
                .dequeue()
                .await
                .unwrap()
                .expect("the job is still queued");
            assert_eq!((again.id.as_str(), again.attempts), (id.as_str(), 1));
        }
    }

    /// A queue whose dequeue has claimed a job but not yet returned it, as
    /// the database queue does between its claim and its final row update.
    struct SlowClaimQueue {
        inner: crate::api::jobs::InMemoryJobQueue,
        claimed: Notify,
        release: Notify,
        /// Fail `requeue`, like a database that went away during shutdown.
        fail_requeue: bool,
    }

    #[async_trait::async_trait]
    impl JobQueue for SlowClaimQueue {
        async fn enqueue(&self, job: ScanJob) -> Result<String> {
            self.inner.enqueue(job).await
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            let job = self.inner.dequeue().await?;
            if job.is_some() {
                self.claimed.notify_one();
                self.release.notified().await;
            }
            Ok(job)
        }

        async fn get_job(&self, id: &str) -> Result<Option<ScanJob>> {
            self.inner.get_job(id).await
        }

        async fn update_job(&self, job: &ScanJob) -> Result<()> {
            self.inner.update_job(job).await
        }

        async fn update_job_preserving_cancelled(&self, job: &ScanJob) -> Result<JobUpdate> {
            self.inner.update_job_preserving_cancelled(job).await
        }

        async fn requeue(&self, job: ScanJob) -> Result<()> {
            if self.fail_requeue {
                return Err(TlsError::Other("private queue detail".into()));
            }
            self.inner.requeue(job).await
        }

        async fn cancel_job(&self, id: &str) -> Result<bool> {
            self.inner.cancel_job(id).await
        }

        async fn queue_length(&self) -> Result<usize> {
            self.inner.queue_length().await
        }

        async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
            self.inner.list_jobs().await
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            self.inner.active_jobs_count().await
        }
    }

    /// Shutdown used to drop an in-flight dequeue: a job it had already
    /// claimed stayed running with nobody executing it.
    #[tokio::test]
    async fn shutdown_during_dequeue_returns_the_claimed_job() {
        let queue = Arc::new(SlowClaimQueue {
            inner: crate::api::jobs::InMemoryJobQueue::new(10),
            claimed: Notify::new(),
            release: Notify::new(),
            fail_requeue: false,
        });
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let id = queue.enqueue(job).await.unwrap();
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let worker = tokio::spawn(Arc::clone(&executor).start());

        tokio::time::timeout(Duration::from_secs(5), queue.claimed.notified())
            .await
            .expect("the executor should claim the job");
        executor.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        queue.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("executor should stop")
            .unwrap()
            .unwrap();

        let stored = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Queued);
        assert_eq!(stored.attempts, 0);
    }

    /// A job claimed while shutdown was requested that cannot be returned
    /// is logged, and the executor still stops.
    #[tokio::test]
    async fn shutdown_during_dequeue_logs_a_failed_requeue() {
        use tracing::instrument::WithSubscriber;

        let queue = Arc::new(SlowClaimQueue {
            inner: crate::api::jobs::InMemoryJobQueue::new(10),
            claimed: Notify::new(),
            release: Notify::new(),
            fail_requeue: true,
        });
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let id = queue.enqueue(job).await.unwrap();
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let worker = tokio::spawn(
            Arc::clone(&executor)
                .start()
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        tokio::time::timeout(Duration::from_secs(5), queue.claimed.notified())
            .await
            .expect("the executor should claim the job");
        executor.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        queue.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("executor should stop")
            .unwrap()
            .unwrap();

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["fields"]["event_name"], "scan_job.requeue_failed");
        assert_eq!(events[0]["fields"]["error_code"], "other");
        assert!(!output.contains("private queue detail"));
        // The claim was not returned: the job stays running for lease expiry.
        let stored = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Running);
    }

    #[tokio::test]
    async fn scan_task_join_errors_have_static_diagnostic_codes() {
        let panic = tokio::spawn(async { panic!("test panic") })
            .await
            .expect_err("task should panic");
        assert_eq!(scan_task_join_error_code(&panic), "task_panicked");

        let cancelled_task = tokio::spawn(std::future::pending::<()>());
        cancelled_task.abort();
        let cancelled = cancelled_task
            .await
            .expect_err("aborted task should be cancelled");
        assert_eq!(scan_task_join_error_code(&cancelled), "task_cancelled");
    }

    #[tokio::test]
    async fn scan_task_join_failure_events_are_categorized_and_redacted() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let panic = tokio::spawn(async { panic!("private-panic-detail") })
            .await
            .expect_err("task should panic");
        let cancelled_task = tokio::spawn(std::future::pending::<()>());
        cancelled_task.abort();
        let cancelled = cancelled_task
            .await
            .expect_err("aborted task should be cancelled");

        crate::test_tracing::with_subscriber(subscriber, || {
            log_scan_job_task_join_failed(&panic);
            log_scan_job_task_join_failed(&cancelled);
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.task.join_failed"
                && event["fields"]["error_type"] == "panic"
                && event["fields"]["error_code"] == "task_panicked"
                && event["fields"]["outcome"] == "failed"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.task.join_failed"
                && event["fields"]["error_type"] == "cancelled"
                && event["fields"]["error_code"] == "task_cancelled"
                && event["fields"]["outcome"] == "failed"
        }));
        assert!(!output.contains("private-panic-detail"));
    }

    #[test]
    fn final_status_check_failure_is_logged_without_raw_backend_error() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let queue = GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: ScanJob::new("example.com".to_string(), ScanOptions::full(), None),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: true,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        crate::test_tracing::with_subscriber(subscriber, || {
            assert!(
                runtime
                    .block_on(get_job_for_status_check(
                        &queue,
                        "job-123",
                        "failure_finalization",
                    ))
                    .is_none()
            );
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("scan_job.status_check.failed"), "{output}");
        assert!(output.contains("failure_finalization"), "{output}");
        assert!(output.contains("continue_without_status"), "{output}");
        assert!(!output.contains("password=must-not-appear"), "{output}");
    }

    #[tokio::test]
    async fn successful_scan_finalizes_when_status_lookup_fails() {
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: true,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let queue_port: Arc<dyn JobQueue> = queue;

        executor
            .finalize_scan(queue_port, job, Ok(ScanResults::default()))
            .await;

        assert_eq!(
            progress
                .try_recv()
                .expect("a successful scan should publish its terminal progress")
                .msg_type,
            "completed"
        );
    }

    #[tokio::test]
    async fn repeated_status_poll_failures_are_rate_limited_and_scan_still_completes() {
        use tracing::instrument::WithSubscriber;

        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(Notify::new());
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: true,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let mut progress = executor.subscribe_progress();
        let executor_for_scan = Arc::clone(&executor);
        let factory = Arc::new(BlockingScanSessionFactory {
            started: Arc::new(tokio::sync::Mutex::new(Some(started_tx))),
            release: release.clone(),
        });
        let scan = async move {
            executor_for_scan
                .execute_scan_with_factory(queue, job, factory)
                .await;
        };
        let worker = tokio::spawn(scan.with_subscriber(crate::test_tracing::dispatch(subscriber)));

        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("scan session should start")
            .expect("start signal should be sent");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
                let status_failures = text
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .filter(|event| event["fields"]["event_name"] == "scan_job.status_check.failed")
                    .count();
                if status_failures >= 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a status poll should occur while the scan is blocked");
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("scan execution should finish")
            .expect("scan task should not panic");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .filter(|event| event["fields"]["event_name"] == "scan_job.status_check.failed")
                .count(),
            3,
            "{output}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| {
                    event["fields"]["event_name"] == "scan_job.status_check.failed"
                        && event["fields"]["operation"].is_null()
                })
                .count(),
            2,
            "{output}"
        );
        assert!(events.iter().any(|event| {
            event["fields"]["operation"] == "success_finalization"
                && event["fields"]["outcome"] == "continue_without_status"
        }));
        assert!(
            std::iter::from_fn(|| progress.try_recv().ok())
                .any(|message| message.msg_type == "completed")
        );
        assert!(!output.contains("password=must-not-appear"));
    }

    #[test]
    fn cancelled_job_before_start_emits_safe_outcome_event() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let mut job = ScanJob::new(
            "private-target.example".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_cancelled();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: true,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let (progress_tx, _) = broadcast::channel(1);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let executor = ScanExecutor {
            job_queue: queue.clone(),
            max_concurrent: 1,
            semaphore: Arc::new(Semaphore::new(1)),
            progress_tx,
            stats: None,
            webhook_signing_secret: None,
            allow_loopback_webhooks: false,
            worker_allowed_cidrs: Arc::new(Vec::new()),
            results_store: None,
            shutdown_tx: tokio::sync::watch::channel(false).0,
            shutdown_rx,
            release_tx: tokio::sync::watch::channel(false).0,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            max_scan_duration: DEFAULT_MAX_SCAN_DURATION,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            scan_factory: Arc::new(DefaultScanSessionFactory),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        crate::test_tracing::with_subscriber(subscriber, || {
            runtime.block_on(executor.execute_scan(queue, job.clone()));
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("scan_job.cancelled_before_start"),
            "{output}"
        );
        assert!(output.contains(&job.id), "{output}");
        assert!(output.contains("outcome=\"skipped\""), "{output}");
        assert!(!output.contains("private-target.example"), "{output}");
    }

    #[tokio::test]
    async fn run_scan_rejects_invalid_target_before_network_access() {
        let queue: Arc<dyn JobQueue> = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: ScanJob::new("unused.example".to_string(), ScanOptions::full(), None),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        let (progress_tx, _) = broadcast::channel(1);

        let error = ScanExecutor::run_scan(&job, &queue, &progress_tx, &[])
            .await
            .expect_err("invalid targets should fail before a network scan");

        assert!(matches!(error, TlsError::InvalidInput { .. }));
        assert!(scan_failure_is_permanent(&error));
    }

    struct RecordingScanSession {
        target: String,
        calls: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    #[async_trait::async_trait]
    impl ScanSession for RecordingScanSession {
        async fn initialize(&self) -> Result<()> {
            self.calls.lock().unwrap().push("initialize");
            Ok(())
        }

        async fn run(&self) -> Result<ScanResults> {
            self.calls.lock().unwrap().push("run");
            Ok(ScanResults {
                target: self.target.clone(),
                ..ScanResults::default()
            })
        }
    }

    struct RecordingScanSessionFactory {
        calls: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    impl ScanSessionFactory for RecordingScanSessionFactory {
        fn create(&self, request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            self.calls.lock().unwrap().push("create");
            Ok(Box::new(RecordingScanSession {
                target: request.target.unwrap_or_default(),
                calls: Arc::clone(&self.calls),
            }))
        }
    }

    struct FailingScanSession;

    #[async_trait::async_trait]
    impl ScanSession for FailingScanSession {
        async fn initialize(&self) -> Result<()> {
            Err(TlsError::Other("scanner initialization failed".into()))
        }

        async fn run(&self) -> Result<ScanResults> {
            unreachable!("scan must not run after initialization fails")
        }
    }

    struct FailingScanSessionFactory;

    impl ScanSessionFactory for FailingScanSessionFactory {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Ok(Box::new(FailingScanSession))
        }
    }

    struct FailingRunScanSession;

    #[async_trait::async_trait]
    impl ScanSession for FailingRunScanSession {
        async fn initialize(&self) -> Result<()> {
            Ok(())
        }

        async fn run(&self) -> Result<ScanResults> {
            Err(TlsError::Other("scanner run failed".into()))
        }
    }

    struct FailingRunScanSessionFactory;

    impl ScanSessionFactory for FailingRunScanSessionFactory {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Ok(Box::new(FailingRunScanSession))
        }
    }

    struct PanickingRunScanSession;

    #[async_trait::async_trait]
    impl ScanSession for PanickingRunScanSession {
        async fn initialize(&self) -> Result<()> {
            Ok(())
        }

        async fn run(&self) -> Result<ScanResults> {
            panic!("private scanner panic detail");
        }
    }

    struct PanickingRunScanSessionFactory;

    impl ScanSessionFactory for PanickingRunScanSessionFactory {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Ok(Box::new(PanickingRunScanSession))
        }
    }

    struct FailingScanSessionCreation;

    impl ScanSessionFactory for FailingScanSessionCreation {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Err(TlsError::Other("scanner creation failed".into()))
        }
    }

    struct BlockingScanSession {
        started: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl ScanSession for BlockingScanSession {
        async fn initialize(&self) -> Result<()> {
            Ok(())
        }

        async fn run(&self) -> Result<ScanResults> {
            if let Some(started) = self.started.lock().await.take() {
                let _ = started.send(());
            }
            self.release.notified().await;
            Ok(ScanResults::default())
        }
    }

    struct BlockingScanSessionFactory {
        started: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
        release: Arc<Notify>,
    }

    impl ScanSessionFactory for BlockingScanSessionFactory {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Ok(Box::new(BlockingScanSession {
                started: Arc::clone(&self.started),
                release: Arc::clone(&self.release),
            }))
        }
    }

    #[tokio::test]
    async fn run_scan_reports_progress_and_runs_the_injected_session() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory = RecordingScanSessionFactory {
            calls: Arc::clone(&calls),
        };
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let (progress_tx, mut progress_rx) = broadcast::channel(8);

        let results =
            ScanExecutor::run_scan_with_factory(&job, &queue, &progress_tx, &[], &factory)
                .await
                .expect("injected scanner session should complete");

        assert_eq!(results.target, "example.com:443");
        assert_eq!(*calls.lock().unwrap(), ["create", "initialize", "run"]);
        let progress = std::iter::from_fn(|| progress_rx.try_recv().ok())
            .map(|message| message.progress)
            .collect::<Vec<_>>();
        assert_eq!(progress, [5, 10, 15, 95]);
    }

    #[tokio::test]
    async fn run_scan_stops_progress_when_scanner_initialization_fails() {
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let (progress_tx, mut progress_rx) = broadcast::channel(8);

        let error = ScanExecutor::run_scan_with_factory(
            &job,
            &queue,
            &progress_tx,
            &[],
            &FailingScanSessionFactory,
        )
        .await
        .expect_err("scanner initialization errors should propagate");

        assert!(error.to_string().contains("scanner initialization failed"));
        let progress = std::iter::from_fn(|| progress_rx.try_recv().ok())
            .map(|message| message.progress)
            .collect::<Vec<_>>();
        assert_eq!(progress, [5, 10]);
    }

    #[tokio::test]
    async fn run_scan_stops_after_scanner_creation_fails() {
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let (progress_tx, mut progress_rx) = broadcast::channel(8);

        let error = ScanExecutor::run_scan_with_factory(
            &job,
            &queue,
            &progress_tx,
            &[],
            &FailingScanSessionCreation,
        )
        .await
        .expect_err("scanner creation errors should propagate");

        assert!(error.to_string().contains("scanner creation failed"));
        let progress = std::iter::from_fn(|| progress_rx.try_recv().ok())
            .map(|message| message.progress)
            .collect::<Vec<_>>();
        assert_eq!(progress, [5]);
    }

    #[tokio::test]
    async fn run_scan_stops_progress_when_scanner_run_fails() {
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let (progress_tx, mut progress_rx) = broadcast::channel(8);

        let error = ScanExecutor::run_scan_with_factory(
            &job,
            &queue,
            &progress_tx,
            &[],
            &FailingRunScanSessionFactory,
        )
        .await
        .expect_err("scanner run errors should propagate");

        assert!(error.to_string().contains("scanner run failed"));
        let progress = std::iter::from_fn(|| progress_rx.try_recv().ok())
            .map(|message| message.progress)
            .collect::<Vec<_>>();
        assert_eq!(progress, [5, 10, 15]);
    }

    #[tokio::test]
    async fn panicking_scan_session_is_redacted_and_retried() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(super::super::InMemoryJobQueue::new(1));
        queue
            .enqueue(job.clone())
            .await
            .expect("scan job should be queued");
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan_with_factory(
                queue.clone(),
                job.clone(),
                Arc::new(PanickingRunScanSessionFactory),
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(
            std::iter::from_fn(|| progress.try_recv().ok())
                .any(|message| message.stage == "retrying" && message.retry_at.is_some())
        );
        assert_eq!(
            queue
                .get_job(&job.id)
                .await
                .expect("job lookup should succeed")
                .expect("job should remain queued")
                .status,
            ScanStatus::Queued
        );

        let cancelled_task = tokio::spawn(async { panic!("private cancellation panic detail") });
        let join_error = cancelled_task.await.expect_err("test task should panic");
        let mut scan_job = job.clone();
        scan_job.mark_started();
        let mut cancelled_job = scan_job.clone();
        cancelled_job.mark_cancelled();
        let cancellation_subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        executor
            .finalize_cancelled_scan_task(&mut scan_job, cancelled_job, Err(join_error))
            .with_subscriber(crate::test_tracing::dispatch(cancellation_subscriber))
            .await;
        assert!(
            std::iter::from_fn(|| progress.try_recv().ok())
                .any(|message| message.msg_type == "cancelled")
        );

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.task.join_failed"
                && event["fields"]["error_type"] == "panic"
                && event["fields"]["error_code"] == "task_panicked"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.retry.scheduled"
                && event["fields"]["outcome"] == "requeued"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.task.join_failed"
                && event["fields"]["error_code"] == "task_panicked"
        }));
        assert!(!output.contains("private scanner panic detail"));
        assert!(!output.contains("private cancellation panic detail"));
    }

    /// An executor that stalled past its lease used to keep scanning (and
    /// then saved the outcome) after another executor reclaimed the job,
    /// only warning that the renewal was skipped.
    #[tokio::test]
    async fn executor_stops_a_scan_whose_lease_passed_to_another_executor() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: false,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let (started_tx, _started_rx) = tokio::sync::oneshot::channel();
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(BlockingScanSessionFactory {
            started: Arc::new(tokio::sync::Mutex::new(Some(started_tx))),
            release: Arc::new(Notify::new()),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        // The scan never finishes by itself: the executor must stop it.
        tokio::time::timeout(
            Duration::from_secs(5),
            executor
                .execute_scan_with_factory(queue, job.clone(), factory)
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        )
        .await
        .expect("an attempt whose lease was lost should stop");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            events.iter().any(|event| {
                event["fields"]["event_name"] == "scan_job.lease_lost"
                    && event["level"] == "WARN"
                    && event["fields"]["stage"] == "heartbeat"
                    && event["fields"]["job_id"] == job.id.as_str()
                    && event["fields"]["outcome"] == "abandoned"
            }),
            "{output}"
        );
        assert!(!output.contains("scan_job.finished"), "{output}");
    }

    /// The finished attempt of an executor whose lease passed to another
    /// executor is dropped: no results, completion, retry or stats.
    #[tokio::test]
    async fn finalizing_an_attempt_whose_lease_was_lost_saves_nothing() {
        use tracing::instrument::WithSubscriber;

        for (lease_held, final_update, final_update_error, retry, scan_failed, stage) in [
            (
                false,
                JobUpdate::Saved,
                false,
                RetryDisposition::DeadLettered,
                false,
                "results",
            ),
            (
                true,
                JobUpdate::LeaseLost,
                false,
                RetryDisposition::DeadLettered,
                false,
                "finalize",
            ),
            (
                true,
                JobUpdate::Saved,
                false,
                RetryDisposition::LeaseLost,
                true,
                "retry",
            ),
            (
                true,
                JobUpdate::Saved,
                true,
                RetryDisposition::LeaseLost,
                false,
                "retry",
            ),
        ] {
            let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
            job.mark_started();
            let queue = Arc::new(GatedJobQueue {
                job: tokio::sync::Mutex::new(None),
                cancelled_job: job.clone(),
                entered: tokio::sync::Mutex::new(None),
                release: tokio::sync::Mutex::new(None),
                renew_lease_error: false,
                lease_held,
                dequeue_error: false,
                get_job_error: false,
                get_job_panics: false,
                cancel_on_get: false,
                final_update,
                final_update_error,
                retry_result: Ok(retry),
                dequeue_calls: AtomicUsize::new(0),
            });
            let stats = Arc::new(RwLock::new(ApiStats::default()));
            let store = Arc::new(RecordingResultsStore(AtomicUsize::new(0)));
            let executor = ScanExecutor::new(queue.clone(), 1)
                .with_stats(stats.clone())
                .with_results_store(store.clone());
            let mut progress = executor.subscribe_progress();
            let output = Arc::new(std::sync::Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::WARN)
                .with_writer(CapturedOutput(output.clone()))
                .finish();
            let result = if scan_failed {
                Err(TlsError::ConnectionRefused {
                    addr: "192.0.2.1:443".parse().unwrap(),
                })
            } else {
                Ok(ScanResults::default())
            };

            executor
                .finalize_scan(queue, job, result)
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await;

            let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            assert!(
                output.lines().any(|line| {
                    let event: serde_json::Value = serde_json::from_str(line).unwrap();
                    event["fields"]["event_name"] == "scan_job.lease_lost"
                        && event["level"] == "WARN"
                        && event["fields"]["stage"] == stage
                }),
                "{stage}: {output}"
            );
            assert!(
                progress.try_recv().is_err(),
                "{stage}: no outcome is announced"
            );
            assert_eq!(stats.read().await.completed_scans, 0, "{stage}");
            assert_eq!(stats.read().await.failed_scans, 0, "{stage}");
            if stage == "results" {
                assert_eq!(
                    store.0.load(Ordering::SeqCst),
                    0,
                    "results are not stored twice"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_attempt_whose_lease_is_lost_at_startup_does_not_scan() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
            job: job.clone(),
            persist_error: false,
            cancel_on_progress: false,
            persist_calls: AtomicUsize::new(0),
            refusal: JobUpdate::LeaseLost,
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("scan_job.lease_lost"), "{output}");
        assert!(output.contains("\"stage\":\"startup\""), "{output}");
        assert!(!output.contains("scan_job.cancelled"), "{output}");
        assert!(!output.contains("scan_job.finished"), "{output}");
    }

    /// Two executors sharing a database queue: A claims the job and stalls
    /// past its lease, B's queue recovers the job and claims it again. A used
    /// to finish its scan, store its results and mark B's running job
    /// completed; now its writes are refused and it stops.
    async fn assert_stale_executor_cannot_finish_a_reclaimed_job(
        pool: Arc<crate::db::DatabasePool>,
        expire: &str,
    ) {
        use crate::api::jobs::DatabaseJobQueue;
        use tracing::instrument::WithSubscriber;

        let queue_a = DatabaseJobQueue::new(Arc::clone(&pool), 10, None);
        let id = queue_a
            .enqueue(ScanJob::new(
                "example.com:443".to_string(),
                ScanOptions::full(),
                None,
            ))
            .await
            .unwrap();
        let claimed_a = queue_a.dequeue().await.unwrap().unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(Notify::new());
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(BlockingScanSessionFactory {
            started: Arc::new(tokio::sync::Mutex::new(Some(started_tx))),
            release: Arc::clone(&release),
        });
        let store = Arc::new(RecordingResultsStore(AtomicUsize::new(0)));
        let executor_a = ScanExecutor::new(queue_a.clone(), 1).with_results_store(store.clone());
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let queue: Arc<dyn JobQueue> = queue_a;
        let worker = tokio::spawn(async move {
            executor_a
                .execute_scan_with_factory(queue, claimed_a, factory)
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await;
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("A's scan should start")
            .unwrap();

        // A stalls past its lease; B's queue recovers the job and claims it.
        // A's first heartbeat may still renew the lease meanwhile, so the
        // expiry is repeated until B's claim succeeds.
        let mut reclaimed = None;
        for _ in 0..100 {
            match pool.as_ref() {
                crate::db::DatabasePool::Sqlite(sqlite) => {
                    sqlx::query(sqlx::AssertSqlSafe(expire.to_string()))
                        .bind(&id)
                        .execute(sqlite)
                        .await
                        .map(|_| ())
                }
                crate::db::DatabasePool::Postgres(postgres) => {
                    sqlx::query(sqlx::AssertSqlSafe(expire.to_string()))
                        .bind(&id)
                        .execute(postgres)
                        .await
                        .map(|_| ())
                }
            }
            .unwrap();
            let queue_b = DatabaseJobQueue::new(Arc::clone(&pool), 10, None);
            if let Some(claimed) = queue_b.dequeue().await.unwrap() {
                reclaimed = Some((queue_b, claimed));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (queue_b, claimed_b) = reclaimed.expect("the expired job is claimed again");
        assert_eq!(
            (claimed_b.id.as_str(), claimed_b.attempts),
            (id.as_str(), 2)
        );

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("A should stop once its scan returns")
            .unwrap();

        let stored = queue_b.get_job(&id).await.unwrap().unwrap();
        assert_eq!((stored.status, stored.attempts), (ScanStatus::Running, 2));
        assert!(stored.results.is_none());
        assert_eq!(store.0.load(Ordering::SeqCst), 0, "A stored no results");
        assert!(queue_b.renew_lease(&claimed_b).await.unwrap());
        let mut completed = claimed_b;
        completed.mark_completed(ScanResults::default());
        assert_eq!(
            queue_b
                .update_job_preserving_cancelled(&completed)
                .await
                .unwrap(),
            JobUpdate::Saved
        );
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            output.lines().any(|line| {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                // A finds the lost lease at its first heartbeat when that
                // lands after B's claim, otherwise before storing results.
                event["fields"]["event_name"] == "scan_job.lease_lost"
                    && (event["fields"]["stage"] == "results"
                        || event["fields"]["stage"] == "heartbeat")
                    && event["fields"]["attempt"] == 1
            }),
            "{output}"
        );
    }

    #[tokio::test]
    async fn sqlite_stale_executor_cannot_finish_a_reclaimed_job() {
        let directory = tempfile::tempdir().unwrap();
        let pool = crate::db::DatabasePool::new(&crate::db::DatabaseConfig::sqlite(
            directory.path().join("jobs.db"),
        ))
        .await
        .unwrap();
        assert_stale_executor_cannot_finish_a_reclaimed_job(
            Arc::new(pool),
            "UPDATE cipherrun_jobs SET lease_until = '2000-01-01 00:00:00+00:00' WHERE id = ?",
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_stale_executor_cannot_finish_a_reclaimed_job() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .unwrap();
        assert_stale_executor_cannot_finish_a_reclaimed_job(
            Arc::new(crate::db::DatabasePool::Postgres(pool.clone())),
            "UPDATE cipherrun_jobs SET lease_until = '2000-01-01 00:00:00+00' WHERE id = $1",
        )
        .await;
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn executor_reports_lease_renewal_errors_while_scan_runs() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: true,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(Notify::new());
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(BlockingScanSessionFactory {
            started: Arc::new(tokio::sync::Mutex::new(Some(started_tx))),
            release: Arc::clone(&release),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log_changed = Arc::new(Notify::new());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutputWithNotify(
                output.clone(),
                log_changed.clone(),
            ))
            .finish();
        let worker = tokio::spawn(async move {
            executor
                .execute_scan_with_factory(queue, job, factory)
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await;
        });

        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("injected scan should start")
            .expect("scan should signal its start");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if String::from_utf8(output.lock().unwrap().clone())
                    .expect("captured logs should be UTF-8")
                    .contains("scan_job.lease_renewal.failed")
                {
                    break;
                }
                let notified = log_changed.notified();
                tokio::select! {
                    _ = notified => {},
                    _ = tokio::task::yield_now() => {},
                }
            }
        })
        .await
        .expect("executor should renew the lease while the scan runs");

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("executor should finish after the scan is released")
            .expect("executor task should join");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("scan_job.lease_renewal.failed"), "{output}");
        assert!(output.contains("queue"), "{output}");
    }

    #[tokio::test]
    async fn running_status_poll_failures_are_reported_once_per_failure_streak() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: true,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(Notify::new());
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(BlockingScanSessionFactory {
            started: Arc::new(tokio::sync::Mutex::new(Some(started_tx))),
            release: Arc::clone(&release),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log_changed = Arc::new(Notify::new());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutputWithNotify(
                output.clone(),
                log_changed.clone(),
            ))
            .finish();
        let worker = tokio::spawn(async move {
            executor
                .execute_scan_with_factory(queue, job, factory)
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await;
        });

        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("injected scan should start")
            .expect("scan should signal its start");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if String::from_utf8(output.lock().unwrap().clone())
                    .expect("captured logs should be UTF-8")
                    .contains("Failed to poll scan job status")
                {
                    break;
                }
                let notified = log_changed.notified();
                tokio::select! {
                    _ = notified => {},
                    _ = tokio::task::yield_now() => {},
                }
            }
        })
        .await
        .expect("status poll failure should be logged while the scan continues");

        tokio::time::sleep(Duration::from_millis(450)).await;
        let repeated_output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(
            repeated_output
                .matches("Failed to poll scan job status")
                .count(),
            1
        );

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("executor should finish after the scan is released")
            .expect("executor task should join");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(output.matches("Failed to poll scan job status").count(), 1);
        assert!(output.contains("scan_job.status_check.failed"));
        assert!(!output.contains("password=must-not-appear"));
    }

    #[tokio::test]
    async fn cancellation_after_scan_start_aborts_the_running_session() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(super::super::InMemoryJobQueue::new(1));
        queue.enqueue(job.clone()).await.unwrap();

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(BlockingScanSessionFactory {
            started: Arc::new(tokio::sync::Mutex::new(Some(started_tx))),
            release: Arc::new(Notify::new()),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress_rx = executor.subscribe_progress();
        let job_id = job.id.clone();
        let queue_for_worker = queue.clone();
        let worker = tokio::spawn(async move {
            executor
                .execute_scan_with_factory(queue_for_worker, job, factory)
                .await;
        });

        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("scan session should start")
            .expect("scan session should signal its start");
        assert!(queue.cancel_job(&job_id).await.unwrap());
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("executor should finish after cancellation")
            .expect("executor task should join");

        let cancelled_job = queue.get_job(&job_id).await.unwrap().unwrap();
        assert_eq!(cancelled_job.status, ScanStatus::Cancelled);
        let progress = std::iter::from_fn(|| progress_rx.try_recv().ok())
            .map(|message| message.msg_type)
            .collect::<Vec<_>>();
        assert!(progress.iter().any(|i: &String| i == "cancelled"));
    }

    #[tokio::test]
    async fn cancellation_race_keeps_a_scan_that_already_completed_cancelled() {
        use tracing::instrument::WithSubscriber;

        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_started();
        let mut cancelled = job.clone();
        cancelled.mark_cancelled();
        queue
            .enqueue(cancelled.clone())
            .await
            .expect("cancelled job should be queued for the fixture");
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1).with_stats(stats.clone());
        let mut progress = executor.subscribe_progress();
        let results = ScanResults {
            target: job.target.clone(),
            ..ScanResults::default()
        };
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .finalize_cancelled_scan_task(&mut job, cancelled, Ok(Ok(results)))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert_eq!(job.status, ScanStatus::Cancelled);
        assert!(job.results.is_none());
        assert_eq!(
            queue
                .get_job(&job.id)
                .await
                .expect("job lookup should succeed")
                .expect("job should remain stored")
                .status,
            ScanStatus::Cancelled
        );
        let messages = std::iter::from_fn(|| progress.try_recv().ok())
            .map(|message| message.msg_type)
            .collect::<Vec<_>>();
        assert_eq!(messages, vec!["cancelled".to_string()]);
        assert_eq!(stats.read().await.completed_scans, 0);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.cancelled")
            .expect("discarded late result should be logged");
        assert_eq!(event["fields"]["late_outcome"], "completed");
        assert_eq!(event["fields"]["outcome"], "cancelled");
    }

    #[tokio::test]
    async fn cancellation_race_keeps_a_failed_scan_cancelled() {
        use tracing::instrument::WithSubscriber;

        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_started();
        let mut cancelled = job.clone();
        cancelled.mark_cancelled();
        queue
            .enqueue(cancelled.clone())
            .await
            .expect("cancelled job should be queued for the fixture");
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1).with_stats(stats.clone());
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .finalize_cancelled_scan_task(
                &mut job,
                cancelled,
                Ok(Err(TlsError::Other("private scan detail".to_string()))),
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert_eq!(job.status, ScanStatus::Cancelled);
        assert!(job.error.is_none());
        assert_eq!(
            queue
                .get_job(&job.id)
                .await
                .expect("job lookup should succeed")
                .expect("job should remain stored")
                .status,
            ScanStatus::Cancelled
        );
        assert_eq!(
            progress
                .try_recv()
                .expect("cancellation should be broadcast")
                .msg_type,
            "cancelled"
        );
        assert_eq!(stats.read().await.failed_scans, 0);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.cancelled")
            .expect("discarded late failure should be logged");
        assert_eq!(event["fields"]["late_outcome"], "failed");
        assert_eq!(event["fields"]["error_code"], "other");
        assert!(!output.contains("private scan detail"));
    }

    #[tokio::test]
    async fn cancellation_race_reports_an_aborted_scan_as_cancelled() {
        use tracing::instrument::WithSubscriber;

        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_started();
        let mut cancelled = job.clone();
        cancelled.mark_cancelled();
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let task = tokio::spawn(std::future::pending::<Result<ScanResults>>());
        task.abort();
        let aborted = task
            .await
            .expect_err("aborted scan task should report cancellation");

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .finalize_cancelled_scan_task(&mut job, cancelled, Err(aborted))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert_eq!(
            progress
                .try_recv()
                .expect("cancelled result should be broadcast")
                .msg_type,
            "cancelled"
        );
        // Regression: a scan aborted on cancellation logged only
        // `scan_job.cancellation_requested`, never its finished outcome.
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.finished")
            .expect("an aborted scan should log its finished outcome");
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["outcome"], "cancelled");
        assert_eq!(event["fields"]["job_id"], job.id);
        assert!(event["fields"]["duration_ms"].is_u64());
    }

    #[tokio::test]
    async fn execute_scan_keeps_cancellation_when_scan_completes_in_the_same_poll() {
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        let release_scan = Arc::new(Notify::new());
        let scan_finished = Arc::new(Notify::new());
        let queue_impl = Arc::new(CancelAfterRunQueue {
            job: tokio::sync::Mutex::new(job.clone()),
            status_checks: AtomicUsize::new(0),
            release_scan: release_scan.clone(),
            scan_finished: scan_finished.clone(),
        });
        let queue: Arc<dyn JobQueue> = queue_impl.clone();
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(CancelAfterRunFactory {
            target: job.target.clone(),
            release_scan,
            scan_finished,
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let store = Arc::new(RecordingResultsStore(AtomicUsize::new(0)));
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_stats(stats.clone())
            .with_results_store(store.clone());
        let mut progress = executor.subscribe_progress();

        tokio::time::timeout(
            Duration::from_secs(2),
            executor.execute_scan_with_factory(queue.clone(), job.clone(), factory),
        )
        .await
        .expect("executor should finish after observing the completed cancellation race");

        let stored = queue_impl.job.lock().await.clone();
        assert_eq!(stored.status, ScanStatus::Cancelled);
        assert!(stored.results.is_none());
        let messages = std::iter::from_fn(|| progress.try_recv().ok())
            .map(|message| message.msg_type)
            .collect::<Vec<_>>();
        assert!(messages.iter().any(|message| message == "cancelled"));
        assert!(!messages.iter().any(|message| message == "completed"));
        assert_eq!(stats.read().await.completed_scans, 0);
        assert_eq!(store.0.load(Ordering::SeqCst), 0);
    }

    struct CancelAfterRunQueue {
        job: tokio::sync::Mutex<ScanJob>,
        status_checks: AtomicUsize,
        release_scan: Arc<Notify>,
        scan_finished: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl JobQueue for CancelAfterRunQueue {
        async fn enqueue(&self, job: ScanJob) -> Result<String> {
            let id = job.id.clone();
            *self.job.lock().await = job;
            Ok(id)
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            Ok(None)
        }

        async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            if self.status_checks.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(Some(self.job.lock().await.clone()));
            }

            self.release_scan.notify_one();
            self.scan_finished.notified().await;
            tokio::task::yield_now().await;
            let mut job = self.job.lock().await;
            job.mark_cancelled();
            Ok(Some(job.clone()))
        }

        async fn update_job(&self, job: &ScanJob) -> Result<()> {
            *self.job.lock().await = job.clone();
            Ok(())
        }

        async fn renew_lease(&self, _job: &ScanJob) -> Result<bool> {
            Ok(true)
        }

        async fn update_job_preserving_cancelled(&self, job: &ScanJob) -> Result<JobUpdate> {
            *self.job.lock().await = job.clone();
            Ok(JobUpdate::Saved)
        }

        async fn retry_or_dead_letter(
            &self,
            _job: &ScanJob,
            _error: &str,
            _max_attempts: u32,
            _retry_at: chrono::DateTime<chrono::Utc>,
        ) -> Result<RetryDisposition> {
            Ok(RetryDisposition::DeadLettered)
        }

        async fn cancel_job(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }

        async fn queue_length(&self) -> Result<usize> {
            Ok(0)
        }

        async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(Vec::new())
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }
    }

    struct CancelAfterRunFactory {
        target: String,
        release_scan: Arc<Notify>,
        scan_finished: Arc<Notify>,
    }

    impl ScanSessionFactory for CancelAfterRunFactory {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Ok(Box::new(CancelAfterRunSession {
                target: self.target.clone(),
                release_scan: Arc::clone(&self.release_scan),
                scan_finished: Arc::clone(&self.scan_finished),
            }))
        }
    }

    struct CancelAfterRunSession {
        target: String,
        release_scan: Arc<Notify>,
        scan_finished: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl ScanSession for CancelAfterRunSession {
        async fn initialize(&self) -> Result<()> {
            Ok(())
        }

        async fn run(&self) -> Result<ScanResults> {
            self.release_scan.notified().await;
            self.scan_finished.notify_one();
            Ok(ScanResults {
                target: self.target.clone(),
                ..ScanResults::default()
            })
        }
    }

    #[test]
    fn default_scan_factory_constructs_the_production_scanner() {
        let request = ScanExecutor::options_to_request("example.com:443", &ScanOptions::full())
            .expect("valid scan request should be constructed");

        let session = DefaultScanSessionFactory
            .create(request)
            .expect("production scanner should be constructed without network access");

        drop(session);
    }

    #[tokio::test]
    async fn production_scan_session_delegates_init_and_probe_only_run() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind local DNS fixture");
        let resolver = socket.local_addr().expect("read local DNS address");
        let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut finished_rx = finished_rx;
            loop {
                let mut query = [0u8; 2048];
                tokio::select! {
                    _ = &mut finished_rx => break,
                    received = socket.recv_from(&mut query) => {
                        let (length, peer) = received.expect("receive DNS query");
                        let query = &query[..length];
                        let mut question_end = 12;
                        loop {
                            let label_length = usize::from(query[question_end]);
                            question_end += 1;
                            if label_length == 0 {
                                break;
                            }
                            question_end += label_length;
                        }
                        question_end += 4;
                        let mut response = query[..question_end].to_vec();
                        response[2] |= 0x80;
                        response[3] |= 0x83;
                        response[6..12].fill(0);
                        socket.send_to(&response, peer).await.expect("send DNS response");
                    }
                }
            }
        });
        let request = ScanRequest {
            target: Some("scan.example.test".to_string()),
            network: crate::application::scan_request::ScanRequestNetwork {
                resolvers: vec![resolver.to_string()],
                ..Default::default()
            },
            scan: crate::application::scan_request::ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let session = DefaultScanSessionFactory
            .create(request)
            .expect("production scanner should be constructed without network access");

        assert!(session.initialize().await.is_err());
        let results = session
            .run()
            .await
            .expect("probe-status mode should return initialization failures as results");
        finished_tx.send(()).expect("DNS fixture should still run");
        server.await.expect("DNS fixture should stop cleanly");
        assert_eq!(results.target, "scan.example.test:443");
        assert!(!results.scan_metadata.probe_status.success);
    }

    #[tokio::test]
    async fn invalid_scan_target_is_dead_lettered_and_broadcast_as_failed() {
        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();

        executor.execute_scan(queue, job).await;

        let messages = std::iter::from_fn(|| progress.try_recv().ok()).collect::<Vec<_>>();
        assert!(messages.iter().any(|message| message.msg_type == "failed"));
    }

    #[tokio::test]
    async fn finalizing_success_persists_results_and_records_completion() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "principal-1".to_string();
        job.tenant_id = Some("tenant-1".to_string());
        job.mark_started();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let store = Arc::new(RecordingResultsStore(AtomicUsize::new(0)));
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_stats(stats.clone())
            .with_results_store(store.clone());
        let mut progress = executor.subscribe_progress();
        let results = ScanResults {
            target: job.target.clone(),
            ..Default::default()
        };

        executor.finalize_scan(queue, job, Ok(results)).await;

        let message = progress
            .try_recv()
            .expect("successful finalization should publish completion");
        assert_eq!(message.msg_type, "completed");
        assert_eq!(store.0.load(Ordering::SeqCst), 1);
        assert_eq!(stats.read().await.completed_scans, 1);
        assert_eq!(stats.read().await.failed_scans, 0);
    }

    #[tokio::test]
    async fn finalizing_late_cancellation_publishes_cancelled_without_counting_completion() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "principal-1".to_string();
        job.mark_started();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Cancelled,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1).with_stats(stats.clone());
        let mut progress = executor.subscribe_progress();
        let results = ScanResults {
            target: job.target.clone(),
            ..Default::default()
        };

        executor.finalize_scan(queue, job, Ok(results)).await;

        let message = progress
            .try_recv()
            .expect("late cancellation should publish the authoritative outcome");
        assert_eq!(message.msg_type, "cancelled");
        assert_eq!(stats.read().await.completed_scans, 0);
        assert_eq!(stats.read().await.failed_scans, 0);
    }

    #[tokio::test]
    async fn finalizing_success_after_cancellation_preserves_cancelled_status() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_started();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: true,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1).with_stats(stats.clone());
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let results = ScanResults {
            target: job.target.clone(),
            ..Default::default()
        };

        executor
            .finalize_scan(queue, job, Ok(results))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert_eq!(
            progress
                .try_recv()
                .expect("cancelled outcome should be broadcast")
                .msg_type,
            "cancelled"
        );
        assert_eq!(stats.read().await.completed_scans, 0);
        assert_eq!(stats.read().await.failed_scans, 0);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.cancelled"
                && event["fields"]["outcome"] == "cancelled"
        }));
    }

    #[tokio::test]
    async fn finalizing_scan_failure_after_cancellation_preserves_cancelled_outcome() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_started();
        let mut cancelled_job = job.clone();
        cancelled_job.mark_cancelled();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1).with_stats(stats.clone());
        let mut progress = executor.subscribe_progress();

        executor
            .finalize_scan(queue, job, Err(TlsError::Other("scan failed".to_string())))
            .await;

        let message = progress
            .try_recv()
            .expect("cancellation should remain the authoritative outcome");
        assert_eq!(message.msg_type, "cancelled");
        assert_eq!(stats.read().await.completed_scans, 0);
        assert_eq!(stats.read().await.failed_scans, 0);
    }

    struct FlakyJobStorage {
        fail_all: AtomicBool,
        fail_completed: AtomicBool,
    }

    impl crate::api::jobs::JobStorage for FlakyJobStorage {
        fn save_job(&self, job: &ScanJob) -> Result<()> {
            if self.fail_all.load(Ordering::SeqCst)
                || (self.fail_completed.load(Ordering::SeqCst)
                    && matches!(job.status, ScanStatus::Completed))
            {
                return Err(TlsError::Other("private storage detail".to_string()));
            }
            Ok(())
        }

        fn load_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            Ok(None)
        }

        fn load_all_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(Vec::new())
        }

        fn delete_job(&self, _id: &str) -> Result<()> {
            Ok(())
        }
    }

    fn flaky_storage_queue() -> (Arc<FlakyJobStorage>, Arc<dyn JobQueue>) {
        let storage = Arc::new(FlakyJobStorage {
            fail_all: AtomicBool::new(false),
            fail_completed: AtomicBool::new(false),
        });
        let queue = super::super::InMemoryJobQueue::with_storage(2, storage.clone())
            .expect("queue with fixture storage should initialize");
        (storage, Arc::new(queue))
    }

    struct ErrorScanSessionFactory(fn() -> TlsError);

    struct ErrorScanSession(fn() -> TlsError);

    #[async_trait::async_trait]
    impl ScanSession for ErrorScanSession {
        async fn initialize(&self) -> Result<()> {
            Err((self.0)())
        }

        async fn run(&self) -> Result<ScanResults> {
            unreachable!("initialization fails first")
        }
    }

    impl ScanSessionFactory for ErrorScanSessionFactory {
        fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
            Ok(Box::new(ErrorScanSession(self.0)))
        }
    }

    /// Run a queued job to completion with `error` on every attempt and
    /// return the number of attempts and the captured WARN+ log output.
    async fn attempts_until_settled(error: fn() -> TlsError) -> (u32, ScanJob, String) {
        use tracing::instrument::WithSubscriber;

        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let job = ScanJob::new("dead.example:443".to_string(), ScanOptions::full(), None);
        queue
            .enqueue(job.clone())
            .await
            .expect("job should enqueue");
        let executor = ScanExecutor::new(queue.clone(), 1).with_retry_backoff(Duration::ZERO);
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(ErrorScanSessionFactory(error));
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);

        let mut runs = 0;
        while let Some(claimed) = queue.dequeue().await.expect("dequeue should succeed") {
            executor
                .execute_scan_with_factory(queue.clone(), claimed, Arc::clone(&factory))
                .with_subscriber(dispatch.clone())
                .await;
            runs += 1;
            assert!(runs <= MAX_SCAN_ATTEMPTS, "retries must be bounded");
        }
        let stored = queue.get_job(&job.id).await.unwrap().unwrap();
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        (runs, stored, output)
    }

    #[tokio::test]
    async fn permanent_target_failures_are_not_retried() {
        let nxdomain = || TlsError::DnsResolutionFailed {
            hostname: "dead.example".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no records found"),
        };
        let refused_by_scope = || TlsError::InvalidInput {
            message: "Resolved target uses private/reserved address 10.0.0.1".to_string(),
        };
        for permanent in [nxdomain as fn() -> TlsError, refused_by_scope, || {
            TlsError::NoSocketAddresses
        }] {
            let (runs, stored, output) = attempts_until_settled(permanent).await;
            assert_eq!(runs, 1, "a permanent failure runs once");
            assert_eq!(stored.status, ScanStatus::Failed);
            assert!(stored.dead_letter);
            let event = output
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .find(|event| event["fields"]["event_name"] == "scan_job.failed_permanently")
                .expect("the permanent failure should be logged");
            assert_eq!(event["level"], "WARN");
            assert_eq!(event["fields"]["outcome"], "failed");
            assert!(!output.contains("scan_job.dead_lettered"), "{output}");
        }
    }

    /// Resolve a name through a local custom resolver answering `rcode`.
    async fn custom_resolver_failure(rcode: u8) -> TlsError {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut query).await {
                let mut response = query[..length].to_vec();
                response[2] |= 0x80;
                response[3] = 0x80 | rcode;
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        crate::application::scan_request::ScanRequestNetwork {
            resolvers: vec![resolver.to_string()],
            ..Default::default()
        }
        .resolve_target("dead.example.test", None)
        .await
        .expect_err("the lookup must fail")
    }

    #[tokio::test]
    async fn custom_resolver_nxdomain_is_permanent_and_servfail_is_retried() {
        assert!(scan_failure_is_permanent(&custom_resolver_failure(3).await));
        assert!(!scan_failure_is_permanent(
            &custom_resolver_failure(2).await
        ));
    }

    #[tokio::test]
    async fn transient_target_failures_are_retried() {
        let servfail = || TlsError::DnsResolutionFailed {
            hostname: "flaky.example".to_string(),
            source: std::io::Error::other("server failure"),
        };
        let unreachable = || TlsError::ConnectionRefused {
            addr: "192.0.2.1:443".parse().unwrap(),
        };
        for transient in [servfail as fn() -> TlsError, unreachable] {
            let (runs, stored, _) = attempts_until_settled(transient).await;
            assert_eq!(runs, MAX_SCAN_ATTEMPTS);
            assert!(stored.dead_letter);
        }
    }

    #[test]
    fn retry_backoff_doubles_from_ten_seconds_up_to_six_minutes() {
        let initial = DEFAULT_RETRY_BACKOFF;
        let delays: Vec<u64> = (1..=7)
            .map(|failures| retry_backoff(initial, failures, 0.0).as_secs())
            .collect();
        assert_eq!(delays, [10, 20, 40, 80, 160, 320, 360]);
        assert_eq!(retry_backoff(initial, u32::MAX, 0.0), MAX_RETRY_BACKOFF);
        assert_eq!(retry_backoff(initial, 0, 0.0), initial);
        assert_eq!(retry_backoff(initial, 1, 0.2), Duration::from_secs(12));
        assert_eq!(retry_backoff(initial, 1, -0.2), Duration::from_secs(8));
        let now = chrono::Utc::now();
        assert_eq!(
            retry_time(now, Duration::from_millis(1500)),
            now + chrono::TimeDelta::milliseconds(1500)
        );
    }

    /// A transient failure used to be requeued for immediate reclaiming, so
    /// all three attempts ran within milliseconds and a target restarting
    /// for a few seconds was never really retried.
    #[tokio::test]
    async fn a_failed_attempt_waits_out_its_backoff_before_running_again() {
        use tracing::instrument::WithSubscriber;

        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(2));
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        queue.enqueue(job.clone()).await.unwrap();
        let executor = ScanExecutor::new(queue.clone(), 1);
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(FailingRunScanSessionFactory);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        let claimed = queue.dequeue().await.unwrap().unwrap();
        let before = chrono::Utc::now();
        executor
            .execute_scan_with_factory(queue.clone(), claimed, factory)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;
        let after = chrono::Utc::now();

        let stored = queue.get_job(&job.id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Queued);
        let retry_at = stored.retry_at.expect("the retry waits out a backoff");
        assert!(
            retry_at >= before + chrono::TimeDelta::seconds(8),
            "{retry_at}"
        );
        assert!(
            retry_at <= after + chrono::TimeDelta::seconds(12),
            "{retry_at}"
        );
        assert!(
            queue.dequeue().await.unwrap().is_none(),
            "the next attempt must not start before its backoff ends"
        );
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.retry.scheduled")
            .expect("the retry should be logged");
        assert_eq!(event["fields"]["retry_at"], retry_at.to_rfc3339());

        assert!(queue.cancel_job(&job.id).await.unwrap());
        let cancelled = queue.get_job(&job.id).await.unwrap().unwrap();
        assert_eq!(cancelled.status, ScanStatus::Cancelled);
        assert!(cancelled.retry_at.is_none());
        assert_eq!(queue.queue_length().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_failing_scan_runs_max_attempts_times_before_dead_letter() {
        let queue: Arc<dyn JobQueue> = Arc::new(super::super::InMemoryJobQueue::new(1));
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        queue
            .enqueue(job.clone())
            .await
            .expect("job should enqueue");
        let executor = ScanExecutor::new(queue.clone(), 1).with_retry_backoff(Duration::ZERO);
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(FailingRunScanSessionFactory);

        let mut runs = 0;
        while let Some(claimed) = queue.dequeue().await.expect("dequeue should succeed") {
            assert_eq!(claimed.attempts, runs + 1, "each claim is one attempt");
            executor
                .execute_scan_with_factory(queue.clone(), claimed, Arc::clone(&factory))
                .await;
            runs += 1;
            assert!(runs <= MAX_SCAN_ATTEMPTS, "retries must be bounded");
        }

        assert_eq!(runs, MAX_SCAN_ATTEMPTS);
        let stored = queue.get_job(&job.id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Failed);
        assert!(stored.dead_letter);
        assert_eq!(stored.attempts, MAX_SCAN_ATTEMPTS);
    }

    #[tokio::test]
    async fn job_storage_failure_at_start_returns_the_job_to_the_queue() {
        use tracing::instrument::WithSubscriber;

        let (storage, queue) = flaky_storage_queue();
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        queue
            .enqueue(job.clone())
            .await
            .expect("job should enqueue");
        let claimed = queue
            .dequeue()
            .await
            .expect("dequeue should succeed")
            .expect("job should be claimed");
        storage.fail_all.store(true, Ordering::SeqCst);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(RecordingScanSessionFactory {
            calls: Arc::clone(&calls),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan_with_factory(queue.clone(), claimed, factory)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(calls.lock().unwrap().is_empty(), "the scan must not run");
        let stored = queue.get_job(&job.id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Queued);
        assert_eq!(
            stored.attempts, 0,
            "a start that was never saved is not spent"
        );
        assert_eq!(queue.active_jobs_count().await.unwrap(), 0);
        assert_eq!(queue.queue_length().await.unwrap(), 1);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_jobs.storage.save_failed")
            .expect("the unsaved requeue should be logged");
        assert_eq!(event["fields"]["operation"], "requeue");
        assert_eq!(event["fields"]["outcome"], "applied_in_memory");
        assert_eq!(event["fields"]["error_code"], "other");
        assert!(!output.contains("private storage detail"));

        storage.fail_all.store(false, Ordering::SeqCst);
        let again = queue
            .dequeue()
            .await
            .unwrap()
            .expect("job should run again");
        assert_eq!(again.id, job.id);
    }

    #[tokio::test]
    async fn job_storage_failure_at_finish_retries_then_dead_letters_the_job() {
        let (storage, queue) = flaky_storage_queue();
        storage.fail_completed.store(true, Ordering::SeqCst);
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        queue
            .enqueue(job.clone())
            .await
            .expect("job should enqueue");
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory: Arc<dyn ScanSessionFactory> = Arc::new(RecordingScanSessionFactory {
            calls: Arc::clone(&calls),
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_stats(stats.clone())
            .with_retry_backoff(Duration::ZERO);

        let mut runs = 0;
        while let Some(claimed) = queue.dequeue().await.expect("dequeue should succeed") {
            assert!(runs < MAX_SCAN_ATTEMPTS, "retries must be bounded");
            executor
                .execute_scan_with_factory(queue.clone(), claimed, Arc::clone(&factory))
                .await;
            runs += 1;
        }

        let stored = queue.get_job(&job.id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Failed);
        assert!(stored.dead_letter);
        assert!(stored.results.is_none());
        assert!(
            stored
                .error
                .as_deref()
                .is_some_and(|error| error.contains("Failed to save the final scan status"))
        );
        assert_eq!(queue.active_jobs_count().await.unwrap(), 0);
        assert_eq!(stats.read().await.completed_scans, 0);
        assert_eq!(stats.read().await.failed_scans, 1);
    }

    #[tokio::test]
    async fn final_status_persistence_failure_retries_or_dead_letters_the_claimed_job() {
        use tracing::instrument::WithSubscriber;

        for (retry_result, expected_progress, expected_event, failed_scans, webhook) in [
            (
                Ok(RetryDisposition::DeadLettered),
                Some("failed"),
                "scan_job.dead_lettered",
                1,
                true,
            ),
            (
                Ok(RetryDisposition::Requeued {
                    retry_at: chrono::DateTime::UNIX_EPOCH,
                }),
                Some("retrying"),
                "scan_job.retry.scheduled",
                0,
                false,
            ),
            (
                Ok(RetryDisposition::Cancelled),
                Some("cancelled"),
                "scan_job.finished",
                0,
                false,
            ),
            (
                Err("private retry backend detail"),
                None,
                "scan_job.retry.schedule_failed",
                0,
                false,
            ),
        ] {
            let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
            job.webhook_url = Some("http://127.0.0.1:9/webhook".to_string());
            job.mark_started();
            let queue = Arc::new(GatedJobQueue {
                job: tokio::sync::Mutex::new(None),
                cancelled_job: job.clone(),
                entered: tokio::sync::Mutex::new(None),
                release: tokio::sync::Mutex::new(None),
                renew_lease_error: false,
                lease_held: true,
                dequeue_error: false,
                get_job_error: false,
                get_job_panics: false,
                cancel_on_get: false,
                final_update: JobUpdate::Saved,
                final_update_error: true,
                retry_result,
                dequeue_calls: AtomicUsize::new(0),
            });
            let stats = Arc::new(RwLock::new(ApiStats::default()));
            let executor = ScanExecutor::new(queue.clone(), 1)
                .with_stats(stats.clone())
                .with_webhook_signing_secret(Some(b"test secret".to_vec()))
                .with_allow_loopback_webhooks(true);
            let mut progress = executor.subscribe_progress();
            let output = Arc::new(std::sync::Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::INFO)
                .with_writer(CapturedOutput(output.clone()))
                .finish();
            let results = ScanResults {
                target: job.target.clone(),
                ..Default::default()
            };

            executor
                .finalize_scan(queue, job, Ok(results))
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await;

            assert_eq!(
                progress.try_recv().ok().map(|message| message.stage),
                expected_progress.map(str::to_string),
                "{expected_event}"
            );
            assert_eq!(stats.read().await.completed_scans, 0);
            assert_eq!(stats.read().await.failed_scans, failed_scans);
            let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            let events = output
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .collect::<Vec<_>>();
            for event_name in ["scan_job.final_status_persist_failed", expected_event] {
                assert!(
                    events
                        .iter()
                        .any(|event| event["fields"]["event_name"] == event_name),
                    "{event_name}: {output}"
                );
            }
            assert!(events.iter().any(|event| {
                event["fields"]["event_name"] == "scan_job.finished"
                    && event["fields"]["outcome"] != "complete"
            }));
            assert!(!output.contains("private queue detail"));
            assert!(!output.contains("private retry backend detail"));
            assert_eq!(output.contains("scan_job.webhook.failed"), webhook);
        }
    }

    #[tokio::test]
    async fn finalizing_store_failure_marks_scan_failed_without_logging_details() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_started();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_stats(stats.clone())
            .with_results_store(Arc::new(FailingResultsStore));
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let results = ScanResults {
            target: job.target.clone(),
            ..Default::default()
        };

        executor
            .finalize_scan(queue, job, Ok(results))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let message = progress
            .try_recv()
            .expect("storage failure should publish a failed outcome");
        assert_eq!(message.msg_type, "failed");
        // Regression: the job error (status, stream, webhook) carried the
        // store's raw error, such as PostgreSQL's "value too long for type
        // character varying(5)", which the log deliberately leaves out.
        assert_eq!(
            message.details.as_deref(),
            Some("Failed to store the scan results (other)")
        );
        assert_eq!(stats.read().await.failed_scans, 1);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("scan_job.result_persist_failed"),
            "{output}"
        );
        assert!(!output.contains("private store detail"), "{output}");
    }

    #[tokio::test]
    async fn initial_status_check_failure_is_logged_without_backend_details() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: true,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });

        ScanExecutor::new(queue.clone(), 1)
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.status_check.failed"
                && event["fields"]["error_code"] == "other"
        }));
        assert!(!output.contains("password=must-not-appear"));
    }

    #[tokio::test]
    async fn executor_dispatches_a_queued_job_and_drains_it_on_shutdown() {
        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(Some(job.clone())),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let mut progress = executor.subscribe_progress();
        let handle = tokio::spawn(Arc::clone(&executor).start());

        let failure = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let message = progress.recv().await.expect("progress channel stays open");
                if message.msg_type == "failed" {
                    break message;
                }
            }
        })
        .await
        .expect("the dispatched invalid job should fail promptly");
        assert_eq!(failure.scan_id, queue.cancelled_job.id);
        assert!(queue.dequeue_calls.load(Ordering::SeqCst) >= 1);

        executor.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn panicked_scan_task_is_logged_and_executor_continues() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(Some(job.clone())),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: true,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let handle = tokio::spawn(
            Arc::clone(&executor)
                .start()
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while queue.dequeue_calls.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("executor should continue dequeuing after a scan task panics");
        executor.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.task.join_failed"
                && event["fields"]["error_type"] == "panic"
                && event["fields"]["error_code"] == "task_panicked"
        }));
    }

    #[tokio::test]
    async fn shutdown_drains_and_logs_a_panicked_active_task() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(Some(job.clone())),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(Some(entered_tx)),
            release: tokio::sync::Mutex::new(Some(release_rx)),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: true,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue, 1));
        let worker = tokio::spawn(
            Arc::clone(&executor)
                .start()
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );

        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("active scan task should reach the gated queue")
            .expect("entry signal should be sent");
        executor.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        assert!(
            !worker.is_finished(),
            "shutdown should drain the active task before returning"
        );
        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .expect("executor should finish draining the panicked task")
            .expect("executor task should join")
            .unwrap();

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.task.join_failed"
                && event["fields"]["error_type"] == "panic"
                && event["fields"]["error_code"] == "task_panicked"
        }));
    }

    struct CancelOnStartQueue {
        job: ScanJob,
        persist_error: bool,
        cancel_on_progress: bool,
        persist_calls: AtomicUsize,
        /// How a write it does not save is answered.
        refusal: JobUpdate,
    }

    #[async_trait::async_trait]
    impl JobQueue for CancelOnStartQueue {
        async fn enqueue(&self, _job: ScanJob) -> Result<String> {
            unreachable!()
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            Ok(None)
        }

        async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            Ok(Some(self.job.clone()))
        }

        async fn update_job(&self, _job: &ScanJob) -> Result<()> {
            Ok(())
        }

        async fn update_job_preserving_cancelled(&self, _job: &ScanJob) -> Result<JobUpdate> {
            if self.persist_error {
                Err(TlsError::Other("private queue detail".to_string()))
            } else if self.cancel_on_progress
                && self.persist_calls.fetch_add(1, Ordering::SeqCst) == 0
            {
                Ok(JobUpdate::Saved)
            } else {
                Ok(self.refusal)
            }
        }

        async fn requeue(&self, job: ScanJob) -> Result<()> {
            self.update_job_preserving_cancelled(&job).await.map(|_| ())
        }

        async fn cancel_job(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }

        async fn queue_length(&self) -> Result<usize> {
            Ok(0)
        }

        async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(Vec::new())
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn cancellation_winning_start_persist_skips_scan() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
            job: job.clone(),
            persist_error: false,
            cancel_on_progress: false,
            persist_calls: AtomicUsize::new(0),
            refusal: JobUpdate::Cancelled,
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.cancelled_before_start"
                && event["fields"]["outcome"] == "skipped"
        }));
        assert!(!output.contains("scan_job.progress.persist_failed"));
    }

    #[tokio::test]
    async fn cancellation_during_initial_progress_is_logged_before_scan_starts() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("invalid target".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
            job: job.clone(),
            persist_error: false,
            cancel_on_progress: true,
            persist_calls: AtomicUsize::new(0),
            refusal: JobUpdate::Cancelled,
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.cancelled_during_startup"
                && event["fields"]["outcome"] == "cancelled"
        }));
        assert!(!output.contains("scan_job.finished"));
    }

    #[tokio::test]
    async fn start_persistence_failure_stops_before_scanning_and_redacts_error() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
            job: job.clone(),
            persist_error: true,
            cancel_on_progress: false,
            persist_calls: AtomicUsize::new(0),
            refusal: JobUpdate::Cancelled,
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "scan_job.start_persist_failed"
        );
        assert_eq!(events[0]["fields"]["outcome"], "requeue_attempted");
        assert_eq!(events[1]["fields"]["event_name"], "scan_job.requeue_failed");
        assert!(
            events
                .iter()
                .all(|event| event["fields"]["error_code"] == "other")
        );
        assert!(!output.contains("private queue detail"));
    }

    #[tokio::test]
    async fn progress_persistence_errors_continue_but_cancellation_stops() {
        use tracing::instrument::WithSubscriber;

        for (persist_error, expected) in [(false, JobUpdate::Cancelled), (true, JobUpdate::Saved)] {
            let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
            job.mark_queued();
            let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
                job: job.clone(),
                persist_error,
                cancel_on_progress: false,
                persist_calls: AtomicUsize::new(0),
                refusal: JobUpdate::Cancelled,
            });
            let executor = ScanExecutor::new(queue.clone(), 1);
            let output = Arc::new(std::sync::Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::ERROR)
                .with_writer(CapturedOutput(output.clone()))
                .finish();

            let update = executor
                .send_progress(queue, &mut job, 25, "diagnostic test")
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await;

            assert_eq!(update, expected);
            let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            if persist_error {
                let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
                assert_eq!(
                    event["fields"]["event_name"],
                    "scan_job.progress.persist_failed"
                );
                assert_eq!(event["fields"]["error_code"], "other");
                assert!(!output.contains("private queue detail"));
            } else {
                assert!(output.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn retryable_scan_failure_is_requeued_with_progress_event() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::Requeued {
                retry_at: chrono::DateTime::UNIX_EPOCH,
            }),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(
            std::iter::from_fn(|| progress.try_recv().ok())
                .any(|message| message.stage == "retrying" && message.retry_at.is_some())
        );
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.retry.scheduled")
            .expect("requeued scan should emit a retry event");
        assert_eq!(event["fields"]["event_name"], "scan_job.retry.scheduled");
        assert_eq!(event["fields"]["outcome"], "requeued");
    }

    #[tokio::test]
    async fn retryable_scan_failure_is_requeued_when_status_lookup_fails() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: true,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::Requeued {
                retry_at: chrono::DateTime::UNIX_EPOCH,
            }),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(
            std::iter::from_fn(|| progress.try_recv().ok())
                .any(|message| message.stage == "retrying" && message.retry_at.is_some())
        );
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let status_check = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "scan_job.status_check.failed")
            .expect("status lookup failure should be observable");
        assert_eq!(status_check["fields"]["error_code"], "other");
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.retry.scheduled"
                && event["fields"]["outcome"] == "requeued"
        }));
        assert!(!output.contains("password=must-not-appear"));
    }

    #[tokio::test]
    async fn scan_failure_cancelled_before_retry_is_reported_as_cancelled() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::Cancelled),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let terminal: Vec<String> = std::iter::from_fn(|| progress.try_recv().ok())
            .map(|message| message.msg_type)
            .filter(|msg_type| msg_type != "progress")
            .collect();
        assert_eq!(terminal, ["cancelled"]);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "scan_job.finished"
                && event["fields"]["outcome"] == "cancelled"
        }));
        assert!(
            !events
                .iter()
                .any(|event| event["fields"]["event_name"] == "scan_job.dead_lettered")
        );
    }

    #[tokio::test]
    async fn retry_schedule_failure_is_logged_safely_and_scan_fails() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new(
            "invalid target with spaces".to_string(),
            ScanOptions::full(),
            None,
        );
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Err("private retry backend detail"),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = ScanExecutor::new(queue.clone(), 1);
        let mut progress = executor.subscribe_progress();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        executor
            .execute_scan(queue, job.clone())
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let message = loop {
            let message = progress.try_recv().expect("scan progress is broadcast");
            if message.msg_type == "failed" {
                break message;
            }
        };
        assert_eq!(message.msg_type, "failed");
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "scan_job.retry.schedule_failed"
        );
        assert_eq!(event["fields"]["error_code"], "other");
        assert!(!output.contains("private retry backend detail"));
    }

    #[tokio::test]
    async fn running_progress_is_broadcast_and_persisted_to_the_queue() {
        let job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job.clone(),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let (progress_tx, mut progress_rx) = broadcast::channel(1);

        ScanExecutor::report_running_progress(&job, &queue, &progress_tx, 42, "test stage").await;

        let progress = progress_rx.try_recv().unwrap();
        assert_eq!(progress.scan_id, job.id);
        assert_eq!(progress.progress, 42);
        assert_eq!(progress.stage, "test stage");
    }

    #[tokio::test]
    async fn running_progress_persistence_failure_is_logged_safely() {
        use tracing::instrument::WithSubscriber;

        let job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
            job: job.clone(),
            persist_error: true,
            cancel_on_progress: false,
            persist_calls: AtomicUsize::new(0),
            refusal: JobUpdate::Cancelled,
        });
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let (progress_tx, mut progress_rx) = broadcast::channel(1);

        ScanExecutor::report_running_progress(&job, &queue, &progress_tx, 42, "test stage")
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        let progress = progress_rx.try_recv().unwrap();
        assert_eq!(progress.progress, 42);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "scan_job.progress.persist_failed"
        );
        assert_eq!(event["fields"]["error_code"], "other");
        assert!(!output.contains("private queue detail"));
    }

    #[test]
    fn executor_optional_configuration_is_available_to_workers() {
        let job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        let queue: Arc<dyn JobQueue> = Arc::new(CancelOnStartQueue {
            job,
            persist_error: false,
            cancel_on_progress: false,
            persist_calls: AtomicUsize::new(0),
            refusal: JobUpdate::Cancelled,
        });
        let executor = ScanExecutor::new(queue, 1);
        assert!(!executor.has_webhook_signing_secret());
        assert_eq!(executor.webhook_signing_secret(), None);

        let stats = Arc::new(RwLock::new(ApiStats::default()));
        let allowed_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
        let configured = executor
            .with_stats(stats.clone())
            .with_webhook_signing_secret(Some(b"test secret".to_vec()))
            .with_worker_allowed_cidrs(allowed_cidrs.clone());

        assert!(Arc::ptr_eq(configured.stats.as_ref().unwrap(), &stats));
        assert!(configured.has_webhook_signing_secret());
        assert_eq!(
            configured.webhook_signing_secret(),
            Some(b"test secret".to_vec())
        );
        assert_eq!(configured.worker_allowed_cidrs.as_ref(), &allowed_cidrs);
        assert!(
            !configured
                .clone()
                .with_webhook_signing_secret(None)
                .has_webhook_signing_secret()
        );
    }

    struct PanickingExecutorQueue {
        queued_job: tokio::sync::Mutex<Option<ScanJob>>,
        dequeue_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl JobQueue for PanickingExecutorQueue {
        async fn enqueue(&self, job: ScanJob) -> Result<String> {
            let id = job.id.clone();
            *self.queued_job.lock().await = Some(job);
            Ok(id)
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            if self.dequeue_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(self.queued_job.lock().await.take())
            } else {
                std::future::pending().await
            }
        }

        async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            panic!("simulated queue panic while starting scan job");
        }

        async fn update_job(&self, _job: &ScanJob) -> Result<()> {
            Ok(())
        }

        async fn update_job_preserving_cancelled(&self, _job: &ScanJob) -> Result<JobUpdate> {
            Ok(JobUpdate::Saved)
        }

        async fn cancel_job(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }

        async fn queue_length(&self) -> Result<usize> {
            Ok(0)
        }

        async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(Vec::new())
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }
    }

    struct GatedJobQueue {
        job: tokio::sync::Mutex<Option<ScanJob>>,
        cancelled_job: ScanJob,
        entered: tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        dequeue_error: bool,
        renew_lease_error: bool,
        /// What a lease renewal answers when it does not fail.
        lease_held: bool,
        get_job_error: bool,
        get_job_panics: bool,
        cancel_on_get: bool,
        /// How the final write of a finished scan is answered.
        final_update: JobUpdate,
        final_update_error: bool,
        retry_result: std::result::Result<RetryDisposition, &'static str>,
        dequeue_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl JobQueue for GatedJobQueue {
        async fn enqueue(&self, job: ScanJob) -> Result<String> {
            let id = job.id.clone();
            *self.job.lock().await = Some(job);
            Ok(id)
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            self.dequeue_calls.fetch_add(1, Ordering::SeqCst);
            if self.dequeue_error {
                return Err(TlsError::Other("queue unavailable".into()));
            }
            Ok(self.job.lock().await.take())
        }

        async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            if let Some(entered) = self.entered.lock().await.take() {
                let _ = entered.send(());
            }
            if let Some(release) = self.release.lock().await.take() {
                let _ = release.await;
            }
            if self.get_job_panics {
                panic!("test queue panic");
            }
            if self.get_job_error {
                return Err(TlsError::Other("password=must-not-appear".into()));
            }
            let mut job = self.cancelled_job.clone();
            if self.cancel_on_get {
                job.mark_cancelled();
            }
            Ok(Some(job))
        }

        async fn update_job(&self, _job: &ScanJob) -> Result<()> {
            if self.final_update_error {
                return Err(TlsError::Other("private queue detail".into()));
            }
            Ok(())
        }

        async fn renew_lease(&self, _job: &ScanJob) -> Result<bool> {
            if self.renew_lease_error {
                return Err(TlsError::Other("queue unavailable".into()));
            }
            Ok(self.lease_held)
        }

        async fn update_job_preserving_cancelled(&self, job: &ScanJob) -> Result<JobUpdate> {
            if self.final_update_error
                && matches!(job.status, ScanStatus::Completed | ScanStatus::Failed)
            {
                return Err(TlsError::Other("private queue detail".into()));
            }
            if matches!(job.status, ScanStatus::Completed | ScanStatus::Failed) {
                return Ok(self.final_update);
            }
            Ok(JobUpdate::Saved)
        }

        async fn retry_or_dead_letter(
            &self,
            _job: &ScanJob,
            _error: &str,
            _max_attempts: u32,
            _retry_at: chrono::DateTime<chrono::Utc>,
        ) -> Result<RetryDisposition> {
            self.retry_result
                .map_err(|message| TlsError::Other(message.into()))
        }

        async fn cancel_job(&self, _id: &str) -> Result<bool> {
            unreachable!()
        }

        async fn queue_length(&self) -> Result<usize> {
            Ok(0)
        }

        async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(Vec::new())
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn shutdown_waits_for_active_scan_tasks() {
        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let mut cancelled_job = job.clone();
        cancelled_job.mark_cancelled();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(Some(job)),
            cancelled_job,
            entered: tokio::sync::Mutex::new(Some(entered_tx)),
            release: tokio::sync::Mutex::new(Some(release_rx)),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue, 1));
        let handle = tokio::spawn(Arc::clone(&executor).start());

        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("scan task should start")
            .expect("entry signal should be sent");
        executor.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        assert!(
            !handle.is_finished(),
            "shutdown must wait for the active task"
        );

        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("executor should stop after the active task finishes")
            .expect("executor task should join")
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_before_start_exits_without_dequeuing_jobs() {
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: ScanJob::new("unused.example".to_string(), ScanOptions::full(), None),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));

        executor.shutdown().await.unwrap();
        executor.clone().start().await.unwrap();

        assert_eq!(queue.dequeue_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn empty_executor_emits_startup_and_shutdown_events() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: ScanJob::new("unused.example".to_string(), ScanOptions::full(), None),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let dispatch = crate::test_tracing::dispatch(subscriber);
        let _default_subscriber = crate::test_tracing::set_dispatch(&dispatch);
        runtime.block_on(
            async {
                let mut start = Box::pin(
                    Arc::clone(&executor)
                        .start()
                        .with_subscriber(dispatch.clone()),
                );
                let first_poll = std::future::poll_fn(|context| {
                    std::task::Poll::Ready(start.as_mut().poll(context))
                })
                .await;
                assert!(first_poll.is_pending(), "executor should wait for work");
                assert_eq!(queue.dequeue_calls.load(Ordering::SeqCst), 1);

                executor.shutdown().await.unwrap();
                // The API server requests shutdown on the signal and again
                // when its background tasks stop.
                executor.shutdown().await.unwrap();
                tokio::time::timeout(Duration::from_secs(1), start)
                    .await
                    .expect("executor should stop after shutdown")
                    .unwrap();
            }
            .with_subscriber(dispatch.clone()),
        );

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .filter(|event| event["fields"]["event_name"] == "scan_executor.shutdown_requested")
                .count(),
            1,
            "a repeated request is not a second shutdown: {output}"
        );
        for event_name in [
            "scan_executor.started",
            "scan_executor.shutdown_requested",
            "scan_executor.draining",
            "scan_executor.shutdown",
        ] {
            assert!(
                events
                    .iter()
                    .any(|event| event["fields"]["event_name"] == event_name),
                "missing {event_name}: {output}"
            );
        }
    }

    #[tokio::test]
    async fn shutdown_while_waiting_for_a_slot_claims_no_job() {
        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(Some(job.clone())),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let permit = Arc::clone(&executor.semaphore)
            .acquire_owned()
            .await
            .expect("semaphore should be open");
        let handle = tokio::spawn(Arc::clone(&executor).start());
        tokio::time::sleep(Duration::from_millis(100)).await;
        executor.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("executor should stop while every slot is busy")
            .expect("executor task should join")
            .unwrap();
        drop(permit);

        assert_eq!(queue.dequeue_calls.load(Ordering::SeqCst), 0);
        assert!(queue.job.lock().await.is_some(), "the job stays queued");
    }

    #[tokio::test]
    async fn closed_execution_semaphore_stops_without_claiming_a_job() {
        use tracing::instrument::WithSubscriber;

        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(Some(job.clone())),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        executor.semaphore.close();

        executor
            .clone()
            .start()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("closed semaphore should stop the executor cleanly");

        assert_eq!(queue.dequeue_calls.load(Ordering::SeqCst), 0);
        assert!(queue.job.lock().await.is_some(), "the job stays queued");
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("scan_job.execution_slot.unavailable"));
        assert!(output.contains("stopping"));
    }

    struct RecordingResultsStore(AtomicUsize);

    #[async_trait::async_trait]
    impl ScanResultsStore for RecordingResultsStore {
        async fn store_scan(&self, _scan: &PersistedScan) -> Result<i64> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(42)
        }
    }

    struct FailingResultsStore;

    #[async_trait::async_trait]
    impl ScanResultsStore for FailingResultsStore {
        async fn store_scan(&self, _scan: &PersistedScan) -> Result<i64> {
            Err(TlsError::Other("private store detail".to_string()))
        }
    }

    #[tokio::test]
    async fn persist_results_is_optional_and_stores_owner_context_when_configured() {
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: ScanJob::new("unused.example".to_string(), ScanOptions::full(), None),
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: false,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "principal-1".to_string();
        job.tenant_id = Some("tenant-1".to_string());
        job.created_by_key_id = "key-1".to_string();
        let results = ScanResults {
            target: job.target.clone(),
            ..Default::default()
        };
        let without_store = ScanExecutor::new(queue.clone(), 1);
        without_store.persist_results(&job, &results).await.unwrap();

        let store = Arc::new(RecordingResultsStore(AtomicUsize::new(0)));
        let with_store = ScanExecutor::new(queue, 1).with_results_store(store.clone());
        with_store.persist_results(&job, &results).await.unwrap();

        assert_eq!(store.0.load(Ordering::SeqCst), 1);
    }

    struct CapturedOutput(Arc<std::sync::Mutex<Vec<u8>>>);

    struct CapturedOutputWithNotify(Arc<std::sync::Mutex<Vec<u8>>>, Arc<Notify>);

    struct CapturedWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    struct CapturedWriterWithNotify(Arc<std::sync::Mutex<Vec<u8>>>, Arc<Notify>);

    impl std::io::Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Write for CapturedWriterWithNotify {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            self.1.notify_one();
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

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutputWithNotify {
        type Writer = CapturedWriterWithNotify;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriterWithNotify(self.0.clone(), self.1.clone())
        }
    }

    #[test]
    fn captured_log_writer_flushes_successfully() {
        let mut writer = CapturedWriter(Arc::new(std::sync::Mutex::new(Vec::new())));

        std::io::Write::flush(&mut writer).expect("captured writer flush is infallible");
    }

    #[tokio::test]
    async fn repeated_dequeue_failures_emit_one_event_per_failure_streak() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
        job.mark_queued();
        let queue = Arc::new(GatedJobQueue {
            job: tokio::sync::Mutex::new(None),
            cancelled_job: job,
            entered: tokio::sync::Mutex::new(None),
            release: tokio::sync::Mutex::new(None),
            renew_lease_error: false,
            lease_held: true,
            dequeue_error: true,
            get_job_error: false,
            get_job_panics: false,
            cancel_on_get: false,
            final_update: JobUpdate::Saved,
            final_update_error: false,
            retry_result: Ok(RetryDisposition::DeadLettered),
            dequeue_calls: AtomicUsize::new(0),
        });
        let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let handle = tokio::spawn(Arc::clone(&executor).start().with_subscriber(dispatch));

        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert!(queue.dequeue_calls.load(Ordering::SeqCst) >= 2);
        executor.shutdown().await.unwrap();
        handle.await.unwrap().unwrap();

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(
            output.matches("scan_job.dequeue_failed").count(),
            1,
            "{output}"
        );
    }

    struct WebhookTestState {
        attempts: AtomicUsize,
        signature_valid: AtomicBool,
        secret: Vec<u8>,
        event: std::sync::Mutex<Option<String>>,
    }

    async fn retrying_webhook(
        AxumState(state): AxumState<Arc<WebhookTestState>>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        *state.event.lock().unwrap() = headers
            .get("X-CipherRun-Event")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let timestamp = headers
            .get("X-CipherRun-Timestamp")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let signature = headers
            .get("X-CipherRun-Signature")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("v1="))
            .and_then(|value| hex::decode(value).ok());
        let mut signed = timestamp.as_bytes().to_vec();
        signed.push(b'.');
        signed.extend_from_slice(&body);
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &state.secret);
        let valid = signature
            .as_deref()
            .is_some_and(|signature| ring::hmac::verify(&key, &signed, signature).is_ok());
        state.signature_valid.fetch_and(valid, Ordering::SeqCst);

        if state.attempts.fetch_add(1, Ordering::SeqCst) < 2 {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::NO_CONTENT
        }
    }

    async fn rejecting_webhook(AxumState(state): AxumState<Arc<WebhookTestState>>) -> StatusCode {
        state.attempts.fetch_add(1, Ordering::SeqCst);
        StatusCode::BAD_REQUEST
    }

    #[tokio::test]
    async fn webhook_is_signed_and_retries_transient_failures() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let state = Arc::new(WebhookTestState {
            attempts: AtomicUsize::new(0),
            signature_valid: AtomicBool::new(true),
            secret: vec![b's'; 32],
            event: std::sync::Mutex::new(None),
        });
        let app = Router::new()
            .route("/hook", post(retrying_webhook))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_completed(ScanResults::default());

        ScanExecutor::send_webhook(&format!("http://{address}/hook"), &job, &state.secret, true)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .unwrap();

        assert_eq!(state.attempts.load(Ordering::SeqCst), 3);
        assert!(state.signature_valid.load(Ordering::SeqCst));
        assert_eq!(
            *state.event.lock().unwrap(),
            Some("scan.completed".to_string())
        );

        let mut failed_job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        failed_job.mark_failed("fixture failure");
        ScanExecutor::send_webhook(
            &format!("http://{address}/hook"),
            &failed_job,
            &state.secret,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            *state.event.lock().unwrap(),
            Some("scan.failed".to_string())
        );

        let mut cancelled_job =
            ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        cancelled_job.mark_cancelled();
        ScanExecutor::send_webhook(
            &format!("http://{address}/hook"),
            &cancelled_job,
            &state.secret,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            *state.event.lock().unwrap(),
            Some("scan.finished".to_string())
        );
        assert!(state.signature_valid.load(Ordering::SeqCst));
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.webhook.delivered")
            .expect("delivery event should be recorded");
        assert_eq!(event["fields"]["attempt"], 3);
        assert_eq!(event["fields"]["outcome"], "delivered");
        assert!(event["fields"]["duration_ms"].is_u64());
        assert!(!output.contains("/hook"));
        server.abort();
    }

    #[tokio::test]
    async fn finalized_scan_never_posts_to_loopback_without_the_opt_in() {
        // Send-time re-validation: even a job already queued with a loopback
        // webhook (e.g. enqueued before the opt-in was turned off) must not
        // reach the loopback service.
        let state = Arc::new(WebhookTestState {
            attempts: AtomicUsize::new(0),
            signature_valid: AtomicBool::new(true),
            secret: vec![b's'; 32],
            event: std::sync::Mutex::new(None),
        });
        let app = Router::new()
            .route("/hook", post(retrying_webhook))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let queue = Arc::new(super::super::InMemoryJobQueue::new(2));
        let mut queued_job = ScanJob::new(
            "example.com:443".to_string(),
            ScanOptions::full(),
            Some(format!("http://{address}/hook")),
        );
        queued_job.mark_queued();
        queue.enqueue(queued_job).await.unwrap();
        let running_job = queue.dequeue().await.unwrap().unwrap();
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_webhook_signing_secret(Some(state.secret.clone()));

        executor
            .finalize_scan(queue.clone(), running_job, Ok(ScanResults::default()))
            .await;

        assert_eq!(state.attempts.load(Ordering::SeqCst), 0);
        assert!(
            ScanExecutor::send_webhook(
                &format!("http://{address}/hook"),
                &ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None),
                &state.secret,
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(state.attempts.load(Ordering::SeqCst), 0);
        server.abort();
    }

    /// The warning used to be logged by the builder, so `--serve`, whose
    /// API state rebuilds the executor for its job queue and results store,
    /// logged it three times at startup. It is logged once, when the
    /// executor starts.
    #[tokio::test]
    async fn enabling_loopback_webhooks_is_logged_once_when_the_executor_starts() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let queue = Arc::new(super::super::InMemoryJobQueue::new(1));

        let (enabled, disabled) = {
            let _guard = crate::test_tracing::set_dispatch(&dispatch);
            let disabled = ScanExecutor::new(queue.clone(), 1).with_allow_loopback_webhooks(false);
            let rebuilt = ScanExecutor::new(queue.clone(), 1).with_allow_loopback_webhooks(true);
            let enabled = ScanExecutor::new(queue, 1)
                .with_allow_loopback_webhooks(rebuilt.allow_loopback_webhooks());
            (Arc::new(enabled), Arc::new(disabled))
        };
        assert!(enabled.allow_loopback_webhooks());
        assert!(!disabled.allow_loopback_webhooks());
        let events = |output: &std::sync::Mutex<Vec<u8>>| {
            String::from_utf8(output.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|event| {
                    event["fields"]["event_name"] == "scan_job.webhook.loopback_allowed"
                })
                .collect::<Vec<_>>()
        };
        assert!(events(&output).is_empty());

        for executor in [&enabled, &disabled] {
            executor.shutdown_tx.send(true).unwrap();
            Arc::clone(executor)
                .start()
                .with_subscriber(dispatch.clone())
                .await
                .unwrap();
        }
        let events = events(&output);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["level"], "WARN");
    }

    async fn capture_webhook_body(
        AxumState(body): AxumState<Arc<std::sync::Mutex<Vec<u8>>>>,
        payload: Bytes,
    ) -> StatusCode {
        *body.lock().unwrap() = payload.to_vec();
        StatusCode::OK
    }

    /// Regression: a scan with a phase that could not complete, or an
    /// address or MX host that could not be scanned, ended as a plain
    /// `completed` job (the CLI exits 1 for it), so API clients could only
    /// find out from the free-text scan warnings. The job, its status, the
    /// WebSocket completion message and the webhook now say it is
    /// incomplete and name each gap.
    #[tokio::test]
    async fn a_completed_scan_with_gaps_is_reported_incomplete() {
        let body = Arc::new(std::sync::Mutex::new(Vec::new()));
        let app = Router::new()
            .route("/hook", post(capture_webhook_body))
            .with_state(body.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let queue = Arc::new(super::super::InMemoryJobQueue::new(2));
        let mut queued_job = ScanJob::new(
            "example.com:443".to_string(),
            ScanOptions::full(),
            Some(format!("http://{address}/hook")),
        );
        queued_job.mark_queued();
        let job_id = queued_job.id.clone();
        queue.enqueue(queued_job).await.unwrap();
        let running_job = queue.dequeue().await.unwrap().unwrap();
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_webhook_signing_secret(Some(vec![b's'; 32]))
            .with_allow_loopback_webhooks(true);
        let mut progress = executor.subscribe_progress();
        let mut results = crate::scanner::test_support::multi_ip_scan_with_failed_addresses(&[(
            "192.0.2.2",
            "connection refused",
        )]);
        results.add_failed_phase("Analyzing Certificate", "handshake failed");
        results
            .scan_metadata
            .failed_mx_endpoints
            .push(("mx.example.net".to_string(), "timed out".to_string()));

        executor
            .finalize_scan(queue.clone(), running_job, Ok(results))
            .await;

        let completed = queue.get_job(&job_id).await.unwrap().unwrap();
        assert_eq!(completed.status, ScanStatus::Completed);
        let expected = serde_json::json!({
            "incomplete": true,
            "failed_phases": [{"phase": "Analyzing Certificate", "error": "handshake failed"}],
            "failed_endpoints": [
                {"endpoint": "192.0.2.2", "error": "connection refused"},
                {"endpoint": "mx.example.net", "error": "timed out"}
            ]
        });
        let status = serde_json::to_value(crate::api::presenters::scans::present_scan_status(
            completed,
        ))
        .unwrap();
        for field in ["incomplete", "failed_phases", "failed_endpoints"] {
            assert_eq!(status[field], expected[field], "{field}: {status}");
        }
        let message = loop {
            let message = progress.recv().await.unwrap();
            if message.msg_type == "completed" {
                break serde_json::to_value(message).unwrap();
            }
        };
        let webhook: serde_json::Value = serde_json::from_slice(&body.lock().unwrap()).unwrap();
        for field in ["incomplete", "failed_phases", "failed_endpoints"] {
            assert_eq!(message[field], expected[field], "{field}: {message}");
            assert_eq!(webhook[field], expected[field], "{field}: {webhook}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn finalized_completed_scan_delivers_its_signed_webhook() {
        let state = Arc::new(WebhookTestState {
            attempts: AtomicUsize::new(2),
            signature_valid: AtomicBool::new(true),
            secret: vec![b's'; 32],
            event: std::sync::Mutex::new(None),
        });
        let app = Router::new()
            .route("/hook", post(retrying_webhook))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let queue = Arc::new(super::super::InMemoryJobQueue::new(2));
        let mut queued_job = ScanJob::new(
            "example.com:443".to_string(),
            ScanOptions::full(),
            Some(format!("http://{address}/hook")),
        );
        queued_job.mark_queued();
        let job_id = queued_job.id.clone();
        queue.enqueue(queued_job).await.unwrap();
        let running_job = queue.dequeue().await.unwrap().unwrap();
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_webhook_signing_secret(Some(state.secret.clone()))
            .with_allow_loopback_webhooks(true);

        executor
            .finalize_scan(queue.clone(), running_job, Ok(ScanResults::default()))
            .await;

        assert_eq!(state.attempts.load(Ordering::SeqCst), 3);
        assert!(state.signature_valid.load(Ordering::SeqCst));
        let completed = queue.get_job(&job_id).await.unwrap().unwrap();
        assert_eq!(completed.status, ScanStatus::Completed);
        server.abort();
    }

    #[tokio::test]
    async fn finalized_scan_logs_webhook_transport_failure_safely() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let queue = Arc::new(super::super::InMemoryJobQueue::new(2));
        let mut queued_job = ScanJob::new(
            "example.com:443".to_string(),
            ScanOptions::full(),
            Some(format!("http://{address}/private-hook")),
        );
        queued_job.mark_queued();
        let job_id = queued_job.id.clone();
        queue.enqueue(queued_job).await.unwrap();
        let running_job = queue.dequeue().await.unwrap().unwrap();
        let executor = ScanExecutor::new(queue.clone(), 1)
            .with_webhook_signing_secret(Some(vec![b's'; 32]))
            .with_allow_loopback_webhooks(true);

        executor
            .finalize_scan(queue.clone(), running_job, Ok(ScanResults::default()))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert_eq!(
            queue.get_job(&job_id).await.unwrap().unwrap().status,
            ScanStatus::Completed
        );
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan_job.webhook.failed")
            .expect("webhook failure should be logged");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(!output.contains("private-hook"));
    }

    #[tokio::test]
    async fn webhook_does_not_retry_permanent_http_failures() {
        let state = Arc::new(WebhookTestState {
            attempts: AtomicUsize::new(0),
            signature_valid: AtomicBool::new(true),
            secret: vec![b's'; 32],
            event: std::sync::Mutex::new(None),
        });
        let app = Router::new()
            .route("/hook", post(rejecting_webhook))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_completed(ScanResults::default());

        let error = ScanExecutor::send_webhook_attempts(
            &reqwest::Client::new(),
            &format!("http://{address}/hook"),
            &job,
            &state.secret,
            0,
            Duration::from_millis(1),
        )
        .await
        .expect_err("permanent response should fail delivery");

        assert!(matches!(error, TlsError::HttpError { status: 400, .. }));
        assert_eq!(state.attempts.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn webhook_retries_transport_failures_and_reports_the_retry() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.mark_completed(ScanResults::default());

        let result = ScanExecutor::send_webhook_attempts(
            &reqwest::Client::new(),
            &format!("http://{address}/hook"),
            &job,
            &[b's'; 32],
            2,
            Duration::from_millis(1),
        )
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await;

        assert!(result.is_err());
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "scan_job.webhook.retry");
        assert_eq!(event["fields"]["error_type"], "transport");
        assert_eq!(event["fields"]["attempt"], 1);
        assert!(!output.contains("/hook"));
    }

    #[test]
    fn webhook_failure_event_has_duration_and_redacts_error_details() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let error = TlsError::HttpError {
            status: 403,
            details: "https://private.example/hook?api_key=secret-value".to_string(),
        };

        crate::test_tracing::with_subscriber(subscriber, || {
            log_scan_job_webhook_failed("job-123", &error, Duration::from_millis(12));
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "scan_job.webhook.failed");
        assert_eq!(event["fields"]["error_code"], "http_error");
        assert_eq!(event["fields"]["duration_ms"], 12);
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(!output.contains("private.example"));
        assert!(!output.contains("secret-value"));
    }

    #[test]
    fn test_options_to_request_basic_flags() {
        let options = ScanOptions {
            test_protocols: true,
            test_ciphers: true,
            test_vulnerabilities: true,
            // A STARTTLS scan cannot run the HTTPS header check.
            test_http_headers: false,
            client_simulation: true,
            timeout_seconds: 12,
            starttls_protocol: Some("smtp".to_string()),
            ipv4_only: true,
            ipv6_only: false,
            ip: Some("8.8.8.8".to_string()),
            full_scan: false,
            ..Default::default()
        };

        let request = ScanExecutor::options_to_request("example.com:443", &options)
            .expect("request should build");

        assert_eq!(request.target.as_deref(), Some("example.com:443"));
        assert_eq!(request.connection.connect_timeout, Some(12));
        assert_eq!(request.connection.socket_timeout, Some(12));
        assert!(request.scan.proto.enabled);
        assert!(request.scan.ciphers.each_cipher);
        assert!(request.scan.vulns.vulnerabilities);
        assert!(!request.scan.certs.analyze_certificates);
        assert!(!request.should_run_http_headers_phase());
        assert!(request.fingerprint.client_simulation);
        assert_eq!(request.starttls.protocol.as_deref(), Some("smtp"));
        assert!(request.network.ipv4_only);
        assert!(!request.network.ipv6_only);
        assert_eq!(request.ip.as_deref(), Some("8.8.8.8"));
        assert!(!request.scan.scope.all);
    }

    #[test]
    fn worker_scope_is_injected_after_api_request_validation() {
        let options = ScanOptions {
            test_protocols: true,
            ..Default::default()
        };
        let cidr = vec!["10.20.0.0/16".parse().unwrap()];
        let request =
            ScanExecutor::options_to_request_with_worker_scope("example.com", &options, &cidr)
                .expect("request should build");

        assert_eq!(request.network.allow_cidrs, cidr);
        assert!(!request.network.allow_private);
    }

    #[test]
    fn test_options_to_request_full_scan() {
        let options = ScanOptions {
            full_scan: true,
            ..Default::default()
        };

        let request = ScanExecutor::options_to_request("example.com", &options)
            .expect("request should build");

        assert!(request.scan.proto.enabled);
        assert!(request.scan.ciphers.each_cipher);
        assert!(request.scan.vulns.vulnerabilities);
        assert!(request.scan.certs.analyze_certificates);
        assert!(request.should_run_http_headers_phase());
        assert!(request.fingerprint.client_simulation);
        assert!(request.scan.scope.all);
    }

    #[test]
    fn test_options_to_request_minimal() {
        let options = ScanOptions::default();
        let err = ScanExecutor::options_to_request("example.com:443", &options)
            .expect_err("empty scan options should fail");

        assert!(
            err.to_string()
                .contains("Scan options must enable at least one scan phase")
        );
    }

    #[test]
    fn test_options_to_request_ipv6_only() {
        let options = ScanOptions {
            ipv6_only: true,
            ..Default::default()
        };

        let err = ScanExecutor::options_to_request("example.com", &options)
            .expect_err("address-family-only options should fail without scan workload");

        assert!(
            err.to_string()
                .contains("Scan options must enable at least one scan phase")
        );
    }

    #[test]
    fn test_options_to_request_maps_analyze_certificates() {
        let options = ScanOptions {
            analyze_certificates: true,
            ..Default::default()
        };

        let request = ScanExecutor::options_to_request("example.com", &options)
            .expect("request should build");

        assert!(request.scan.certs.analyze_certificates);
        assert!(!request.scan.proto.enabled);
        assert!(!request.scan.scope.full);
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "executor_lifecycle_tests.rs"]
mod lifecycle_tests;
