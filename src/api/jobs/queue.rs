// Job Queue Implementation

use crate::api::jobs::JobStorage;
use crate::api::models::{
    request::ScanOptions,
    response::{ScanCompleteness, ScanStatus},
};
use crate::scanner::ScanResults;
use crate::{Result, tls_bail};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use uuid::Uuid;

/// Attempts a scan job gets: a failed attempt is retried until this many
/// have run, and a job whose executor stopped (crashed, was killed, lost the
/// database) on its last attempt is dead-lettered instead of run again.
pub(crate) const MAX_SCAN_ATTEMPTS: u32 = 3;

/// Scan job
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJob {
    /// Unique job ID
    pub id: String,

    /// Principal that created and owns this scan. Empty for legacy/internal jobs.
    #[serde(default)]
    pub principal_id: String,

    /// Stable non-secret identifier of the API credential that created this scan.
    #[serde(default)]
    pub created_by_key_id: String,

    /// Tenant scope. Unset until the credential is assigned to a tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,

    /// Client-supplied idempotency key, scoped to `tenant_id` and `principal_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,

    /// Digest of the normalized request bound to the idempotency key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_fingerprint: Option<String>,

    /// Target to scan
    pub target: String,

    /// Scan options
    pub options: ScanOptions,

    /// Current status
    pub status: ScanStatus,

    /// Progress percentage (0-100)
    pub progress: u8,

    /// Current stage
    pub current_stage: Option<String>,

    /// When job was queued
    pub queued_at: DateTime<Utc>,

    /// When job started
    pub started_at: Option<DateTime<Utc>>,

    /// When job completed
    pub completed_at: Option<DateTime<Utc>>,

    /// Scan results (if completed)
    pub results: Option<ScanResults>,

    /// What the results of a completed scan leave out (a phase that could not
    /// complete, an address or MX host that could not be scanned), recorded
    /// when it completes; absent for other jobs and for jobs completed before
    /// it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<ScanCompleteness>,

    /// Error message (if failed)
    pub error: Option<String>,

    /// Webhook URL to call on completion
    pub webhook_url: Option<String>,

    /// Estimated completion time
    pub estimated_completion: Option<DateTime<Utc>>,

    /// ETA in seconds
    pub eta_seconds: Option<u64>,

    /// Number of execution attempts, including the currently running attempt.
    #[serde(default)]
    pub attempts: u32,

    /// True when retries were exhausted and the job was moved to the dead-letter queue.
    #[serde(default)]
    pub dead_letter: bool,

    /// Earliest time the next attempt of a queued job may start, while it
    /// waits out the backoff after a failed attempt. No dequeue claims the
    /// job before then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<DateTime<Utc>>,

    /// Fencing token of the claim this copy of the job belongs to: a new one
    /// for every claim `dequeue` makes, like a Kubernetes Lease's
    /// `holderIdentity`. The queue applies an executor's heartbeats and
    /// writes only while the job still carries its claim's token, so an
    /// executor that stalled past its lease cannot overwrite the attempt of
    /// the executor that reclaimed the job. Never stored in the job record
    /// or shown to clients.
    #[serde(skip)]
    pub lease_token: Option<String>,

    /// W3C parent context to continue tracing after this job leaves the request.
    #[cfg(feature = "otel")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

impl ScanJob {
    /// Create new scan job
    pub fn new(target: String, options: ScanOptions, webhook_url: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            principal_id: String::new(),
            created_by_key_id: String::new(),
            tenant_id: None,
            idempotency_key: None,
            request_fingerprint: None,
            target,
            options,
            status: ScanStatus::Queued,
            progress: 0,
            current_stage: None,
            queued_at: Utc::now(),
            started_at: None,
            completed_at: None,
            results: None,
            completeness: None,
            error: None,
            webhook_url,
            estimated_completion: None,
            eta_seconds: None,
            attempts: 0,
            dead_letter: false,
            retry_at: None,
            lease_token: None,
            #[cfg(feature = "otel")]
            traceparent: None,
        }
    }

    pub fn new_owned(
        target: String,
        options: ScanOptions,
        webhook_url: Option<String>,
        principal_id: String,
        created_by_key_id: String,
        tenant_id: Option<String>,
    ) -> Self {
        let mut job = Self::new(target, options, webhook_url);
        job.principal_id = principal_id;
        job.created_by_key_id = created_by_key_id;
        job.tenant_id = tenant_id;
        job
    }

    /// Update progress
    pub fn update_progress(&mut self, progress: u8, stage: String) {
        if progress > 100 {
            #[rustfmt::skip]
            tracing::warn!(event_name = "scan_job.progress.rejected", progress, error_type = "out_of_range", "Ignoring out-of-range job progress");
            return;
        }

        self.progress = progress;
        self.current_stage = Some(stage);
        self.eta_seconds = None;
        self.estimated_completion = None;

        // Estimate completion time based on progress
        if let Some(started) = self.started_at
            && progress > 0
        {
            let elapsed_signed = (Utc::now() - started).num_seconds();

            // Guard against clock skew (started_at in the future)
            if elapsed_signed < 0 {
                #[rustfmt::skip]
                tracing::warn!(event_name = "job.eta.unavailable", reason = "start_time_in_future", "Job ETA unavailable due to future start time");
                return;
            }

            let elapsed = u64::try_from(elapsed_signed).unwrap_or_default();
            if elapsed == 0 {
                // Setup milestones land within the first second; extrapolating
                // from no elapsed time always predicts completion now, which a
                // scan then contradicts for minutes.
                #[rustfmt::skip]
                tracing::debug!(event_name = "job.eta.unavailable", reason = "no_elapsed_time", "Job ETA needs at least one second of progress");
                return;
            }
            self.update_eta_from_elapsed(elapsed, progress);
        }
    }

    fn update_eta_from_elapsed(&mut self, elapsed: u64, progress: u8) {
        // Checked arithmetic keeps this helper safe for persisted or future elapsed-time sources.
        let total_estimated = match elapsed
            .checked_mul(100)
            .and_then(|e| e.checked_div(progress as u64))
        {
            Some(val) => val,
            None => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "job.eta.unavailable", reason = "calculation_overflow", "Job ETA calculation skipped");
                return;
            }
        };

        let remaining = total_estimated.saturating_sub(elapsed);
        let Ok(remaining_seconds) = i64::try_from(remaining) else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "job.eta.unavailable", reason = "duration_out_of_range", "Job ETA calculation skipped");
            return;
        };
        let Some(remaining_duration) = chrono::Duration::try_seconds(remaining_seconds) else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "job.eta.unavailable", reason = "duration_out_of_range", "Job ETA calculation skipped");
            return;
        };
        let Some(estimated_completion) = Utc::now().checked_add_signed(remaining_duration) else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "job.eta.unavailable", reason = "completion_time_out_of_range", "Job ETA calculation skipped");
            return;
        };

        self.eta_seconds = Some(remaining);
        self.estimated_completion = Some(estimated_completion);
    }

    /// Mark as started
    pub fn mark_started(&mut self) {
        self.status = ScanStatus::Running;
        self.started_at = Some(Utc::now());
        self.progress = 0;
        self.attempts = self.attempts.saturating_add(1);
        self.retry_at = None;
    }

    /// Return a failed attempt to the queue; the next attempt starts no
    /// earlier than `retry_at`.
    pub fn schedule_retry(&mut self, error: &str, retry_at: DateTime<Utc>) {
        self.error = Some(error.to_string());
        self.mark_queued();
        self.retry_at = Some(retry_at);
    }

    /// Whether a queued job may be claimed at `now`: it is not waiting out a
    /// retry backoff.
    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.retry_at.is_none_or(|retry_at| retry_at <= now)
    }

    /// How long the attempt that completed the scan ran, in milliseconds;
    /// none for a scan that has not completed.
    pub fn run_duration_ms(&self) -> Option<u64> {
        if self.status != ScanStatus::Completed {
            return None;
        }
        let run = self.completed_at? - self.started_at?;
        Some(u64::try_from(run.num_milliseconds()).unwrap_or(0))
    }

    /// Reset to queued, e.g. when a claimed job is returned to the queue
    /// because it could not be dispatched (executor shutting down).
    pub fn mark_queued(&mut self) {
        self.status = ScanStatus::Queued;
        self.started_at = None;
        self.progress = 0;
        // The stage and estimate belonged to the attempt that was released.
        self.current_stage = None;
        self.clear_estimate();
    }

    fn clear_estimate(&mut self) {
        self.eta_seconds = None;
        self.estimated_completion = None;
    }

    /// Seconds from `now` until the estimated completion of a running job;
    /// none without an estimate or once the estimate has passed, which says
    /// nothing about how long the scan still needs.
    pub fn remaining_seconds(&self, now: DateTime<Utc>) -> Option<u64> {
        if self.status != ScanStatus::Running {
            return None;
        }
        let remaining = (self.estimated_completion? - now).num_seconds();
        if remaining <= 0 {
            return None;
        }
        Some(remaining.unsigned_abs())
    }

    /// Undo a claim that never ran: back to queued without spending one of
    /// the job's attempts.
    pub fn release_claim(&mut self) {
        self.mark_queued();
        self.attempts = self.attempts.saturating_sub(1);
    }

    /// Mark as completed
    pub fn mark_completed(&mut self, results: ScanResults) {
        self.status = ScanStatus::Completed;
        self.completed_at = Some(Utc::now());
        self.progress = 100;
        self.current_stage = Some("completed".to_string());
        self.completeness = Some(ScanCompleteness::of(&results));
        self.results = Some(results);
        // `error` describes a failed job; the failure of an earlier attempt
        // that a retry got past is not this job's outcome.
        self.error = None;
        self.clear_estimate();
    }

    pub fn mark_failed(&mut self, error: impl Into<String>) {
        self.status = ScanStatus::Failed;
        self.completed_at = Some(Utc::now());
        self.current_stage = Some("failed".to_string());
        self.error = Some(error.into());
        self.clear_estimate();
    }

    pub fn mark_dead_letter(&mut self, error: impl Into<String>) {
        self.mark_failed(error);
        self.dead_letter = true;
    }

    /// Recover a job found running with no executor left to run it: it goes
    /// back to the queue, unless that was its last attempt. Each lost attempt
    /// counts, as a Kubernetes Job counts the pods its lost nodes ran toward
    /// `backoffLimit`, so a scan that crashes its executor every time is not
    /// run, and crashes a worker, forever. Returns whether it was requeued.
    pub(crate) fn recover_lost_attempt(&mut self) -> bool {
        if self.attempts < MAX_SCAN_ATTEMPTS {
            self.mark_queued();
            return true;
        }
        self.mark_last_attempt_lost();
        false
    }

    /// Dead-letter a job whose executor stopped during its last attempt.
    pub(crate) fn mark_last_attempt_lost(&mut self) {
        self.mark_dead_letter(format!(
            "The scan's executor stopped before the scan finished on each of its {} attempts",
            self.attempts
        ));
    }

    /// Whether this copy belongs to the claim `current` (the stored job) is
    /// under: the same claim token, or no claim on either.
    pub(crate) fn holds_claim_of(&self, current: &ScanJob) -> bool {
        self.lease_token == current.lease_token
    }

    /// A job back in the queue belongs to no claim; a running, finished or
    /// cancelled one keeps its last claim's token, so only that claim's
    /// executor can still write it.
    pub(crate) fn release_token_if_queued(&mut self) {
        if matches!(self.status, ScanStatus::Queued) {
            self.lease_token = None;
        }
    }

    /// Mark as cancelled
    pub fn mark_cancelled(&mut self) {
        self.status = ScanStatus::Cancelled;
        self.completed_at = Some(Utc::now());
        self.retry_at = None;
        self.clear_estimate();
    }
}

/// The principal and tenant whose jobs a statistics query counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobOwner<'a> {
    pub principal_id: &'a str,
    pub tenant_id: Option<&'a str>,
}

impl JobOwner<'_> {
    fn owns(&self, job: &ScanJob) -> bool {
        job.principal_id == self.principal_id && job.tenant_id.as_deref() == self.tenant_id
    }
}

/// Scan counts over the jobs a queue holds: every job until its retention
/// period ends, whichever API process or worker ran it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobTotals {
    /// Jobs in any status.
    pub total: u64,
    pub completed: u64,
    /// Failed jobs, dead-lettered ones included.
    pub failed: u64,
    /// Summed run time of the completed jobs that recorded one.
    pub completed_duration_ms: u64,
    /// Completed jobs that recorded a run time.
    pub timed_completions: u64,
    /// Jobs queued in the last 24 hours.
    pub queued_last_24h: u64,
    /// Jobs queued in the last 7 days.
    pub queued_last_7d: u64,
}

impl JobTotals {
    /// Counts `job` when `owner` (if any) owns it.
    pub fn add(&mut self, job: &ScanJob, owner: Option<JobOwner<'_>>, now: DateTime<Utc>) {
        if owner.is_some_and(|owner| !owner.owns(job)) {
            return;
        }
        self.total = self.total.saturating_add(1);
        match job.status {
            ScanStatus::Completed => self.completed = self.completed.saturating_add(1),
            ScanStatus::Failed => self.failed = self.failed.saturating_add(1),
            _ => {}
        }
        if let Some(duration_ms) = job.run_duration_ms() {
            self.completed_duration_ms = self.completed_duration_ms.saturating_add(duration_ms);
            self.timed_completions = self.timed_completions.saturating_add(1);
        }
        let age = now - job.queued_at;
        if age <= chrono::Duration::days(1) {
            self.queued_last_24h = self.queued_last_24h.saturating_add(1);
        }
        if age <= chrono::Duration::days(7) {
            self.queued_last_7d = self.queued_last_7d.saturating_add(1);
        }
    }

    /// Mean run time of the timed completed jobs, in milliseconds.
    pub fn avg_duration_ms(&self) -> f64 {
        if self.timed_completions == 0 {
            return 0.0;
        }
        self.completed_duration_ms as f64 / self.timed_completions as f64
    }
}

/// Job queue trait
#[async_trait]
pub trait JobQueue: Send + Sync {
    /// Enqueue a new job
    async fn enqueue(&self, job: ScanJob) -> Result<String>;

    /// Dequeue next job
    async fn dequeue(&self) -> Result<Option<ScanJob>>;

    /// Get job by ID
    async fn get_job(&self, id: &str) -> Result<Option<ScanJob>>;

    /// Update job
    async fn update_job(&self, job: &ScanJob) -> Result<()>;

    /// Update job only if it hasn't been cancelled.
    /// This prevents race conditions where a job completes and a cancellation
    /// request arrives simultaneously, and the completion would overwrite the
    /// cancelled status.
    /// A job claimed by `dequeue` is only written while its claim is the
    /// current one (see [`ScanJob::lease_token`]).
    async fn update_job_preserving_cancelled(&self, job: &ScanJob) -> Result<JobUpdate>;

    /// Cancel job
    async fn cancel_job(&self, id: &str) -> Result<bool>;

    /// Get queue length
    async fn queue_length(&self) -> Result<usize>;

    /// Get all jobs (for monitoring)
    async fn list_jobs(&self) -> Result<Vec<ScanJob>>;

    /// Get active jobs count
    async fn active_jobs_count(&self) -> Result<usize>;

    /// Return a job claimed by `dequeue` that was never dispatched, or whose
    /// scan was cancelled when the shutdown grace period ended, so the next
    /// executor runs it. The job
    /// arrives already reset with [`ScanJob::release_claim`]; a job cancelled
    /// meanwhile stays cancelled.
    async fn requeue(&self, job: ScanJob) -> Result<()> {
        self.enqueue(job).await.map(|_| ())
    }

    /// Extend the lease of the claim `job` belongs to: false when the job is
    /// no longer this claim's (its lease expired and the job was recovered or
    /// claimed by another executor). A cancelled job keeps its claim; the
    /// executor learns of the cancellation from the job's status.
    async fn renew_lease(&self, _job: &ScanJob) -> Result<bool> {
        Ok(true)
    }

    /// Requeue a failed attempt, to run no earlier than `retry_at`, or move
    /// it to the backend's dead-letter state.
    async fn retry_or_dead_letter(
        &self,
        job: &ScanJob,
        error: &str,
        max_attempts: u32,
        retry_at: DateTime<Utc>,
    ) -> Result<RetryDisposition> {
        let _ = (job, error, max_attempts, retry_at);
        Ok(RetryDisposition::DeadLettered)
    }

    /// Remove terminal jobs whose configured retention period has elapsed.
    async fn prune_expired(&self) -> Result<usize> {
        Ok(0)
    }

    /// Scan counts over the jobs this queue holds, optionally of one owner.
    async fn job_totals(&self, owner: Option<JobOwner<'_>>) -> Result<JobTotals> {
        let now = Utc::now();
        let mut totals = JobTotals::default();
        for job in self.list_jobs().await? {
            totals.add(&job, owner, now);
        }
        Ok(totals)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDisposition {
    /// Back in the queue, waiting until `retry_at` for its next attempt.
    Requeued {
        retry_at: DateTime<Utc>,
    },
    DeadLettered,
    /// The job was cancelled before the failed attempt could be requeued or
    /// dead-lettered; its cancelled state is kept.
    Cancelled,
    /// The attempt's claim was no longer the job's current one (its lease
    /// expired and another executor took the job): nothing was written.
    LeaseLost,
}

/// Outcome of [`JobQueue::update_job_preserving_cancelled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobUpdate {
    Saved,
    /// The job was cancelled; its cancelled state is kept.
    Cancelled,
    /// The job's claim passed to another executor or back to the queue
    /// after its lease expired; nothing was written.
    LeaseLost,
}

/// In-memory job queue implementation
pub struct InMemoryJobQueue {
    queue: Arc<RwLock<VecDeque<ScanJob>>>,
    jobs: Arc<RwLock<HashMap<String, ScanJob>>>,
    max_capacity: usize,
    storage: Option<Arc<dyn JobStorage>>,
    retention: Option<chrono::Duration>,
}

impl InMemoryJobQueue {
    /// Create new in-memory job queue
    pub fn new(max_capacity: usize) -> Self {
        Self {
            queue: Arc::new(RwLock::new(VecDeque::new())),
            jobs: Arc::new(RwLock::new(HashMap::new())),
            max_capacity,
            storage: None,
            retention: None,
        }
    }

    pub fn with_storage(max_capacity: usize, storage: Arc<dyn JobStorage>) -> Result<Self> {
        Self::with_options(max_capacity, Some(storage), None)
    }

    pub fn with_options(
        max_capacity: usize,
        storage: Option<Arc<dyn JobStorage>>,
        retention: Option<chrono::Duration>,
    ) -> Result<Self> {
        let started = Instant::now();
        let storage_enabled = storage.is_some();
        let mut loaded = storage
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), |storage| storage.load_all_jobs())?;
        let loaded_jobs = loaded.len();
        loaded.sort_by_key(|job| job.queued_at);

        let mut queue = VecDeque::new();
        let mut jobs = HashMap::new();
        let mut expired_jobs = 0;
        let mut recovered_jobs = 0;
        let mut dead_lettered_jobs = 0;
        for mut job in loaded {
            if retention.is_some_and(|retention| {
                Self::is_terminal(job.status)
                    && job
                        .completed_at
                        .is_some_and(|completed| completed + retention <= Utc::now())
            }) {
                let _ = storage
                    .as_ref()
                    .map(|storage| storage.delete_job(&job.id))
                    .transpose()?;
                expired_jobs += 1;
                continue;
            }
            if jobs.contains_key(&job.id) {
                tls_bail!("Duplicate persisted job id: {}", job.id);
            }
            if matches!(job.status, ScanStatus::Running) {
                if job.recover_lost_attempt() {
                    recovered_jobs += 1;
                } else {
                    dead_lettered_jobs += 1;
                }
                let _ = storage
                    .as_ref()
                    .map(|storage| storage.save_job(&job))
                    .transpose()?;
            }
            if matches!(job.status, ScanStatus::Queued) {
                queue.push_back(job.clone());
            }
            jobs.insert(job.id.clone(), job);
        }

        let active = jobs
            .values()
            .filter(|job| matches!(job.status, ScanStatus::Queued | ScanStatus::Running))
            .count();
        if active > max_capacity {
            tls_bail!(
                "Persisted queue contains {} active jobs, exceeding capacity {}",
                active,
                max_capacity
            );
        }

        #[rustfmt::skip]
        tracing::info!(event_name = "scan_jobs.initialized", storage_enabled, loaded_jobs, queued_jobs = queue.len(), pending_jobs = active, recovered_jobs, dead_lettered_jobs, expired_jobs, duration_ms = started.elapsed().as_millis() as u64, outcome = "ready", "Scan job queue initialized");

        Ok(Self {
            queue: Arc::new(RwLock::new(queue)),
            jobs: Arc::new(RwLock::new(jobs)),
            max_capacity,
            storage,
            retention,
        })
    }

    fn persist(&self, job: &ScanJob) -> Result<()> {
        if let Some(storage) = &self.storage {
            storage.save_job(job)?;
        }
        Ok(())
    }

    /// Saves a job leaving the executor (returned to the queue, retried or
    /// dead-lettered). The change takes effect in this process even when the
    /// save fails: otherwise the job would stay running here forever, holding
    /// queue capacity with no executor working on it. The stored copy still
    /// says running, which a restart recovers as queued, as a database lease
    /// expiry would.
    fn persist_release(&self, job: &ScanJob, operation: &'static str) {
        if let Err(error) = self.persist(job) {
            #[rustfmt::skip]
            tracing::error!(event_name = "scan_jobs.storage.save_failed", job_id = %job.id, operation, error_type = "queue_storage", error_code = error.observability_code(), outcome = "applied_in_memory", "Failed to save scan job; state kept in memory only");
        }
    }
}

impl InMemoryJobQueue {
    fn is_terminal(status: ScanStatus) -> bool {
        matches!(
            status,
            ScanStatus::Completed | ScanStatus::Failed | ScanStatus::Cancelled
        )
    }

    /// Evict the oldest terminal (Completed/Failed/Cancelled) jobs so the job
    /// history map cannot grow without bound over the lifetime of the server.
    ///
    /// Active (Queued/Running) jobs are never evicted. Recent terminal jobs are
    /// retained up to `max_capacity` so a client can still poll a finished job's
    /// result shortly after completion; only the oldest beyond that cap are
    /// dropped. The caller must already hold the `jobs` write lock.
    fn prune_terminal_jobs(&self, jobs: &mut HashMap<String, ScanJob>) {
        let mut persistence_failures = 0;
        if let Some(retention) = self.retention {
            let now = Utc::now();
            let expired: Vec<String> = jobs
                .values()
                .filter(|job| {
                    Self::is_terminal(job.status)
                        && job
                            .completed_at
                            .is_some_and(|completed| completed + retention <= now)
                })
                .map(|job| job.id.clone())
                .collect();
            for id in expired {
                jobs.remove(&id);
                if let Some(storage) = &self.storage
                    && storage.delete_job(&id).is_err()
                {
                    persistence_failures += 1;
                }
            }
        }

        let terminal_count = jobs
            .values()
            .filter(|j| Self::is_terminal(j.status))
            .count();
        if terminal_count <= self.max_capacity {
            if persistence_failures > 0 {
                #[rustfmt::skip]
                tracing::warn!(event_name = "scan_jobs.prune_storage_failed", failure_count = persistence_failures, error_type = "queue_storage", "Failed to remove pruned scan jobs from storage");
            }
            return;
        }

        let mut terminal: Vec<(String, DateTime<Utc>)> = jobs
            .values()
            .filter(|j| Self::is_terminal(j.status))
            .map(|j| (j.id.clone(), j.completed_at.unwrap_or(j.queued_at)))
            .collect();
        terminal.sort_by_key(|(_, completed_at)| *completed_at); // oldest first

        let to_remove = terminal_count - self.max_capacity;
        for (id, _) in terminal.into_iter().take(to_remove) {
            jobs.remove(&id);
            if let Some(storage) = &self.storage
                && storage.delete_job(&id).is_err()
            {
                persistence_failures += 1;
            }
        }
        if persistence_failures > 0 {
            #[rustfmt::skip]
            tracing::warn!(event_name = "scan_jobs.prune_storage_failed", failure_count = persistence_failures, error_type = "queue_storage", "Failed to remove pruned scan jobs from storage");
        }
    }
}

#[async_trait]
impl JobQueue for InMemoryJobQueue {
    async fn enqueue(&self, job: ScanJob) -> Result<String> {
        let mut queue = self.queue.write().await;
        let mut jobs = self.jobs.write().await;

        let job_id = job.id.clone();
        if let Some(idempotency_key) = job.idempotency_key.as_deref()
            && let Some(existing) = jobs.values().find(|existing| {
                existing.principal_id == job.principal_id
                    && existing.tenant_id == job.tenant_id
                    && existing.idempotency_key.as_deref() == Some(idempotency_key)
            })
        {
            if existing.request_fingerprint == job.request_fingerprint {
                return Ok(existing.id.clone());
            }
            return Err(crate::TlsError::InvalidInput {
                message: "Idempotency-Key was already used with a different scan request"
                    .to_string(),
            });
        }
        // An idempotent replay returns the accepted job above even when the
        // queue is full; only a genuinely new job needs free capacity.
        let active_jobs = jobs
            .values()
            .filter(|job| matches!(job.status, ScanStatus::Queued | ScanStatus::Running))
            .count();
        if active_jobs >= self.max_capacity {
            tls_bail!("Job queue is full");
        }
        if jobs.contains_key(&job_id) {
            tls_bail!("Job already exists: {}", job_id);
        }
        self.persist(&job)?;
        queue.push_back(job.clone());
        jobs.insert(job_id.clone(), job);

        Ok(job_id)
    }

    async fn dequeue(&self) -> Result<Option<ScanJob>> {
        let mut queue = self.queue.write().await;
        // Acquire jobs lock once to avoid repeated lock/unlock per iteration
        let mut jobs = self.jobs.write().await;
        let now = Utc::now();

        // The first queued job that is due; jobs waiting out a retry backoff
        // keep their place, and entries of cancelled or finished jobs go.
        let mut index = 0;
        while let Some(entry) = queue.get(index) {
            let Some(current) = jobs
                .get(&entry.id)
                .filter(|current| matches!(current.status, ScanStatus::Queued))
            else {
                queue.remove(index);
                continue;
            };
            if !current.is_due(now) {
                index += 1;
                continue;
            }
            // Claim the job by transitioning it to Running in the same lock
            // scope that removed it from the queue. Otherwise the job is gone
            // from the queue yet still recorded as Queued until the executor
            // marks it started after awaiting a concurrency permit, leaving it
            // counted by neither queue_length nor active_jobs_count during
            // that window.
            let mut claimed = current.clone();
            claimed.mark_started();
            claimed.lease_token = Some(Uuid::new_v4().to_string());
            self.persist(&claimed)?;
            queue.remove(index);
            jobs.insert(claimed.id.clone(), claimed.clone());
            return Ok(Some(claimed));
        }

        Ok(None)
    }

    async fn get_job(&self, id: &str) -> Result<Option<ScanJob>> {
        let jobs = self.jobs.read().await;
        Ok(jobs.get(id).cloned())
    }

    async fn requeue(&self, job: ScanJob) -> Result<()> {
        let mut queue = self.queue.write().await;
        let mut jobs = self.jobs.write().await;
        // Only a claim still held is returned; enqueue would reject the ID,
        // which stays in the job map while the job is claimed.
        if jobs.get(&job.id).is_none_or(|current| {
            !matches!(current.status, ScanStatus::Running) || !job.holds_claim_of(current)
        }) {
            return Ok(());
        }
        let mut job = job;
        job.lease_token = None;
        self.persist_release(&job, "requeue");
        queue.push_front(job.clone());
        jobs.insert(job.id.clone(), job);
        Ok(())
    }

    async fn renew_lease(&self, job: &ScanJob) -> Result<bool> {
        let jobs = self.jobs.read().await;
        Ok(jobs
            .get(&job.id)
            .is_some_and(|current| job.holds_claim_of(current)))
    }

    async fn update_job(&self, job: &ScanJob) -> Result<()> {
        let mut jobs = self.jobs.write().await;
        self.persist(job)?;
        jobs.insert(job.id.clone(), job.clone());
        self.prune_terminal_jobs(&mut jobs);
        Ok(())
    }

    async fn update_job_preserving_cancelled(&self, job: &ScanJob) -> Result<JobUpdate> {
        let mut jobs = self.jobs.write().await;
        if let Some(current) = jobs.get(&job.id) {
            // Only update if not cancelled - prevent race condition where
            // completion overwrites cancellation
            if matches!(current.status, ScanStatus::Cancelled) {
                tracing::info!(
                    event_name = "job.status.cancelled_preserved",
                    status = "cancelled",
                    "Job cancellation preserved during processing"
                );
                return Ok(JobUpdate::Cancelled);
            }
            if !job.holds_claim_of(current) {
                return Ok(JobUpdate::LeaseLost);
            }
        }
        let mut stored = job.clone();
        stored.release_token_if_queued();
        self.persist(&stored)?;
        jobs.insert(stored.id.clone(), stored);
        self.prune_terminal_jobs(&mut jobs);
        Ok(JobUpdate::Saved)
    }

    async fn cancel_job(&self, id: &str) -> Result<bool> {
        let mut queue = self.queue.write().await;
        let mut jobs = self.jobs.write().await;

        if let Some(job) = jobs.get(id) {
            // Only cancel if not already completed/failed
            if matches!(job.status, ScanStatus::Queued | ScanStatus::Running) {
                let mut cancelled = job.clone();
                cancelled.mark_cancelled();
                self.persist(&cancelled)?;
                jobs.insert(id.to_string(), cancelled);
                queue.retain(|queued| queued.id != id);
                self.prune_terminal_jobs(&mut jobs);
                return Ok(true);
            }
        }

        Ok(false)
    }

    async fn queue_length(&self) -> Result<usize> {
        let queue = self.queue.read().await;
        Ok(queue.len())
    }

    async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
        let jobs = self.jobs.read().await;
        Ok(jobs.values().cloned().collect())
    }

    async fn active_jobs_count(&self) -> Result<usize> {
        let jobs = self.jobs.read().await;
        let count = jobs
            .values()
            .filter(|j| matches!(j.status, ScanStatus::Running))
            .count();
        Ok(count)
    }

    async fn retry_or_dead_letter(
        &self,
        job: &ScanJob,
        error: &str,
        max_attempts: u32,
        retry_at: DateTime<Utc>,
    ) -> Result<RetryDisposition> {
        let mut queue = self.queue.write().await;
        let mut jobs = self.jobs.write().await;
        let Some(current) = jobs.get(&job.id).cloned() else {
            return Ok(RetryDisposition::DeadLettered);
        };
        // A cancellation that won the race with the failure must not be
        // turned back into a queued (rerun) or failed job.
        if matches!(current.status, ScanStatus::Cancelled) {
            return Ok(RetryDisposition::Cancelled);
        }
        if !job.holds_claim_of(&current) {
            return Ok(RetryDisposition::LeaseLost);
        }
        let mut next = current;
        if next.attempts < max_attempts {
            next.schedule_retry(error, retry_at);
            next.lease_token = None;
            self.persist_release(&next, "retry");
            queue.push_back(next.clone());
            jobs.insert(next.id.clone(), next);
            Ok(RetryDisposition::Requeued { retry_at })
        } else {
            next.mark_dead_letter(error);
            self.persist_release(&next, "dead_letter");
            jobs.insert(next.id.clone(), next);
            Ok(RetryDisposition::DeadLettered)
        }
    }

    async fn prune_expired(&self) -> Result<usize> {
        let mut jobs = self.jobs.write().await;
        let before = jobs.len();
        self.prune_terminal_jobs(&mut jobs);
        Ok(before.saturating_sub(jobs.len()))
    }

    async fn job_totals(&self, owner: Option<JobOwner<'_>>) -> Result<JobTotals> {
        let jobs = self.jobs.read().await;
        let now = Utc::now();
        let mut totals = JobTotals::default();
        for job in jobs.values() {
            totals.add(job, owner, now);
        }
        Ok(totals)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(in crate::api::jobs) mod tests {
    use super::*;
    use crate::api::jobs::{FileJobStorage, JobStorage};
    use std::io::Write;

    /// A failed attempt requeued with a future `retry_at` is not claimed
    /// until then, does not hold back other jobs, and can be cancelled; one
    /// whose time has come is claimed again. Every backend must agree.
    pub(in crate::api::jobs) async fn assert_retry_waits_for_its_backoff(queue: &dyn JobQueue) {
        let job = |target: &str| ScanJob::new(target.to_string(), ScanOptions::default(), None);
        let waiting = queue.enqueue(job("waiting.example:443")).await.unwrap();
        let attempt = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(attempt.id, waiting);
        let retry_at = Utc::now() + chrono::Duration::hours(1);
        assert_eq!(
            queue
                .retry_or_dead_letter(&attempt, "connection refused", 3, retry_at)
                .await
                .unwrap(),
            RetryDisposition::Requeued { retry_at }
        );
        let stored = queue.get_job(&waiting).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Queued);
        assert_eq!(stored.retry_at, Some(retry_at));
        assert_eq!(stored.error.as_deref(), Some("connection refused"));
        assert!(queue.dequeue().await.unwrap().is_none(), "not due yet");

        let other = queue.enqueue(job("other.example:443")).await.unwrap();
        let claimed = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(
            claimed.id, other,
            "a waiting retry does not block the queue"
        );
        assert_eq!(queue.queue_length().await.unwrap(), 1);

        assert!(queue.cancel_job(&waiting).await.unwrap());
        let cancelled = queue.get_job(&waiting).await.unwrap().unwrap();
        assert_eq!(cancelled.status, ScanStatus::Cancelled);
        assert!(cancelled.retry_at.is_none());
        assert!(queue.dequeue().await.unwrap().is_none());

        let due = queue.enqueue(job("due.example:443")).await.unwrap();
        let attempt = queue.dequeue().await.unwrap().unwrap();
        let past = Utc::now() - chrono::Duration::seconds(1);
        queue
            .retry_or_dead_letter(&attempt, "connection reset", 3, past)
            .await
            .unwrap();
        let again = queue.dequeue().await.unwrap().expect("a due retry runs");
        assert_eq!((again.id.as_str(), again.attempts), (due.as_str(), 2));
        assert!(again.retry_at.is_none());
    }

    /// Statistics count the jobs in the store, whoever ran them, and
    /// filter by owner the way the per-owner counters did. Every backend must
    /// agree.
    pub(in crate::api::jobs) async fn assert_job_totals_count_stored_jobs(queue: &dyn JobQueue) {
        let now = Utc::now();
        let owned = |principal: &str, tenant: Option<&str>| {
            ScanJob::new_owned(
                format!("{principal}.example:443"),
                ScanOptions::default(),
                None,
                principal.to_string(),
                format!("{principal}-key"),
                tenant.map(str::to_string),
            )
        };
        let store = async |mut job: ScanJob, finish: fn(&mut ScanJob)| {
            queue.enqueue(job.clone()).await.unwrap();
            finish(&mut job);
            queue.update_job(&job).await.unwrap();
        };
        store(owned("alice", Some("tenant-a")), |job| {
            job.status = ScanStatus::Completed;
            job.completed_at = Some(Utc::now());
            job.started_at = job
                .completed_at
                .map(|at| at - chrono::Duration::milliseconds(1500));
        })
        .await;
        store(owned("alice", Some("tenant-a")), |job| {
            job.mark_dead_letter("connection refused");
        })
        .await;
        store(owned("alice", None), |_| {}).await;
        store(owned("bob", Some("tenant-a")), ScanJob::mark_cancelled).await;
        let mut old = owned("bob", Some("tenant-a"));
        old.queued_at = now - chrono::Duration::days(3);
        // A completion without a recorded start counts, but not in the mean.
        store(old, |job| {
            job.status = ScanStatus::Completed;
            job.completed_at = Some(Utc::now());
        })
        .await;
        // Older than a week: counted in the total only.
        let mut older = owned("bob", Some("tenant-a"));
        older.queued_at = now - chrono::Duration::days(8);
        store(older, |_| {}).await;

        let all = queue.job_totals(None).await.unwrap();
        assert_eq!(
            all,
            JobTotals {
                total: 6,
                completed: 2,
                failed: 1,
                completed_duration_ms: 1500,
                timed_completions: 1,
                queued_last_24h: 4,
                queued_last_7d: 5,
            }
        );
        assert!((all.avg_duration_ms() - 1500.0).abs() < f64::EPSILON);
        let alice_a = JobOwner {
            principal_id: "alice",
            tenant_id: Some("tenant-a"),
        };
        let totals = queue.job_totals(Some(alice_a)).await.unwrap();
        assert_eq!((totals.total, totals.completed, totals.failed), (2, 1, 1));
        let alice = JobOwner {
            principal_id: "alice",
            tenant_id: None,
        };
        let totals = queue.job_totals(Some(alice)).await.unwrap();
        assert_eq!((totals.total, totals.completed, totals.failed), (1, 0, 0));
        let nobody = JobOwner {
            principal_id: "carol",
            tenant_id: Some("tenant-a"),
        };
        let totals = queue.job_totals(Some(nobody)).await.unwrap();
        assert_eq!(totals, JobTotals::default());
        assert_eq!(totals.avg_duration_ms(), 0.0);
    }

    #[tokio::test]
    async fn in_memory_job_totals_count_stored_jobs() {
        assert_job_totals_count_stored_jobs(&InMemoryJobQueue::new(10)).await;
    }

    #[test]
    fn a_retry_that_completes_drops_the_earlier_attempt_error() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.mark_started();
        job.schedule_retry("cannot connect (connection refused)", Utc::now());
        job.mark_started();
        job.mark_completed(ScanResults::default());
        assert_eq!(job.status, ScanStatus::Completed);
        assert_eq!(job.error, None);
    }

    #[test]
    fn run_duration_is_measured_on_completed_jobs_only() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        let now = Utc::now();
        job.started_at = Some(now);
        job.completed_at = Some(now + chrono::Duration::milliseconds(20));
        assert_eq!(job.run_duration_ms(), None);
        job.status = ScanStatus::Completed;
        assert_eq!(job.run_duration_ms(), Some(20));
        // A clock that went backwards measures nothing negative.
        job.completed_at = Some(now - chrono::Duration::seconds(1));
        assert_eq!(job.run_duration_ms(), Some(0));
    }

    #[tokio::test]
    async fn in_memory_retry_waits_for_its_backoff() {
        assert_retry_waits_for_its_backoff(&InMemoryJobQueue::new(10)).await;
    }

    #[tokio::test]
    async fn file_backed_retry_keeps_its_backoff_across_restarts() {
        let directory = tempfile::tempdir().unwrap();
        let storage: Arc<dyn JobStorage> = Arc::new(FileJobStorage::new(directory.path()).unwrap());
        let queue = InMemoryJobQueue::with_storage(10, storage.clone()).unwrap();
        assert_retry_waits_for_its_backoff(&queue).await;

        let id = queue
            .enqueue(ScanJob::new(
                "restart.example:443".to_string(),
                ScanOptions::default(),
                None,
            ))
            .await
            .unwrap();
        let attempt = queue.dequeue().await.unwrap().unwrap();
        let retry_at = Utc::now() + chrono::Duration::hours(1);
        queue
            .retry_or_dead_letter(&attempt, "connection refused", 3, retry_at)
            .await
            .unwrap();
        drop(queue);

        let restarted = InMemoryJobQueue::with_storage(10, storage).unwrap();
        let stored = restarted.get_job(&id).await.unwrap().unwrap();
        assert_eq!(
            (stored.status, stored.retry_at),
            (ScanStatus::Queued, Some(retry_at))
        );
        let claimed = restarted.dequeue().await.unwrap();
        assert!(
            claimed.is_none_or(|claimed| claimed.id != id),
            "a restart must not cut the backoff short"
        );
    }

    struct RecoveryFixtureStorage {
        jobs: Vec<ScanJob>,
        saved: std::sync::Mutex<Vec<ScanJob>>,
        deleted: std::sync::Mutex<Vec<String>>,
        fail_save: bool,
        fail_delete: bool,
    }

    impl JobStorage for RecoveryFixtureStorage {
        fn save_job(&self, job: &ScanJob) -> Result<()> {
            if self.fail_save {
                return Err(crate::TlsError::Other("fixture save failure".to_string()));
            }
            self.saved.lock().unwrap().push(job.clone());
            Ok(())
        }

        fn load_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            Ok(None)
        }

        fn load_all_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(self.jobs.clone())
        }

        fn delete_job(&self, id: &str) -> Result<()> {
            if self.fail_delete {
                return Err(crate::TlsError::Other("fixture delete failure".to_string()));
            }
            self.deleted.lock().unwrap().push(id.to_string());
            Ok(())
        }
    }

    struct DefaultMethodsQueue;

    #[async_trait::async_trait]
    impl JobQueue for DefaultMethodsQueue {
        async fn enqueue(&self, job: ScanJob) -> Result<String> {
            Ok(job.id)
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            Ok(None)
        }

        async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            Ok(None)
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
            Ok(vec![ScanJob::new(
                "listed.example:443".to_string(),
                ScanOptions::default(),
                None,
            )])
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }
    }

    /// Only the copy of the current claim can renew, write, retry or release
    /// an in-memory job.
    #[tokio::test]
    async fn in_memory_queue_refuses_writes_of_another_claim() {
        let queue = InMemoryJobQueue::new(2);
        let job = ScanJob::new(
            "fenced.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        queue.enqueue(job).await.unwrap();
        let claim = queue.dequeue().await.unwrap().unwrap();
        assert!(claim.lease_token.is_some());
        let mut stale = claim.clone();
        stale.lease_token = Some("an earlier claim".to_string());

        assert!(!queue.renew_lease(&stale).await.unwrap());
        assert_eq!(
            queue.update_job_preserving_cancelled(&stale).await.unwrap(),
            JobUpdate::LeaseLost
        );
        assert_eq!(
            queue
                .retry_or_dead_letter(&stale, "stale", 3, Utc::now())
                .await
                .unwrap(),
            RetryDisposition::LeaseLost
        );
        let mut released = stale.clone();
        released.release_claim();
        queue.requeue(released).await.unwrap();
        let stored = queue.get_job(&claim.id).await.unwrap().unwrap();
        assert_eq!(stored.status, ScanStatus::Running);
        assert_eq!(stored.lease_token, claim.lease_token);

        // A job the current claim puts back in the queue belongs to no claim.
        let mut queued = claim.clone();
        queued.mark_queued();
        assert_eq!(
            queue
                .update_job_preserving_cancelled(&queued)
                .await
                .unwrap(),
            JobUpdate::Saved
        );
        assert!(
            queue
                .get_job(&claim.id)
                .await
                .unwrap()
                .unwrap()
                .lease_token
                .is_none()
        );
    }

    #[tokio::test]
    async fn job_queue_default_totals_count_the_listed_jobs() {
        let totals = DefaultMethodsQueue.job_totals(None).await.unwrap();
        assert_eq!((totals.total, totals.queued_last_24h), (1, 1));
    }

    #[tokio::test]
    async fn job_queue_defaults_report_unsupported_optional_operations() {
        let queue = DefaultMethodsQueue;
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);

        // Without leases a running job cannot be lost: the executor's
        // heartbeat must not report `lease_lost` on every tick.
        assert!(queue.renew_lease(&job).await.unwrap());
        let memory = InMemoryJobQueue::new(1);
        memory.enqueue(job.clone()).await.unwrap();
        let claimed = memory.dequeue().await.unwrap().unwrap();
        assert!(memory.renew_lease(&claimed).await.unwrap());
        assert_eq!(
            queue
                .retry_or_dead_letter(&job, "retry unsupported", 3, Utc::now())
                .await
                .unwrap(),
            RetryDisposition::DeadLettered
        );
        assert_eq!(queue.prune_expired().await.unwrap(), 0);
    }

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

    #[tokio::test]
    async fn dequeue_storage_failure_keeps_job_queued_for_retry() {
        struct FailNextSave(std::sync::atomic::AtomicBool);

        impl JobStorage for FailNextSave {
            fn save_job(&self, _: &ScanJob) -> crate::Result<()> {
                if self.0.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err(crate::TlsError::Other("synthetic save failure".into()));
                }
                Ok(())
            }

            fn load_job(&self, _: &str) -> crate::Result<Option<ScanJob>> {
                Ok(None)
            }

            fn load_all_jobs(&self) -> crate::Result<Vec<ScanJob>> {
                Ok(Vec::new())
            }

            fn delete_job(&self, _: &str) -> crate::Result<()> {
                Ok(())
            }
        }

        let storage = Arc::new(FailNextSave(std::sync::atomic::AtomicBool::new(false)));
        let queue = InMemoryJobQueue::with_storage(2, storage.clone()).unwrap();
        let mut job = ScanJob::new(
            "retry.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        job.mark_queued();
        let id = queue.enqueue(job).await.unwrap();

        storage.0.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(queue.dequeue().await.is_err());
        assert_eq!(queue.queue_length().await.unwrap(), 1);
        assert_eq!(
            queue.get_job(&id).await.unwrap().unwrap().status,
            ScanStatus::Queued
        );

        let retried = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(retried.id, id);
        assert_eq!(retried.status, ScanStatus::Running);
    }

    #[test]
    fn prune_storage_failures_are_aggregated_without_job_ids() {
        struct FailingDeleteStorage;

        impl JobStorage for FailingDeleteStorage {
            fn save_job(&self, _: &ScanJob) -> crate::Result<()> {
                Ok(())
            }

            fn load_job(&self, _: &str) -> crate::Result<Option<ScanJob>> {
                Ok(None)
            }

            fn load_all_jobs(&self) -> crate::Result<Vec<ScanJob>> {
                Ok(Vec::new())
            }

            fn delete_job(&self, _: &str) -> crate::Result<()> {
                Err(crate::TlsError::Other(
                    "synthetic delete failure".to_string(),
                ))
            }
        }

        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let mut queue = InMemoryJobQueue::with_storage(1, Arc::new(FailingDeleteStorage)).unwrap();
        queue.retention = Some(chrono::Duration::seconds(60));
        let mut jobs = HashMap::new();
        let mut job_ids = Vec::new();
        for index in 0..4 {
            let mut job = ScanJob::new(
                format!("target-{index}.example:443"),
                ScanOptions::default(),
                None,
            );
            job.mark_completed(ScanResults::default());
            job_ids.push(job.id.clone());
            jobs.insert(job.id.clone(), job);
        }
        let mut expired = ScanJob::new(
            "expired-target.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        expired.mark_completed(ScanResults::default());
        expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));
        job_ids.push(expired.id.clone());
        jobs.insert(expired.id.clone(), expired);

        let mut retention_only = HashMap::new();
        let mut second_expired = ScanJob::new(
            "second-expired.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        second_expired.mark_completed(ScanResults::default());
        second_expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));
        job_ids.push(second_expired.id.clone());
        retention_only.insert(second_expired.id.clone(), second_expired);

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(Buffer(output.clone()))
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            queue.prune_terminal_jobs(&mut jobs);
            queue.prune_terminal_jobs(&mut retention_only);
        });

        assert_eq!(jobs.len(), 1);
        assert!(retention_only.is_empty());
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0]["fields"]["event_name"],
            "scan_jobs.prune_storage_failed"
        );
        assert_eq!(events[0]["fields"]["failure_count"], 4);
        assert_eq!(
            events[1]["fields"]["event_name"],
            "scan_jobs.prune_storage_failed"
        );
        assert_eq!(events[1]["fields"]["failure_count"], 1);
        assert!(job_ids.iter().all(|id| !output.contains(id)));
    }

    #[cfg(feature = "otel")]
    #[test]
    fn scan_job_persists_traceparent_for_background_execution() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.traceparent =
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string());

        let encoded = serde_json::to_string(&job).unwrap();
        let restored: ScanJob = serde_json::from_str(&encoded).unwrap();

        assert_eq!(restored.traceparent, job.traceparent);
    }

    #[tokio::test]
    async fn test_enqueue_dequeue() {
        let queue = InMemoryJobQueue::new(10);
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);

        let job_id = queue
            .enqueue(job.clone())
            .await
            .expect("test assertion should succeed");
        assert_eq!(job_id, job.id);

        let dequeued = queue
            .dequeue()
            .await
            .unwrap()
            .expect("test assertion should succeed");
        assert_eq!(dequeued.id, job.id);
        // dequeue claims the job, so it is reported as Running, not Queued.
        assert_eq!(dequeued.status, ScanStatus::Running);
    }

    #[tokio::test]
    async fn retry_requeues_until_dead_letter() {
        let queue = InMemoryJobQueue::new(10);
        let job = ScanJob::new(
            "retry.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let id = queue.enqueue(job).await.unwrap();
        let now = Utc::now();

        let first = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(first.attempts, 1);
        assert_eq!(
            queue
                .retry_or_dead_letter(&first, "temporary", 3, now)
                .await
                .unwrap(),
            RetryDisposition::Requeued { retry_at: now }
        );
        let second = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(second.attempts, 2);
        assert_eq!(
            queue
                .retry_or_dead_letter(&second, "temporary", 3, now)
                .await
                .unwrap(),
            RetryDisposition::Requeued { retry_at: now }
        );
        let third = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(third.attempts, 3);
        assert_eq!(
            queue
                .retry_or_dead_letter(&third, "permanent", 3, now)
                .await
                .unwrap(),
            RetryDisposition::DeadLettered
        );
        let stored = queue.get_job(&id).await.unwrap().unwrap();
        assert!(stored.dead_letter);
        assert_eq!(stored.status, ScanStatus::Failed);
    }

    #[tokio::test]
    async fn requeue_returns_only_a_claim_still_held() {
        let queue = InMemoryJobQueue::new(10);
        let mut missing = ScanJob::new(
            "missing.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        missing.release_claim();
        queue.requeue(missing.clone()).await.unwrap();
        assert!(queue.get_job(&missing.id).await.unwrap().is_none());

        let job = ScanJob::new(
            "claim.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let id = queue.enqueue(job).await.unwrap();
        let mut claimed = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(claimed.attempts, 1);
        claimed.release_claim();
        queue.requeue(claimed.clone()).await.unwrap();
        let stored = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!((stored.status, stored.attempts), (ScanStatus::Queued, 0));
        let mut again = queue
            .dequeue()
            .await
            .unwrap()
            .expect("returned job runs again");
        assert_eq!((again.id.as_str(), again.attempts), (id.as_str(), 1));

        assert!(queue.cancel_job(&id).await.unwrap());
        again.release_claim();
        queue.requeue(again).await.unwrap();
        assert_eq!(
            queue.get_job(&id).await.unwrap().unwrap().status,
            ScanStatus::Cancelled
        );
        assert!(queue.dequeue().await.unwrap().is_none());
    }

    /// A cancellation landing while a failed attempt is being finalised used
    /// to be overwritten: the retry requeued the cancelled job and ran it again.
    #[tokio::test]
    async fn retry_keeps_a_job_cancelled_during_the_failed_attempt() {
        for max_attempts in [3, 1] {
            let queue = InMemoryJobQueue::new(10);
            let job = ScanJob::new(
                "cancel.example:443".to_string(),
                ScanOptions::default(),
                None,
            );
            let id = queue.enqueue(job).await.unwrap();
            let attempt = queue.dequeue().await.unwrap().unwrap();
            assert!(queue.cancel_job(&id).await.unwrap());

            assert_eq!(
                queue
                    .retry_or_dead_letter(&attempt, "connection reset", max_attempts, Utc::now())
                    .await
                    .unwrap(),
                RetryDisposition::Cancelled
            );
            let stored = queue.get_job(&id).await.unwrap().unwrap();
            assert_eq!(stored.status, ScanStatus::Cancelled);
            assert!(!stored.dead_letter);
            assert!(stored.error.is_none());
            assert!(queue.dequeue().await.unwrap().is_none());
        }
    }

    #[test]
    fn persisted_queue_rejects_duplicate_ids_and_capacity_overflow() {
        struct FixtureStorage(Vec<ScanJob>);

        impl JobStorage for FixtureStorage {
            fn save_job(&self, _: &ScanJob) -> crate::Result<()> {
                Ok(())
            }

            fn load_job(&self, _: &str) -> crate::Result<Option<ScanJob>> {
                Ok(None)
            }

            fn load_all_jobs(&self) -> crate::Result<Vec<ScanJob>> {
                Ok(self.0.clone())
            }

            fn delete_job(&self, _: &str) -> crate::Result<()> {
                Ok(())
            }
        }

        let first = ScanJob::new(
            "first.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let mut duplicate = ScanJob::new(
            "second.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        duplicate.id = first.id.clone();
        let storage = Arc::new(FixtureStorage(vec![first.clone(), duplicate]));
        assert!(InMemoryJobQueue::with_options(2, Some(storage), None).is_err());

        let mut first = first;
        first.mark_started();
        let mut second = ScanJob::new(
            "second.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        second.mark_started();
        let storage = Arc::new(FixtureStorage(vec![first, second]));
        assert!(InMemoryJobQueue::with_options(1, Some(storage), None).is_err());
    }

    #[tokio::test]
    async fn persisted_queue_prunes_expired_jobs_and_recovers_active_jobs() {
        let mut expired = ScanJob::new(
            "expired.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let expired_id = expired.id.clone();
        expired.mark_failed("expired fixture");
        expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));

        let mut running = ScanJob::new(
            "running.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let running_id = running.id.clone();
        running.mark_started();

        let queued = ScanJob::new(
            "queued.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let queued_id = queued.id.clone();
        let mut recent_terminal = ScanJob::new(
            "recent-terminal.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let recent_terminal_id = recent_terminal.id.clone();
        recent_terminal.mark_failed("recent fixture");
        recent_terminal.completed_at = Some(Utc::now());
        let storage = Arc::new(RecoveryFixtureStorage {
            jobs: vec![expired, running, queued, recent_terminal],
            saved: std::sync::Mutex::new(Vec::new()),
            deleted: std::sync::Mutex::new(Vec::new()),
            fail_save: false,
            fail_delete: false,
        });

        let queue = InMemoryJobQueue::with_options(
            2,
            Some(storage.clone()),
            Some(chrono::Duration::seconds(60)),
        )
        .expect("queue should recover persisted jobs");

        assert_eq!(*storage.deleted.lock().unwrap(), vec![expired_id.clone()]);
        {
            let saved = storage.saved.lock().unwrap();
            assert_eq!(saved.len(), 1);
            assert_eq!(saved[0].id, running_id);
            assert_eq!(saved[0].status, ScanStatus::Queued);
        }

        assert!(queue.get_job(&expired_id).await.unwrap().is_none());
        assert_eq!(
            queue.get_job(&running_id).await.unwrap().unwrap().status,
            ScanStatus::Queued
        );
        assert_eq!(queue.queue_length().await.unwrap(), 2);
        assert!(queue.get_job(&queued_id).await.unwrap().is_some());
        assert!(queue.get_job(&recent_terminal_id).await.unwrap().is_some());
    }

    #[test]
    fn persisted_queue_propagates_recovery_storage_failures() {
        let mut expired = ScanJob::new(
            "expired.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        expired.mark_failed("expired fixture");
        expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));
        let delete_failure = Arc::new(RecoveryFixtureStorage {
            jobs: vec![expired],
            saved: std::sync::Mutex::new(Vec::new()),
            deleted: std::sync::Mutex::new(Vec::new()),
            fail_save: false,
            fail_delete: true,
        });
        assert!(
            InMemoryJobQueue::with_options(
                1,
                Some(delete_failure),
                Some(chrono::Duration::seconds(60)),
            )
            .is_err()
        );

        let mut running = ScanJob::new(
            "running.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        running.mark_started();
        let save_failure = Arc::new(RecoveryFixtureStorage {
            jobs: vec![running],
            saved: std::sync::Mutex::new(Vec::new()),
            deleted: std::sync::Mutex::new(Vec::new()),
            fail_save: true,
            fail_delete: false,
        });
        assert!(InMemoryJobQueue::with_options(1, Some(save_failure), None).is_err());
    }

    #[test]
    fn persisted_queue_propagates_initial_load_failure() {
        struct FailingLoadStorage;

        impl JobStorage for FailingLoadStorage {
            fn save_job(&self, _: &ScanJob) -> crate::Result<()> {
                Ok(())
            }

            fn load_job(&self, _: &str) -> crate::Result<Option<ScanJob>> {
                Ok(None)
            }

            fn load_all_jobs(&self) -> crate::Result<Vec<ScanJob>> {
                Err(crate::TlsError::Other(
                    "synthetic initial load failure".to_string(),
                ))
            }

            fn delete_job(&self, _: &str) -> crate::Result<()> {
                Ok(())
            }
        }

        let error = match InMemoryJobQueue::with_storage(1, Arc::new(FailingLoadStorage)) {
            Ok(_) => panic!("queue initialization should propagate a storage load failure"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("synthetic initial load failure"));
    }

    #[tokio::test]
    async fn test_terminal_job_history_is_bounded_and_keeps_active_jobs() {
        let cap = 2;
        let queue = InMemoryJobQueue::new(cap);

        // An active (Running) job must survive any amount of terminal-job churn.
        let mut active = ScanJob::new("active:443".to_string(), ScanOptions::default(), None);
        active.mark_started();
        queue
            .update_job(&active)
            .await
            .expect("test assertion should succeed");

        // Flood the history with terminal jobs well beyond capacity.
        for i in 0..(cap + 6) {
            let mut job = ScanJob::new(format!("done{i}:443"), ScanOptions::default(), None);
            job.mark_completed(ScanResults::default());
            queue
                .update_job(&job)
                .await
                .expect("test assertion should succeed");
        }

        let all = queue
            .list_jobs()
            .await
            .expect("test assertion should succeed");
        let terminal = all
            .iter()
            .filter(|j| {
                matches!(
                    j.status,
                    ScanStatus::Completed | ScanStatus::Failed | ScanStatus::Cancelled
                )
            })
            .count();
        assert!(
            terminal <= cap,
            "terminal job history must be bounded by capacity, found {terminal}"
        );
        assert!(
            queue
                .get_job(&active.id)
                .await
                .expect("test assertion should succeed")
                .is_some(),
            "active jobs must never be evicted"
        );
    }

    #[tokio::test]
    async fn test_dequeue_keeps_job_counted_as_active() {
        let queue = InMemoryJobQueue::new(10);
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        queue
            .enqueue(job)
            .await
            .expect("test assertion should succeed");

        assert_eq!(queue.queue_length().await.unwrap(), 1);
        assert_eq!(queue.active_jobs_count().await.unwrap(), 0);

        queue
            .dequeue()
            .await
            .unwrap()
            .expect("test assertion should succeed");

        // Once claimed, the job leaves the queue and is counted as active,
        // never falling through both counters.
        assert_eq!(queue.queue_length().await.unwrap(), 0);
        assert_eq!(queue.active_jobs_count().await.unwrap(), 1);
    }

    #[test]
    fn test_update_progress_rejects_out_of_range_progress() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.update_progress(50, "halfway".to_string());

        job.update_progress(101, "invalid".to_string());

        assert_eq!(job.progress, 50);
        assert_eq!(job.current_stage.as_deref(), Some("halfway"));
    }

    #[test]
    fn test_update_progress_estimates_completion_from_elapsed_time() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.started_at = Some(Utc::now() - chrono::Duration::seconds(10));

        job.update_progress(50, "halfway".to_string());

        assert_eq!(job.progress, 50);
        assert_eq!(job.current_stage.as_deref(), Some("halfway"));
        assert!(job.eta_seconds.is_some_and(|eta| (1..=15).contains(&eta)));
        assert!(job.estimated_completion.is_some());
    }

    /// The executor reports its setup milestones (5, 10, 15 %) within the
    /// first second; an estimate from them said `eta_seconds: 0` for a scan
    /// that then ran for minutes.
    #[test]
    fn update_progress_makes_no_estimate_without_elapsed_time() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.mark_started();

        crate::test_tracing::with_subscriber(subscriber, || {
            job.update_progress(15, "Starting TLS scan".to_string());
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().next().expect("one event")).unwrap();
        assert_eq!(event["fields"]["event_name"], "job.eta.unavailable");
        assert_eq!(event["fields"]["reason"], "no_elapsed_time");
        assert_eq!(job.progress, 15);
        assert!(job.eta_seconds.is_none());
        assert!(job.estimated_completion.is_none());
        assert_eq!(job.remaining_seconds(Utc::now()), None);
    }

    #[test]
    fn remaining_seconds_counts_down_to_the_estimate_of_a_running_job() {
        let now = Utc::now();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.estimated_completion = Some(now + chrono::Duration::seconds(30));
        assert_eq!(job.remaining_seconds(now), None, "a queued job has no ETA");

        job.status = ScanStatus::Running;
        assert_eq!(job.remaining_seconds(now), Some(30));
        assert_eq!(
            job.remaining_seconds(now + chrono::Duration::seconds(20)),
            Some(10)
        );
        assert_eq!(
            job.remaining_seconds(now + chrono::Duration::seconds(30)),
            None,
            "an estimate that has passed says nothing about the time left"
        );
        job.estimated_completion = None;
        assert_eq!(job.remaining_seconds(now), None);
    }

    #[test]
    fn released_and_finished_jobs_drop_the_stage_estimate() {
        let estimated = |job: &mut ScanJob| {
            job.mark_started();
            job.started_at = Some(Utc::now() - chrono::Duration::seconds(10));
            job.update_progress(50, "halfway".to_string());
            assert!(job.estimated_completion.is_some());
        };
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        estimated(&mut job);
        job.mark_queued();
        assert_eq!(job.status, ScanStatus::Queued);
        assert!(job.current_stage.is_none());
        assert!(job.eta_seconds.is_none() && job.estimated_completion.is_none());

        estimated(&mut job);
        job.mark_failed("boom");
        assert!(job.eta_seconds.is_none() && job.estimated_completion.is_none());

        estimated(&mut job);
        job.mark_cancelled();
        assert!(job.eta_seconds.is_none() && job.estimated_completion.is_none());

        estimated(&mut job);
        job.mark_completed(ScanResults::default());
        assert!(job.eta_seconds.is_none() && job.estimated_completion.is_none());
    }

    #[test]
    fn test_update_progress_skips_eta_beyond_datetime_range() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.started_at = Some(DateTime::<Utc>::MIN_UTC);

        job.update_progress(1, "ancient".to_string());

        assert_eq!(job.progress, 1);
        assert_eq!(job.current_stage.as_deref(), Some("ancient"));
        assert!(job.eta_seconds.is_none());
        assert!(job.estimated_completion.is_none());
    }

    #[test]
    fn test_update_progress_skips_eta_when_start_time_is_in_the_future() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.started_at = Some(Utc::now() + chrono::Duration::minutes(1));

        job.update_progress(50, "clock-skewed".to_string());

        assert_eq!(job.progress, 50);
        assert_eq!(job.current_stage.as_deref(), Some("clock-skewed"));
        assert!(job.eta_seconds.is_none());
        assert!(job.estimated_completion.is_none());
    }

    #[test]
    fn progress_eta_warnings_are_structured_and_do_not_change_progress() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            let mut out_of_range =
                ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
            out_of_range.update_progress(101, "invalid".to_string());
            assert_eq!(out_of_range.progress, 0);

            let mut clock_skewed =
                ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
            clock_skewed.started_at = Some(Utc::now() + chrono::Duration::minutes(1));
            clock_skewed.update_progress(50, "clock-skewed".to_string());
            assert_eq!(clock_skewed.progress, 50);

            let mut too_old =
                ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
            too_old.started_at = Some(DateTime::<Utc>::MIN_UTC);
            too_old.update_progress(1, "ancient".to_string());
            assert_eq!(too_old.progress, 1);
            assert!(too_old.eta_seconds.is_none());
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "scan_job.progress.rejected"
        );
        assert_eq!(events[0]["fields"]["error_type"], "out_of_range");
        assert_eq!(events[1]["fields"]["event_name"], "job.eta.unavailable");
        assert_eq!(events[1]["fields"]["reason"], "start_time_in_future");
        assert_eq!(events[2]["fields"]["event_name"], "job.eta.unavailable");
        assert_eq!(
            events[2]["fields"]["reason"],
            "completion_time_out_of_range"
        );
    }

    #[test]
    fn eta_calculation_overflow_and_duration_limits_are_observable() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            for elapsed in [u64::MAX, (i64::MAX as u64 / 99) + 1, 100_000_000_000_000] {
                let mut job =
                    ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
                job.update_eta_from_elapsed(elapsed, 1);
                assert!(job.eta_seconds.is_none());
                assert!(job.estimated_completion.is_none());
            }
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3, "{output}");
        assert_eq!(events[0]["fields"]["reason"], "calculation_overflow");
        assert_eq!(events[1]["fields"]["reason"], "duration_out_of_range");
        assert_eq!(events[2]["fields"]["reason"], "duration_out_of_range");
    }

    #[tokio::test]
    async fn test_queue_capacity() {
        let queue = InMemoryJobQueue::new(2);

        let job1 = ScanJob::new("example1.com:443".to_string(), ScanOptions::default(), None);
        let job2 = ScanJob::new("example2.com:443".to_string(), ScanOptions::default(), None);
        let job3 = ScanJob::new("example3.com:443".to_string(), ScanOptions::default(), None);

        queue
            .enqueue(job1)
            .await
            .expect("test assertion should succeed");
        queue
            .enqueue(job2)
            .await
            .expect("test assertion should succeed");
        assert!(queue.enqueue(job3).await.is_err());
    }

    #[tokio::test]
    async fn test_enqueue_rejects_duplicate_job_id() {
        let queue = InMemoryJobQueue::new(10);
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        let mut duplicate = ScanJob::new(
            "other.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        duplicate.id = job.id.clone();

        queue
            .enqueue(job.clone())
            .await
            .expect("initial enqueue should succeed");
        let err = queue
            .enqueue(duplicate)
            .await
            .expect_err("duplicate job id should fail");

        assert!(err.to_string().contains("already exists"));
        assert_eq!(queue.queue_length().await.unwrap(), 1);
        let queued = queue
            .dequeue()
            .await
            .expect("dequeue should succeed")
            .expect("original job should still be queued");
        assert_eq!(queued.target, job.target);
    }

    #[tokio::test]
    async fn test_queue_capacity_counts_running_jobs() {
        let queue = InMemoryJobQueue::new(1);

        let job1 = ScanJob::new("example1.com:443".to_string(), ScanOptions::default(), None);
        let job2 = ScanJob::new("example2.com:443".to_string(), ScanOptions::default(), None);

        queue
            .enqueue(job1)
            .await
            .expect("test assertion should succeed");
        queue
            .dequeue()
            .await
            .expect("dequeue should succeed")
            .expect("job should exist");

        assert!(
            queue.enqueue(job2).await.is_err(),
            "running jobs must count against queue capacity"
        );
    }

    #[tokio::test]
    async fn test_cancel_job() {
        let queue = InMemoryJobQueue::new(10);
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        let job_id = queue
            .enqueue(job)
            .await
            .expect("test assertion should succeed");

        let cancelled = queue
            .cancel_job(&job_id)
            .await
            .expect("test assertion should succeed");
        assert!(cancelled);

        let job = queue
            .get_job(&job_id)
            .await
            .unwrap()
            .expect("test assertion should succeed");
        assert_eq!(job.status, ScanStatus::Cancelled);
        assert_eq!(queue.queue_length().await.unwrap(), 0);
    }

    /// A job found running at startup lost its executor (the process
    /// crashed or was killed). Requeueing it every time let a scan that
    /// crashes the server crash it again after every restart, forever; on
    /// its last attempt it is dead-lettered instead.
    #[tokio::test]
    async fn persistent_queue_dead_letters_a_job_lost_on_its_last_attempt() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Arc::new(FileJobStorage::new(directory.path()).unwrap());
        let queue = InMemoryJobQueue::with_options(10, Some(storage.clone()), None).unwrap();
        let mut last = ScanJob::new("last.example:443".to_string(), ScanOptions::default(), None);
        last.attempts = MAX_SCAN_ATTEMPTS - 1;
        let last = queue.enqueue(last).await.unwrap();
        let first = queue
            .enqueue(ScanJob::new(
                "first.example:443".to_string(),
                ScanOptions::default(),
                None,
            ))
            .await
            .unwrap();
        queue.dequeue().await.unwrap().unwrap();
        queue.dequeue().await.unwrap().unwrap();
        drop(queue);

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let restarted = crate::test_tracing::with_subscriber(subscriber, || {
            InMemoryJobQueue::with_options(10, Some(storage.clone()), None).unwrap()
        });
        let lost = restarted.get_job(&last).await.unwrap().unwrap();
        assert_eq!((lost.status, lost.dead_letter), (ScanStatus::Failed, true));
        assert!(lost.error.unwrap().contains("each of its 3 attempts"));
        assert_eq!(
            restarted.get_job(&first).await.unwrap().unwrap().status,
            ScanStatus::Queued
        );
        assert_eq!(restarted.dequeue().await.unwrap().unwrap().id, first);
        assert!(restarted.dequeue().await.unwrap().is_none());
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().next().unwrap()).unwrap();
        assert_eq!(event["fields"]["recovered_jobs"], 1);
        assert_eq!(event["fields"]["dead_lettered_jobs"], 1);
        // Read back from disk, the dead letter stays.
        drop(restarted);
        let again = InMemoryJobQueue::with_options(10, Some(storage), None).unwrap();
        assert_eq!(
            again.get_job(&last).await.unwrap().unwrap().status,
            ScanStatus::Failed
        );
    }

    #[tokio::test]
    async fn persistent_queue_recovers_running_job_as_queued() {
        let directory = tempfile::tempdir().expect("temp directory should exist");
        let storage =
            Arc::new(FileJobStorage::new(directory.path()).expect("storage should initialize"));
        let job = ScanJob::new_owned(
            "example.com:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-1".to_string(),
            "key-1".to_string(),
            Some("tenant-1".to_string()),
        );
        let id = job.id.clone();

        let queue = InMemoryJobQueue::with_options(10, Some(storage.clone()), None)
            .expect("persistent queue should initialize");
        queue.enqueue(job).await.expect("job should enqueue");
        let running = queue
            .dequeue()
            .await
            .expect("dequeue should succeed")
            .expect("job should exist");
        assert_eq!(running.status, ScanStatus::Running);
        let mut expired = ScanJob::new(
            "expired-target.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let expired_id = expired.id.clone();
        expired.mark_failed("expired fixture");
        expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));
        queue
            .update_job(&expired)
            .await
            .expect("expired job should persist before recovery");
        drop(queue);

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let recovered = crate::test_tracing::with_subscriber(subscriber, || {
            InMemoryJobQueue::with_options(
                10,
                Some(storage.clone()),
                Some(chrono::Duration::seconds(60)),
            )
            .expect("queue should recover from disk")
        });
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["fields"]["event_name"], "scan_jobs.initialized");
        assert_eq!(events[0]["fields"]["storage_enabled"], true);
        assert_eq!(events[0]["fields"]["loaded_jobs"], 2);
        assert_eq!(events[0]["fields"]["queued_jobs"], 1);
        assert_eq!(events[0]["fields"]["pending_jobs"], 1);
        assert_eq!(events[0]["fields"]["recovered_jobs"], 1);
        assert_eq!(events[0]["fields"]["expired_jobs"], 1);
        assert_eq!(events[0]["fields"]["outcome"], "ready");
        assert!(events[0]["fields"]["duration_ms"].is_number());
        assert!(!output.contains(&id));
        assert!(!output.contains("example.com"));
        assert!(!output.contains(&expired_id));
        assert!(!output.contains("expired-target.example"));
        assert!(storage.load_job(&expired_id).unwrap().is_none());
        let recovered_job = recovered
            .get_job(&id)
            .await
            .expect("lookup should succeed")
            .expect("recovered job should exist");
        assert_eq!(recovered_job.status, ScanStatus::Queued);
        assert_eq!(recovered_job.principal_id, "principal-1");
        assert_eq!(recovered.queue_length().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn idempotency_key_is_atomic_and_scoped_to_principal() {
        let queue = InMemoryJobQueue::new(10);
        let mut first = ScanJob::new_owned(
            "example.com:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-1".to_string(),
            "key-1".to_string(),
            None,
        );
        first.idempotency_key = Some("request-1".to_string());
        first.request_fingerprint = Some("fingerprint-1".to_string());
        let first_id = queue
            .enqueue(first)
            .await
            .expect("first enqueue should work");

        let mut replay = ScanJob::new_owned(
            "example.com:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-1".to_string(),
            "key-1".to_string(),
            None,
        );
        replay.idempotency_key = Some("request-1".to_string());
        replay.request_fingerprint = Some("fingerprint-1".to_string());
        assert_eq!(queue.enqueue(replay).await.unwrap(), first_id);
        assert_eq!(queue.list_jobs().await.unwrap().len(), 1);

        let mut conflict = ScanJob::new_owned(
            "other.example:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-1".to_string(),
            "key-1".to_string(),
            None,
        );
        conflict.idempotency_key = Some("request-1".to_string());
        conflict.request_fingerprint = Some("fingerprint-2".to_string());
        assert!(matches!(
            queue.enqueue(conflict).await,
            Err(crate::TlsError::InvalidInput { .. })
        ));

        let mut other_principal = ScanJob::new_owned(
            "other.example:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-2".to_string(),
            "key-2".to_string(),
            None,
        );
        other_principal.idempotency_key = Some("request-1".to_string());
        other_principal.request_fingerprint = Some("fingerprint-2".to_string());
        assert_ne!(queue.enqueue(other_principal).await.unwrap(), first_id);

        // The same principal name in another tenant is a different owner: an
        // identical replay must create its own job, not return (and hide) the
        // first tenant's scan.
        let mut other_tenant = ScanJob::new_owned(
            "example.com:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-1".to_string(),
            "key-3".to_string(),
            Some("tenant-b".to_string()),
        );
        other_tenant.idempotency_key = Some("request-1".to_string());
        other_tenant.request_fingerprint = Some("fingerprint-1".to_string());
        let other_tenant_id = queue.enqueue(other_tenant).await.unwrap();
        assert_ne!(other_tenant_id, first_id);

        // A replay of an accepted request still returns its job when the
        // queue has no room for new work.
        let full = InMemoryJobQueue::new(1);
        let mut accepted = ScanJob::new_owned(
            "example.com:443".to_string(),
            ScanOptions::default(),
            None,
            "principal-1".to_string(),
            "key-1".to_string(),
            None,
        );
        accepted.idempotency_key = Some("request-1".to_string());
        accepted.request_fingerprint = Some("fingerprint-1".to_string());
        let accepted_id = full.enqueue(accepted.clone()).await.unwrap();
        assert_eq!(full.enqueue(accepted).await.unwrap(), accepted_id);
        assert_eq!(
            queue
                .get_job(&other_tenant_id)
                .await
                .unwrap()
                .expect("tenant job should exist")
                .tenant_id
                .as_deref(),
            Some("tenant-b")
        );
    }

    #[tokio::test]
    async fn retention_removes_expired_terminal_jobs_but_keeps_active_jobs() {
        let directory = tempfile::tempdir().expect("temp directory should exist");
        let storage =
            Arc::new(FileJobStorage::new(directory.path()).expect("storage should initialize"));
        let queue = InMemoryJobQueue::with_options(
            10,
            Some(storage.clone()),
            Some(chrono::Duration::seconds(60)),
        )
        .expect("queue should initialize");

        let active = ScanJob::new("active:443".to_string(), ScanOptions::default(), None);
        let active_id = active.id.clone();
        queue
            .enqueue(active)
            .await
            .expect("active job should enqueue");

        let mut expired = ScanJob::new("expired:443".to_string(), ScanOptions::default(), None);
        let expired_id = expired.id.clone();
        expired.mark_failed("expected fixture failure");
        expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));
        queue
            .update_job(&expired)
            .await
            .expect("expired job update should complete");

        assert!(queue.get_job(&expired_id).await.unwrap().is_none());
        assert!(storage.load_job(&expired_id).unwrap().is_none());
        assert!(queue.get_job(&active_id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn prune_expired_reports_removed_jobs_and_preserves_recent_and_active_jobs() {
        let mut queue = InMemoryJobQueue::new(4);
        let mut expired = ScanJob::new(
            "expired.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let expired_id = expired.id.clone();
        expired.mark_failed("expired fixture");
        expired.completed_at = Some(Utc::now() - chrono::Duration::seconds(61));
        queue.update_job(&expired).await.unwrap();

        let mut recent = ScanJob::new(
            "recent.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        let recent_id = recent.id.clone();
        recent.mark_completed(ScanResults::default());
        queue.update_job(&recent).await.unwrap();

        let mut active = ScanJob::new(
            "active.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        active.mark_queued();
        let active_id = queue.enqueue(active).await.unwrap();
        queue.retention = Some(chrono::Duration::seconds(60));

        assert_eq!(queue.prune_expired().await.unwrap(), 1);
        assert!(queue.get_job(&expired_id).await.unwrap().is_none());
        assert!(queue.get_job(&recent_id).await.unwrap().is_some());
        assert!(queue.get_job(&active_id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn options_constructor_without_storage_initializes_and_processes_jobs() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let queue = crate::test_tracing::with_subscriber(subscriber, || {
            InMemoryJobQueue::with_options(2, None, None)
        })
        .expect("an in-memory-only queue should initialize");
        let mut job = ScanJob::new(
            "memory-only.example:443".to_string(),
            ScanOptions::default(),
            None,
        );
        job.mark_queued();
        let id = queue.enqueue(job).await.expect("job should enqueue");

        assert_eq!(queue.queue_length().await.unwrap(), 1);
        assert_eq!(queue.dequeue().await.unwrap().unwrap().id, id);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "scan_jobs.initialized");
        assert_eq!(event["fields"]["storage_enabled"], false);
        assert_eq!(event["fields"]["loaded_jobs"], 0);
        assert_eq!(event["fields"]["outcome"], "ready");
    }
}
