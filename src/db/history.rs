use crate::TlsError;
use crate::db::{CipherRunDatabase, RetentionConfig, ScanRecord, ScanRepository};
use chrono::{DateTime, Duration, Utc};

/// How often a long-running process (the API server) re-applies the
/// `[retention]` policy after the sweep it runs at startup.
pub const RETENTION_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Background task that applies the `[retention]` policy periodically.
/// Dropping it stops the task.
pub struct RetentionTask(tokio::task::JoinHandle<()>);

impl Drop for RetentionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Start a task that applies `retention` now and then every `interval`.
/// Returns `None` when no retention policy is enabled.
pub fn spawn_retention_task(
    database: CipherRunDatabase,
    retention: Option<RetentionConfig>,
    interval: std::time::Duration,
) -> Option<RetentionTask> {
    let retention = retention.filter(|retention| retention.max_age_days > 0)?;
    let task = crate::utils::task::spawn_with_current_span(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            if let Err(error) = database.enforce_retention(Some(&retention)).await {
                log_retention_failed(retention.max_age_days, &error);
            }
        }
    });
    Some(RetentionTask(task))
}

fn log_retention_applied(max_age_days: i64, deleted_count: u64, duration_ms: u64) {
    #[rustfmt::skip]
    tracing::info!(event_name = "database.retention.applied", operation = "enforce_retention", max_age_days, deleted_count, duration_ms, outcome = "success", "Scan retention policy applied");
}

fn log_retention_failed(max_age_days: i64, error: &TlsError) {
    #[rustfmt::skip]
    tracing::error!(event_name = "database.retention.failed", operation = "enforce_retention", max_age_days, error_type = "database", error_code = error.observability_code(), outcome = "failure", "Scan retention policy could not be applied");
}

pub(crate) fn cleanup_cutoff_days_ago(days: i64) -> crate::Result<DateTime<Utc>> {
    if days < 0 {
        return Err(TlsError::InvalidInput {
            message: format!("Cleanup days cannot be negative: {}", days),
        });
    }
    let duration = Duration::try_days(days).ok_or_else(|| TlsError::InvalidInput {
        message: format!("Cleanup days value is too large: {}", days),
    })?;
    Utc::now()
        .checked_sub_signed(duration)
        .ok_or_else(|| TlsError::InvalidInput {
            message: format!("Cleanup days value is too large: {}", days),
        })
}

impl CipherRunDatabase {
    /// Get scan history for a hostname
    pub async fn get_scan_history(
        &self,
        hostname: &str,
        port: u16,
        limit: i64,
    ) -> crate::Result<Vec<ScanRecord>> {
        if limit <= 0 {
            return Err(TlsError::InvalidInput {
                message: format!("History limit must be positive: {}", limit),
            });
        }

        self.scan_repo
            .get_scans_by_hostname(hostname, port, limit)
            .await
    }

    /// Get scan history for a hostname at or after a timestamp.
    /// Results are returned in chronological order so trend analysis can consume them directly.
    pub async fn get_scan_history_since(
        &self,
        hostname: &str,
        port: u16,
        since: DateTime<Utc>,
    ) -> crate::Result<Vec<ScanRecord>> {
        let mut scans = self
            .scan_repo
            .get_scans_by_hostname_since(hostname, port, since)
            .await?;

        // Ascending by timestamp, tie-broken by ascending scan_id so the sequence
        // is truly chronological: within a same-timestamp group the later-inserted
        // (higher scan_id) row sorts last. Consumers that take `.last()` as "latest"
        // (e.g. the dashboard summary) then correctly see the newest scan.
        scans.sort_by(|a, b| {
            a.scan_timestamp
                .cmp(&b.scan_timestamp)
                .then_with(|| a.scan_id.cmp(&b.scan_id))
        });

        Ok(scans)
    }

    /// Get latest scan for a hostname
    pub async fn get_latest_scan(
        &self,
        hostname: &str,
        port: u16,
    ) -> crate::Result<Option<ScanRecord>> {
        self.scan_repo.get_latest_scan(hostname, port).await
    }

    /// Cleanup old scans based on retention policy
    pub async fn cleanup_old_scans(&self, days: i64) -> crate::Result<u64> {
        cleanup_cutoff_days_ago(days)?;

        self.scan_repo.delete_old_scans(days).await
    }

    /// Apply the `[retention]` policy from the database config: delete scans
    /// older than `max_age_days`. `max_age_days = 0` (or no `[retention]`
    /// section) keeps scans forever. Returns the number of scans deleted.
    pub async fn enforce_retention(
        &self,
        retention: Option<&RetentionConfig>,
    ) -> crate::Result<u64> {
        let Some(max_age_days) = retention
            .map(|retention| retention.max_age_days)
            .filter(|days| *days > 0)
        else {
            return Ok(0);
        };
        let started = std::time::Instant::now();
        let deleted = self.cleanup_old_scans(max_age_days).await?;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        log_retention_applied(max_age_days, deleted, duration_ms);
        Ok(deleted)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
