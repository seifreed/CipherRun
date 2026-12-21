// CT Logs Statistics Tracker
//
// Tracks performance and processing statistics

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum number of per-source stats to track
/// Prevents unbounded memory growth from many unique CT log sources
const MAX_SOURCES: usize = 1000;

/// Statistics for CT log streaming
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    /// Total certificates processed
    pub total_processed: u64,
    /// Total retry attempts
    pub retry_attempts: u64,
    /// Per-source statistics (bounded to prevent memory exhaustion)
    pub per_source: HashMap<String, SourceStats>,
    /// Start time
    #[serde(skip)]
    pub start_time: Option<Instant>,
    /// Total processing time in seconds
    pub processing_time_secs: u64,
}

/// Per-source statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceStats {
    /// Source ID
    pub source_id: String,
    /// Certificates processed from this source
    pub certificates_processed: u64,
    /// Current index in log
    pub current_index: u64,
    /// Tree size
    pub tree_size: u64,
    /// Number of successful fetches
    pub successful_fetches: u64,
    /// Number of failed fetches
    pub failed_fetches: u64,
    /// Average fetch time in milliseconds
    pub avg_fetch_time_ms: u64,
    /// Total fetch time in milliseconds (for accurate average calculation)
    pub total_fetch_time_ms: u64,
}

/// Thread-safe statistics tracker
pub struct StatsTracker {
    stats: Arc<Mutex<Stats>>,
}

impl StatsTracker {
    /// Create a new statistics tracker
    pub fn new() -> Self {
        let stats = Stats {
            start_time: Some(Instant::now()),
            ..Default::default()
        };

        Self {
            stats: Arc::new(Mutex::new(stats)),
        }
    }

    /// Increment total processed count
    pub fn increment_processed(&self) {
        if let Ok(mut stats) = self.stats.lock() {
            stats.total_processed = stats.total_processed.saturating_add(1);
        }
    }

    /// Increment retry attempts
    pub fn increment_retries(&self) {
        if let Ok(mut stats) = self.stats.lock() {
            stats.retry_attempts = stats.retry_attempts.saturating_add(1);
        }
    }

    /// Update source statistics
    ///
    /// Note: Per-source stats are bounded to MAX_SOURCES to prevent unbounded memory growth.
    /// If the limit is reached, stats for new sources are not tracked (but global stats still work).
    pub fn update_source_stats(
        &self,
        source_id: &str,
        current_index: u64,
        tree_size: u64,
        fetch_time: Duration,
    ) {
        if let Ok(mut stats) = self.stats.lock() {
            // Check if we should track this source
            // Either it already exists, or we have room for new sources
            let should_track =
                stats.per_source.contains_key(source_id) || stats.per_source.len() < MAX_SOURCES;

            if !should_track {
                // Skip tracking for new sources when at capacity
                // Global stats (total_processed, etc.) are still updated
                return;
            }

            let source_stats = stats
                .per_source
                .entry(source_id.to_string())
                .or_insert_with(|| SourceStats {
                    source_id: source_id.to_string(),
                    ..Default::default()
                });

            source_stats.current_index = current_index;
            source_stats.tree_size = tree_size;
            source_stats.successful_fetches = source_stats.successful_fetches.saturating_add(1);

            // Update average fetch time using running sum for accuracy
            let new_fetch_ms = u64::try_from(fetch_time.as_millis()).unwrap_or(u64::MAX);
            source_stats.total_fetch_time_ms = source_stats
                .total_fetch_time_ms
                .saturating_add(new_fetch_ms);
            source_stats.avg_fetch_time_ms = source_stats
                .total_fetch_time_ms
                .checked_div(source_stats.successful_fetches)
                .unwrap_or(0);
        }
    }

    /// Increment source certificates processed
    ///
    /// Note: Per-source stats are bounded to MAX_SOURCES. New sources beyond
    /// the limit will not have their per-source stats tracked.
    pub fn increment_source_processed(&self, source_id: &str, count: u64) {
        if let Ok(mut stats) = self.stats.lock() {
            // Only track if source exists or we have capacity
            if let Some(source_stats) = stats.per_source.get_mut(source_id) {
                source_stats.certificates_processed =
                    source_stats.certificates_processed.saturating_add(count);
            } else if stats.per_source.len() < MAX_SOURCES {
                // Create new entry only if under capacity
                let source_stats = stats
                    .per_source
                    .entry(source_id.to_string())
                    .or_insert_with(|| SourceStats {
                        source_id: source_id.to_string(),
                        ..Default::default()
                    });
                source_stats.certificates_processed =
                    source_stats.certificates_processed.saturating_add(count);
            }
        }
    }

    /// Increment source failed fetches
    pub fn increment_source_failures(&self, source_id: &str) {
        if let Ok(mut stats) = self.stats.lock() {
            // Only update existing entries or create new ones if under capacity
            if let Some(source_stats) = stats.per_source.get_mut(source_id) {
                source_stats.failed_fetches = source_stats.failed_fetches.saturating_add(1);
            } else if stats.per_source.len() < MAX_SOURCES {
                let source_stats = stats
                    .per_source
                    .entry(source_id.to_string())
                    .or_insert_with(|| SourceStats {
                        source_id: source_id.to_string(),
                        ..Default::default()
                    });
                source_stats.failed_fetches = source_stats.failed_fetches.saturating_add(1);
            }
        }
    }

    /// Get current statistics snapshot
    pub fn get_snapshot(&self) -> Stats {
        if let Ok(mut stats) = self.stats.lock() {
            // Update processing time
            stats.processing_time_secs = stats
                .start_time
                .map_or(stats.processing_time_secs, |start_time| {
                    start_time.elapsed().as_secs()
                });

            stats.clone()
        } else {
            Stats::default()
        }
    }

    /// Get processing rate (certificates per second)
    pub fn get_processing_rate(&self) -> f64 {
        if let Ok(stats) = self.stats.lock()
            && let Some(start_time) = stats.start_time
        {
            let elapsed_secs = start_time.elapsed().as_secs_f64();
            return processing_rate(stats.total_processed, elapsed_secs);
        }
        0.0
    }

    /// Print statistics to stdout
    pub fn print_stats(&self) {
        print!("{}", self.render_stats());
    }

    /// Print statistics to stderr, keeping stdout a pure JSON-lines stream
    /// when `--ct-json` is active.
    pub fn eprint_stats(&self) {
        eprint!("{}", self.render_stats());
    }

    /// Render the statistics block shown by the CT streaming modes.
    pub fn render_stats(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let snapshot = self.get_snapshot();
        let rate = self.get_processing_rate();

        let _ = writeln!(out, "\n=== CT Logs Streaming Statistics ===");
        let _ = writeln!(out, "Total Processed:      {}", snapshot.total_processed);
        let _ = writeln!(out, "Processing Rate:      {:.2} certs/sec", rate);
        let _ = writeln!(out, "Retry Attempts:       {}", snapshot.retry_attempts);
        let _ = writeln!(
            out,
            "Processing Time:      {} seconds",
            snapshot.processing_time_secs
        );

        if !snapshot.per_source.is_empty() {
            let _ = writeln!(out, "\n=== Per-Source Statistics ===");
            for (source_id, source_stats) in &snapshot.per_source {
                let _ = writeln!(out, "\nSource: {}", source_id);
                let _ = writeln!(
                    out,
                    "  Processed:        {}",
                    source_stats.certificates_processed
                );
                let _ = writeln!(out, "  Current Index:    {}", source_stats.current_index);
                let _ = writeln!(out, "  Tree Size:        {}", source_stats.tree_size);
                let _ = writeln!(
                    out,
                    "  Progress:         {:.2}%",
                    if source_stats.tree_size > 0 {
                        (source_stats.current_index as f64 / source_stats.tree_size as f64) * 100.0
                    } else {
                        0.0
                    }
                );
                let _ = writeln!(
                    out,
                    "  Successful Fetches: {}",
                    source_stats.successful_fetches
                );
                let _ = writeln!(out, "  Failed Fetches:   {}", source_stats.failed_fetches);
                let _ = writeln!(
                    out,
                    "  Avg Fetch Time:   {} ms",
                    source_stats.avg_fetch_time_ms
                );
            }
        }

        let _ = writeln!(out, "\n=====================================\n");
        out
    }
}

fn processing_rate(total_processed: u64, elapsed_secs: f64) -> f64 {
    if elapsed_secs > 0.0 {
        total_processed as f64 / elapsed_secs
    } else {
        0.0
    }
}

impl Default for StatsTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for StatsTracker {
    fn clone(&self) -> Self {
        Self {
            stats: Arc::clone(&self.stats),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stats_tracker_creation() {
        let tracker = StatsTracker::new();
        let snapshot = tracker.get_snapshot();

        assert_eq!(snapshot.total_processed, 0);
        assert_eq!(snapshot.retry_attempts, 0);
        assert!(snapshot.start_time.is_some());
    }

    #[test]
    fn test_increment_counters() {
        let tracker = StatsTracker::new();

        tracker.increment_processed();
        tracker.increment_processed();

        let snapshot = tracker.get_snapshot();
        assert_eq!(snapshot.total_processed, 2);
    }

    #[test]
    fn test_processing_rate() {
        let tracker = StatsTracker::new();

        // Process some items
        for _ in 0..10 {
            tracker.increment_processed();
        }

        let rate = tracker.get_processing_rate();
        assert!(rate >= 0.0);
    }

    #[test]
    fn processing_rate_is_zero_when_no_time_has_elapsed() {
        assert_eq!(processing_rate(10, 0.0), 0.0);
    }

    #[test]
    fn test_source_stats() {
        let tracker = StatsTracker::new();

        tracker.update_source_stats("test-log", 100, 1000, Duration::from_millis(500));
        tracker.increment_source_processed("test-log", 10);

        let snapshot = tracker.get_snapshot();
        assert!(snapshot.per_source.contains_key("test-log"));

        let source_stats = &snapshot.per_source["test-log"];
        assert_eq!(source_stats.current_index, 100);
        assert_eq!(source_stats.tree_size, 1000);
        assert_eq!(source_stats.certificates_processed, 10);
        assert_eq!(source_stats.successful_fetches, 1);
    }

    #[test]
    fn test_clone_tracker() {
        let tracker1 = StatsTracker::new();
        tracker1.increment_processed();

        let tracker2 = tracker1.clone();
        tracker2.increment_processed();

        // Both trackers should share the same stats
        let snapshot = tracker1.get_snapshot();
        assert_eq!(snapshot.total_processed, 2);
    }

    #[test]
    fn test_source_stats_average_and_failures() {
        let tracker = StatsTracker::new();

        tracker.update_source_stats("log-a", 10, 100, Duration::from_millis(100));
        tracker.update_source_stats("log-a", 20, 100, Duration::from_millis(300));
        tracker.increment_source_failures("log-a");
        tracker.increment_retries();

        let snapshot = tracker.get_snapshot();
        let source = &snapshot.per_source["log-a"];
        assert_eq!(source.successful_fetches, 2);
        assert_eq!(source.avg_fetch_time_ms, 200);
        assert_eq!(source.failed_fetches, 1);
        assert_eq!(snapshot.retry_attempts, 1);
    }

    #[test]
    fn test_stats_counters_saturate() {
        let tracker = StatsTracker::new();
        {
            let mut stats = tracker
                .stats
                .lock()
                .expect("stats lock should not be poisoned");
            stats.total_processed = u64::MAX;
            stats.retry_attempts = u64::MAX;
            stats.per_source.insert(
                "log-a".to_string(),
                SourceStats {
                    source_id: "log-a".to_string(),
                    certificates_processed: u64::MAX - 5,
                    successful_fetches: u64::MAX,
                    failed_fetches: u64::MAX,
                    total_fetch_time_ms: u64::MAX - 5,
                    ..Default::default()
                },
            );
        }

        tracker.increment_processed();
        tracker.increment_retries();
        tracker.update_source_stats("log-a", 10, 100, Duration::from_millis(10));
        tracker.increment_source_processed("log-a", 10);
        tracker.increment_source_failures("log-a");

        let snapshot = tracker.get_snapshot();
        let source = &snapshot.per_source["log-a"];
        assert_eq!(snapshot.total_processed, u64::MAX);
        assert_eq!(snapshot.retry_attempts, u64::MAX);
        assert_eq!(source.certificates_processed, u64::MAX);
        assert_eq!(source.successful_fetches, u64::MAX);
        assert_eq!(source.failed_fetches, u64::MAX);
        assert_eq!(source.total_fetch_time_ms, u64::MAX);
    }

    #[test]
    fn test_per_source_tracking_stops_at_capacity_but_existing_sources_continue() {
        let tracker = StatsTracker::new();
        for index in 0..MAX_SOURCES {
            tracker.update_source_stats(
                &format!("log-{index}"),
                index as u64,
                MAX_SOURCES as u64,
                Duration::from_millis(1),
            );
        }

        tracker.update_source_stats("log-0", 7, 10, Duration::from_millis(3));
        tracker.update_source_stats("overflow", 1, 2, Duration::from_millis(1));
        tracker.increment_source_processed("overflow", 1);
        tracker.increment_source_failures("overflow");

        let snapshot = tracker.get_snapshot();
        assert_eq!(snapshot.per_source.len(), MAX_SOURCES);
        assert_eq!(snapshot.per_source["log-0"].successful_fetches, 2);
        assert_eq!(snapshot.per_source["log-0"].current_index, 7);
        assert!(!snapshot.per_source.contains_key("overflow"));
    }

    #[test]
    fn test_source_counters_create_entries_when_capacity_is_available() {
        let tracker = StatsTracker::new();
        tracker.increment_source_processed("log-a", 4);
        tracker.increment_source_failures("log-b");

        let snapshot = tracker.get_snapshot();
        assert_eq!(snapshot.per_source["log-a"].certificates_processed, 4);
        assert_eq!(snapshot.per_source["log-b"].failed_fetches, 1);
    }

    #[test]
    fn test_processing_rate_is_zero_without_a_start_time() {
        let tracker = StatsTracker::new();
        tracker
            .stats
            .lock()
            .expect("stats lock should not be poisoned")
            .start_time = None;
        assert_eq!(tracker.get_processing_rate(), 0.0);
    }

    #[test]
    fn snapshot_and_processing_rate_use_elapsed_runtime() {
        let tracker = StatsTracker::new();
        {
            let mut stats = tracker
                .stats
                .lock()
                .expect("stats lock should be available");
            stats.start_time = Some(Instant::now() - Duration::from_secs(2));
            stats.total_processed = 8;
        }

        assert!(tracker.get_snapshot().processing_time_secs >= 2);
        assert!(tracker.get_processing_rate() > 0.0);
    }

    #[test]
    fn print_stats_handles_empty_and_populated_source_snapshots() {
        let empty = StatsTracker::default();
        empty.print_stats();

        let tracker = StatsTracker::new();
        tracker.increment_processed();
        tracker.increment_retries();
        tracker.update_source_stats("with-tree", 25, 100, Duration::from_millis(8));
        tracker.increment_source_processed("with-tree", 3);
        tracker.increment_source_failures("with-tree");
        tracker.update_source_stats("without-tree", 0, 0, Duration::ZERO);

        let snapshot = tracker.get_snapshot();
        assert_eq!(snapshot.total_processed, 1);
        assert_eq!(snapshot.retry_attempts, 1);
        assert_eq!(snapshot.per_source["with-tree"].certificates_processed, 3);
        assert_eq!(snapshot.per_source["with-tree"].failed_fetches, 1);
        assert_eq!(snapshot.per_source["without-tree"].tree_size, 0);

        tracker.print_stats();
        tracker.eprint_stats();
        let rendered = tracker.render_stats();
        assert!(rendered.starts_with("\n=== CT Logs Streaming Statistics ==="));
        assert!(rendered.contains("Source: with-tree"));
        assert!(rendered.contains("  Progress:         25.00%"));
        assert!(!empty.render_stats().contains("Per-Source"));
    }

    #[test]
    fn poisoned_mutex_returns_empty_stats_and_ignores_updates() {
        let tracker = StatsTracker::new();
        let stats = Arc::clone(&tracker.stats);
        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = stats
                .lock()
                .expect("lock should be acquired before poisoning");
            panic!("poison stats lock");
        }));
        assert!(poison_result.is_err());

        tracker.increment_processed();
        tracker.increment_retries();
        tracker.update_source_stats("log-a", 1, 2, Duration::from_millis(1));
        tracker.increment_source_processed("log-a", 1);
        tracker.increment_source_failures("log-a");

        let snapshot = tracker.get_snapshot();
        assert_eq!(snapshot.total_processed, 0);
        assert!(snapshot.per_source.is_empty());
        assert_eq!(tracker.get_processing_rate(), 0.0);
    }
}
