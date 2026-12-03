//! Shared timing analysis utilities for vulnerability detection.
//!
//! Provides statistical tools for detecting timing oracles in TLS implementations.
//! Used by both POODLE (Sleeping POODLE variant) and Padding Oracle (CVE-2016-2107) testers.

/// A collection of timing samples with statistical computation.
#[derive(Debug, Clone)]
pub struct TimingSampleSet {
    samples: Vec<f64>,
}

/// Computed statistics for a set of timing samples.
#[derive(Debug, Clone)]
pub struct TimingStatistics {
    pub mean: f64,
    pub median: f64,
    pub p95: f64,
    pub variance: f64,
    pub stddev: f64,
    pub standard_error: f64,
    pub confidence_interval_95: (f64, f64),
    pub coefficient_of_variation: f64,
    pub count: usize,
}

/// Configuration for timing oracle detection, allowing callers
/// to tune thresholds for their specific vulnerability test.
#[derive(Debug, Clone)]
pub struct TimingOracleConfig {
    /// Minimum number of samples required for reliable detection.
    pub min_samples: usize,
    /// Timing difference (ms) above which an oracle may be present.
    pub timing_threshold_ms: f64,
    /// Maximum coefficient of variation for timing to be considered reliable.
    pub cv_max: f64,
    /// Minimum threshold added to statistical significance check (ms).
    /// For some tests this equals `timing_threshold_ms`; for others it's lower.
    pub significance_base_ms: f64,
}

/// Result of a timing oracle detection analysis.
#[derive(Debug, Clone)]
pub struct TimingOracleResult {
    pub oracle_detected: bool,
    pub timing_reliable: bool,
    pub statistically_significant: bool,
    pub timing_diff_ms: f64,
    pub difference_standard_error_ms: f64,
    pub difference_confidence_interval_95_ms: (f64, f64),
    pub valid_stats: TimingStatistics,
    pub invalid_stats: TimingStatistics,
}

impl TimingSampleSet {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            samples: Vec::with_capacity(capacity),
        }
    }

    pub fn push(&mut self, sample: f64) {
        self.samples.push(sample);
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Compute descriptive statistics and a normal-approximation confidence interval.
    /// Returns `None` if the sample set is empty.
    pub fn compute_statistics(&self) -> Option<TimingStatistics> {
        if self.samples.is_empty() {
            return None;
        }

        let count = self.samples.len();
        let mean = self.samples.iter().sum::<f64>() / count as f64;

        let mut sorted = self.samples.clone();
        sorted.sort_by(f64::total_cmp);
        let median = if count.is_multiple_of(2) {
            (sorted[count / 2 - 1] + sorted[count / 2]) / 2.0
        } else {
            sorted[count / 2]
        };
        let p95 = sorted[((count as f64 * 0.95).ceil() as usize).saturating_sub(1)];

        let variance = self.samples.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / count as f64;
        let stddev = variance.sqrt();
        let sample_variance = if count > 1 {
            self.samples.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / (count - 1) as f64
        } else {
            0.0
        };
        let standard_error = (sample_variance / count as f64).sqrt();
        let margin = 1.96 * standard_error;

        let coefficient_of_variation = if mean > 0.0 { stddev / mean } else { f64::MAX };

        Some(TimingStatistics {
            mean,
            median,
            p95,
            variance,
            stddev,
            standard_error,
            confidence_interval_95: (mean - margin, mean + margin),
            coefficient_of_variation,
            count,
        })
    }
}

/// Analyze two sets of timing samples (valid vs invalid) to detect a timing oracle.
///
/// Uses statistical significance testing: the timing difference must exceed
/// the 95% confidence margin plus `significance_base_ms`, and the coefficient of variation
/// must be below `cv_max` for measurements to be considered reliable.
pub fn detect_timing_oracle(
    valid: &TimingSampleSet,
    invalid: &TimingSampleSet,
    config: &TimingOracleConfig,
) -> Option<TimingOracleResult> {
    let valid_stats = valid.compute_statistics()?;
    let invalid_stats = invalid.compute_statistics()?;

    let min_samples = valid_stats.count.min(invalid_stats.count);
    if min_samples < config.min_samples {
        return None;
    }

    let timing_diff = (valid_stats.mean - invalid_stats.mean).abs();

    let timing_reliable = valid_stats.coefficient_of_variation < config.cv_max
        && invalid_stats.coefficient_of_variation < config.cv_max;

    let difference_standard_error = valid_stats
        .standard_error
        .hypot(invalid_stats.standard_error);
    let margin = 1.96 * difference_standard_error;
    let statistically_significant = timing_diff > margin + config.significance_base_ms;

    let exceeds_threshold = timing_diff > config.timing_threshold_ms;

    let oracle_detected = timing_reliable && exceeds_threshold && statistically_significant;

    Some(TimingOracleResult {
        oracle_detected,
        timing_reliable,
        statistically_significant,
        timing_diff_ms: timing_diff,
        difference_standard_error_ms: difference_standard_error,
        difference_confidence_interval_95_ms: (
            (timing_diff - margin).max(0.0),
            timing_diff + margin,
        ),
        valid_stats,
        invalid_stats,
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn oracle_config() -> TimingOracleConfig {
        TimingOracleConfig {
            min_samples: 5,
            timing_threshold_ms: 15.0,
            cv_max: 0.5,
            significance_base_ms: 10.0,
        }
    }

    #[test]
    fn test_empty_sample_set() {
        let mut set = TimingSampleSet::with_capacity(10);
        assert!(set.compute_statistics().is_none());
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);

        set.push(1.0);
        assert_eq!(set.len(), 1);
        assert!(!set.is_empty());
    }

    #[test]
    fn test_single_sample() {
        let mut set = TimingSampleSet::with_capacity(10);
        set.push(5.0);
        let stats = set.compute_statistics().unwrap();
        assert_eq!(stats.mean, 5.0);
        assert_eq!(stats.median, 5.0);
        assert_eq!(stats.p95, 5.0);
        assert_eq!(stats.variance, 0.0);
        assert_eq!(stats.stddev, 0.0);
        assert_eq!(stats.count, 1);
    }

    #[test]
    fn test_known_statistics() {
        let mut set = TimingSampleSet::with_capacity(5);
        for v in [10.0, 20.0, 30.0, 40.0, 50.0] {
            set.push(v);
        }
        let stats = set.compute_statistics().unwrap();
        assert!((stats.mean - 30.0).abs() < 1e-10);
        assert!((stats.median - 30.0).abs() < 1e-10);
        assert!((stats.p95 - 50.0).abs() < 1e-10);
        assert!((stats.standard_error - 50.0_f64.sqrt()).abs() < 1e-10);
        assert!((stats.confidence_interval_95.0 - 16.14070708874367).abs() < 1e-10);
        assert!((stats.confidence_interval_95.1 - 43.85929291125633).abs() < 1e-10);
        assert!((stats.variance - 200.0).abs() < 1e-10);
        assert!((stats.stddev - 200.0_f64.sqrt()).abs() < 1e-10);
        assert_eq!(stats.count, 5);
    }

    #[test]
    fn test_detect_oracle_clear_difference() {
        let mut valid = TimingSampleSet::with_capacity(10);
        let mut invalid = TimingSampleSet::with_capacity(10);

        // Valid: consistently ~10ms, Invalid: consistently ~50ms
        for _ in 0..10 {
            valid.push(10.0);
            invalid.push(50.0);
        }

        let config = oracle_config();

        let result = detect_timing_oracle(&valid, &invalid, &config).unwrap();
        assert!(result.oracle_detected);
        assert!(result.timing_reliable);
        assert!((result.timing_diff_ms - 40.0).abs() < 1e-10);
        assert_eq!(result.difference_standard_error_ms, 0.0);
        assert_eq!(result.difference_confidence_interval_95_ms, (40.0, 40.0));
    }

    #[test]
    fn test_detect_oracle_no_difference() {
        let mut valid = TimingSampleSet::with_capacity(10);
        let mut invalid = TimingSampleSet::with_capacity(10);

        for _ in 0..10 {
            valid.push(10.0);
            invalid.push(10.5);
        }

        let config = oracle_config();

        let result = detect_timing_oracle(&valid, &invalid, &config).unwrap();
        assert!(!result.oracle_detected);
    }

    #[test]
    fn test_detect_oracle_high_variance() {
        let mut valid = TimingSampleSet::with_capacity(10);
        let mut invalid = TimingSampleSet::with_capacity(10);

        // High variance data — CV will exceed threshold
        for v in [1.0, 100.0, 1.0, 100.0, 1.0, 100.0, 1.0, 100.0, 1.0, 100.0] {
            valid.push(v);
        }
        for v in [
            50.0, 150.0, 50.0, 150.0, 50.0, 150.0, 50.0, 150.0, 50.0, 150.0,
        ] {
            invalid.push(v);
        }

        let config = oracle_config();

        let result = detect_timing_oracle(&valid, &invalid, &config).unwrap();
        assert!(!result.timing_reliable);
        assert!(!result.oracle_detected);
    }

    #[test]
    fn test_insufficient_samples_returns_none() {
        let mut valid = TimingSampleSet::with_capacity(10);
        let mut invalid = TimingSampleSet::with_capacity(10);

        for _ in 0..3 {
            valid.push(10.0);
            invalid.push(50.0);
        }

        let config = oracle_config();

        assert!(detect_timing_oracle(&valid, &invalid, &config).is_none());
    }
}
