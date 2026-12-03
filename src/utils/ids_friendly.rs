// IDS-friendly mode - Slower scanning to avoid triggering IDS/IPS
// Implements delays, rate limiting, and randomization

use rand::RngExt;
use std::time::Duration;
use tokio::time::sleep;

/// IDS-friendly configuration
#[derive(Debug, Clone)]
pub struct IdsFriendlyConfig {
    /// Minimum delay between requests (milliseconds)
    pub min_delay_ms: u64,
    /// Maximum delay between requests (milliseconds)
    pub max_delay_ms: u64,
    /// Use randomized delays
    pub randomize: bool,
    /// Maximum requests per minute
    pub max_requests_per_minute: usize,
}

impl Default for IdsFriendlyConfig {
    fn default() -> Self {
        Self {
            min_delay_ms: 1000, // 1 second minimum
            max_delay_ms: 3000, // 3 seconds maximum
            randomize: true,
            max_requests_per_minute: 20,
        }
    }
}

impl IdsFriendlyConfig {
    /// Create a new IDS-friendly configuration
    pub fn new(min_delay_ms: u64, max_delay_ms: u64) -> Self {
        Self {
            min_delay_ms,
            max_delay_ms,
            randomize: true,
            max_requests_per_minute: 20,
        }
    }

    /// Conservative preset (very slow, minimal IDS risk)
    pub fn conservative() -> Self {
        Self {
            min_delay_ms: 3000,  // 3 seconds
            max_delay_ms: 10000, // 10 seconds
            randomize: true,
            max_requests_per_minute: 6,
        }
    }

    /// Moderate preset (balanced speed/stealth)
    pub fn moderate() -> Self {
        Self {
            min_delay_ms: 500,  // 0.5 seconds
            max_delay_ms: 2000, // 2 seconds
            randomize: true,
            max_requests_per_minute: 30,
        }
    }

    /// Aggressive preset (faster, higher IDS risk)
    pub fn aggressive() -> Self {
        Self {
            min_delay_ms: 100, // 0.1 seconds
            max_delay_ms: 500, // 0.5 seconds
            randomize: true,
            max_requests_per_minute: 60,
        }
    }
}

/// IDS-friendly rate limiter
pub struct IdsFriendlyLimiter {
    config: IdsFriendlyConfig,
    request_count: usize,
    last_reset: std::time::Instant,
}

impl IdsFriendlyLimiter {
    /// Create a new IDS-friendly rate limiter
    pub fn new(config: IdsFriendlyConfig) -> Self {
        Self {
            config,
            request_count: 0,
            last_reset: std::time::Instant::now(),
        }
    }

    /// Wait before making next request
    pub async fn wait(&mut self) {
        // Check if we need to reset the counter
        if self.last_reset.elapsed() >= Duration::from_secs(60) {
            self.request_count = 0;
            self.last_reset = std::time::Instant::now();
        }

        // Check if we've exceeded the rate limit
        if self.request_count >= self.config.max_requests_per_minute {
            // Wait until the minute is up
            let elapsed = self.last_reset.elapsed();
            let wait_time = Duration::from_secs(60).saturating_sub(elapsed);
            sleep(wait_time).await;
            self.request_count = 0;
            self.last_reset = std::time::Instant::now();
        }

        // Apply delay. Normalize the bounds so an inverted (min > max) config
        // cannot panic `random_range` on an empty range.
        let delay_ms = if self.config.randomize {
            let lo = self.config.min_delay_ms.min(self.config.max_delay_ms);
            let hi = self.config.min_delay_ms.max(self.config.max_delay_ms);
            let mut rng = rand::rng();
            rng.random_range(lo..=hi)
        } else {
            self.config.min_delay_ms
        };

        sleep(Duration::from_millis(delay_ms)).await;

        self.request_count += 1;
    }

    /// Get remaining requests in current minute
    pub fn remaining_requests(&self) -> usize {
        self.config
            .max_requests_per_minute
            .saturating_sub(self.request_count)
    }

    /// Check if rate limit would be exceeded
    pub fn would_exceed_limit(&self) -> bool {
        self.request_count >= self.config.max_requests_per_minute
            && self.last_reset.elapsed() < Duration::from_secs(60)
    }
}

/// Apply randomized delay (jitter)
pub async fn random_delay(min_ms: u64, max_ms: u64) {
    // Normalize bounds so an inverted (min > max) call cannot panic on an
    // empty range.
    let (lo, hi) = (min_ms.min(max_ms), min_ms.max(max_ms));
    let mut rng = rand::rng();
    let delay_ms = rng.random_range(lo..=hi);
    sleep(Duration::from_millis(delay_ms)).await;
}

/// Apply fixed delay
pub async fn fixed_delay(ms: u64) {
    sleep(Duration::from_millis(ms)).await;
}

/// Randomize order of items (to avoid predictable scanning patterns)
pub fn randomize_order<T>(items: &mut [T]) {
    use rand::seq::SliceRandom;
    let mut rng = rand::rng();
    items.shuffle(&mut rng);
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_config_presets() {
        let conservative = IdsFriendlyConfig::conservative();
        assert!(conservative.min_delay_ms >= 3000);

        let moderate = IdsFriendlyConfig::moderate();
        assert!(moderate.min_delay_ms >= 500);

        let aggressive = IdsFriendlyConfig::aggressive();
        assert!(aggressive.min_delay_ms >= 100);
    }

    #[test]
    fn test_limiter_tracking() {
        let config = IdsFriendlyConfig::default();
        let limiter = IdsFriendlyLimiter::new(config);
        assert_eq!(limiter.request_count, 0);
        assert_eq!(limiter.remaining_requests(), 20);
    }

    #[test]
    fn test_remaining_requests_saturates() {
        let mut limiter = IdsFriendlyLimiter::new(IdsFriendlyConfig {
            max_requests_per_minute: 1,
            ..Default::default()
        });
        limiter.request_count = 5;
        assert_eq!(limiter.remaining_requests(), 0);
        assert!(limiter.would_exceed_limit());
    }

    #[tokio::test]
    async fn test_wait_with_inverted_delay_bounds_does_not_panic() {
        // min > max must not panic random_range on an empty range.
        let mut limiter = IdsFriendlyLimiter::new(IdsFriendlyConfig {
            min_delay_ms: 0,
            max_delay_ms: 0,
            randomize: true,
            max_requests_per_minute: 20,
        });
        limiter.config.min_delay_ms = 10;
        limiter.config.max_delay_ms = 1;
        limiter.wait().await;
        assert_eq!(limiter.request_count, 1);
    }

    #[tokio::test]
    async fn test_random_delay_with_inverted_bounds_does_not_panic() {
        random_delay(10, 1).await;
    }

    #[test]
    fn test_randomize_order() {
        let mut items = vec![1, 2, 3, 4, 5];
        let original = items.clone();
        randomize_order(&mut items);
        // Items should still contain same elements
        assert_eq!(items.len(), original.len());
        for item in &original {
            assert!(items.contains(item));
        }
    }

    #[test]
    fn test_would_exceed_limit_cases() {
        for (max_requests_per_minute, count, last_reset, expected) in [
            (2, 2, Instant::now(), true),
            (1, 1, Instant::now() - Duration::from_secs(61), false),
        ] {
            let mut limiter = IdsFriendlyLimiter::new(IdsFriendlyConfig {
                max_requests_per_minute,
                ..Default::default()
            });
            limiter.request_count = count;
            limiter.last_reset = last_reset;
            assert_eq!(limiter.would_exceed_limit(), expected);
        }
    }

    #[test]
    fn test_config_new_sets_defaults() {
        let config = IdsFriendlyConfig::new(150, 250);
        assert_eq!(config.min_delay_ms, 150);
        assert_eq!(config.max_delay_ms, 250);
        assert!(config.randomize);
        assert_eq!(config.max_requests_per_minute, 20);
    }

    #[test]
    fn test_aggressive_preset_limits() {
        let aggressive = IdsFriendlyConfig::aggressive();
        assert_eq!(aggressive.max_requests_per_minute, 60);
        assert!(aggressive.min_delay_ms <= aggressive.max_delay_ms);
    }

    #[test]
    fn test_remaining_requests_cases() {
        for (max_requests_per_minute, request_count, expected) in [(1, 5, 0), (5, 4, 1)] {
            let mut limiter = IdsFriendlyLimiter::new(IdsFriendlyConfig {
                max_requests_per_minute,
                ..Default::default()
            });
            limiter.request_count = request_count;
            assert_eq!(limiter.remaining_requests(), expected);
        }
    }

    #[tokio::test]
    async fn test_wait_resets_expired_window_and_uses_fixed_delay() {
        let mut limiter = IdsFriendlyLimiter::new(IdsFriendlyConfig {
            min_delay_ms: 0,
            max_delay_ms: 0,
            randomize: false,
            max_requests_per_minute: 20,
        });
        limiter.request_count = 5;
        limiter.last_reset = Instant::now() - Duration::from_secs(61);

        limiter.wait().await;

        assert_eq!(limiter.request_count, 1);
        assert_eq!(limiter.remaining_requests(), 19);
    }

    #[tokio::test]
    async fn test_wait_at_rate_limit_waits_until_window_expires() {
        let mut limiter = IdsFriendlyLimiter::new(IdsFriendlyConfig {
            min_delay_ms: 0,
            max_delay_ms: 0,
            randomize: false,
            max_requests_per_minute: 1,
        });
        limiter.request_count = 1;
        limiter.last_reset = Instant::now() - Duration::from_millis(59_999);
        let old_reset = limiter.last_reset;

        limiter.wait().await;

        assert_eq!(limiter.request_count, 1);
        assert_eq!(limiter.remaining_requests(), 0);
        assert!(limiter.last_reset > old_reset);
        assert!(limiter.would_exceed_limit());
    }

    #[tokio::test]
    async fn test_fixed_delay_accepts_zero() {
        fixed_delay(0).await;
    }
}
