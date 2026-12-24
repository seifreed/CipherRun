// Pacing for servers that reset cipher probes once a connection rate is
// exceeded (a per-client connection limiter in front of the TLS server).

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// How the enumeration slows down once resets are confirmed to be throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateLimitBackoff {
    /// Wait after a burst of resets before probing again: long enough for a
    /// limiter counting connections over a ten-second window to forget them.
    pub(crate) cooldown: Duration,
    /// Gap between probe starts the first time throttling is confirmed.
    pub(crate) initial_interval: Duration,
    /// Slowest pace the enumeration goes down to.
    pub(crate) max_interval: Duration,
}

impl Default for RateLimitBackoff {
    fn default() -> Self {
        Self {
            cooldown: Duration::from_secs(10),
            initial_interval: Duration::from_millis(250),
            max_interval: Duration::from_secs(2),
        }
    }
}

/// Whether connection resets during this scan's cipher probes are the
/// server's connection-rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetVerdict {
    Unknown,
    /// A reset suite answered after a cooldown: the resets were throttling.
    Throttling,
    /// A reset suite was reset again after a cooldown: the server resets that
    /// hello itself, so the resets stay failed probes.
    Deterministic,
}

#[derive(Debug)]
struct PacerState {
    interval: Duration,
    next_start: Option<Instant>,
    verdict: ResetVerdict,
}

/// Shared by every protocol a tester enumerates (the limiter counts all of
/// this client's connections), so a pace found for TLS 1.2 also applies to
/// the TLS 1.3 probes that follow.
#[derive(Debug, Clone)]
pub(crate) struct ProbePacer {
    backoff: RateLimitBackoff,
    state: Arc<Mutex<PacerState>>,
}

impl ProbePacer {
    pub(crate) fn new(backoff: RateLimitBackoff) -> Self {
        Self {
            backoff,
            state: Arc::new(Mutex::new(PacerState {
                interval: Duration::ZERO,
                next_start: None,
                verdict: ResetVerdict::Unknown,
            })),
        }
    }

    pub(crate) fn backoff(&self) -> RateLimitBackoff {
        self.backoff
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PacerState> {
        crate::utils::adaptive::lock_mutex(&self.state)
    }

    #[cfg(test)]
    pub(crate) fn interval(&self) -> Duration {
        self.lock().interval
    }

    pub(crate) fn verdict(&self) -> ResetVerdict {
        self.lock().verdict
    }

    pub(crate) fn set_verdict(&self, verdict: ResetVerdict) {
        self.lock().verdict = verdict;
    }

    /// Halve the probe rate (first step: the initial interval), capped at
    /// the slowest pace. Returns the new interval.
    pub(crate) fn slow_down(&self) -> Duration {
        let mut state = self.lock();
        state.interval = state
            .interval
            .saturating_mul(2)
            .max(self.backoff.initial_interval)
            .min(self.backoff.max_interval);
        state.interval
    }

    /// Wait for this probe's start slot. Without throttling the interval is
    /// zero and probes start at once.
    pub(crate) async fn wait_turn(&self) {
        let start = {
            let mut state = self.lock();
            if state.interval.is_zero() {
                return;
            }
            let now = Instant::now();
            let start = state.next_start.map_or(now, |next| next.max(now));
            state.next_start = Some(start + state.interval);
            start
        };
        tokio::time::sleep_until(start).await;
    }
}

/// A probe the server ended with a TCP reset (or whose write hit the reset).
pub(crate) fn is_connection_reset(error: &crate::TlsError) -> bool {
    matches!(
        error,
        crate::TlsError::IoError { source } if matches!(
            source.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
        )
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_down_doubles_from_the_initial_interval_up_to_the_cap() {
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::ZERO,
            initial_interval: Duration::from_millis(250),
            max_interval: Duration::from_millis(600),
        });
        assert_eq!(pacer.interval(), Duration::ZERO);
        assert_eq!(pacer.slow_down(), Duration::from_millis(250));
        assert_eq!(pacer.slow_down(), Duration::from_millis(500));
        assert_eq!(pacer.slow_down(), Duration::from_millis(600));
        assert_eq!(pacer.verdict(), ResetVerdict::Unknown);
        pacer.set_verdict(ResetVerdict::Throttling);
        assert_eq!(pacer.clone().verdict(), ResetVerdict::Throttling);
        assert_eq!(
            RateLimitBackoff::default().cooldown,
            Duration::from_secs(10)
        );
    }

    #[tokio::test]
    async fn wait_turn_spaces_probe_starts_by_the_interval() {
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::ZERO,
            initial_interval: Duration::from_millis(40),
            max_interval: Duration::from_millis(40),
        });
        let started = Instant::now();
        pacer.wait_turn().await;
        assert!(started.elapsed() < Duration::from_millis(40));
        pacer.slow_down();
        for _ in 0..3 {
            pacer.wait_turn().await;
        }
        assert!(started.elapsed() >= Duration::from_millis(80));
    }

    #[test]
    fn only_reset_style_io_errors_are_connection_resets() {
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::BrokenPipe,
        ] {
            assert!(is_connection_reset(&std::io::Error::from(kind).into()));
        }
        assert!(!is_connection_reset(
            &std::io::Error::from(std::io::ErrorKind::TimedOut).into()
        ));
        assert!(!is_connection_reset(&crate::TlsError::Other(
            "connection reset".to_string()
        )));
    }
}
