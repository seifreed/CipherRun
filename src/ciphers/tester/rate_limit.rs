// Pacing for servers that reset cipher probes once a connection rate is
// exceeded (a per-client connection limiter in front of the TLS server), or
// that turn STARTTLS sessions away (`421` past a per-client session limit).

use super::handshake_io::is_session_refusal;
use super::{CipherTestResult, CipherTester, TlsConnectionPool};
use crate::ciphers::CipherSuite;
use crate::protocols::Protocol;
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
    /// Second wait before a server that still turns sessions away is taken
    /// to block the client: Postfix counts its per-client rate limits
    /// (`smtpd_client_new_tls_session_rate_limit`, `454 too many new TLS
    /// sessions`) over `anvil_rate_time_unit`, 60 s by default.
    pub(crate) rate_window: Duration,
}

impl Default for RateLimitBackoff {
    fn default() -> Self {
        Self {
            cooldown: Duration::from_secs(10),
            initial_interval: Duration::from_millis(250),
            max_interval: Duration::from_secs(2),
            rate_window: Duration::from_secs(60),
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
    /// The server still turned sessions away after a cooldown.
    sessions_blocked: bool,
    /// Most probes run at once since the server turned sessions away for
    /// exceeding its per-client limit.
    session_cap: usize,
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
                sessions_blocked: false,
                session_cap: usize::MAX,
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

    pub(crate) fn sessions_blocked(&self) -> bool {
        self.lock().sessions_blocked
    }

    pub(super) fn set_sessions_blocked(&self, blocked: bool) {
        self.lock().sessions_blocked = blocked;
    }

    /// Concurrency limit for the rest of the scan: growing back past a
    /// level the server refused would only trip its session limit again.
    pub(crate) fn session_cap(&self) -> usize {
        self.lock().session_cap
    }

    pub(crate) fn cap_sessions(&self, concurrency: usize) {
        let mut state = self.lock();
        state.session_cap = state.session_cap.min(concurrency.max(1));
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

impl CipherTester {
    /// Probes the server turned away in their STARTTLS exchange, before the
    /// ClientHello: a `421` past a per-client session limit (Postfix
    /// `smtpd_client_connection_count_limit`, Exim `smtp_accept_max_per_host`),
    /// a `454` TLS session rate limit, or a greeting that never came. None of
    /// them says anything about the suite. After a cooldown one of them is
    /// probed again: if the server takes the session, the refusals were
    /// throttling and are retried at a slower pace (the caller also lowers
    /// the concurrency); if it turns the session away again, and once more
    /// after the server's rate window, the client is blocked and every further probe would only be refused too (or, on a
    /// tarpit, wait out its timeout and extend the block), so the
    /// enumeration stops. Returns (requeued, failed).
    pub(super) async fn settle_session_refusals(
        &self,
        connection_pool: &Option<Arc<TlsConnectionPool>>,
        protocol: Protocol,
        mut refusals: Vec<CipherSuite>,
        results: &mut Vec<CipherTestResult>,
        retry_queue: &mut Vec<CipherSuite>,
    ) -> (usize, usize) {
        let Some(control) = refusals.pop() else {
            return (0, 0);
        };
        let backoff = self.pacer.backoff();
        let pool = connection_pool.as_ref();
        let mut outcome = self
            .probe_after(backoff.cooldown, &control, protocol, pool)
            .await;
        if outcome.as_ref().is_err_and(is_session_refusal) {
            outcome = self
                .probe_after(backoff.rate_window, &control, protocol, pool)
                .await;
        }
        let failed_control = match outcome {
            Err(error) if is_session_refusal(&error) => {
                self.pacer.set_sessions_blocked(true);
                #[rustfmt::skip]
                tracing::warn!(event_name = "cipher_test.sessions_refused", protocol = %protocol, refused_probes = refusals.len() + 1, error_code = error.observability_code(), error = %error, outcome = "failed", "Server still turns sessions away after a cooldown; stopping the cipher enumeration");
                return (0, refusals.len() + 1);
            }
            Ok((supported, handshake_time_ms)) => {
                results.push(CipherTestResult {
                    cipher: control,
                    supported,
                    protocol,
                    server_preference: None,
                    handshake_time_ms,
                });
                0
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "cipher_test.failed", error_type = "handshake", error_code = error.observability_code(), error = %error, "Cipher test failed");
                1
            }
        };
        let interval = self.pacer.slow_down();
        #[rustfmt::skip]
        tracing::warn!(event_name = "cipher_test.sessions_throttled", protocol = %protocol, refused_probes = refusals.len() + 1, probe_interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX), outcome = "retrying", "Server turned sessions away and took one after a cooldown; pacing cipher probes and retrying the refused suites");
        let requeued = refusals.len();
        retry_queue.extend(refusals);
        (requeued, failed_control)
    }

    async fn probe_after(
        &self,
        wait: Duration,
        control: &CipherSuite,
        protocol: Protocol,
        pool: Option<&Arc<TlsConnectionPool>>,
    ) -> crate::Result<(bool, Option<u64>)> {
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_test.session_refusal.cooldown", protocol = %protocol, control_cipher = %control.hexcode, cooldown_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX), "Server turned cipher probe sessions away; waiting before probing again");
        tokio::time::sleep(wait).await;
        self.test_cipher_handshake_only(control, protocol, pool)
            .await
    }

    /// A protocol enumerated after the server blocked this client starts
    /// with one probe: if the server still turns the session away, the
    /// protocol is not probed further. The probed suite stays queued.
    pub(super) async fn sessions_still_blocked(
        &self,
        connection_pool: &Option<Arc<TlsConnectionPool>>,
        protocol: Protocol,
        cipher_queue: &[CipherSuite],
    ) -> bool {
        let Some(control) = cipher_queue.last() else {
            return false;
        };
        let outcome = self
            .test_cipher_handshake_only(control, protocol, connection_pool.as_ref())
            .await;
        let blocked = outcome.as_ref().is_err_and(is_session_refusal);
        self.pacer.set_sessions_blocked(blocked);
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_test.sessions_blocked.check", protocol = %protocol, blocked, unprobed_suites = if blocked { cipher_queue.len() } else { 0 }, "Checked whether the server still turns cipher probe sessions away");
        blocked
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
            rate_window: Duration::ZERO,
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
        assert_eq!(
            RateLimitBackoff::default().rate_window,
            Duration::from_secs(60)
        );
    }

    #[tokio::test]
    async fn wait_turn_spaces_probe_starts_by_the_interval() {
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::ZERO,
            initial_interval: Duration::from_millis(40),
            max_interval: Duration::from_millis(40),
            rate_window: Duration::ZERO,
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
