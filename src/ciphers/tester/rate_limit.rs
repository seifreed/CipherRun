// Pacing for servers that reset cipher probes once a connection rate is
// exceeded (a per-client connection limiter in front of the TLS server), or
// that turn STARTTLS sessions away (`421` past a per-client session limit).

use super::handshake_io::is_session_refusal;
use super::{CipherTestResult, CipherTester, TlsConnectionPool};
use crate::ciphers::CipherSuite;
use crate::protocols::Protocol;
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
pub(crate) use crate::utils::backend_pacer::RateLimitBackoff;
pub(crate) use crate::utils::backend_pacer::{ProbePacer, ResetVerdict};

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
        // Another phase or address already found the client blocked.
        if self.pacer.sessions_blocked() {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cipher_test.sessions_refused", protocol = %protocol, refused_probes = refusals.len() + 1, outcome = "failed", "Server blocks this client's sessions; stopping the cipher enumeration");
            return (0, refusals.len() + 1);
        }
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
        // Lifted for this one probe: while blocked, no connection of the
        // scan reaches the server.
        self.pacer.set_sessions_blocked(false);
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
