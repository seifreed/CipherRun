// Retry utilities - Exponential backoff and retry logic for network operations
//
// This module provides configurable retry logic with exponential backoff for handling
// transient network failures. It distinguishes between retriable errors (e.g., connection
// timeouts, connection resets) and non-retriable errors (e.g., connection refused, DNS failures).

use crate::Result;
use crate::error::TlsError;
use crate::utils::adaptive::AdaptiveController;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Configuration for retry behavior with exponential backoff.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use cipherrun::utils::retry::RetryConfig;
///
/// let config = RetryConfig {
///     max_retries: 3,
///     initial_backoff: Duration::from_millis(100),
///     max_backoff: Duration::from_secs(5),
///     adaptive: None,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct RetryConfig {
    /// Maximum number of retry attempts before giving up.
    /// Default: 3
    pub max_retries: usize,

    /// Initial backoff duration for the first retry.
    /// Subsequent retries will use exponential backoff (doubled each time).
    /// Default: 100ms
    pub initial_backoff: Duration,

    /// Maximum backoff duration to prevent excessive delays.
    /// Default: 5 seconds
    pub max_backoff: Duration,

    /// Optional adaptive controller for dynamic backoff/timeouts.
    pub adaptive: Option<Arc<AdaptiveController>>,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(5),
            adaptive: None,
        }
    }
}

impl RetryConfig {
    /// Create a new retry configuration with custom values.
    pub fn new(max_retries: usize, initial_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            max_retries,
            initial_backoff,
            max_backoff,
            adaptive: None,
        }
    }

    /// Create a configuration with no retries (fail immediately on error).
    pub fn no_retry() -> Self {
        Self {
            max_retries: 0,
            initial_backoff: Duration::from_millis(0),
            max_backoff: Duration::from_millis(0),
            adaptive: None,
        }
    }

    /// Create a configuration optimized for fast scans with minimal retries.
    pub fn fast() -> Self {
        Self {
            max_retries: 1,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(500),
            adaptive: None,
        }
    }

    /// Create a configuration optimized for unstable networks with more retries.
    pub fn robust() -> Self {
        Self {
            max_retries: 5,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(10),
            adaptive: None,
        }
    }

    /// Attach an adaptive controller to this config.
    pub fn with_adaptive(mut self, adaptive: Arc<AdaptiveController>) -> Self {
        self.adaptive = Some(adaptive);
        self
    }
}

/// Retry an async operation with exponential backoff.
///
/// This function will retry the given operation up to `max_retries` times,
/// using exponential backoff between attempts. It distinguishes between
/// retriable and non-retriable errors to avoid unnecessary retries.
///
/// # Retriable vs Non-Retriable Errors
///
/// **Retriable errors** (transient failures that may succeed on retry):
/// - Connection timeout (network congestion, temporary unavailability)
/// - Connection reset by peer (server temporarily overwhelmed)
/// - Connection aborted (interrupted by network issues)
/// - Broken pipe (connection lost mid-operation)
/// - Network unreachable (temporary routing issues)
/// - Host unreachable (temporary network partition)
///
/// **Non-retriable errors** (permanent failures that won't succeed on retry):
/// - Connection refused (service not running or firewall blocking)
/// - DNS resolution failure (hostname doesn't exist)
/// - Invalid DNS name (malformed hostname)
/// - Invalid input (programming error)
/// - Address not available (invalid bind address)
/// - Permission denied (firewall or OS policy)
///
/// # Arguments
///
/// * `config` - Retry configuration controlling behavior
/// * `operation` - Async closure that returns a `Result<T>`
///
/// # Returns
///
/// Returns the result of the operation if it succeeds within the retry limit,
/// or the last error if all retries are exhausted.
///
/// # Examples
///
/// ```no_run
/// use std::time::Duration;
/// use cipherrun::utils::retry::{RetryConfig, retry_with_backoff};
/// use tokio::net::TcpStream;
/// use std::net::SocketAddr;
///
/// # async fn example() -> cipherrun::Result<()> {
/// let config = RetryConfig::default();
/// let addr: SocketAddr = "192.0.2.1:443".parse().expect("valid socket address");
///
/// let stream = retry_with_backoff(&config, || async {
///     TcpStream::connect(addr).await.map_err(Into::into)
/// }).await?;
/// # Ok(())
/// # }
/// ```
pub async fn retry_with_backoff<F, Fut, T>(config: &RetryConfig, operation: F) -> Result<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut retries = 0;
    let started = Instant::now();
    let mut backoff = config
        .adaptive
        .as_ref()
        .map(|a| a.backoff())
        .unwrap_or(config.initial_backoff);

    loop {
        match operation().await {
            Ok(result) => {
                if retries > 0 {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "retry.recovered", retry_count = retries, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "success", "Operation recovered after retries");
                }
                if let Some(adaptive) = &config.adaptive {
                    adaptive.on_success();
                }
                return Ok(result);
            }
            Err(e) => {
                // Check if we should retry this error
                if !is_retriable(&e) {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "retry.skipped", attempts = retries, reason = "non_retriable", error_type = "TlsError", error_code = e.observability_code(), "Retry skipped");
                    if let Some(adaptive) = &config.adaptive {
                        adaptive.on_non_retryable_error();
                    }
                    return Err(e);
                }

                // Check if we've exhausted retries
                if retries >= config.max_retries {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "retry.exhausted", attempts = retries, max_attempts = config.max_retries, error_type = "TlsError", error_code = e.observability_code(), "Retry attempts exhausted");
                    return Err(e);
                }

                // Log retry attempt
                retries += 1;
                #[rustfmt::skip]
                tracing::warn!(event_name = "retry.attempt", attempt = retries, max_retries = config.max_retries, backoff_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX), error_type = "TlsError", error_code = e.observability_code(), outcome = "retrying", "Retrying transient operation");

                if let Some(adaptive) = &config.adaptive {
                    if is_timeout_error(&e) {
                        adaptive.on_timeout();
                    } else {
                        adaptive.on_retryable_error();
                    }
                }

                // Wait with current backoff
                tokio::time::sleep(backoff).await;

                // Calculate next backoff (exponential with cap)
                let max_backoff = config
                    .adaptive
                    .as_ref()
                    .map(|a| a.max_backoff())
                    .unwrap_or(config.max_backoff);
                backoff = next_backoff(backoff, max_backoff);
            }
        }
    }
}

fn next_backoff(backoff: Duration, max_backoff: Duration) -> Duration {
    std::cmp::min(backoff.checked_mul(2).unwrap_or(max_backoff), max_backoff)
}

/// Determine if an error should be retried.
///
/// This function analyzes the error to determine if it represents a transient
/// failure that might succeed on retry, or a permanent failure that will not.
///
/// # Error Classification Strategy
///
/// 1. **IO Errors**: Analyzed by error kind
///    - Retriable: TimedOut, ConnectionReset, ConnectionAborted, BrokenPipe,
///      NetworkUnreachable, HostUnreachable
///    - Non-retriable: ConnectionRefused, NotFound, PermissionDenied, AddrNotAvailable
///
/// 2. **String-based analysis**: For errors without structured types, we examine
///    the error message for known patterns:
///    - Timeout indicators: "timeout", "timed out", "deadline"
///    - Reset indicators: "reset", "connection reset"
///    - Refusal indicators: "refused", "connection refused"
///    - DNS failures: "failed to lookup", "name or service not known"
///
/// # Arguments
///
/// * `error` - The error to analyze
///
/// # Returns
///
/// `true` if the error is retriable, `false` otherwise
fn is_retriable(error: &TlsError) -> bool {
    // Check if it's an IO error first (most common case)
    if let TlsError::IoError { source } = error {
        return is_io_error_retriable(source);
    }

    // For other error types, analyze the error message
    let error_msg = error.to_string().to_lowercase();

    // Retriable patterns (transient failures)
    let retriable_patterns = [
        "timeout",
        "timed out",
        "deadline",
        "connection reset",
        "reset by peer",
        "connection aborted",
        "broken pipe",
        "network unreachable",
        "host unreachable",
        "temporary failure",
        "try again",
    ];

    // Non-retriable patterns (permanent failures)
    let non_retriable_patterns = [
        "connection refused",
        "failed to lookup",
        "name or service not known",
        "invalid dns name",
        "no such host",
        "permission denied",
        "address not available",
    ];

    // Check non-retriable patterns first (more specific)
    for pattern in &non_retriable_patterns {
        if error_msg.contains(pattern) {
            return false;
        }
    }

    // Check retriable patterns
    for pattern in &retriable_patterns {
        if error_msg.contains(pattern) {
            return true;
        }
    }

    // Default to non-retriable for unknown errors
    // This is a conservative choice to avoid excessive retries
    false
}

fn is_timeout_error(error: &TlsError) -> bool {
    if let TlsError::IoError { source } = error {
        return source.kind() == std::io::ErrorKind::TimedOut;
    }

    let msg = error.to_string().to_lowercase();
    msg.contains("timeout") || msg.contains("timed out") || msg.contains("deadline")
}

/// Analyze IO error to determine if it's retriable.
///
/// # Arguments
///
/// * `error` - The IO error to analyze
///
/// # Returns
///
/// `true` if the IO error is retriable, `false` otherwise
fn is_io_error_retriable(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    match error.kind() {
        // Retriable: Transient network issues
        ErrorKind::TimedOut => true,
        ErrorKind::ConnectionReset => true,
        ErrorKind::ConnectionAborted => true,
        ErrorKind::BrokenPipe => true,
        ErrorKind::Interrupted => true,
        ErrorKind::WouldBlock => true,

        // Non-retriable: Service unavailable or configuration issues
        ErrorKind::ConnectionRefused => false,
        ErrorKind::NotFound => false,
        ErrorKind::PermissionDenied => false,
        ErrorKind::AddrNotAvailable => false,
        ErrorKind::AddrInUse => false,
        ErrorKind::InvalidInput => false,
        ErrorKind::InvalidData => false,

        // Other errors: analyze message for network-related issues
        _ => {
            let msg = error.to_string().to_lowercase();

            // Check for ENETDOWN (error 50) - "Network is down"
            // This typically occurs when too many concurrent connections saturate the network stack
            // It's retriable with backoff to allow the system to recover
            if msg.contains("network is down") || msg.contains("os error 50") {
                #[rustfmt::skip]
                tracing::debug!(event_name = "retry.error.classified", reason_code = "network_down", outcome = "retryable", "Transient network error classified for retry");
                return true;
            }

            // Check for other network unreachable patterns
            msg.contains("network unreachable")
                || msg.contains("host unreachable")
                || msg.contains("no route to host")
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn test_retry_config_default() {
        let config = RetryConfig::default();
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.initial_backoff, Duration::from_millis(100));
        assert_eq!(config.max_backoff, Duration::from_secs(5));
    }

    #[test]
    fn network_io_error_messages_are_classified_for_retry() {
        for message in [
            "Network is down (os error 50)",
            "Network unreachable",
            "Host unreachable",
            "No route to host",
        ] {
            assert!(is_io_error_retriable(&Error::other(message)), "{message}");
        }
        assert!(!is_io_error_retriable(&Error::other("unexpected failure")));
    }

    #[test]
    fn test_retry_config_presets() {
        let no_retry = RetryConfig::no_retry();
        assert_eq!(no_retry.max_retries, 0);
        assert_eq!(no_retry.initial_backoff, Duration::from_millis(0));
        assert_eq!(no_retry.max_backoff, Duration::from_millis(0));

        let fast = RetryConfig::fast();
        assert_eq!(fast.max_retries, 1);
        assert_eq!(fast.initial_backoff, Duration::from_millis(50));

        let robust = RetryConfig::robust();
        assert_eq!(robust.max_retries, 5);
        assert_eq!(robust.initial_backoff, Duration::from_millis(200));
    }

    #[test]
    fn test_retry_config_with_adaptive() {
        let adaptive = Arc::new(AdaptiveController::new(
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_millis(50),
            Duration::from_millis(200),
            3,
            4,
        ));

        let config = RetryConfig::default().with_adaptive(adaptive.clone());
        assert!(config.adaptive.is_some());
        assert_eq!(config.max_retries, 3);
    }

    #[test]
    fn test_is_io_error_retriable() {
        for (kind, message) in [
            (ErrorKind::TimedOut, "timeout"),
            (ErrorKind::ConnectionReset, "reset"),
            (ErrorKind::ConnectionAborted, "aborted"),
            (ErrorKind::BrokenPipe, "broken"),
            (ErrorKind::Interrupted, "interrupted"),
            (ErrorKind::WouldBlock, "would block"),
        ] {
            assert!(is_io_error_retriable(&Error::new(kind, message)));
        }

        // ENETDOWN (error 50) - Network is down - should be retriable
        assert!(is_io_error_retriable(&Error::other(
            "Network is down (os error 50)"
        )));

        for (kind, message) in [
            (ErrorKind::ConnectionRefused, "refused"),
            (ErrorKind::NotFound, "not found"),
            (ErrorKind::PermissionDenied, "denied"),
            (ErrorKind::AddrNotAvailable, "address unavailable"),
            (ErrorKind::AddrInUse, "address in use"),
            (ErrorKind::InvalidInput, "invalid"),
            (ErrorKind::InvalidData, "invalid data"),
        ] {
            assert!(!is_io_error_retriable(&Error::new(kind, message)));
        }

        for message in [
            "Network unreachable",
            "Host unreachable",
            "No route to host",
        ] {
            assert!(is_io_error_retriable(&Error::other(message)), "{message}");
        }
        assert!(!is_io_error_retriable(&Error::other(
            "unclassified network error"
        )));
    }

    #[test]
    fn test_is_retriable_by_message() {
        for (message, expected) in [
            ("Connection timed out", true),
            ("Connection reset by peer", true),
            ("Connection reset", true),
            ("deadline exceeded", true),
            ("Connection aborted", true),
            ("broken pipe", true),
            ("Network unreachable", true),
            ("Host unreachable", true),
            ("temporary failure", true),
            ("try again", true),
            ("Connection refused", false),
            ("Failed to lookup host", false),
            ("Unknown error", false),
            ("Permission denied", false),
            ("invalid dns name", false),
            ("No such host", false),
            ("Address not available", false),
            ("timeout during failed to lookup", false),
        ] {
            assert_eq!(
                is_retriable(&TlsError::Other(message.to_string())),
                expected,
                "{message}"
            );
        }
    }

    #[test]
    fn test_is_timeout_error_variants() {
        let io_err = TlsError::from(Error::new(ErrorKind::TimedOut, "timeout"));
        assert!(is_timeout_error(&io_err));

        let msg_err = TlsError::Other("Deadline exceeded".to_string());
        assert!(is_timeout_error(&msg_err));

        let other_err = TlsError::Other("Connection refused".to_string());
        assert!(!is_timeout_error(&other_err));
    }

    #[test]
    fn test_is_retriable_io_error_refused() {
        let err = TlsError::from(Error::new(ErrorKind::ConnectionRefused, "refused"));
        assert!(!is_retriable(&err));
    }

    #[tokio::test]
    async fn test_retry_success_on_first_attempt() {
        let config = RetryConfig::default();
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(&config, || async {
            attempts.fetch_add(1, Ordering::SeqCst);
            Ok::<_, TlsError>(42)
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_retry_success_after_retries() {
        let config = RetryConfig::default();
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(&config, || async {
            let current = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if current < 3 {
                Err(TlsError::Other("Connection timed out".to_string()))
            } else {
                Ok::<_, TlsError>(42)
            }
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn adaptive_retry_updates_timeout_backoff_and_recovers_after_success() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let adaptive = Arc::new(AdaptiveController::new(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(1),
            Duration::from_millis(5),
            1,
            8,
        ));
        let config =
            RetryConfig::new(1, Duration::ZERO, Duration::ZERO).with_adaptive(adaptive.clone());
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(&config, || async {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(TlsError::from(Error::new(ErrorKind::TimedOut, "timeout")))
            } else {
                Ok::<_, TlsError>(())
            }
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let state = adaptive.snapshot();
        assert_eq!(state.connect_timeout, Duration::from_secs(4));
        assert_eq!(state.backoff, Duration::from_millis(2));
        assert_eq!(state.max_concurrency, 8);
    }

    #[tokio::test]
    async fn adaptive_retry_adjusts_transient_errors_and_records_permanent_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let adaptive = Arc::new(AdaptiveController::new(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(1),
            Duration::from_millis(10),
            1,
            8,
        ));
        let config =
            RetryConfig::new(1, Duration::ZERO, Duration::ZERO).with_adaptive(adaptive.clone());
        let attempts = AtomicUsize::new(0);
        let result = retry_with_backoff(&config, || async {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(TlsError::Other("Network unreachable".to_string()))
            } else {
                Ok::<_, TlsError>(())
            }
        })
        .await;

        assert!(result.is_ok());
        assert_eq!(adaptive.backoff(), Duration::from_millis(10));

        let error = retry_with_backoff(&config, || async {
            Err::<(), _>(TlsError::Other("Connection refused".to_string()))
        })
        .await
        .expect_err("permanent errors should fail without retrying");
        assert!(error.to_string().contains("Connection refused"));
        assert_eq!(adaptive.backoff(), Duration::from_millis(10));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retry_events_are_structured_and_exclude_raw_errors() {
        use std::io::Write;
        use std::sync::Mutex;
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(Buffer(output.clone()))
            .finish();
        let config = RetryConfig::new(1, Duration::from_millis(1), Duration::from_millis(1));
        let attempts = std::sync::atomic::AtomicUsize::new(0);

        let dispatch = crate::test_tracing::dispatch(subscriber);
        let result = retry_with_backoff(&config, || async {
            if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Err(TlsError::Other(
                    "Connection timed out for private.example secret=do-not-log".to_string(),
                ))
            } else {
                Ok::<_, TlsError>(())
            }
        })
        .with_subscriber(dispatch.clone())
        .await;

        assert!(result.is_ok());
        let skipped = retry_with_backoff(&config, || async {
            Err::<(), _>(TlsError::Other("Connection refused".to_string()))
        })
        .with_subscriber(dispatch.clone())
        .await;
        assert!(skipped.is_err());

        let exhausted_config =
            RetryConfig::new(0, Duration::from_millis(1), Duration::from_millis(1));
        let exhausted = retry_with_backoff(&exhausted_config, || async {
            Err::<(), _>(TlsError::Other("timeout".to_string()))
        })
        .with_subscriber(dispatch.clone())
        .await;
        assert!(exhausted.is_err());

        let network_down = retry_with_backoff(&exhausted_config, || async {
            Err::<(), _>(TlsError::from(std::io::Error::other(
                "Network is down (os error 50)",
            )))
        })
        .with_subscriber(dispatch)
        .await;
        assert!(network_down.is_err());

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let retry = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "retry.attempt")
            .unwrap_or_else(|| panic!("retry attempt event missing; output: {output}"));
        assert_eq!(retry["level"], "WARN");
        assert_eq!(retry["fields"]["attempt"], 1);
        assert_eq!(retry["fields"]["error_type"], "TlsError");
        assert_eq!(retry["fields"]["error_code"], "other");
        assert_eq!(retry["fields"]["outcome"], "retrying");
        let recovered = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "retry.recovered")
            .expect("recovery event");
        assert_eq!(recovered["fields"]["retry_count"], 1);
        assert!(recovered["fields"]["duration_ms"].is_number());
        for event_name in ["retry.skipped", "retry.exhausted"] {
            assert!(
                events.iter().any(|event| {
                    event["fields"]["event_name"] == event_name
                        && event["fields"]["error_code"] == "other"
                }),
                "{event_name} event missing; output: {output}"
            );
        }
        let network_down = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "retry.error.classified")
            .expect("network-down classification event");
        assert_eq!(network_down["fields"]["reason_code"], "network_down");
        assert_eq!(network_down["fields"]["outcome"], "retryable");
        assert!(!output.contains("private.example"));
        assert!(!output.contains("do-not-log"));
        assert!(!output.contains("Network is down (os error 50)"));
    }

    #[tokio::test]
    async fn test_retry_exhaustion() {
        let config = RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(10),
            adaptive: None,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(&config, || async {
            attempts.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(TlsError::Other("Connection timed out".to_string()))
        })
        .await;

        assert!(result.is_err());
        // Original attempt + 2 retries = 3 total
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_no_retry_on_non_retriable() {
        let config = RetryConfig::default();
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let result = retry_with_backoff(&config, || async {
            attempts.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(TlsError::Other("Connection refused".to_string()))
        })
        .await;

        assert!(result.is_err());
        // Should fail immediately without retries
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_exponential_backoff() {
        let config = RetryConfig {
            max_retries: 3,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            adaptive: None,
        };

        let start = std::time::Instant::now();
        use std::sync::atomic::{AtomicUsize, Ordering};
        let attempts = AtomicUsize::new(0);

        let _result = retry_with_backoff(&config, || async {
            attempts.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(TlsError::Other("timeout".to_string()))
        })
        .await;

        let elapsed = start.elapsed();

        // Should have waited approximately:
        // 10ms + 20ms + 40ms = 70ms total
        // But capped at 50ms for last retry: 10ms + 20ms + 50ms = 80ms
        // Allow some tolerance
        assert!(elapsed >= Duration::from_millis(70));
        assert!(elapsed < Duration::from_millis(150));
        assert_eq!(attempts.load(Ordering::SeqCst), 4); // 1 initial + 3 retries
    }

    /// Drives every retry outcome through one `retry_with_backoff`
    /// instantiation so the shared operation type exercises all branches.
    async fn run_scripted(config: &RetryConfig, script: Vec<Result<u32>>) -> (Result<u32>, usize) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let script = std::sync::Mutex::new(std::collections::VecDeque::from(script));
        let calls = AtomicUsize::new(0);
        let result = retry_with_backoff(config, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            script
                .lock()
                .expect("script lock")
                .pop_front()
                .expect("script has an entry for every attempt")
        })
        .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn scripted_retry_covers_every_outcome_with_and_without_adaptive_control() {
        let timeout = || TlsError::from(Error::new(ErrorKind::TimedOut, "timeout"));
        let unreachable = || TlsError::Other("Network unreachable".to_string());
        let refused = || TlsError::Other("Connection refused".to_string());
        let plain = RetryConfig::new(1, Duration::ZERO, Duration::ZERO);
        let adaptive = Arc::new(AdaptiveController::new(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(1),
            Duration::from_millis(4),
            1,
            8,
        ));
        let adaptive_config =
            RetryConfig::new(2, Duration::ZERO, Duration::ZERO).with_adaptive(adaptive.clone());

        let (result, calls) = run_scripted(&plain, vec![Ok(1)]).await;
        assert_eq!((result.expect("first attempt succeeds"), calls), (1, 1));

        let (result, calls) = run_scripted(&plain, vec![Err(timeout()), Ok(2)]).await;
        assert_eq!((result.expect("recovers after retry"), calls), (2, 2));

        let (result, calls) = run_scripted(&plain, vec![Err(refused())]).await;
        assert!(result.is_err());
        assert_eq!(calls, 1);

        let (result, calls) = run_scripted(&plain, vec![Err(timeout()), Err(timeout())]).await;
        assert!(result.is_err());
        assert_eq!(calls, 2, "one initial attempt plus one retry");

        let (result, calls) = run_scripted(
            &adaptive_config,
            vec![Err(timeout()), Err(unreachable()), Ok(3)],
        )
        .await;
        assert_eq!((result.expect("adaptive retry recovers"), calls), (3, 3));

        let (result, calls) = run_scripted(&adaptive_config, vec![Err(refused())]).await;
        assert!(result.is_err());
        assert_eq!(calls, 1);

        let (result, calls) = run_scripted(&adaptive_config, vec![Ok(4)]).await;
        assert_eq!(
            (result.expect("adaptive first attempt succeeds"), calls),
            (4, 1)
        );
    }

    #[test]
    fn test_next_backoff_caps_overflow() {
        assert_eq!(
            next_backoff(Duration::MAX, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }
}
