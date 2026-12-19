use cipherrun::TlsError;
use cipherrun::utils::retry::{RetryConfig, retry_with_backoff};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("test log buffer lock poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn retry_debug_events_cover_recovery_classification_skip_and_exhaustion() {
    use tracing::instrument::WithSubscriber;

    let output = LogBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(output.clone())
        .finish();
    let dispatch = tracing::Dispatch::new(subscriber);

    async {
        let retry = RetryConfig::new(1, Duration::ZERO, Duration::ZERO);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let result = retry_with_backoff(&retry, || {
            let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    Err(TlsError::from(io::Error::other(
                        "Network is down (os error 50)",
                    )))
                } else {
                    Ok(())
                }
            }
        })
        .await;
        assert!(result.is_ok());

        let permanent = RetryConfig::no_retry();
        let result: cipherrun::Result<()> = retry_with_backoff(&permanent, || async {
            Err(TlsError::from(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused",
            )))
        })
        .await;
        assert!(result.is_err());

        let exhausted = RetryConfig::new(1, Duration::ZERO, Duration::ZERO);
        let result: cipherrun::Result<()> = retry_with_backoff(&exhausted, || async {
            Err(TlsError::Other("temporary failure".to_string()))
        })
        .await;
        assert!(result.is_err());
    }
    .with_subscriber(dispatch)
    .await;

    let output = output.0.lock().expect("captured logs should be available");
    let events: Vec<serde_json::Value> = std::str::from_utf8(&output)
        .expect("JSON logs should be UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("each diagnostic event should be JSON"))
        .collect();
    let event_names: Vec<&str> = events
        .iter()
        .filter_map(|event| event["fields"]["event_name"].as_str())
        .collect();

    for expected in [
        "retry.error.classified",
        "retry.attempt",
        "retry.recovered",
        "retry.skipped",
        "retry.exhausted",
    ] {
        assert!(event_names.contains(&expected), "missing event {expected}");
    }
}
