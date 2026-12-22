#![cfg(feature = "monitoring")]

use async_trait::async_trait;
use cipherrun::TlsError;
use cipherrun::monitor::alerts::{Alert, AlertChannel, AlertManager};
use std::io::Write;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone)]
struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

impl<'a> MakeWriter<'a> for CapturedOutput {
    type Writer = CapturedWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CapturedWriter(Arc::clone(&self.0))
    }
}

impl Write for CapturedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("test log lock poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct CountingChannel {
    sends: Arc<AtomicUsize>,
    fail: bool,
}

#[async_trait]
impl AlertChannel for CountingChannel {
    async fn send_alert(&self, _alert: &Alert) -> cipherrun::Result<()> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(TlsError::Other(
                "transport failed for private-customer.example".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn channel_name(&self) -> &str {
        "integration-test"
    }
}

#[tokio::test]
async fn alert_delivery_is_deduplicated_and_failed_delivery_can_retry() {
    use tracing::instrument::WithSubscriber;

    let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(output.clone())
        .finish();
    let successful_sends = Arc::new(AtomicUsize::new(0));
    let failed_sends = Arc::new(AtomicUsize::new(0));
    let mut successful_manager = AlertManager::new(24).expect("valid dedup window");
    successful_manager.add_channel(Box::new(CountingChannel {
        sends: Arc::clone(&successful_sends),
        fail: false,
    }));
    let mut failing_manager = AlertManager::new(24).expect("valid dedup window");
    failing_manager.add_channel(Box::new(CountingChannel {
        sends: Arc::clone(&failed_sends),
        fail: true,
    }));
    let alert = Alert::scan_failure(
        "service.example".to_string(),
        "diagnostic detail must not be logged".to_string(),
    );
    let dispatch = tracing::Dispatch::new(subscriber);

    async {
        successful_manager
            .send_alert(&alert)
            .await
            .expect("first delivery should succeed");
        successful_manager
            .send_alert(&alert)
            .await
            .expect("duplicate should be suppressed successfully");
        assert!(failing_manager.send_alert(&alert).await.is_err());
        assert!(failing_manager.send_alert(&alert).await.is_err());
    }
    .with_subscriber(dispatch)
    .await;

    assert_eq!(successful_sends.load(Ordering::SeqCst), 1);
    assert_eq!(failed_sends.load(Ordering::SeqCst), 2);

    let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    let events = logs
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "monitor.alert.delivered"
            && event["fields"]["outcome"] == "delivered"
    }));
    assert!(
        events
            .iter()
            .any(|event| { event["fields"]["event_name"] == "monitor.alert.deduplicated" })
    );
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "monitor.alert.delivery.failed"
            && event["fields"]["error_type"] == "alert_channel"
    }));
    assert!(!logs.contains("private-customer.example"));
    assert!(!logs.contains("diagnostic detail"));
}

#[tokio::test]
async fn alert_without_channels_is_reported_without_exposing_alert_content() {
    use tracing::instrument::WithSubscriber;

    let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_writer(output.clone())
        .finish();
    let manager = AlertManager::new(24).expect("valid dedup window");
    let alert = Alert::scan_failure(
        "service.example".to_string(),
        "sensitive failure detail".to_string(),
    );

    manager
        .send_alert(&alert)
        .with_subscriber(tracing::Dispatch::new(subscriber))
        .await
        .expect("an unconfigured channel is a recoverable delivery outcome");

    let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    let event: serde_json::Value = serde_json::from_str(logs.trim()).unwrap();
    assert_eq!(event["level"], "WARN");
    assert_eq!(event["fields"]["event_name"], "monitor.alert.not_delivered");
    assert_eq!(event["fields"]["reason"], "no_channels_configured");
    assert_eq!(event["fields"]["alert_type"], "scan_failure");
    assert!(!logs.contains("sensitive failure detail"));
}

#[tokio::test]
async fn channel_tests_report_success_and_failure_outcomes() {
    use tracing::instrument::WithSubscriber;

    let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(output.clone())
        .finish();
    let mut manager = AlertManager::new(24).expect("valid dedup window");
    manager.add_channel(Box::new(CountingChannel {
        sends: Arc::new(AtomicUsize::new(0)),
        fail: false,
    }));
    manager.add_channel(Box::new(CountingChannel {
        sends: Arc::new(AtomicUsize::new(0)),
        fail: true,
    }));

    let results = manager
        .test_channels()
        .with_subscriber(tracing::Dispatch::new(subscriber))
        .await;

    assert_eq!(results.len(), 2);
    assert!(results[0].1.is_ok());
    assert!(results[1].1.is_err());
    let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    let events = logs
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "monitor.alert.channel_test.completed"
            && event["fields"]["outcome"] == "passed"
    }));
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "monitor.alert.channel_test.failed"
            && event["fields"]["outcome"] == "failed"
    }));
}
