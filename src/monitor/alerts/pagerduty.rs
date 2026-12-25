// PagerDuty Alert Channel - Events API v2

use crate::Result;
use crate::constants::ALERT_SEND_TIMEOUT;
use crate::error::TlsError;
use crate::monitor::alerts::{Alert, AlertChannel, AlertType};
use crate::monitor::config::PagerDutyConfig;
use crate::monitor::detector::ChangeSeverity;
use async_trait::async_trait;
use serde_json::{Map, json};

const PAGERDUTY_EVENTS_URL: &str = "https://events.pagerduty.com/v2/enqueue";

/// Events API v2 rejects an event whose `payload.summary` is longer than
/// 1024 characters ("'summary' is too long", HTTP 400).
const PAGERDUTY_SUMMARY_MAX_CHARS: usize = 1024;

/// The alert message cut to the summary limit, ending in an ellipsis when
/// cut; the full scan error stays in `custom_details`.
fn pagerduty_summary(message: &str) -> String {
    if message.chars().count() <= PAGERDUTY_SUMMARY_MAX_CHARS {
        return message.to_string();
    }
    #[rustfmt::skip]
    tracing::debug!(event_name = "monitor.alert.pagerduty.summary_truncated", max_chars = PAGERDUTY_SUMMARY_MAX_CHARS, "PagerDuty summary truncated to the Events API limit");
    let mut summary: String = message
        .chars()
        .take(PAGERDUTY_SUMMARY_MAX_CHARS - 1)
        .collect();
    summary.push('…');
    summary
}

/// PagerDuty alert channel
pub struct PagerDutyChannel {
    config: PagerDutyConfig,
    client: reqwest::Client,
    events_url: String,
}

impl PagerDutyChannel {
    /// Create new PagerDuty channel
    pub fn new(config: PagerDutyConfig) -> Result<Self> {
        Self::new_with_client_builder(
            config,
            reqwest::Client::builder()
                .timeout(ALERT_SEND_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none()),
        )
    }

    fn new_with_client_builder(
        config: PagerDutyConfig,
        builder: reqwest::ClientBuilder,
    ) -> Result<Self> {
        if config.integration_key.trim().is_empty() {
            return Err(TlsError::ConfigError {
                message: "enabled PagerDuty alerts require integration_key".to_string(),
            });
        }
        let client = builder.build()?;
        Ok(Self {
            config,
            client,
            events_url: PAGERDUTY_EVENTS_URL.to_string(),
        })
    }

    /// Convert severity to PagerDuty severity
    fn severity_to_pd(&self, severity: &ChangeSeverity) -> &str {
        match severity {
            ChangeSeverity::Critical => "critical",
            ChangeSeverity::High => "error",
            ChangeSeverity::Medium => "warning",
            ChangeSeverity::Low => "info",
            ChangeSeverity::Info => "info",
        }
    }

    /// The incident key: a resolve event must carry the trigger's.
    fn dedup_key(alert: &Alert) -> String {
        format!(
            "cipherrun:{}:{}",
            alert.hostname,
            alert.alert_type.dedup_key()
        )
    }

    /// Format alert as PagerDuty event
    fn format_event(&self, alert: &Alert) -> serde_json::Value {
        if alert.is_resolved() {
            // Events API v2: a resolve event needs only the routing key and
            // the dedup_key of the incident it closes.
            return json!({
                "routing_key": self.config.integration_key,
                "event_action": "resolve",
                "dedup_key": Self::dedup_key(alert),
            });
        }
        let severity = self.severity_to_pd(&alert.severity);

        let mut custom_details = Map::from_iter(
            [
                ("hostname", json!(alert.hostname)),
                ("severity", json!(alert.severity.to_string())),
                ("timestamp", json!(alert.timestamp.to_rfc3339())),
            ]
            .map(|(key, value)| (key.to_string(), value)),
        );

        // Add alert-type specific details
        match &alert.alert_type {
            AlertType::CertificateChange { changes } => {
                let changes_desc = changes
                    .iter()
                    .map(|c| format!("{:?}: {}", c.change_type, c.description))
                    .collect::<Vec<_>>()
                    .join(", ");

                custom_details.insert("change_count".to_string(), json!(changes.len()));
                custom_details.insert("changes".to_string(), json!(changes_desc));
            }
            AlertType::ExpiryWarning { days_remaining } => {
                custom_details.insert("days_remaining".to_string(), json!(days_remaining));
            }
            AlertType::ValidationFailure { reason } => {
                custom_details.insert("validation_failure".to_string(), json!(reason));
            }
            AlertType::ScanFailure { error } => {
                custom_details.insert("scan_error".to_string(), json!(error));
            }
        }

        // Add certificate details
        if let Some(ref serial) = alert.details.certificate_serial {
            custom_details.insert("certificate_serial".to_string(), json!(serial));
        }
        if let Some(ref issuer) = alert.details.certificate_issuer {
            custom_details.insert("certificate_issuer".to_string(), json!(issuer));
        }
        if let Some(ref expiry) = alert.details.certificate_expiry {
            custom_details.insert("certificate_expiry".to_string(), json!(expiry));
        }

        json!({
            "routing_key": self.config.integration_key,
            "event_action": "trigger",
            "dedup_key": Self::dedup_key(alert),
            "payload": {
                "summary": pagerduty_summary(&alert.message),
                "source": "CipherRun Monitor",
                "severity": severity,
                "timestamp": alert.timestamp.to_rfc3339(),
                "component": "certificate-monitor",
                "group": "tls-security",
                "class": "certificate",
                "custom_details": custom_details
            }
        })
    }
}

#[async_trait]
impl AlertChannel for PagerDutyChannel {
    async fn send_alert(&self, alert: &Alert) -> Result<()> {
        let event = self.format_event(alert);

        let response = self
            .client
            .post(&self.events_url)
            .json(&event)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = super::alert_error_body(response, "PagerDuty error response").await?;
            return Err(TlsError::HttpError {
                status: status.as_u16(),
                details: format!("PagerDuty API error: {body}"),
            });
        }

        Ok(())
    }

    fn channel_name(&self) -> &str {
        "pagerduty"
    }

    /// Alertmanager's `pagerduty_config` default: resolve incidents.
    fn sends_resolved(&self) -> bool {
        self.config.send_resolved.unwrap_or(true)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::detector::{ChangeEvent, ChangeType};
    use axum::{Router, http::StatusCode, routing::post};
    use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

    async fn test_channel(
        status: StatusCode,
        body: &'static str,
    ) -> (PagerDutyChannel, oneshot::Sender<()>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let address = listener
            .local_addr()
            .expect("test listener should have an address");
        let app = Router::new().route("/v2/enqueue", post(move || async move { (status, body) }));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let mut channel = PagerDutyChannel::new(create_test_config())
            .expect("test channel construction should succeed");
        channel.events_url = format!("http://{address}/v2/enqueue");
        (channel, shutdown_tx, server)
    }

    fn test_details() -> crate::monitor::alerts::AlertDetails {
        crate::monitor::alerts::AlertDetails {
            certificate_serial: Some("serial-123".to_string()),
            certificate_issuer: Some("Test CA".to_string()),
            certificate_expiry: Some("2030-01-01T00:00:00Z".to_string()),
            previous_serial: None,
            scan_time: chrono::Utc::now(),
        }
    }

    fn create_test_config() -> PagerDutyConfig {
        PagerDutyConfig {
            enabled: true,
            integration_key: "test_integration_key".to_string(),
            send_resolved: None,
        }
    }

    #[test]
    fn long_alert_messages_fit_the_events_api_summary_limit() {
        let channel = PagerDutyChannel::new(create_test_config()).unwrap();
        // A scan failure over many addresses lists every address's error.
        let error = (1..=16)
            .map(|n| format!("192.0.2.{n}: TLS handshake failed: certificate verify failed (unable to get local issuer certificate)"))
            .collect::<Vec<_>>()
            .join("; ");
        let alert = Alert::scan_failure("é.example.com:443".to_string(), error.clone());
        assert!(alert.message.chars().count() > PAGERDUTY_SUMMARY_MAX_CHARS);

        let event = channel.format_event(&alert);
        let summary = event["payload"]["summary"].as_str().unwrap();
        assert_eq!(summary.chars().count(), PAGERDUTY_SUMMARY_MAX_CHARS);
        assert!(summary.ends_with('…'));
        assert!(alert.message.starts_with(summary.trim_end_matches('…')));
        assert_eq!(event["payload"]["custom_details"]["scan_error"], error);

        let short = Alert::scan_failure("example.com:443".to_string(), "refused".to_string());
        assert_eq!(
            channel.format_event(&short)["payload"]["summary"],
            short.message
        );
    }

    #[test]
    fn test_pagerduty_channel_new() {
        let config = create_test_config();
        let channel =
            PagerDutyChannel::new(config).expect("test channel construction should succeed");
        assert_eq!(channel.channel_name(), "pagerduty");
    }

    #[test]
    fn test_pagerduty_channel_rejects_blank_key() {
        let mut config = create_test_config();
        config.integration_key = " \t ".to_string();

        assert!(PagerDutyChannel::new(config).is_err());
    }

    #[test]
    fn test_pagerduty_channel_maps_client_build_error() {
        let error = match PagerDutyChannel::new_with_client_builder(
            create_test_config(),
            reqwest::Client::builder().user_agent("\n"),
        ) {
            Err(error) => error,
            Ok(_) => panic!("invalid user-agent should fail client construction"),
        };

        assert!(matches!(error, TlsError::RequestError(_)));
    }

    #[tokio::test]
    async fn test_alert_resolves_the_incident_it_opens() {
        use crate::monitor::alerts::AlertManager;
        use std::sync::{Arc, Mutex};

        for (send_resolved, expected_actions) in [
            (None, vec!["trigger", "resolve"]),
            (Some(false), vec!["trigger"]),
        ] {
            let events = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
            let recorded = Arc::clone(&events);
            let app = Router::new().route(
                "/v2/enqueue",
                post(move |axum::Json(event): axum::Json<serde_json::Value>| {
                    let recorded = Arc::clone(&recorded);
                    async move {
                        recorded.lock().unwrap().push(event);
                        (StatusCode::ACCEPTED, r#"{"status":"success"}"#)
                    }
                }),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            let mut channel = PagerDutyChannel::new(PagerDutyConfig {
                send_resolved,
                ..create_test_config()
            })
            .unwrap();
            channel.events_url = format!("http://{address}/v2/enqueue");
            let mut manager = AlertManager::new(24).unwrap();
            manager.add_channel(Box::new(channel));

            let results = manager.test_channels().await;
            server.abort();

            assert!(results[0].1.is_ok());
            let events = events.lock().unwrap();
            let actions: Vec<_> = events
                .iter()
                .map(|event| event["event_action"].as_str().unwrap())
                .collect();
            assert_eq!(actions, expected_actions);
            assert!(
                events
                    .iter()
                    .all(|event| event["dedup_key"] == events[0]["dedup_key"])
            );
        }
    }

    #[test]
    fn test_severity_conversion() {
        let config = create_test_config();
        let channel =
            PagerDutyChannel::new(config).expect("test channel construction should succeed");

        assert_eq!(
            channel.severity_to_pd(&ChangeSeverity::Critical),
            "critical"
        );
        assert_eq!(channel.severity_to_pd(&ChangeSeverity::High), "error");
        assert_eq!(channel.severity_to_pd(&ChangeSeverity::Medium), "warning");
        assert_eq!(channel.severity_to_pd(&ChangeSeverity::Low), "info");
        assert_eq!(channel.severity_to_pd(&ChangeSeverity::Info), "info");
    }

    #[test]
    fn test_format_event() {
        let config = create_test_config();
        let channel =
            PagerDutyChannel::new(config).expect("test channel construction should succeed");

        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let event = channel.format_event(&alert);

        assert_eq!(event["routing_key"], "test_integration_key");
        assert_eq!(event["event_action"], "trigger");

        let resolve = channel.format_event(&alert.resolved());
        assert_eq!(
            resolve,
            serde_json::json!({
                "routing_key": "test_integration_key",
                "event_action": "resolve",
                "dedup_key": event["dedup_key"],
            })
        );
        assert_eq!(event["dedup_key"], "cipherrun:example.com:scan-failure");
        assert!(channel.sends_resolved());
        let quiet = PagerDutyChannel::new(PagerDutyConfig {
            send_resolved: Some(false),
            ..create_test_config()
        })
        .unwrap();
        assert!(!quiet.sends_resolved());
        assert!(
            event["payload"]["summary"]
                .as_str()
                .unwrap()
                .contains("example.com")
        );
    }

    #[test]
    fn format_event_includes_alert_specific_and_certificate_details() {
        let channel = PagerDutyChannel::new(create_test_config())
            .expect("test channel construction should succeed");
        let change = ChangeEvent {
            change_type: ChangeType::Renewal,
            severity: ChangeSeverity::High,
            description: "certificate renewed".to_string(),
            previous_value: None,
            current_value: None,
            detected_at: chrono::Utc::now(),
        };
        let alerts = [
            (
                Alert::certificate_change("example.com".to_string(), vec![change], test_details()),
                "change_count",
                json!(1),
            ),
            (
                Alert::expiry_warning("example.com".to_string(), 3, test_details()),
                "days_remaining",
                json!(3),
            ),
            (
                Alert::validation_failure(
                    "example.com".to_string(),
                    "untrusted issuer".to_string(),
                    test_details(),
                ),
                "validation_failure",
                json!("untrusted issuer"),
            ),
        ];

        for (alert, detail_key, expected) in &alerts {
            let event = channel.format_event(alert);
            let details = &event["payload"]["custom_details"];

            assert_eq!(details[detail_key], expected.clone());
            assert_eq!(details["certificate_serial"], "serial-123");
            assert_eq!(details["certificate_issuer"], "Test CA");
            assert_eq!(details["certificate_expiry"], "2030-01-01T00:00:00Z");
        }

        let change_event = channel.format_event(&alerts[0].0);
        assert_eq!(
            change_event["payload"]["custom_details"]["changes"],
            "Renewal: certificate renewed"
        );
    }

    #[tokio::test]
    async fn send_alert_handles_success_and_api_error() {
        let alert =
            Alert::scan_failure("example.com".to_string(), "connection refused".to_string());
        let (channel, shutdown, server) = test_channel(StatusCode::ACCEPTED, "").await;
        channel
            .send_alert(&alert)
            .await
            .expect("successful PagerDuty response should be accepted");
        let _ = shutdown.send(());
        server.await.expect("test server should shut down");

        let (channel, shutdown, server) =
            test_channel(StatusCode::BAD_REQUEST, "invalid routing key").await;
        let error = channel
            .send_alert(&alert)
            .await
            .expect_err("PagerDuty API errors should be returned");
        assert!(error.to_string().contains("invalid routing key"));
        let _ = shutdown.send(());
        server.await.expect("test server should shut down");
    }

    #[tokio::test]
    async fn test_connection_sends_no_malformed_change_event() {
        // Events API v2 change events belong on /v2/change/enqueue with their
        // own schema; posting `event_action: "change"` to /v2/enqueue is
        // rejected. The channel keeps the trait's no-op connection test and
        // sends nothing, so an unreachable endpoint is never contacted.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut channel = PagerDutyChannel::new(create_test_config()).unwrap();
        channel.events_url = format!("http://{address}/v2/enqueue");
        channel
            .test_connection()
            .await
            .expect("no request is sent, so the closed endpoint is never reached");
    }
}
