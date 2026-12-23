// Microsoft Teams Alert Channel - Webhook integration

use super::{formatting, raw_webhook_host, reject_private_webhook_host, validated_webhook_target};
use crate::Result;
use crate::error::TlsError;
use crate::monitor::alerts::{Alert, AlertChannel, AlertType};
use crate::monitor::config::TeamsConfig;
use crate::monitor::detector::ChangeSeverity;
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::validate_hostname;
use async_trait::async_trait;
use serde_json::json;

/// Microsoft Teams alert channel
pub struct TeamsChannel {
    config: TeamsConfig,
}

impl TeamsChannel {
    /// Create new Teams channel
    pub fn new(config: TeamsConfig) -> Result<Self> {
        if raw_webhook_host(&config.webhook_url).is_some_and(looks_like_obfuscated_ip) {
            return Err(TlsError::ConfigError {
                message: "Invalid Teams webhook_url: obfuscated IP notation is not allowed"
                    .to_string(),
            });
        }
        if raw_webhook_host(&config.webhook_url).is_some_and(looks_like_dotted_ip_literal) {
            return Err(TlsError::ConfigError {
                message: "Invalid Teams webhook_url: dotted IP literals are not allowed"
                    .to_string(),
            });
        }
        let url =
            reqwest::Url::parse(&config.webhook_url).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid Teams webhook_url: {error}"),
            })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(TlsError::ConfigError {
                message: "Invalid Teams webhook_url: scheme must be http or https".to_string(),
            });
        }
        if matches!(url.port(), Some(0)) {
            return Err(TlsError::ConfigError {
                message: "Invalid Teams webhook_url: port must be between 1 and 65535".to_string(),
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(TlsError::ConfigError {
                message: "Teams webhook_url must not contain credentials".to_string(),
            });
        }
        let host = url
            .host_str()
            .unwrap_or("")
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(url.host_str().unwrap_or(""));
        if host.parse::<std::net::IpAddr>().is_err() {
            validate_hostname(host).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid Teams webhook_url: {error}"),
            })?;
        }
        if !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        {
            reject_private_webhook_host(host, "Teams webhook_url")?;
        }
        Ok(Self { config })
    }

    /// Format alert as Teams Adaptive Card message
    fn format_message(&self, alert: &Alert) -> serde_json::Value {
        let theme_color = match alert.severity {
            _ if alert.is_resolved() => &formatting::RESOLVED_COLOR[1..],
            ChangeSeverity::Critical => "CC0000",
            ChangeSeverity::High => "FF8C00",
            ChangeSeverity::Medium => "FFD700",
            ChangeSeverity::Low => "28A745",
            ChangeSeverity::Info => "17A2B8",
        };

        let mut facts = vec![
            json!({"title": "Hostname", "value": formatting::escape_teams_markdown(&alert.hostname)}),
            json!({"title": "Severity", "value": alert.severity.to_string().to_uppercase()}),
            json!({"title": "Time", "value": alert.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string()}),
        ];

        // Add alert-type specific facts
        match &alert.alert_type {
            AlertType::CertificateChange { changes } => {
                facts.push(json!({"title": "Changes", "value": format!("{} changes detected", changes.len())}));

                let changes_text = changes
                    .iter()
                    .map(|c| {
                        format!(
                            "• {:?}: {}",
                            c.change_type,
                            formatting::escape_teams_markdown(&c.description)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n");

                facts.push(json!({"title": "Details", "value": changes_text}));
            }
            AlertType::ExpiryWarning { days_remaining } => {
                facts.push(
                    json!({"title": "Expiry", "value": formatting::expiry_phrase(*days_remaining)}),
                );
            }
            AlertType::ValidationFailure { reason } => {
                facts.push(
                    json!({"title": "Reason", "value": formatting::escape_teams_markdown(reason)}),
                );
            }
            AlertType::ScanFailure { error } => {
                facts.push(
                    json!({"title": "Error", "value": formatting::escape_teams_markdown(error)}),
                );
            }
        }

        // Add certificate details if available
        if let Some(ref serial) = alert.details.certificate_serial {
            facts.push(json!({"title": "Certificate Serial", "value": formatting::escape_teams_markdown(serial)}));
        }

        if let Some(ref issuer) = alert.details.certificate_issuer {
            facts.push(json!({"title": "Certificate Issuer", "value": formatting::escape_teams_markdown(issuer)}));
        }

        if let Some(ref expiry) = alert.details.certificate_expiry {
            facts.push(json!({"title": "Certificate Expiry", "value": formatting::escape_teams_markdown(expiry)}));
        }

        json!({
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": alert.message,
            "themeColor": theme_color,
            "title": format!("{} Alert - CipherRun Monitor", formatting::status_label(alert)),
            "sections": [
                {
                    "activityTitle": formatting::escape_teams_markdown(&alert.message),
                    "facts": facts,
                    "markdown": true
                }
            ]
        })
    }
}

#[async_trait]
impl AlertChannel for TeamsChannel {
    async fn send_alert(&self, alert: &Alert) -> Result<()> {
        let message = self.format_message(alert);
        let validated =
            validated_webhook_target(&self.config.webhook_url, std::time::Duration::from_secs(10))
                .await?;
        let response = validated
            .client
            .post(validated.url)
            .json(&message)
            .send()
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = super::alert_error_body(response, "Teams error response").await?;
            return Err(TlsError::HttpError {
                status: status.as_u16(),
                details: format!("Teams webhook error: {body}"),
            });
        }

        Ok(())
    }

    fn channel_name(&self) -> &str {
        "teams"
    }

    /// Alertmanager's `msteams_config` default: send resolved messages.
    fn sends_resolved(&self) -> bool {
        self.config.send_resolved.unwrap_or(true)
    }

    async fn test_connection(&self) -> Result<()> {
        let test_message = json!({
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": "Test Alert",
            "title": "CipherRun Monitor - Connection Test",
            "text": "Test message from CipherRun monitoring - connection successful!"
        });
        let validated =
            validated_webhook_target(&self.config.webhook_url, std::time::Duration::from_secs(10))
                .await?;
        let response = validated
            .client
            .post(validated.url)
            .json(&test_message)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(TlsError::HttpError {
                status: response.status().as_u16(),
                details: "Teams webhook test failed".to_string(),
            });
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::detector::{ChangeEvent, ChangeType};
    use axum::{Router, extract::State, http::StatusCode, routing::post};
    use chrono::Utc;
    use tokio::net::TcpListener;

    fn create_test_config() -> TeamsConfig {
        TeamsConfig {
            enabled: true,
            webhook_url: "https://outlook.office.com/webhook/TEST".to_string(),
            send_resolved: None,
        }
    }

    #[test]
    fn test_teams_channel_new() {
        let config = create_test_config();
        let channel = TeamsChannel::new(config).expect("test channel construction should succeed");
        assert_eq!(channel.channel_name(), "teams");
    }

    #[test]
    fn test_teams_channel_rejects_invalid_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "ftp://outlook.office.com/webhook/TEST".to_string();

        let error = TeamsChannel::new(config).err().unwrap();
        assert!(error.to_string().contains("scheme must be http or https"));
    }

    #[test]
    fn test_teams_channel_rejects_malformed_url_zero_port_and_invalid_hostname() {
        for url in [
            "https://[::1",
            "https://outlook.office.com:0/webhook/TEST",
            "https://invalid_host/webhook/TEST",
        ] {
            let err = TeamsChannel::new(TeamsConfig {
                enabled: true,
                webhook_url: url.to_string(),
                send_resolved: None,
            })
            .err()
            .unwrap();
            assert!(!err.to_string().is_empty(), "{url}");
        }
    }

    #[test]
    fn test_teams_channel_rejects_credentials() {
        let mut config = create_test_config();
        config.webhook_url = "https://user:pass@outlook.office.com/webhook/TEST".to_string();

        let err = TeamsChannel::new(config).err().unwrap();
        assert!(err.to_string().contains("credentials"));
    }

    #[test]
    fn test_teams_channel_rejects_obfuscated_ip_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://127.1/webhook/TEST".to_string();

        let err = TeamsChannel::new(config).err().unwrap();
        assert!(err.to_string().contains("obfuscated IP notation"));
    }

    #[test]
    fn test_teams_channel_rejects_dotted_ip_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://10.0.0.1./webhook/TEST".to_string();

        assert!(TeamsChannel::new(config).is_err());
    }

    #[test]
    fn test_teams_channel_rejects_localhost_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://localhost/webhook/TEST".to_string();

        assert!(TeamsChannel::new(config).is_err());
    }

    #[test]
    fn test_teams_channel_allows_loopback_ip_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://127.0.0.1/webhook/TEST".to_string();

        assert!(TeamsChannel::new(config).is_ok());
    }

    #[test]
    fn test_teams_channel_allows_loopback_ipv6_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://[::1]/webhook/TEST".to_string();

        assert!(TeamsChannel::new(config).is_ok());
    }

    #[test]
    fn test_format_message() {
        let config = create_test_config();
        let channel = TeamsChannel::new(config).expect("test channel construction should succeed");

        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let message = channel.format_message(&alert);

        assert_eq!(message["@type"], "MessageCard");
        assert!(message["title"].as_str().unwrap().contains("Alert"));
        assert!(message["summary"].as_str().unwrap().contains("example.com"));
    }

    #[test]
    fn scan_controlled_text_cannot_inject_teams_markdown_links_or_formatting() {
        let channel = TeamsChannel::new(create_test_config()).unwrap();
        let injected = "[renew now](https://evil) **bold** <a href=x>y</a>";
        let details = crate::monitor::alerts::AlertDetails {
            certificate_serial: Some(injected.to_string()),
            certificate_issuer: Some(format!("CN={injected}")),
            certificate_expiry: Some(injected.to_string()),
            previous_serial: None,
            scan_time: Utc::now(),
        };
        let change = ChangeEvent {
            change_type: ChangeType::IssuerChange,
            severity: ChangeSeverity::Critical,
            description: format!("Issuer changed to {injected}"),
            previous_value: None,
            current_value: None,
            detected_at: Utc::now(),
        };
        for alert in [
            Alert::certificate_change("example.com".to_string(), vec![change], details.clone()),
            Alert::validation_failure("example.com".to_string(), injected.to_string(), details),
            Alert::scan_failure("example.com".to_string(), injected.to_string()),
        ] {
            let message = channel.format_message(&alert);
            let section = &message["sections"][0];
            let mut rendered: Vec<&str> = section["facts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|fact| fact["value"].as_str().unwrap())
                .collect();
            rendered.push(section["activityTitle"].as_str().unwrap());
            let joined = rendered.join("\n");
            assert!(!joined.contains("[renew now]("), "{joined}");
            assert!(!joined.contains("**bold**"), "{joined}");
            assert!(!joined.contains("<a href"), "{joined}");
            assert!(
                joined.contains("\\[renew now\\]\\(https://evil\\)"),
                "{joined}"
            );
            assert!(joined.contains("\\*\\*bold\\*\\*"), "{joined}");
        }
    }

    fn test_details() -> crate::monitor::alerts::AlertDetails {
        crate::monitor::alerts::AlertDetails {
            certificate_serial: Some("serial-1".to_string()),
            certificate_issuer: Some("Example CA".to_string()),
            certificate_expiry: Some("2030-01-01".to_string()),
            previous_serial: None,
            scan_time: Utc::now(),
        }
    }

    #[test]
    fn format_message_covers_alert_types_severities_and_certificate_details() {
        let channel = TeamsChannel::new(create_test_config()).unwrap();
        let change = ChangeEvent {
            change_type: ChangeType::IssuerChange,
            severity: ChangeSeverity::Critical,
            description: "issuer changed".to_string(),
            previous_value: Some("Old CA".to_string()),
            current_value: Some("New CA".to_string()),
            detected_at: Utc::now(),
        };
        let cases = [
            (
                Alert::certificate_change("example.com".to_string(), vec![change], test_details()),
                "CC0000",
                "Details",
            ),
            (
                Alert::expiry_warning("example.com".to_string(), 3, test_details()),
                "FF8C00",
                "Expiry",
            ),
            (
                Alert::validation_failure(
                    "example.com".to_string(),
                    "invalid issuer".to_string(),
                    test_details(),
                ),
                "FF8C00",
                "Reason",
            ),
            (
                Alert::scan_failure("example.com".to_string(), "timeout".to_string()),
                "FFD700",
                "Error",
            ),
            (
                Alert::expiry_warning("example.com".to_string(), 30, test_details()),
                "28A745",
                "Certificate Serial",
            ),
            (
                Alert::certificate_change("example.com".to_string(), vec![], test_details()),
                "17A2B8",
                "Certificate Expiry",
            ),
        ];

        for (alert, color, fact) in cases {
            let message = channel.format_message(&alert);
            assert_eq!(message["themeColor"], color);
            assert!(
                message["sections"][0]["facts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|value| value["title"] == fact)
            );
        }

        let expired = Alert::expiry_warning("example.com".to_string(), -3, test_details());
        let payload = channel.format_message(&expired).to_string();
        assert!(payload.contains("expired 3 days ago"), "{payload}");
        assert!(!payload.contains("-3 days"), "{payload}");
    }

    async fn webhook_server(
        status: StatusCode,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        async fn respond(State(status): State<StatusCode>) -> StatusCode {
            status
        }

        async fn serve(
            listener: TcpListener,
            app: Router,
            shutdown: tokio::sync::oneshot::Receiver<()>,
        ) {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown.await;
                })
                .await
                .unwrap();
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/webhook", post(respond))
            .with_state(status);
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(serve(listener, app, shutdown_rx));
        (format!("http://{address}/webhook"), server, shutdown)
    }

    #[tokio::test]
    async fn send_alert_posts_adaptive_card_to_validated_loopback_webhook() {
        let (url, server, shutdown) = webhook_server(StatusCode::NO_CONTENT).await;
        let channel = TeamsChannel::new(TeamsConfig {
            enabled: true,
            webhook_url: url,
            send_resolved: None,
        })
        .unwrap();

        channel
            .send_alert(&Alert::scan_failure(
                "example.com".to_string(),
                "timeout".to_string(),
            ))
            .await
            .unwrap();
        shutdown.send(()).expect("server should await shutdown");
        server.await.expect("server should stop cleanly");
    }

    #[tokio::test]
    async fn send_alert_returns_webhook_status_for_failed_delivery() {
        let (url, server, shutdown) = webhook_server(StatusCode::SERVICE_UNAVAILABLE).await;
        let channel = TeamsChannel::new(TeamsConfig {
            enabled: true,
            webhook_url: url,
            send_resolved: None,
        })
        .unwrap();

        let error = channel
            .send_alert(&Alert::scan_failure(
                "example.com".to_string(),
                "timeout".to_string(),
            ))
            .await
            .expect_err("failed webhook status should be returned");
        assert!(matches!(error, TlsError::HttpError { status: 503, .. }));
        shutdown.send(()).expect("server should await shutdown");
        server.await.expect("server should stop cleanly");
    }

    #[tokio::test]
    async fn test_connection_reports_non_success_webhook_status() {
        let (url, server, shutdown) = webhook_server(StatusCode::BAD_REQUEST).await;
        let channel = TeamsChannel::new(TeamsConfig {
            enabled: true,
            webhook_url: url,
            send_resolved: None,
        })
        .unwrap();

        let error = channel
            .test_connection()
            .await
            .expect_err("non-success connection test should fail");
        assert!(matches!(error, TlsError::HttpError { status: 400, .. }));
        shutdown.send(()).expect("server should await shutdown");
        server.await.expect("server should stop cleanly");
    }

    #[tokio::test]
    async fn test_connection_succeeds_for_reachable_webhook() {
        let (url, server, shutdown) = webhook_server(StatusCode::NO_CONTENT).await;
        let channel = TeamsChannel::new(TeamsConfig {
            enabled: true,
            webhook_url: url,
            send_resolved: None,
        })
        .unwrap();

        channel
            .test_connection()
            .await
            .expect("successful webhook response should pass the connection test");
        shutdown.send(()).expect("server should await shutdown");
        server.await.expect("server should stop cleanly");
    }

    #[test]
    fn a_resolved_alert_is_green_and_titled_resolved() {
        let channel = TeamsChannel::new(create_test_config()).unwrap();
        assert!(
            channel.sends_resolved(),
            "Alertmanager msteams_config default"
        );
        let quiet = TeamsChannel::new(TeamsConfig {
            send_resolved: Some(false),
            ..create_test_config()
        })
        .unwrap();
        assert!(!quiet.sends_resolved());

        let firing = Alert::scan_failure("example.com".to_string(), "refused".to_string());
        let card = channel.format_message(&firing.resolved());
        assert_eq!(card["title"], "RESOLVED Alert - CipherRun Monitor");
        assert_eq!(card["themeColor"], "28a745");
    }
}
