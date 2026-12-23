// Slack Alert Channel - Webhook integration

use super::{formatting, raw_webhook_host, reject_private_webhook_host, validated_webhook_target};
use crate::Result;
use crate::error::TlsError;
use crate::monitor::alerts::{Alert, AlertChannel, AlertType};
use crate::monitor::config::SlackConfig;
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::validate_hostname;
use async_trait::async_trait;
use serde_json::json;

/// Slack alert channel
pub struct SlackChannel {
    config: SlackConfig,
}

impl SlackChannel {
    /// Create new Slack channel
    pub fn new(config: SlackConfig) -> Result<Self> {
        if raw_webhook_host(&config.webhook_url).is_some_and(looks_like_obfuscated_ip) {
            return Err(TlsError::ConfigError {
                message: "Invalid Slack webhook_url: obfuscated IP notation is not allowed"
                    .to_string(),
            });
        }
        if raw_webhook_host(&config.webhook_url).is_some_and(looks_like_dotted_ip_literal) {
            return Err(TlsError::ConfigError {
                message: "Invalid Slack webhook_url: dotted IP literals are not allowed"
                    .to_string(),
            });
        }
        let url =
            reqwest::Url::parse(&config.webhook_url).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid Slack webhook_url: {error}"),
            })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(TlsError::ConfigError {
                message: "Invalid Slack webhook_url: scheme must be http or https".to_string(),
            });
        }
        if matches!(url.port(), Some(0)) {
            return Err(TlsError::ConfigError {
                message: "Invalid Slack webhook_url: port must be between 1 and 65535".to_string(),
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(TlsError::ConfigError {
                message: "Slack webhook_url must not contain credentials".to_string(),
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
                message: format!("Invalid Slack webhook_url: {error}"),
            })?;
        }
        if !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        {
            reject_private_webhook_host(host, "Slack webhook_url")?;
        }
        Ok(Self { config })
    }

    /// Format alert as Slack message
    #[cfg_attr(coverage_nightly, inline(never))]
    fn format_message(&self, alert: &Alert) -> serde_json::Value {
        let color = if alert.is_resolved() {
            formatting::RESOLVED_COLOR
        } else {
            formatting::severity_color(&alert.severity)
        };
        // A cleared condition gets the check mark, not the firing alert's
        // siren or warning sign.
        let emoji = if alert.is_resolved() {
            formatting::RESOLVED_EMOJI
        } else {
            formatting::severity_emoji(&alert.severity)
        };

        let mut fields = vec![
            json!({
                "title": "Hostname",
                "value": formatting::escape_slack(&alert.hostname),
                "short": true
            }),
            json!({
                "title": "Severity",
                "value": alert.severity.to_string().to_uppercase(),
                "short": true
            }),
            json!({
                "title": "Time",
                "value": alert.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                "short": true
            }),
        ];

        // Add alert-type specific fields
        match &alert.alert_type {
            AlertType::CertificateChange { changes } => {
                fields.push(json!({
                    "title": "Changes",
                    "value": format!("{} changes detected", changes.len()),
                    "short": true
                }));

                let changes_text = changes
                    .iter()
                    .map(|c| {
                        format!(
                            "• {:?}: {}",
                            c.change_type,
                            formatting::escape_slack(&c.description)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");

                fields.push(json!({
                    "title": "Details",
                    "value": changes_text,
                    "short": false
                }));
            }
            AlertType::ExpiryWarning { days_remaining } => {
                fields.push(json!({
                    "title": "Expiry",
                    "value": formatting::expiry_phrase(*days_remaining),
                    "short": true
                }));
            }
            AlertType::ValidationFailure { reason } => {
                fields.push(json!({
                    "title": "Reason",
                    "value": formatting::escape_slack(reason),
                    "short": false
                }));
            }
            AlertType::ScanFailure { error } => {
                fields.push(json!({
                    "title": "Error",
                    "value": formatting::escape_slack(error),
                    "short": false
                }));
            }
        }

        // Add certificate details if available
        if let Some(ref serial) = alert.details.certificate_serial {
            fields.push(json!({
                "title": "Certificate Serial",
                "value": formatting::escape_slack(serial),
                "short": true
            }));
        }

        if let Some(ref issuer) = alert.details.certificate_issuer {
            fields.push(json!({
                "title": "Certificate Issuer",
                "value": formatting::escape_slack(issuer),
                "short": true
            }));
        }

        if let Some(ref expiry) = alert.details.certificate_expiry {
            fields.push(json!({
                "title": "Certificate Expiry",
                "value": formatting::escape_slack(expiry),
                "short": true
            }));
        }

        json!({
            "username": "CipherRun Monitor",
            "icon_emoji": emoji,
            "attachments": [
                {
                    "color": color,
                    "title": format!("{} Alert", formatting::status_label(alert)),
                    "text": formatting::escape_slack(&alert.message),
                    "fields": fields,
                    "footer": "CipherRun Certificate Monitoring",
                    "ts": alert.timestamp.timestamp()
                }
            ]
        })
    }
}

#[async_trait]
impl AlertChannel for SlackChannel {
    #[cfg_attr(coverage_nightly, inline(never))]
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
            let body = super::alert_error_body(response, "Slack error response").await?;
            return Err(TlsError::HttpError {
                status: status.as_u16(),
                details: format!("Slack webhook error: {body}"),
            });
        }

        Ok(())
    }

    fn channel_name(&self) -> &str {
        "slack"
    }

    /// Alertmanager's `slack_config` default: no resolved messages.
    fn sends_resolved(&self) -> bool {
        self.config.send_resolved.unwrap_or(false)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_connection(&self) -> Result<()> {
        let test_message = json!({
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
                details: "Slack webhook test failed".to_string(),
            });
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::alerts::AlertDetails;

    fn create_test_config() -> SlackConfig {
        SlackConfig {
            enabled: true,
            webhook_url: "https://hooks.slack.com/services/TEST/WEBHOOK/URL".to_string(),
            send_resolved: None,
        }
    }

    #[test]
    fn test_slack_channel_new() {
        let config = create_test_config();
        let channel = SlackChannel::new(config).expect("test channel construction should succeed");
        assert_eq!(channel.channel_name(), "slack");
    }

    #[test]
    fn test_slack_channel_rejects_invalid_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "ftp://hooks.slack.com/services/TEST".to_string();

        assert!(SlackChannel::new(config).is_err());
    }

    #[test]
    fn test_slack_channel_rejects_malformed_and_zero_port_urls() {
        for webhook_url in [
            "not a URL",
            "http://hooks.slack.com:0/services/TEST",
            "https://invalid..example/services/TEST",
        ] {
            let config = SlackConfig {
                enabled: true,
                webhook_url: webhook_url.to_string(),
                send_resolved: None,
            };
            assert!(
                SlackChannel::new(config).is_err(),
                "webhook URL should be rejected: {webhook_url}"
            );
        }
    }

    #[test]
    fn test_slack_channel_rejects_credentials() {
        let mut config = create_test_config();
        config.webhook_url = "https://user:pass@hooks.slack.com/services/TEST".to_string();

        let err = match SlackChannel::new(config) {
            Ok(_) => panic!("credentials should fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("credentials"));
    }

    #[test]
    fn test_slack_channel_rejects_obfuscated_ip_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://127.1/services/TEST".to_string();

        let err = match SlackChannel::new(config) {
            Ok(_) => panic!("obfuscated IP should fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("obfuscated IP notation"));
    }

    #[test]
    fn test_slack_channel_rejects_dotted_ip_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://10.0.0.1./services/TEST".to_string();

        assert!(SlackChannel::new(config).is_err());
    }

    #[test]
    fn test_slack_channel_rejects_localhost_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://localhost/services/TEST".to_string();

        assert!(SlackChannel::new(config).is_err());
    }

    #[test]
    fn test_slack_channel_allows_loopback_ip_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://127.0.0.1/services/TEST".to_string();

        assert!(SlackChannel::new(config).is_ok());
    }

    #[test]
    fn test_slack_channel_allows_loopback_ipv6_webhook_url() {
        let mut config = create_test_config();
        config.webhook_url = "https://[::1]/services/TEST".to_string();

        assert!(SlackChannel::new(config).is_ok());
    }

    #[test]
    fn scan_controlled_text_cannot_inject_slack_mentions_or_links() {
        use crate::monitor::detector::{ChangeEvent, ChangeSeverity, ChangeType};

        let channel = SlackChannel::new(create_test_config()).unwrap();
        let injected = "<!channel> <https://evil.example|renew now> R&D";
        let details = AlertDetails {
            certificate_serial: Some(injected.to_string()),
            certificate_issuer: Some(format!("CN={injected}")),
            certificate_expiry: Some(injected.to_string()),
            previous_serial: None,
            scan_time: chrono::Utc::now(),
        };
        let change = ChangeEvent {
            change_type: ChangeType::IssuerChange,
            severity: ChangeSeverity::Critical,
            description: format!("Issuer changed to {injected}"),
            previous_value: None,
            current_value: None,
            detected_at: chrono::Utc::now(),
        };
        for alert in [
            Alert::certificate_change("example.com".to_string(), vec![change], details.clone()),
            Alert::validation_failure("example.com".to_string(), injected.to_string(), details),
            Alert::scan_failure("example.com".to_string(), injected.to_string()),
        ] {
            let payload = channel.format_message(&alert).to_string();
            assert!(!payload.contains("<!channel>"), "{payload}");
            assert!(!payload.contains("<https://evil"), "{payload}");
            assert!(payload.contains("&lt;!channel&gt;"), "{payload}");
            assert!(payload.contains("R&amp;D"), "{payload}");
        }
    }

    #[test]
    fn test_format_message() {
        let config = create_test_config();
        let channel = SlackChannel::new(config).expect("test channel construction should succeed");

        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let message = channel.format_message(&alert);

        assert!(message["attachments"].is_array());
        assert!(
            message["attachments"][0]["title"]
                .as_str()
                .unwrap()
                .contains("Alert")
        );
        assert!(
            message["attachments"][0]["text"]
                .as_str()
                .unwrap()
                .contains("example.com")
        );
    }

    #[test]
    fn test_format_message_with_changes() {
        use crate::monitor::alerts::AlertDetails;
        use crate::monitor::detector::{ChangeEvent, ChangeSeverity, ChangeType};
        use chrono::Utc;

        let config = create_test_config();
        let channel = SlackChannel::new(config).expect("test channel construction should succeed");

        let changes = vec![ChangeEvent {
            change_type: ChangeType::Renewal,
            severity: ChangeSeverity::Info,
            description: "Certificate renewed".to_string(),
            previous_value: Some("old".to_string()),
            current_value: Some("new".to_string()),
            detected_at: Utc::now(),
        }];

        let alert = Alert::certificate_change(
            "example.com".to_string(),
            changes,
            AlertDetails {
                certificate_serial: Some("123456".to_string()),
                certificate_issuer: Some("Let's Encrypt".to_string()),
                certificate_expiry: Some("2025-01-01".to_string()),
                previous_serial: None,
                scan_time: Utc::now(),
            },
        );

        let message = channel.format_message(&alert);

        // Verify fields are present
        let fields = &message["attachments"][0]["fields"];
        assert!(fields.is_array());
        assert!(!fields.as_array().unwrap().is_empty());
    }

    #[test]
    fn test_format_message_covers_expiry_and_validation_alerts() {
        let channel = SlackChannel::new(create_test_config()).unwrap();
        let details = AlertDetails {
            certificate_serial: None,
            certificate_issuer: None,
            certificate_expiry: None,
            previous_serial: None,
            scan_time: chrono::Utc::now(),
        };
        for alert in [
            Alert::expiry_warning("example.com".to_string(), 5, details.clone()),
            Alert::validation_failure(
                "example.com".to_string(),
                "invalid chain".to_string(),
                details.clone(),
            ),
        ] {
            let fields = channel.format_message(&alert)["attachments"][0]["fields"].clone();
            assert!(fields.is_array());
            assert!(fields.as_array().unwrap().len() > 3);
        }

        let expired = Alert::expiry_warning("example.com".to_string(), -3, details);
        let payload = channel.format_message(&expired).to_string();
        assert!(payload.contains("expired 3 days ago"), "{payload}");
        assert!(!payload.contains("-3 days"), "{payload}");
    }

    #[tokio::test]
    async fn test_webhook_delivery_and_connection_results() {
        use axum::{Router, http::StatusCode, routing::post};

        let app = Router::new()
            .route("/ok", post(|| async { StatusCode::OK }))
            .route(
                "/failure",
                post(|| async { (StatusCode::BAD_GATEWAY, "upstream unavailable") }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local webhook fixture should bind");
        let address = listener
            .local_addr()
            .expect("local webhook fixture should have an address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("local webhook server should run");
        });
        let make_channel = |path: &str| {
            let mut config = create_test_config();
            config.webhook_url = format!("http://{address}{path}");
            SlackChannel::new(config).expect("loopback webhook configuration should be valid")
        };
        let alert =
            Alert::scan_failure("example.com".to_string(), "connection refused".to_string());

        make_channel("/ok")
            .send_alert(&alert)
            .await
            .expect("successful webhook response should be accepted");
        make_channel("/ok")
            .test_connection()
            .await
            .expect("successful connection test response should be accepted");

        let send_error = make_channel("/failure")
            .send_alert(&alert)
            .await
            .expect_err("failed webhook response should be returned");
        assert!(send_error.to_string().contains("502"));
        let connection_error = make_channel("/failure")
            .test_connection()
            .await
            .expect_err("failed connection test response should be returned");
        assert!(connection_error.to_string().contains("502"));
        server.abort();
    }

    #[test]
    fn a_resolved_alert_is_green_and_titled_resolved_when_enabled() {
        let channel = SlackChannel::new(create_test_config()).unwrap();
        assert!(
            !channel.sends_resolved(),
            "Alertmanager slack_config default"
        );
        let enabled = SlackChannel::new(SlackConfig {
            send_resolved: Some(true),
            ..create_test_config()
        })
        .unwrap();
        assert!(enabled.sends_resolved());

        let firing = Alert::scan_failure("example.com".to_string(), "refused".to_string());
        let message = channel.format_message(&firing.resolved());
        let attachment = &message["attachments"][0];
        assert_eq!(attachment["title"], "RESOLVED Alert");
        assert_eq!(attachment["color"], "#28a745");
        assert!(
            attachment["text"]
                .as_str()
                .unwrap()
                .starts_with("Resolved: ")
        );
        assert_eq!(message["icon_emoji"], ":white_check_mark:");
        let firing_message = channel.format_message(&firing);
        assert_eq!(firing_message["attachments"][0]["title"], "MEDIUM Alert");
        assert_eq!(firing_message["icon_emoji"], ":large_orange_diamond:");
    }
}
