// Generic Webhook Alert Channel

use super::raw_webhook_host;
use crate::Result;
use crate::error::TlsError;
use crate::monitor::alerts::{Alert, AlertChannel, validated_webhook_target};
use crate::monitor::config::WebhookConfig;
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use async_trait::async_trait;
use reqwest::header::{HeaderName, HeaderValue};
use serde_json::json;

/// Generic webhook alert channel
pub struct WebhookChannel {
    config: WebhookConfig,
}

impl WebhookChannel {
    /// Create new webhook channel
    pub fn new(config: WebhookConfig) -> Result<Self> {
        if raw_webhook_host(&config.url).is_some_and(looks_like_obfuscated_ip) {
            return Err(TlsError::ConfigError {
                message: "Webhook URL must not use obfuscated IP notation".to_string(),
            });
        }
        if raw_webhook_host(&config.url).is_some_and(looks_like_dotted_ip_literal) {
            return Err(TlsError::ConfigError {
                message: "Webhook URL must not use dotted IP literals".to_string(),
            });
        }
        let url = reqwest::Url::parse(&config.url).map_err(|error| TlsError::ConfigError {
            message: format!("Invalid webhook url: {error}"),
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(TlsError::ConfigError {
                message: "Invalid webhook url: scheme must be http or https".to_string(),
            });
        }
        if matches!(url.port(), Some(0)) {
            return Err(TlsError::ConfigError {
                message: "Invalid webhook url: port must be between 1 and 65535".to_string(),
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(TlsError::ConfigError {
                message: "Webhook URL must not contain credentials".to_string(),
            });
        }
        let host = url
            .host_str()
            .unwrap_or("")
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(url.host_str().unwrap_or(""));
        if host.parse::<std::net::IpAddr>().is_err() {
            crate::security::validate_hostname(host).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid webhook url: {error}"),
            })?;
        }
        if !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        {
            crate::monitor::alerts::reject_private_webhook_host(host, "Webhook URL")?;
        }
        for (name, value) in &config.headers {
            HeaderName::from_bytes(name.as_bytes()).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid webhook header name '{name}': {error}"),
            })?;
            HeaderValue::from_str(value).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid webhook header value for '{name}': {error}"),
            })?;
        }

        Ok(Self { config })
    }

    /// Format alert as JSON for webhook
    fn format_payload(&self, alert: &Alert) -> serde_json::Value {
        json!({
            "source": "cipherrun-monitor",
            "version": "1.0",
            "alert": {
                "hostname": alert.hostname,
                "status": alert.status.as_str(),
                "severity": alert.severity.to_string(),
                "message": alert.message,
                "timestamp": alert.timestamp.to_rfc3339(),
                "type": match &alert.alert_type {
                    crate::monitor::alerts::AlertType::CertificateChange { .. } => "certificate_change",
                    crate::monitor::alerts::AlertType::ExpiryWarning { .. } => "expiry_warning",
                    crate::monitor::alerts::AlertType::ValidationFailure { .. } => "validation_failure",
                    crate::monitor::alerts::AlertType::ScanFailure { .. } => "scan_failure",
                },
                "details": alert.details,
                "alert_type_data": alert.alert_type
            }
        })
    }
}

#[async_trait]
impl AlertChannel for WebhookChannel {
    async fn send_alert(&self, alert: &Alert) -> Result<()> {
        let payload = self.format_payload(alert);
        let validated =
            validated_webhook_target(&self.config.url, std::time::Duration::from_secs(10)).await?;
        let mut request = validated.client.post(validated.url).json(&payload);

        // Add custom headers
        for (key, value) in &self.config.headers {
            request = request.header(key, value);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = super::alert_error_body(response, "Webhook error response").await?;
            return Err(TlsError::HttpError {
                status: status.as_u16(),
                details: format!("Webhook error: {body}"),
            });
        }

        Ok(())
    }

    fn channel_name(&self) -> &str {
        "webhook"
    }

    /// Alertmanager's `webhook_config` default: send resolved notifications.
    fn sends_resolved(&self) -> bool {
        self.config.send_resolved.unwrap_or(true)
    }

    async fn test_connection(&self) -> Result<()> {
        let test_payload = json!({
            "source": "cipherrun-monitor",
            "version": "1.0",
            "test": true,
            "message": "Test webhook from CipherRun monitoring"
        });
        let validated =
            validated_webhook_target(&self.config.url, std::time::Duration::from_secs(10)).await?;
        let mut request = validated.client.post(validated.url).json(&test_payload);

        for (key, value) in &self.config.headers {
            request = request.header(key, value);
        }

        let response = request.send().await?;

        if !response.status().is_success() {
            return Err(TlsError::HttpError {
                status: response.status().as_u16(),
                details: "Webhook test failed".to_string(),
            });
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::alerts::AlertChannel;
    use axum::{Router, http::StatusCode, routing::post};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    fn create_test_config() -> WebhookConfig {
        let mut headers = HashMap::new();
        headers.insert("Authorization".to_string(), "Bearer token123".to_string());

        WebhookConfig {
            enabled: true,
            url: "https://webhook.example.com/alerts".to_string(),
            headers,
            send_resolved: None,
        }
    }

    #[test]
    fn test_webhook_channel_new() {
        let config = create_test_config();
        let channel = WebhookChannel::new(config).expect("test assertion should succeed");
        assert_eq!(channel.channel_name(), "webhook");
    }

    #[test]
    fn test_webhook_channel_rejects_obfuscated_ip_url() {
        let mut config = create_test_config();
        config.url = "https://127.1/alerts".to_string();

        let err = match WebhookChannel::new(config) {
            Ok(_) => panic!("obfuscated IP should fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("obfuscated IP notation"));
    }

    #[test]
    fn test_webhook_channel_rejects_dotted_ip_url() {
        let mut config = create_test_config();
        config.url = "https://127.0.0.1./alerts".to_string();

        assert!(WebhookChannel::new(config).is_err());
    }

    #[test]
    fn test_webhook_channel_allows_loopback_ipv6_url() {
        let mut config = create_test_config();
        config.url = "https://[::1]/alerts".to_string();

        assert!(WebhookChannel::new(config).is_ok());
    }

    #[test]
    fn test_format_payload() {
        let config = create_test_config();
        let channel = WebhookChannel::new(config).expect("test assertion should succeed");

        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let payload = channel.format_payload(&alert);

        assert_eq!(payload["source"], "cipherrun-monitor");
        assert_eq!(payload["version"], "1.0");
        assert_eq!(payload["alert"]["hostname"], "example.com");
        assert_eq!(payload["alert"]["type"], "scan_failure");
    }

    #[test]
    fn test_format_payload_supports_each_alert_type() {
        let channel = WebhookChannel::new(create_test_config()).unwrap();
        let details = || crate::monitor::alerts::AlertDetails {
            certificate_serial: None,
            certificate_issuer: None,
            certificate_expiry: None,
            previous_serial: None,
            scan_time: chrono::Utc::now(),
        };
        let alerts = [
            Alert::certificate_change("example.com".to_string(), vec![], details()),
            Alert::expiry_warning("example.com".to_string(), 7, details()),
            Alert::validation_failure("example.com".to_string(), "invalid".to_string(), details()),
            Alert::scan_failure("example.com".to_string(), "unreachable".to_string()),
        ];
        let expected = [
            "certificate_change",
            "expiry_warning",
            "validation_failure",
            "scan_failure",
        ];

        for (alert, expected_type) in alerts.iter().zip(expected) {
            assert_eq!(
                channel.format_payload(alert)["alert"]["type"],
                expected_type
            );
        }
    }

    #[test]
    fn test_webhook_channel_rejects_invalid_urls_and_header_values() {
        for url in [
            "not a URL",
            "ftp://webhook.example.com/alerts",
            "https://webhook.example.com:0/alerts",
            "https://invalid_host/alerts",
        ] {
            let mut config = create_test_config();
            config.url = url.to_string();
            assert!(
                WebhookChannel::new(config).is_err(),
                "URL should be rejected: {url}"
            );
        }

        let mut config = create_test_config();
        config
            .headers
            .insert("X-Test".to_string(), "invalid\nvalue".to_string());
        assert!(WebhookChannel::new(config).is_err());
    }

    #[tokio::test]
    async fn test_send_alert_preserves_error_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let app = Router::new().route(
            "/alerts",
            post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "delivery failed") }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let channel = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: format!("http://{addr}/alerts"),
            headers: HashMap::new(),
            send_resolved: None,
        })
        .expect("test assertion should succeed");
        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let err = channel
            .send_alert(&alert)
            .await
            .expect_err("webhook error should fail");

        assert!(err.to_string().contains("delivery failed"));
    }

    #[tokio::test]
    async fn test_send_alert_caps_error_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let app = Router::new().route(
            "/alerts",
            post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "x".repeat(70 * 1024)) }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let channel = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: format!("http://{addr}/alerts"),
            headers: HashMap::new(),
            send_resolved: None,
        })
        .expect("test assertion should succeed");
        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let err = channel
            .send_alert(&alert)
            .await
            .expect_err("oversized webhook error should fail");

        assert!(
            err.to_string()
                .contains("Webhook error response response too large")
        );
    }

    #[tokio::test]
    async fn test_send_alert_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let app = Router::new().route(
            "/alerts",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [("Location", "http://127.0.0.1:9/private")],
                    "",
                )
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let channel = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: format!("http://{addr}/alerts"),
            headers: HashMap::new(),
            send_resolved: None,
        })
        .expect("test assertion should succeed");
        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        let err = channel
            .send_alert(&alert)
            .await
            .expect_err("redirect response should fail without following");

        assert!(err.to_string().contains("302"));
    }

    #[tokio::test]
    async fn test_connection_succeeds_for_reachable_webhook() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let app = Router::new().route("/alerts", post(|| async { StatusCode::NO_CONTENT }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let channel = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: format!("http://{addr}/alerts"),
            headers: HashMap::new(),
            send_resolved: None,
        })
        .expect("loopback webhook configuration should be valid");

        channel
            .test_connection()
            .await
            .expect("successful webhook response should pass the connection test");
        server.abort();
    }

    #[tokio::test]
    async fn test_connection_reports_non_success_webhook_status() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let app = Router::new().route("/alerts", post(|| async { StatusCode::BAD_REQUEST }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let channel = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: format!("http://{addr}/alerts"),
            headers: HashMap::new(),
            send_resolved: None,
        })
        .expect("loopback webhook configuration should be valid");

        let error = channel
            .test_connection()
            .await
            .expect_err("non-success webhook response should fail the connection test");
        assert!(error.to_string().contains("Webhook test failed"));
        server.abort();
    }

    #[test]
    fn test_webhook_channel_rejects_invalid_header() {
        let mut headers = HashMap::new();
        headers.insert("bad header".to_string(), "value".to_string());

        let result = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: "https://webhook.example.com/alerts".to_string(),
            headers,
            send_resolved: None,
        });
        let err = match result {
            Ok(_) => panic!("invalid header should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("Invalid webhook header name"));
    }

    #[test]
    fn test_webhook_channel_rejects_credentials() {
        let result = WebhookChannel::new(WebhookConfig {
            enabled: true,
            url: "https://user:pass@webhook.example.com/alerts".to_string(),
            headers: HashMap::new(),
            send_resolved: None,
        });
        let err = match result {
            Ok(_) => panic!("credentials should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("credentials"));
    }

    #[test]
    fn the_payload_carries_the_alert_status() {
        let channel = WebhookChannel::new(create_test_config()).unwrap();
        assert!(
            channel.sends_resolved(),
            "Alertmanager webhook_config default"
        );
        let quiet = WebhookChannel::new(WebhookConfig {
            send_resolved: Some(false),
            ..create_test_config()
        })
        .unwrap();
        assert!(!quiet.sends_resolved());

        let firing = Alert::scan_failure("example.com".to_string(), "refused".to_string());
        assert_eq!(channel.format_payload(&firing)["alert"]["status"], "firing");
        assert_eq!(
            channel.format_payload(&firing.resolved())["alert"]["status"],
            "resolved"
        );
    }
}
