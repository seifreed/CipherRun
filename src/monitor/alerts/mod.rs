// Alert System - Multi-channel alerting

pub mod channels;
#[cfg(feature = "email")]
pub mod email;
pub mod formatting;
pub mod pagerduty;
pub mod slack;
pub mod teams;
pub mod webhook;

use crate::Result;
use crate::monitor::config::MonitorConfig;
use crate::monitor::detector::{ChangeEvent, ChangeSeverity};
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::is_private_ip;
use crate::security::validate_hostname;
use chrono::{DateTime, Duration, Utc};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::lookup_host;
use tokio::sync::Mutex;

pub use channels::AlertChannel;

const ALERT_ERROR_BODY_LIMIT: u64 = 64 * 1024;

pub(crate) struct ValidatedWebhookTarget {
    pub(crate) url: Url,
    pub(crate) client: reqwest::Client,
}

pub(crate) async fn validated_webhook_target(
    webhook_url: &str,
    timeout: std::time::Duration,
) -> Result<ValidatedWebhookTarget> {
    validated_webhook_target_with_resolver(webhook_url, timeout, resolve_webhook_host).await
}

async fn resolve_webhook_host(target: String) -> std::io::Result<Vec<SocketAddr>> {
    lookup_host(target)
        .await
        .map(|addresses| addresses.collect())
}

async fn validated_webhook_target_with_resolver<F, Fut>(
    webhook_url: &str,
    timeout: std::time::Duration,
    resolve: F,
) -> Result<ValidatedWebhookTarget>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    if raw_webhook_host(webhook_url).is_some_and(looks_like_obfuscated_ip) {
        return Err(crate::error::TlsError::ConfigError {
            message: "Webhook URL must not use obfuscated IP notation".to_string(),
        });
    }
    if raw_webhook_host(webhook_url).is_some_and(looks_like_dotted_ip_literal) {
        return Err(crate::error::TlsError::ConfigError {
            message: "Webhook URL must not use dotted IP literals".to_string(),
        });
    }

    let url = Url::parse(webhook_url).map_err(|error| crate::error::TlsError::ConfigError {
        message: format!("Invalid webhook url: {error}"),
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(crate::error::TlsError::ConfigError {
            message: "Invalid webhook url: scheme must be http or https".to_string(),
        });
    }
    if matches!(url.port(), Some(0)) {
        return Err(crate::error::TlsError::ConfigError {
            message: "Invalid webhook url: port must be between 1 and 65535".to_string(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(crate::error::TlsError::ConfigError {
            message: "Webhook URL must not contain credentials".to_string(),
        });
    }

    let host = url
        .host_str()
        .expect("HTTP and HTTPS URLs parsed by url::Url always include a host");
    let hostname = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let host_ip = hostname.parse::<IpAddr>().ok();
    if host_ip.is_none() {
        validate_hostname(hostname).map_err(|error| crate::error::TlsError::ConfigError {
            message: format!("Invalid webhook url: {error}"),
        })?;
    }
    if !host_ip.is_some_and(|ip| ip.is_loopback()) {
        reject_private_webhook_host(hostname, "Webhook URL")?;
    }
    let normalized_host = hostname.trim_end_matches('.').to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs: Vec<_> = if let Some(ip) = host_ip {
        vec![SocketAddr::new(ip, port)]
    } else {
        resolve(crate::utils::network::canonical_target(hostname, port))
            .await
            .map_err(|error| {
                crate::error::TlsError::Other(format!(
                    "Webhook DNS resolution failed for {hostname}: {error}"
                ))
            })?
    };
    if addrs.is_empty() {
        return Err(crate::error::TlsError::ConfigError {
            message: format!("Webhook DNS resolution returned no addresses for {host}"),
        });
    }
    let mut addrs = addrs;
    addrs.sort_by_key(|addr| addr.ip().is_ipv6());
    validate_webhook_addrs(
        &normalized_host,
        host_ip.is_some_and(|ip| ip.is_loopback()),
        &addrs,
    )?;

    // No proxy: an HTTP(S)_PROXY proxy would resolve the name itself and
    // connect wherever DNS points then, bypassing the vetted addresses.
    let mut client_builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if host_ip.is_none() {
        // One call: `resolve` replaces a host's override each time, which kept
        // only the last (IPv6) address and broke alerts without IPv6 routing.
        client_builder = client_builder.resolve_to_addrs(host, &addrs);
    }

    Ok(ValidatedWebhookTarget {
        url,
        client: client_builder.build()?,
    })
}

pub(crate) fn raw_webhook_host(webhook_url: &str) -> Option<&str> {
    let authority = webhook_url.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);

    if let Some(host) = host.strip_prefix('[') {
        host.split_once(']').map(|(host, _)| host)
    } else {
        Some(host.split_once(':').map_or(host, |(hostname, _)| hostname))
    }
}

pub(crate) fn reject_private_webhook_host(host: &str, label: &str) -> Result<()> {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized_host == "localhost"
        || normalized_host.ends_with(".local")
        || normalized_host.ends_with(".internal")
    {
        return Err(crate::error::TlsError::ConfigError {
            message: format!("Invalid {label}: private/local hosts are not allowed"),
        });
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_private_ip(&ip)
    {
        return Err(crate::error::TlsError::ConfigError {
            message: format!("Invalid {label}: private/internal IP literal {ip}"),
        });
    }
    Ok(())
}

fn validate_webhook_addrs(
    normalized_host: &str,
    allow_loopback_only: bool,
    addrs: &[SocketAddr],
) -> Result<()> {
    if normalized_host == "localhost" || allow_loopback_only {
        if addrs.iter().any(|addr| !addr.ip().is_loopback()) {
            return Err(crate::error::TlsError::ConfigError {
                message: "Webhook URL must resolve only to loopback addresses".to_string(),
            });
        }
        return Ok(());
    }

    if addrs.iter().any(|addr| is_private_ip(&addr.ip())) {
        return Err(crate::error::TlsError::ConfigError {
            message: "Webhook URL resolves to private/internal IP".to_string(),
        });
    }

    Ok(())
}

async fn alert_error_body(response: reqwest::Response, context: &str) -> Result<String> {
    let body =
        crate::utils::http::read_response_body_capped(response, ALERT_ERROR_BODY_LIMIT, context)
            .await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Whether an alert reports a condition that holds or one that has cleared,
/// as Prometheus Alertmanager's notification `status` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertStatus {
    #[default]
    Firing,
    Resolved,
}

impl AlertStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firing => "firing",
            Self::Resolved => "resolved",
        }
    }
}

/// Alert type
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AlertType {
    CertificateChange { changes: Vec<ChangeEvent> },
    ExpiryWarning { days_remaining: i64 },
    ValidationFailure { reason: String },
    ScanFailure { error: String },
}

impl AlertType {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::CertificateChange { .. } => "certificate_change",
            Self::ExpiryWarning { .. } => "expiry_warning",
            Self::ValidationFailure { .. } => "validation_failure",
            Self::ScanFailure { .. } => "scan_failure",
        }
    }

    /// Whether the alert reports a condition that can clear (and so be
    /// resolved). A certificate change is an event: it has nothing to clear.
    pub fn is_condition(&self) -> bool {
        !matches!(self, Self::CertificateChange { .. })
    }

    /// Stable deduplication key for alert grouping (no timestamps).
    /// Same incident type for the same host produces the same key,
    /// enabling proper deduplication in PagerDuty and similar systems.
    pub fn dedup_key(&self) -> String {
        match self {
            AlertType::CertificateChange { changes } => {
                // Group by max severity so an escalation (e.g. a Critical issuer
                // change) is not deduplicated against an earlier low-severity
                // change (e.g. a routine renewal) within the dedup window.
                let severity = changes
                    .iter()
                    .map(|c| c.severity)
                    .max()
                    .unwrap_or(ChangeSeverity::Info);
                format!("cert-change-{}", severity)
            }
            AlertType::ExpiryWarning { days_remaining } => {
                // One band per alert threshold (30/14/7/1 days) plus expiry, so
                // "7 days" and "6 days" dedup together but crossing into the
                // next threshold, or expiring, is a new alert within the window.
                let bracket = match *days_remaining {
                    ..0 => "expired",
                    0..=1 => "1d",
                    2..=7 => "7d",
                    8..=14 => "14d",
                    15..=30 => "30d",
                    _ => "later",
                };
                format!("expiry-{}", bracket)
            }
            AlertType::ValidationFailure { .. } => "validation-failure".to_string(),
            AlertType::ScanFailure { .. } => "scan-failure".to_string(),
        }
    }
}

/// Alert details
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertDetails {
    pub certificate_serial: Option<String>,
    pub certificate_issuer: Option<String>,
    pub certificate_expiry: Option<String>,
    pub previous_serial: Option<String>,
    pub scan_time: DateTime<Utc>,
}

/// Alert message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub hostname: String,
    pub alert_type: AlertType,
    pub severity: ChangeSeverity,
    pub message: String,
    pub details: AlertDetails,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub status: AlertStatus,
}

impl Alert {
    /// The notification that this alert's condition has cleared: same host,
    /// type and dedup key, status `resolved`.
    pub fn resolved(&self) -> Self {
        Self {
            message: format!("Resolved: {}", self.message),
            timestamp: Utc::now(),
            status: AlertStatus::Resolved,
            ..self.clone()
        }
    }

    pub fn is_resolved(&self) -> bool {
        self.status == AlertStatus::Resolved
    }

    /// Create certificate change alert
    pub fn certificate_change(
        hostname: String,
        changes: Vec<ChangeEvent>,
        details: AlertDetails,
    ) -> Self {
        let severity = changes
            .iter()
            .map(|c| c.severity)
            .max()
            .unwrap_or(ChangeSeverity::Info);

        let message = format!(
            "Certificate changed for {} ({} changes detected)",
            hostname,
            changes.len()
        );

        Self {
            hostname,
            alert_type: AlertType::CertificateChange { changes },
            severity,
            message,
            details,
            timestamp: Utc::now(),
            status: AlertStatus::Firing,
        }
    }

    /// Create expiry warning alert
    pub fn expiry_warning(hostname: String, days_remaining: i64, details: AlertDetails) -> Self {
        let severity = if days_remaining <= 1 {
            ChangeSeverity::Critical
        } else if days_remaining <= 7 {
            ChangeSeverity::High
        } else if days_remaining <= 14 {
            ChangeSeverity::Medium
        } else {
            ChangeSeverity::Low
        };

        let message = format!(
            "Certificate for {} {}",
            hostname,
            formatting::expiry_phrase(days_remaining)
        );

        Self {
            hostname,
            alert_type: AlertType::ExpiryWarning { days_remaining },
            severity,
            message,
            details,
            timestamp: Utc::now(),
            status: AlertStatus::Firing,
        }
    }

    /// Create validation failure alert
    pub fn validation_failure(hostname: String, reason: String, details: AlertDetails) -> Self {
        let message = format!("Certificate validation failed for {}: {}", hostname, reason);
        Self {
            hostname,
            alert_type: AlertType::ValidationFailure { reason },
            severity: ChangeSeverity::High,
            message,
            details,
            timestamp: Utc::now(),
            status: AlertStatus::Firing,
        }
    }

    /// Create scan failure alert
    pub fn scan_failure(hostname: String, error: String) -> Self {
        let message = format!("Failed to scan {}: {}", hostname, error);
        Self {
            hostname,
            alert_type: AlertType::ScanFailure { error },
            severity: ChangeSeverity::Medium,
            message,
            details: AlertDetails {
                certificate_serial: None,
                certificate_issuer: None,
                certificate_expiry: None,
                previous_serial: None,
                scan_time: Utc::now(),
            },
            timestamp: Utc::now(),
            status: AlertStatus::Firing,
        }
    }

    /// Get a unique key for deduplication.
    /// Uses the same bracketed approach as AlertType::dedup_key() so that
    /// daily expiry countdown changes (7→6→5 days) don't defeat dedup.
    ///
    /// A change alert also carries the identity (issuer and serial) of the
    /// certificate it reports: each scan reports a change once, against the
    /// previous baseline, so a change to another certificate within the
    /// window (e.g. a second issuer change hours after the first) is a new
    /// event and must not be suppressed. Flapping between two certificates
    /// still alerts once per certificate per window.
    pub fn dedup_key(&self) -> String {
        let key = format!("{}:{}", self.hostname, self.alert_type.dedup_key());
        match self.alert_type {
            AlertType::CertificateChange { .. } => format!(
                "{key}:{}:{}",
                self.details.certificate_issuer.as_deref().unwrap_or(""),
                self.details.certificate_serial.as_deref().unwrap_or("")
            ),
            _ => key,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests_extra {
    use super::*;
    use crate::monitor::detector::{ChangeEvent, ChangeSeverity, ChangeType};

    #[tokio::test]
    async fn alert_error_body_reads_http_error_content() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror",
                )
                .await
                .unwrap();
        });

        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();

        assert_eq!(
            alert_error_body(response, "test alert error")
                .await
                .unwrap(),
            "error"
        );
    }

    #[test]
    fn test_certificate_change_alert_severity_and_message() {
        let changes = vec![
            ChangeEvent {
                change_type: ChangeType::Renewal,
                severity: ChangeSeverity::Info,
                description: "Renewed".to_string(),
                previous_value: Some("old".to_string()),
                current_value: Some("new".to_string()),
                detected_at: Utc::now(),
            },
            ChangeEvent {
                change_type: ChangeType::IssuerChange,
                severity: ChangeSeverity::Critical,
                description: "Issuer changed".to_string(),
                previous_value: Some("CA1".to_string()),
                current_value: Some("CA2".to_string()),
                detected_at: Utc::now(),
            },
        ];

        let details = AlertDetails {
            certificate_serial: Some("01".to_string()),
            certificate_issuer: Some("CA2".to_string()),
            certificate_expiry: Some("2030-01-01".to_string()),
            previous_serial: Some("00".to_string()),
            scan_time: Utc::now(),
        };

        let alert = Alert::certificate_change("example.com".to_string(), changes, details);

        assert_eq!(alert.hostname, "example.com");
        assert_eq!(alert.severity, ChangeSeverity::Critical);
        assert!(alert.message.contains("Certificate changed"));
        matches!(alert.alert_type, AlertType::CertificateChange { .. });
    }

    #[tokio::test]
    async fn a_change_to_another_certificate_is_not_deduplicated() {
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(super::tests::RecordingChannel::default()));
        let issuer_change = |issuer: &str, serial: &str| {
            Alert::certificate_change(
                "example.com".to_string(),
                vec![ChangeEvent {
                    change_type: ChangeType::IssuerChange,
                    severity: ChangeSeverity::Critical,
                    description: "Issuer changed".to_string(),
                    previous_value: None,
                    current_value: Some(issuer.to_string()),
                    detected_at: Utc::now(),
                }],
                AlertDetails {
                    certificate_serial: Some(serial.to_string()),
                    certificate_issuer: Some(issuer.to_string()),
                    certificate_expiry: None,
                    previous_serial: None,
                    scan_time: Utc::now(),
                },
            )
        };

        // Let's Encrypt -> DigiCert, then hours later DigiCert -> another CA.
        let first = issuer_change("CN=DigiCert", "01");
        manager.record_delivery(0, &first).await;
        assert!(manager.pending_channels(&first).await.is_empty());
        assert_eq!(
            manager
                .pending_channels(&issuer_change("CN=Other CA", "02"))
                .await,
            [0]
        );
        assert_eq!(
            first.dedup_key(),
            "example.com:cert-change-Critical:CN=DigiCert:01"
        );
    }

    #[test]
    fn test_expiry_warning_severity_and_dedup_key() {
        let details = AlertDetails {
            certificate_serial: Some("01".to_string()),
            certificate_issuer: Some("CA1".to_string()),
            certificate_expiry: Some("2030-01-01".to_string()),
            previous_serial: None,
            scan_time: chrono::Utc::now(),
        };

        let alert = Alert::expiry_warning("example.com".to_string(), 3, details);

        assert_eq!(alert.severity, ChangeSeverity::High);
        assert_eq!(alert.dedup_key(), "example.com:expiry-7d");
        matches!(alert.alert_type, AlertType::ExpiryWarning { .. });
    }

    #[test]
    fn test_expiry_warning_message_for_today_and_expired_certificates() {
        let details = || AlertDetails {
            certificate_serial: None,
            certificate_issuer: None,
            certificate_expiry: None,
            previous_serial: None,
            scan_time: Utc::now(),
        };

        let today = Alert::expiry_warning("example.com".to_string(), 0, details());
        assert_eq!(today.message, "Certificate for example.com expires today");

        let expired = Alert::expiry_warning("example.com".to_string(), -3, details());
        assert_eq!(
            expired.message,
            "Certificate for example.com expired 3 days ago"
        );
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_private_ip_literal() {
        let err = match validated_webhook_target(
            "https://10.0.0.1/alerts",
            std::time::Duration::from_secs(1),
        )
        .await
        {
            Ok(_) => panic!("private IP literal should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("private/internal IP literal"));
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_private_ipv6_literal() {
        let err = match validated_webhook_target(
            "https://[fd00::1]/alerts",
            std::time::Duration::from_secs(1),
        )
        .await
        {
            Ok(_) => panic!("private IPv6 literal should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("private/internal IP literal"));
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_dotted_ip_literal() {
        let err = match validated_webhook_target(
            "https://10.0.0.1./alerts",
            std::time::Duration::from_secs(1),
        )
        .await
        {
            Ok(_) => panic!("dotted IP literal should fail"),
            Err(err) => err,
        };

        assert!(!err.to_string().is_empty());
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_obfuscated_ip_notation() {
        for uri in [
            "https://127.1/alerts",
            "https://2130706433/alerts",
            "https://0x7f000001/alerts",
            "https://0x7f.1/alerts",
        ] {
            let err = match validated_webhook_target_with_resolver(
                uri,
                std::time::Duration::from_secs(1),
                |_| async { panic!("obfuscated IP should fail before DNS resolution") },
            )
            .await
            {
                Ok(_) => panic!("obfuscated IP should fail: {uri}"),
                Err(err) => err,
            };

            assert!(
                err.to_string().contains("obfuscated IP notation"),
                "{uri} returned an unexpected error: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_localhost() {
        let err = match validated_webhook_target(
            "https://localhost/alerts",
            std::time::Duration::from_secs(1),
        )
        .await
        {
            Ok(_) => panic!("localhost should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("private/local hosts"));
    }

    #[tokio::test]
    async fn test_validated_webhook_target_accepts_loopback_ipv6_without_network_access() {
        let target = validated_webhook_target(
            "http://[::1]:4318/alerts",
            std::time::Duration::from_secs(1),
        )
        .await
        .expect("IPv6 loopback is permitted for local webhook tests");

        assert_eq!(target.url.host_str(), Some("[::1]"));
        assert_eq!(target.url.path(), "/alerts");
    }

    #[tokio::test]
    async fn test_validated_webhook_target_pins_public_dns_results() {
        let target = validated_webhook_target_with_resolver(
            "https://hooks.example.test/alerts",
            std::time::Duration::from_secs(1),
            |lookup_target| async move {
                assert_eq!(lookup_target, "hooks.example.test:443");
                Ok(vec![
                    SocketAddr::from(("2001:4860:4860::8888".parse::<IpAddr>().unwrap(), 443)),
                    SocketAddr::from(([8, 8, 8, 8], 443)),
                ])
            },
        )
        .await
        .expect("public DNS results should be accepted");

        assert_eq!(target.url.host_str(), Some("hooks.example.test"));
        // The pinned client never hands the name to an environment proxy.
        assert!(!format!("{:?}", target.client).contains("proxies"));
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_dns_errors_and_empty_results() {
        let dns_error = match validated_webhook_target_with_resolver(
            "https://hooks.example.test/alerts",
            std::time::Duration::from_secs(1),
            |_| async { Err(std::io::Error::other("resolver unavailable")) },
        )
        .await
        {
            Ok(_) => panic!("DNS errors should be returned"),
            Err(error) => error,
        };
        assert!(dns_error.to_string().contains("DNS resolution failed"));

        let empty = match validated_webhook_target_with_resolver(
            "https://hooks.example.test/alerts",
            std::time::Duration::from_secs(1),
            |_| async { Ok(Vec::new()) },
        )
        .await
        {
            Ok(_) => panic!("empty DNS results should be rejected"),
            Err(error) => error,
        };
        assert!(empty.to_string().contains("returned no addresses"));
    }

    #[tokio::test]
    async fn webhook_dns_resolver_resolves_localhost_without_external_dns() {
        let addresses = resolve_webhook_host("localhost:443".to_string())
            .await
            .expect("system resolver should resolve localhost from local configuration");

        assert!(!addresses.is_empty());
        assert!(addresses.iter().all(|address| address.ip().is_loopback()));
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_private_dns_results() {
        let error = match validated_webhook_target_with_resolver(
            "https://hooks.example.test/alerts",
            std::time::Duration::from_secs(1),
            |_| async { Ok(vec![SocketAddr::from(([10, 0, 0, 1], 443))]) },
        )
        .await
        {
            Ok(_) => panic!("private DNS results should be rejected"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("private/internal IP"));
    }

    #[tokio::test]
    async fn test_validated_webhook_target_rejects_malformed_and_unsafe_urls() {
        for (url, expected_error) in [
            ("not a url", "Invalid webhook url"),
            ("ftp://example.com/alerts", "scheme must be http or https"),
            (
                "http://example.com:0/alerts",
                "port must be between 1 and 65535",
            ),
            (
                "https://user:secret@example.com/alerts",
                "must not contain credentials",
            ),
            ("https://-bad.example.com/alerts", "Invalid hostname"),
        ] {
            let error = match validated_webhook_target(url, std::time::Duration::from_secs(1)).await
            {
                Ok(_) => panic!("unsafe webhook URL should be rejected: {url}"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains(expected_error),
                "{url} returned unexpected error: {error}"
            );
        }
    }

    /// Validates through one resolver type so a single instantiation of the
    /// generic validator exercises every validation branch.
    async fn validate_with_scripted_dns(
        url: &str,
        dns: std::io::Result<Vec<SocketAddr>>,
    ) -> Result<ValidatedWebhookTarget> {
        validated_webhook_target_with_resolver(
            url,
            std::time::Duration::from_secs(1),
            move |_lookup_target| async move { dns },
        )
        .await
    }

    #[tokio::test]
    async fn scripted_dns_validation_covers_every_webhook_target_outcome() {
        let public = || Ok(vec![SocketAddr::from(([8, 8, 8, 8], 443))]);
        for (url, dns, expected_error) in [
            (
                "https://0x7f000001/alerts",
                public(),
                "obfuscated IP notation",
            ),
            ("https://10.0.0.1./alerts", public(), "dotted IP literals"),
            ("not a url", public(), "Invalid webhook url"),
            (
                "ftp://example.com/alerts",
                public(),
                "scheme must be http or https",
            ),
            (
                "http://example.com:0/alerts",
                public(),
                "port must be between",
            ),
            (
                "https://user:pw@example.com/alerts",
                public(),
                "must not contain credentials",
            ),
            (
                "https://-bad.example.com/alerts",
                public(),
                "Invalid hostname",
            ),
            (
                "https://10.0.0.1/alerts",
                public(),
                "private/internal IP literal",
            ),
            (
                "https://hooks.example.test/alerts",
                Err(std::io::Error::other("resolver unavailable")),
                "DNS resolution failed",
            ),
            (
                "https://hooks.example.test/alerts",
                Ok(Vec::new()),
                "returned no addresses",
            ),
            (
                "https://hooks.example.test/alerts",
                Ok(vec![SocketAddr::from(([10, 0, 0, 1], 443))]),
                "private/internal IP",
            ),
        ] {
            let error = match validate_with_scripted_dns(url, dns).await {
                Ok(_) => panic!("{url} should be rejected"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains(expected_error),
                "{url} returned unexpected error: {error}"
            );
        }

        let pinned = validate_with_scripted_dns(
            "https://hooks.example.test/alerts",
            Ok(vec![
                SocketAddr::from(("2001:4860:4860::8888".parse::<IpAddr>().unwrap(), 443)),
                SocketAddr::from(([8, 8, 8, 8], 443)),
            ]),
        )
        .await
        .expect("public DNS results are pinned");
        assert_eq!(pinned.url.host_str(), Some("hooks.example.test"));

        let loopback = validate_with_scripted_dns("http://[::1]:4318/alerts", Ok(Vec::new()))
            .await
            .expect("loopback literal needs no DNS resolution");
        assert_eq!(loopback.url.host_str(), Some("[::1]"));
    }

    #[test]
    fn test_validate_webhook_addrs_rejects_localhost_offloopback() {
        let addrs = [SocketAddr::from(([8, 8, 8, 8], 443))];

        let err = match validate_webhook_addrs("localhost", false, &addrs) {
            Ok(_) => panic!("localhost must not resolve to public IPs"),
            Err(err) => err,
        };

        assert!(
            err.to_string()
                .contains("resolve only to loopback addresses")
        );
    }

    #[test]
    fn test_validate_webhook_addrs_rejects_private_resolution() {
        let addrs = [SocketAddr::from(([10, 0, 0, 1], 443))];

        let err = match validate_webhook_addrs("example.com", false, &addrs) {
            Ok(_) => panic!("private resolution should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("private/internal IP"));
    }

    #[test]
    fn test_validate_webhook_addrs_rejects_loopback_resolution_for_public_host() {
        let addrs = [SocketAddr::from(([127, 0, 0, 1], 443))];

        let err = match validate_webhook_addrs("example.com", false, &addrs) {
            Ok(_) => panic!("loopback resolution should fail for public hosts"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("private/internal IP"));
    }

    #[test]
    fn bracketed_private_ipv6_webhook_hosts_are_rejected() {
        let error = reject_private_webhook_host("[::1]", "Webhook URL")
            .expect_err("bracketed IPv6 loopback should be treated as private");

        assert!(error.to_string().contains("private/internal IP"));
    }
}

/// Last successful delivery per (channel index, alert dedup key).
type RecentDeliveries = HashMap<(usize, String), DateTime<Utc>>;

/// Conditions a channel was alerted about and not yet told have cleared,
/// per (channel index, alert dedup key).
type FiringAlerts = HashMap<(usize, String), Alert>;

/// Alert manager - coordinates multiple alert channels
pub struct AlertManager {
    channels: Vec<Box<dyn AlertChannel>>,
    recent_alerts: Arc<Mutex<RecentDeliveries>>,
    firing: Arc<Mutex<FiringAlerts>>,
    dedup_window: Duration,
}

impl AlertManager {
    /// Create new alert manager
    pub fn new(dedup_window_hours: u64) -> Result<Self> {
        if dedup_window_hours == 0 {
            return Err(crate::TlsError::InvalidInput {
                message: "dedup_window_hours must be greater than 0".to_string(),
            });
        }
        let hours =
            i64::try_from(dedup_window_hours).map_err(|error| crate::TlsError::InvalidInput {
                message: format!("dedup_window_hours is too large: {error}"),
            })?;
        let dedup_window =
            Duration::try_hours(hours).ok_or_else(|| crate::TlsError::InvalidInput {
                message: "dedup_window_hours is too large".to_string(),
            })?;

        Ok(Self {
            channels: Vec::new(),
            recent_alerts: Arc::new(Mutex::new(HashMap::new())),
            firing: Arc::new(Mutex::new(HashMap::new())),
            dedup_window,
        })
    }

    /// Create from configuration
    pub async fn from_config(config: &MonitorConfig) -> Result<Self> {
        let mut manager = Self::new(config.monitor.deduplication.window_hours)?;

        // Initialize email channel if configured
        if let Some(ref email_config) = config.monitor.alerts.email
            && email_config.enabled
        {
            #[cfg(not(feature = "email"))]
            return Err(crate::TlsError::ConfigError {
                message: "email alerts require the `email` feature".to_string(),
            });
            #[cfg(feature = "email")]
            {
                let channel = email::EmailChannel::new(email_config.clone())?;
                manager.add_channel(Box::new(channel));
            }
        }

        // Initialize Slack channel if configured
        if let Some(ref slack_config) = config.monitor.alerts.slack
            && slack_config.enabled
        {
            let channel = slack::SlackChannel::new(slack_config.clone())?;
            manager.add_channel(Box::new(channel));
        }

        // Initialize Teams channel if configured
        if let Some(ref teams_config) = config.monitor.alerts.teams
            && teams_config.enabled
        {
            let channel = teams::TeamsChannel::new(teams_config.clone())?;
            manager.add_channel(Box::new(channel));
        }

        // Initialize PagerDuty channel if configured
        if let Some(ref pd_config) = config.monitor.alerts.pagerduty
            && pd_config.enabled
        {
            let channel = pagerduty::PagerDutyChannel::new(pd_config.clone())?;
            manager.add_channel(Box::new(channel));
        }

        // Initialize Webhook channel if configured
        if let Some(ref webhook_config) = config.monitor.alerts.webhook
            && webhook_config.enabled
        {
            let channel = webhook::WebhookChannel::new(webhook_config.clone())?;
            manager.add_channel(Box::new(channel));
        }

        Ok(manager)
    }

    /// Add an alert channel
    pub fn add_channel(&mut self, channel: Box<dyn AlertChannel>) {
        self.channels.push(channel);
    }

    /// Send an alert to every channel that has not delivered it within the
    /// dedup window.
    ///
    /// Deduplication is per channel, like Alertmanager's notification log
    /// (keyed by receiver and integration): a channel that failed is tried
    /// again on the next send while the channels that already delivered the
    /// alert stay quiet, so one outage does not cost that channel the alert.
    /// Any failure is an error, so callers that retry (a change alert keeps
    /// its baseline) send again.
    pub async fn send_alert(&self, alert: &Alert) -> Result<()> {
        if self.channels.is_empty() {
            #[rustfmt::skip]
            tracing::warn!(event_name = "monitor.alert.not_delivered", alert_type = alert.alert_type.kind(), reason = "no_channels_configured", "No alert channels configured; alert not delivered");
            return Ok(());
        }

        let pending = self.pending_channels(alert).await;
        if pending.is_empty() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "monitor.alert.deduplicated", alert_type = alert.alert_type.kind(), "Duplicate alert suppressed");
            return Ok(());
        }

        let mut failed = 0;
        for &index in &pending {
            let channel = &self.channels[index];
            let started = std::time::Instant::now();
            let channel_name = channel.channel_name();
            match channel.send_alert(alert).await {
                Ok(_) => {
                    #[rustfmt::skip]
                    tracing::info!(event_name = "monitor.alert.delivered", channel = channel_name, alert_type = alert.alert_type.kind(), duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "delivered", "Alert sent");
                    // Recorded per channel and only on success: a failed
                    // delivery must not suppress that channel's next attempt.
                    self.record_delivery(index, alert).await;
                }
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::error!(event_name = "monitor.alert.delivery.failed", channel = channel_name, alert_type = alert.alert_type.kind(), duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "alert_channel", error_code = error.observability_code(), outcome = "failed", "Failed to send alert");
                    failed += 1;
                }
            }
        }

        if failed > 0 {
            crate::tls_bail!("{failed} of {} alert channels failed", pending.len());
        }
        Ok(())
    }

    /// Indices of the channels that have not delivered this alert within
    /// the dedup window.
    async fn pending_channels(&self, alert: &Alert) -> Vec<usize> {
        let recent = self.recent_alerts.lock().await;
        let key = alert.dedup_key();
        let now = Utc::now();
        (0..self.channels.len())
            .filter(|&index| {
                recent
                    .get(&(index, key.clone()))
                    .is_none_or(|last_sent| now - *last_sent >= self.dedup_window)
            })
            .collect()
    }

    /// Record a successful delivery on one channel and prune stale entries.
    async fn record_delivery(&self, channel: usize, alert: &Alert) {
        let mut recent = self.recent_alerts.lock().await;
        let now = Utc::now();

        // Record actual dispatch time for accurate deduplication.
        recent.insert((channel, alert.dedup_key()), now);

        // Clean old entries
        let cutoff = now - self.dedup_window;
        recent.retain(|_, &mut time| time > cutoff);
        drop(recent);

        if alert.alert_type.is_condition() {
            self.firing
                .lock()
                .await
                .insert((channel, alert.dedup_key()), alert.clone());
        }
    }

    /// Tell the channels that the conditions of `hostname` not listed in
    /// `active` (the dedup keys of the alerts a complete check still raised)
    /// have cleared.
    ///
    /// Like Alertmanager, a channel with `send_resolved` gets a resolved
    /// notification (PagerDuty resolves the incident through the trigger's
    /// `dedup_key`), and every channel forgets the alert, so a recurrence
    /// alerts at once instead of waiting out the dedup window. A failed
    /// resolution keeps the alert firing on that channel and is retried on
    /// the next check; the failure is logged here.
    pub async fn resolve_cleared(&self, hostname: &str, active: &[String]) {
        let mut cleared: Vec<((usize, String), Alert)> = self
            .firing
            .lock()
            .await
            .iter()
            .filter(|((_, key), alert)| alert.hostname == hostname && !active.contains(key))
            .map(|(entry, alert)| (entry.clone(), alert.clone()))
            .collect();
        cleared.sort_by(|(a, _), (b, _)| a.cmp(b));

        for ((index, key), alert) in cleared {
            let channel = &self.channels[index];
            let channel_name = channel.channel_name();
            if channel.sends_resolved() {
                let started = std::time::Instant::now();
                let duration_ms =
                    || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Err(error) = channel.send_alert(&alert.resolved()).await {
                    #[rustfmt::skip]
                    tracing::error!(event_name = "monitor.alert.resolve.failed", channel = channel_name, alert_type = alert.alert_type.kind(), duration_ms = duration_ms(), error_type = "alert_channel", error_code = error.observability_code(), outcome = "failed", "Failed to send resolved notification");
                    continue;
                }
                #[rustfmt::skip]
                tracing::info!(event_name = "monitor.alert.resolved", channel = channel_name, alert_type = alert.alert_type.kind(), duration_ms = duration_ms(), outcome = "delivered", "Resolved notification sent");
            } else {
                #[rustfmt::skip]
                tracing::debug!(event_name = "monitor.alert.cleared", channel = channel_name, alert_type = alert.alert_type.kind(), outcome = "not_sent", "Alert condition cleared; channel does not send resolved notifications");
            }
            self.firing.lock().await.remove(&(index, key.clone()));
            self.recent_alerts.lock().await.remove(&(index, key));
        }
    }

    /// Get channel count
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Test all channels
    pub async fn test_channels(&self) -> Vec<(String, Result<()>)> {
        let mut results = Vec::new();

        for channel in &self.channels {
            let test_alert = Alert {
                hostname: "test.example.com".to_string(),
                alert_type: AlertType::ScanFailure {
                    error: "This is a test alert".to_string(),
                },
                severity: ChangeSeverity::Info,
                message: "Test alert from CipherRun monitoring".to_string(),
                details: AlertDetails {
                    certificate_serial: None,
                    certificate_issuer: None,
                    certificate_expiry: None,
                    previous_serial: None,
                    scan_time: Utc::now(),
                },
                timestamp: Utc::now(),
                status: AlertStatus::Firing,
            };

            let started = std::time::Instant::now();
            let mut result = channel.send_alert(&test_alert).await;
            // A channel that sends resolved notifications gets the test
            // alert's resolution too, so a test opens no incident that stays
            // open (PagerDuty Events API v2 `resolve` with the same dedup_key).
            let resolved = result.is_ok() && channel.sends_resolved();
            if resolved {
                result = channel.send_alert(&test_alert.resolved()).await;
            }
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &result {
                Ok(()) => {
                    #[rustfmt::skip]
                    tracing::info!(event_name = "monitor.alert.channel_test.completed", channel = channel.channel_name(), resolved, duration_ms, outcome = "passed", "Alert channel test completed");
                }
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "monitor.alert.channel_test.failed", channel = channel.channel_name(), duration_ms, error_type = "alert_channel_test", error_code = error.observability_code(), outcome = "failed", "Alert channel test failed");
                }
            }
            results.push((channel.channel_name().to_string(), result));
        }

        results
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, sync::Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn alert_kinds_are_stable_event_labels() {
        let validation = AlertType::ValidationFailure {
            reason: "r".to_string(),
        };
        let scan = AlertType::ScanFailure {
            error: "e".to_string(),
        };
        assert_eq!(validation.kind(), "validation_failure");
        assert_eq!(scan.kind(), "scan_failure");
        assert_eq!(
            AlertType::CertificateChange { changes: vec![] }.kind(),
            "certificate_change"
        );
        assert_eq!(
            AlertType::ExpiryWarning { days_remaining: 1 }.kind(),
            "expiry_warning"
        );
    }

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct SuccessChannel;

    /// Records the alerts it is sent.
    #[derive(Default)]
    pub(super) struct RecordingChannel {
        pub(super) alerts: Arc<Mutex<Vec<Alert>>>,
    }

    #[async_trait::async_trait]
    impl AlertChannel for RecordingChannel {
        async fn send_alert(&self, alert: &Alert) -> Result<()> {
            self.alerts.lock().unwrap().push(alert.clone());
            Ok(())
        }

        fn channel_name(&self) -> &str {
            "recording"
        }
    }

    #[async_trait::async_trait]
    impl AlertChannel for SuccessChannel {
        async fn send_alert(&self, _alert: &Alert) -> Result<()> {
            Ok(())
        }

        fn channel_name(&self) -> &str {
            "test"
        }
    }

    struct FailingChannel;

    #[async_trait::async_trait]
    impl AlertChannel for FailingChannel {
        async fn send_alert(&self, _alert: &Alert) -> Result<()> {
            Err(crate::TlsError::Other(
                "transport failed for customer-private.example".to_string(),
            ))
        }

        fn channel_name(&self) -> &str {
            "test"
        }
    }

    #[test]
    fn test_alert_dedup_key() {
        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        assert_eq!(alert.dedup_key(), "example.com:scan-failure");
    }

    #[test]
    fn test_expiry_warning_severity() {
        let details = AlertDetails {
            certificate_serial: None,
            certificate_issuer: None,
            certificate_expiry: None,
            previous_serial: None,
            scan_time: Utc::now(),
        };

        let alert1 = Alert::expiry_warning("example.com".to_string(), 1, details.clone());
        assert_eq!(alert1.severity, ChangeSeverity::Critical);

        let alert7 = Alert::expiry_warning("example.com".to_string(), 7, details.clone());
        assert_eq!(alert7.severity, ChangeSeverity::High);

        let alert14 = Alert::expiry_warning("example.com".to_string(), 14, details.clone());
        assert_eq!(alert14.severity, ChangeSeverity::Medium);

        let alert30 = Alert::expiry_warning("example.com".to_string(), 30, details);
        assert_eq!(alert30.severity, ChangeSeverity::Low);
    }

    #[tokio::test]
    async fn expiry_dedup_lets_each_threshold_crossing_through() {
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(SuccessChannel));
        let details = AlertDetails {
            certificate_serial: None,
            certificate_issuer: None,
            certificate_expiry: None,
            previous_serial: None,
            scan_time: Utc::now(),
        };
        let alert = |days| Alert::expiry_warning("example.com".to_string(), days, details.clone());

        // A certificate counting down within one dedup window: the 30-day,
        // 14-day, 7-day and 1-day thresholds and the expiry itself are each
        // a new alert, while repeats inside one band stay suppressed.
        for (days, duplicate) in [
            (45, false),
            (31, true),
            (30, false),
            (15, true),
            (14, false),
            (8, true),
            (7, false),
            (2, true),
            (1, false),
            (0, true),
            (-1, false),
            (-3, true),
        ] {
            let alert = alert(days);
            assert_eq!(
                manager.pending_channels(&alert).await.is_empty(),
                duplicate,
                "{days} days remaining"
            );
            manager.record_delivery(0, &alert).await;
        }
    }

    #[tokio::test]
    async fn test_alert_manager_deduplication() {
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(SuccessChannel));

        let alert =
            Alert::scan_failure("example.com".to_string(), "Connection refused".to_string());

        // First alert should not be duplicate
        assert_eq!(manager.pending_channels(&alert).await, [0]);

        // Record it
        manager.record_delivery(0, &alert).await;

        // Same alert should now be duplicate
        assert!(manager.pending_channels(&alert).await.is_empty());
    }

    /// Fails until `recover` is set, counting delivered alerts.
    struct FlakyChannel {
        recover: Arc<std::sync::atomic::AtomicBool>,
        delivered: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl AlertChannel for FlakyChannel {
        async fn send_alert(&self, _alert: &Alert) -> Result<()> {
            if !self.recover.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::TlsError::Other("SMTP relay down".to_string()));
            }
            self.delivered
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn channel_name(&self) -> &str {
            "flaky"
        }
    }

    #[tokio::test]
    async fn a_channel_that_failed_gets_the_alert_when_it_recovers() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Email down while the webhook works: the alert used to be recorded
        // as dispatched once any channel succeeded, so the email channel
        // never got it, and the change baseline advanced.
        let recover = Arc::new(AtomicBool::new(false));
        let flaky_delivered = Arc::new(AtomicUsize::new(0));
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        let working = RecordingChannel::default();
        let working_alerts = working.alerts.clone();
        manager.add_channel(Box::new(working));
        manager.add_channel(Box::new(FlakyChannel {
            recover: recover.clone(),
            delivered: flaky_delivered.clone(),
        }));
        let alert = Alert::scan_failure("example.com".to_string(), "refused".to_string());

        let error = manager
            .send_alert(&alert)
            .await
            .expect_err("a failed channel is an error the caller can retry");
        assert!(error.to_string().contains("1 of 2 alert channels failed"));
        assert_eq!(working_alerts.lock().unwrap().len(), 1);

        recover.store(true, Ordering::SeqCst);
        manager.send_alert(&alert).await.expect("retry delivers");
        assert_eq!(flaky_delivered.load(Ordering::SeqCst), 1);
        assert_eq!(
            working_alerts.lock().unwrap().len(),
            1,
            "a channel that delivered is not sent the alert twice"
        );

        manager.send_alert(&alert).await.expect("deduplicated");
        assert_eq!(flaky_delivered.load(Ordering::SeqCst), 1);
        assert_eq!(working_alerts.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn alert_events_redact_failure_details() {
        use tracing::instrument::WithSubscriber;

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(output.clone())
            .finish();
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(SuccessChannel));
        let mut failing_manager = AlertManager::new(24).expect("valid dedup window");
        failing_manager.add_channel(Box::new(FailingChannel));
        let sensitive = "customer-private.example";
        let alert = Alert::scan_failure(
            "example.com".to_string(),
            format!("Failed while parsing {sensitive}"),
        );
        let validation_alert = Alert {
            alert_type: AlertType::ValidationFailure {
                reason: sensitive.to_string(),
            },
            message: format!("Invalid target {sensitive}"),
            ..alert.clone()
        };
        let failing_alert = Alert::scan_failure(
            "example.com".to_string(),
            format!("Failed while parsing {sensitive}"),
        );
        let dispatch = crate::test_tracing::dispatch(subscriber);

        async {
            manager.send_alert(&alert).await?;
            manager.send_alert(&validation_alert).await?;
            assert!(failing_manager.send_alert(&failing_alert).await.is_err());
            assert!(manager.test_channels().await[0].1.is_ok());
            assert!(failing_manager.test_channels().await[0].1.is_err());
            Ok::<(), crate::TlsError>(())
        }
        .with_subscriber(dispatch)
        .await
        .expect("test channel should accept the alert");

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            events.iter().any(|event| {
                event["level"] == "INFO"
                    && event["fields"]["event_name"] == "monitor.alert.delivered"
                    && event["fields"]["channel"] == "test"
                    && event["fields"]["duration_ms"].is_number()
                    && event["fields"]["outcome"] == "delivered"
                    && event["fields"]["alert_type"] == "scan_failure"
            }),
            "{events:?}"
        );
        assert!(
            events.iter().any(|event| {
                event["level"] == "ERROR"
                    && event["fields"]["event_name"] == "monitor.alert.delivery.failed"
                    && event["fields"]["channel"] == "test"
                    && event["fields"]["duration_ms"].is_number()
                    && event["fields"]["outcome"] == "failed"
                    && event["fields"]["alert_type"] == "scan_failure"
                    && event["fields"]["error_code"].is_string()
            }),
            "{events:?}"
        );
        assert!(
            events.iter().any(|event| {
                event["fields"]["event_name"] == "monitor.alert.delivered"
                    && event["fields"]["alert_type"] == "validation_failure"
            }),
            "{events:?}"
        );
        assert!(
            events.iter().any(|event| {
                event["level"] == "INFO"
                    && event["fields"]["event_name"] == "monitor.alert.channel_test.completed"
                    && event["fields"]["channel"] == "test"
                    && event["fields"]["duration_ms"].is_number()
                    && event["fields"]["outcome"] == "passed"
            }),
            "{events:?}"
        );
        assert!(
            events.iter().any(|event| {
                event["level"] == "WARN"
                    && event["fields"]["event_name"] == "monitor.alert.channel_test.failed"
                    && event["fields"]["channel"] == "test"
                    && event["fields"]["duration_ms"].is_number()
                    && event["fields"]["error_code"].is_string()
                    && event["fields"]["outcome"] == "failed"
            }),
            "{events:?}"
        );
        assert!(!output.contains(sensitive), "{output}");
        assert!(!output.contains("Failed while parsing"), "{output}");
        assert!(!output.contains("transport failed"), "{output}");
    }

    #[test]
    fn test_alert_manager_new() {
        let manager = AlertManager::new(24).expect("valid dedup window");
        assert_eq!(manager.channel_count(), 0);
    }

    #[tokio::test]
    async fn alert_manager_from_default_config_has_no_channels() {
        let manager = AlertManager::from_config(&MonitorConfig::default())
            .await
            .expect("default monitor config is valid");
        assert_eq!(manager.channel_count(), 0);
    }

    #[tokio::test]
    async fn alert_manager_from_config_initializes_enabled_channels() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.slack = Some(crate::monitor::config::SlackConfig {
            enabled: true,
            webhook_url: "https://hooks.slack.com/services/test".to_string(),
            send_resolved: None,
        });
        config.monitor.alerts.teams = Some(crate::monitor::config::TeamsConfig {
            enabled: true,
            webhook_url: "https://example.webhook.office.com/test".to_string(),
            send_resolved: None,
        });
        config.monitor.alerts.pagerduty = Some(crate::monitor::config::PagerDutyConfig {
            enabled: true,
            integration_key: "test-integration-key".to_string(),
            send_resolved: None,
        });
        config.monitor.alerts.webhook = Some(crate::monitor::config::WebhookConfig {
            enabled: true,
            url: "https://alerts.example.com/events".to_string(),
            headers: HashMap::new(),
            send_resolved: None,
        });
        #[cfg(feature = "email")]
        {
            config.monitor.alerts.email = Some(crate::monitor::config::EmailConfig {
                enabled: true,
                smtp_server: "smtp.example.com".to_string(),
                smtp_port: 587,
                from_address: "alerts@example.com".to_string(),
                to_addresses: vec!["ops@example.com".to_string()],
                username: "test-user".to_string(),
                password: "test-password".to_string(),
                use_tls: true,
                send_resolved: None,
            });
        }

        let manager = AlertManager::from_config(&config)
            .await
            .expect("valid enabled channels should initialize without network access");

        assert_eq!(
            manager.channel_count(),
            4 + usize::from(cfg!(feature = "email"))
        );
    }

    #[tokio::test]
    async fn alert_manager_from_config_propagates_channel_configuration_errors() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.slack = Some(crate::monitor::config::SlackConfig {
            enabled: true,
            webhook_url: "not a URL".to_string(),
            send_resolved: None,
        });
        assert!(AlertManager::from_config(&config).await.is_err());

        config.monitor.alerts.slack = None;
        config.monitor.alerts.teams = Some(crate::monitor::config::TeamsConfig {
            enabled: true,
            webhook_url: "not a URL".to_string(),
            send_resolved: None,
        });
        assert!(AlertManager::from_config(&config).await.is_err());

        config.monitor.alerts.teams = None;
        config.monitor.alerts.pagerduty = Some(crate::monitor::config::PagerDutyConfig {
            enabled: true,
            integration_key: String::new(),
            send_resolved: None,
        });
        assert!(AlertManager::from_config(&config).await.is_err());

        config.monitor.alerts.pagerduty = None;
        config.monitor.alerts.webhook = Some(crate::monitor::config::WebhookConfig {
            enabled: true,
            url: "not a URL".to_string(),
            headers: HashMap::new(),
            send_resolved: None,
        });
        assert!(AlertManager::from_config(&config).await.is_err());

        #[cfg(feature = "email")]
        {
            config.monitor.alerts.webhook = None;
            config.monitor.alerts.email = Some(crate::monitor::config::EmailConfig {
                enabled: true,
                smtp_server: String::new(),
                smtp_port: 587,
                from_address: "alerts@example.com".to_string(),
                to_addresses: vec!["ops@example.com".to_string()],
                username: "test-user".to_string(),
                password: "test-password".to_string(),
                use_tls: true,
                send_resolved: None,
            });
            assert!(AlertManager::from_config(&config).await.is_err());
        }
    }

    #[test]
    fn test_alert_manager_rejects_invalid_dedup_windows() {
        assert!(AlertManager::new(0).is_err());
        assert!(AlertManager::new(u64::MAX).is_err());
        assert!(AlertManager::new(i64::MAX as u64).is_err());
    }

    /// Records what it is sent; sends resolved notifications, and fails
    /// them while `fail_resolved` is set.
    #[derive(Default)]
    struct ResolvingChannel {
        alerts: Arc<Mutex<Vec<Alert>>>,
        fail_resolved: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl AlertChannel for ResolvingChannel {
        async fn send_alert(&self, alert: &Alert) -> Result<()> {
            if alert.is_resolved() && self.fail_resolved.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::TlsError::Other("resolve failed".to_string()));
            }
            self.alerts.lock().unwrap().push(alert.clone());
            Ok(())
        }

        fn channel_name(&self) -> &str {
            "resolving"
        }

        fn sends_resolved(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_resolved_alert_keeps_the_trigger_identity() {
        let firing = Alert::scan_failure("example.com:443".to_string(), "refused".to_string());
        assert_eq!(firing.status, AlertStatus::Firing);
        assert!(!firing.is_resolved());
        let resolved = firing.resolved();
        assert!(resolved.is_resolved());
        assert_eq!(resolved.dedup_key(), firing.dedup_key());
        assert_eq!(resolved.message, format!("Resolved: {}", firing.message));
        assert_eq!(AlertStatus::Firing.as_str(), "firing");
        assert_eq!(AlertStatus::Resolved.as_str(), "resolved");

        // Alerts serialized before the status field existed are firing.
        let mut json = serde_json::to_value(&firing).unwrap();
        json.as_object_mut().unwrap().remove("status");
        let parsed: Alert = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.status, AlertStatus::Firing);
        assert_eq!(
            serde_json::to_value(&resolved).unwrap()["status"],
            "resolved"
        );
        assert!(firing.alert_type.is_condition());
        assert!(!AlertType::CertificateChange { changes: vec![] }.is_condition());
    }

    #[tokio::test]
    async fn a_cleared_condition_is_resolved_on_channels_that_send_resolved() {
        let resolving = ResolvingChannel::default();
        let resolved_log = Arc::clone(&resolving.alerts);
        let quiet = RecordingChannel::default();
        let quiet_log = Arc::clone(&quiet.alerts);
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(resolving));
        manager.add_channel(Box::new(quiet));

        let failure = Alert::scan_failure("a.example:443".to_string(), "refused".to_string());
        let other_host = Alert::scan_failure("b.example:443".to_string(), "refused".to_string());
        let change = Alert::certificate_change(
            "a.example:443".to_string(),
            Vec::new(),
            other_host.details.clone(),
        );
        for alert in [&failure, &other_host, &change] {
            manager.send_alert(alert).await.unwrap();
        }

        // Still failing: nothing is resolved.
        manager
            .resolve_cleared("a.example:443", &[failure.dedup_key()])
            .await;
        assert_eq!(resolved_log.lock().unwrap().len(), 3);

        manager.resolve_cleared("a.example:443", &[]).await;
        {
            let sent = resolved_log.lock().unwrap();
            let [.., last] = sent.as_slice() else {
                panic!("nothing sent");
            };
            assert_eq!(sent.len(), 4, "one resolution, none for the change");
            assert!(last.is_resolved());
            assert_eq!(last.hostname, "a.example:443");
        }
        assert_eq!(
            quiet_log.lock().unwrap().len(),
            3,
            "quiet channel told nothing"
        );

        // Resolved once only; the other host stays firing.
        manager.resolve_cleared("a.example:443", &[]).await;
        assert_eq!(resolved_log.lock().unwrap().len(), 4);

        // A recurrence alerts every channel at once, inside the dedup window.
        manager.send_alert(&failure).await.unwrap();
        assert_eq!(resolved_log.lock().unwrap().len(), 5);
        assert_eq!(quiet_log.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn resolved_notifications_log_their_outcome_and_duration() {
        let channel = ResolvingChannel::default();
        let fail_resolved = Arc::clone(&channel.fail_resolved);
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(channel));
        let failure = Alert::scan_failure("a.example:443".to_string(), "refused".to_string());
        manager.send_alert(&failure).await.unwrap();

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        fail_resolved.store(true, std::sync::atomic::Ordering::SeqCst);
        manager.resolve_cleared("a.example:443", &[]).await;
        fail_resolved.store(false, std::sync::atomic::Ordering::SeqCst);
        manager.resolve_cleared("a.example:443", &[]).await;
        drop(guard);

        let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let event = |name: &str| {
            events
                .iter()
                .find(|event| event["fields"]["event_name"] == name)
                .unwrap_or_else(|| panic!("{name} not logged: {output}"))
                .clone()
        };
        let failed = event("monitor.alert.resolve.failed");
        assert_eq!(failed["level"], "ERROR");
        assert_eq!(failed["fields"]["channel"], "resolving");
        assert_eq!(failed["fields"]["outcome"], "failed");
        assert!(failed["fields"]["duration_ms"].is_u64(), "{failed}");
        let resolved = event("monitor.alert.resolved");
        assert_eq!(resolved["level"], "INFO");
        assert_eq!(resolved["fields"]["channel"], "resolving");
        assert_eq!(resolved["fields"]["outcome"], "delivered");
        assert!(resolved["fields"]["duration_ms"].is_u64(), "{resolved}");
    }

    #[tokio::test]
    async fn a_failed_resolution_is_retried_on_the_next_check() {
        let channel = ResolvingChannel::default();
        let sent = Arc::clone(&channel.alerts);
        let fail_resolved = Arc::clone(&channel.fail_resolved);
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(channel));
        let failure = Alert::scan_failure("a.example:443".to_string(), "refused".to_string());
        manager.send_alert(&failure).await.unwrap();

        fail_resolved.store(true, std::sync::atomic::Ordering::SeqCst);
        manager.resolve_cleared("a.example:443", &[]).await;
        assert_eq!(sent.lock().unwrap().len(), 1);
        // Still firing, so a repeat inside the window stays deduplicated.
        manager.send_alert(&failure).await.unwrap();
        assert_eq!(sent.lock().unwrap().len(), 1);

        fail_resolved.store(false, std::sync::atomic::Ordering::SeqCst);
        manager.resolve_cleared("a.example:443", &[]).await;
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(sent[1].is_resolved());
    }
}
