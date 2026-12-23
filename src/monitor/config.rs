// Monitoring configuration

use crate::Result;
use crate::error::TlsError;
use crate::monitor::alerts::{raw_webhook_host, reject_private_webhook_host};
use crate::monitor::types::AlertThresholds;
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::validate_hostname;
#[cfg(feature = "email")]
use lettre::message::Mailbox;
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

const MAX_MONITOR_CONFIG_BYTES: u64 = 1024 * 1024;

/// Main monitoring configuration. Every section rejects unknown keys: a
/// misspelled `[monitor.alerts.slak]` or threshold would otherwise drop the
/// alert channel or setting it names without a word.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorConfig {
    pub monitor: MonitorSettings,
}

/// Monitor settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct MonitorSettings {
    pub default_interval_seconds: u64,
    pub max_concurrent_scans: usize,
    pub database_url: Option<String>,
    pub alerts: AlertsConfig,
    pub thresholds: ThresholdsConfig,
    pub deduplication: DeduplicationConfig,
    /// Suffixes that CT-discovered names must match before monitoring.
    #[serde(default)]
    pub ct_discovery_suffixes: Vec<String>,
}

/// Alerts configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    pub email: Option<EmailConfig>,
    pub slack: Option<SlackConfig>,
    pub teams: Option<TeamsConfig>,
    pub pagerduty: Option<PagerDutyConfig>,
    pub webhook: Option<WebhookConfig>,
}

/// Email configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    pub enabled: bool,
    pub smtp_server: String,
    pub smtp_port: u16,
    pub from_address: String,
    pub to_addresses: Vec<String>,
    /// SMTP AUTH user; empty (the default) sends without authenticating, as
    /// Alertmanager does without `smtp_auth_username`, for relays that
    /// accept mail without AUTH.
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Require STARTTLS on ports other than 465 (on by default). Port 465 is
    /// always implicit TLS; plaintext is only allowed to a loopback relay.
    #[serde(default = "default_use_tls")]
    pub use_tls: bool,
    /// Also notify when the alerted condition clears, like Prometheus
    /// Alertmanager's `send_resolved` (default false for this channel).
    #[serde(default)]
    pub send_resolved: Option<bool>,
}

fn default_use_tls() -> bool {
    true
}

/// SMTP submissions port: TLS from the first byte (RFC 8314 §3.3).
const SMTPS_PORT: u16 = 465;

/// How the alert SMTP connection is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// TLS from the first byte (port 465).
    ImplicitTls,
    /// Plain connection upgraded with a mandatory STARTTLS.
    StartTls,
    /// No TLS (loopback relays only).
    Plaintext,
}

impl EmailConfig {
    /// Port 465 is implicit TLS (RFC 8314 §3.3); other ports require STARTTLS
    /// when `use_tls` is set and stay plaintext otherwise, as Prometheus
    /// Alertmanager's `smtp_require_tls` does.
    pub fn smtp_security(&self) -> SmtpSecurity {
        if self.smtp_port == SMTPS_PORT {
            SmtpSecurity::ImplicitTls
        } else if self.use_tls {
            SmtpSecurity::StartTls
        } else {
            SmtpSecurity::Plaintext
        }
    }

    /// Plaintext SMTP would send the password in the clear, so it is only
    /// accepted to a loopback relay (Go's `smtp.PlainAuth`, used by
    /// Alertmanager, refuses credentials on unencrypted non-localhost links).
    pub(crate) fn validate_transport_security(&self) -> Result<()> {
        if self.username.trim().is_empty() && !self.password.is_empty() {
            return Err(TlsError::ConfigError {
                message: "email password is set without a username; set username to authenticate, or remove password for a relay without SMTP AUTH".to_string(),
            });
        }
        let host = self.smtp_server.trim_end_matches('.');
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if self.smtp_security() == SmtpSecurity::Plaintext && !loopback {
            return Err(TlsError::ConfigError {
                message: "email use_tls = false sends credentials in plaintext; it is only allowed to a loopback smtp_server (use port 465 or use_tls = true)".to_string(),
            });
        }
        Ok(())
    }
}

/// Slack configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    pub enabled: bool,
    pub webhook_url: String,
    /// Also notify when the alerted condition clears, like Prometheus
    /// Alertmanager's `send_resolved` (default false for this channel).
    #[serde(default)]
    pub send_resolved: Option<bool>,
}

/// Microsoft Teams configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamsConfig {
    pub enabled: bool,
    pub webhook_url: String,
    /// Also notify when the alerted condition clears, like Prometheus
    /// Alertmanager's `send_resolved` (default true for this channel).
    #[serde(default)]
    pub send_resolved: Option<bool>,
}

/// PagerDuty configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagerDutyConfig {
    pub enabled: bool,
    pub integration_key: String,
    /// Also notify when the alerted condition clears, like Prometheus
    /// Alertmanager's `send_resolved` (default true for this channel).
    #[serde(default)]
    pub send_resolved: Option<bool>,
}

/// Webhook configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Also notify when the alerted condition clears, like Prometheus
    /// Alertmanager's `send_resolved` (default true for this channel).
    #[serde(default)]
    pub send_resolved: Option<bool>,
}

/// Alert thresholds configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct ThresholdsConfig {
    pub expiry_30d: bool,
    pub expiry_14d: bool,
    pub expiry_7d: bool,
    pub expiry_1d: bool,
    pub on_certificate_change: bool,
    /// Alert when clients would reject the served certificate.
    pub on_validation_failure: bool,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            expiry_30d: true,
            expiry_14d: true,
            expiry_7d: true,
            expiry_1d: true,
            on_certificate_change: true,
            on_validation_failure: true,
        }
    }
}

impl From<&ThresholdsConfig> for AlertThresholds {
    fn from(config: &ThresholdsConfig) -> Self {
        Self {
            expiry_30d: config.expiry_30d,
            expiry_14d: config.expiry_14d,
            expiry_7d: config.expiry_7d,
            expiry_1d: config.expiry_1d,
            on_change: config.on_certificate_change,
            on_validation_failure: config.on_validation_failure,
        }
    }
}

/// Alert deduplication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeduplicationConfig {
    #[serde(default = "default_deduplication_window_hours")]
    pub window_hours: u64,
}

fn default_deduplication_window_hours() -> u64 {
    24
}

impl Default for DeduplicationConfig {
    fn default() -> Self {
        Self {
            window_hours: default_deduplication_window_hours(),
        }
    }
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            default_interval_seconds: 3600,
            max_concurrent_scans: 10,
            database_url: None,
            alerts: AlertsConfig::default(),
            thresholds: ThresholdsConfig::default(),
            deduplication: DeduplicationConfig::default(),
            ct_discovery_suffixes: Vec::new(),
        }
    }
}

impl Default for MonitorConfig {
    /// Create default configuration
    fn default() -> Self {
        Self {
            monitor: MonitorSettings::default(),
        }
    }
}

impl MonitorConfig {
    /// Load configuration from TOML file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let started = Instant::now();
        let result = (|| {
            let size = fs::metadata(path.as_ref())
                .map_err(|e| TlsError::FileSystemError {
                    path: path.as_ref().display().to_string(),
                    source: e,
                })?
                .len();
            if size > MAX_MONITOR_CONFIG_BYTES {
                return Err(TlsError::InvalidInput {
                    message: format!(
                        "Monitor config file too large: {} bytes (max {})",
                        size, MAX_MONITOR_CONFIG_BYTES
                    ),
                });
            }
            let contents =
                fs::read_to_string(path.as_ref()).map_err(|e| TlsError::FileSystemError {
                    path: path.as_ref().display().to_string(),
                    source: e,
                })?;

            let config: MonitorConfig =
                toml::from_str(&contents).map_err(|e| TlsError::ConfigError {
                    message: format!(
                        "Failed to parse TOML config {}: {e}",
                        path.as_ref().display()
                    ),
                })?;
            config.validate()?;

            Ok(config)
        })();

        if let Err(error) = &result {
            #[rustfmt::skip]
            tracing::warn!(event_name = "monitor.configuration.load_failed", operation = "load_monitor_configuration", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Failed to load monitoring configuration");
        }

        result
    }

    /// Save configuration to TOML file
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let toml_str = serialize_to_toml(self)?;

        fs::write(path.as_ref(), toml_str).map_err(|e| TlsError::FileSystemError {
            path: path.as_ref().display().to_string(),
            source: e,
        })?;

        Ok(())
    }

    /// Get list of enabled alert channels
    pub fn enabled_channels(&self) -> Vec<String> {
        let mut channels = Vec::new();

        #[cfg(feature = "email")]
        if let Some(ref email) = self.monitor.alerts.email
            && email.enabled
        {
            channels.push("email".to_string());
        }

        if let Some(ref slack) = self.monitor.alerts.slack
            && slack.enabled
        {
            channels.push("slack".to_string());
        }

        if let Some(ref teams) = self.monitor.alerts.teams
            && teams.enabled
        {
            channels.push("teams".to_string());
        }

        if let Some(ref pagerduty) = self.monitor.alerts.pagerduty
            && pagerduty.enabled
        {
            channels.push("pagerduty".to_string());
        }

        if let Some(ref webhook) = self.monitor.alerts.webhook
            && webhook.enabled
        {
            channels.push("webhook".to_string());
        }

        channels
    }
}

fn serialize_to_toml<T: Serialize>(value: &T) -> Result<String> {
    toml::to_string_pretty(value).map_err(|error| TlsError::ConfigError {
        message: format!("Failed to serialize config: {error}"),
    })
}

impl MonitorConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.monitor.default_interval_seconds == 0 {
            return Err(TlsError::ConfigError {
                message: "monitor.default_interval_seconds must be greater than 0".to_string(),
            });
        }
        if self.monitor.max_concurrent_scans == 0 {
            return Err(TlsError::ConfigError {
                message: "monitor.max_concurrent_scans must be greater than 0".to_string(),
            });
        }
        if self.monitor.deduplication.window_hours == 0 {
            return Err(TlsError::ConfigError {
                message: "monitor.deduplication.window_hours must be greater than 0".to_string(),
            });
        }
        for suffix in &self.monitor.ct_discovery_suffixes {
            validate_hostname(suffix).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid monitor.ct_discovery_suffixes entry: {error}"),
            })?;
        }
        self.validate_alerts()?;
        Ok(())
    }

    fn validate_alerts(&self) -> Result<()> {
        if let Some(email) = &self.monitor.alerts.email
            && email.enabled
            && (email.smtp_server.trim().is_empty()
                || email.smtp_port == 0
                || email.from_address.trim().is_empty()
                || email.to_addresses.is_empty()
                || email.to_addresses.iter().any(|addr| addr.trim().is_empty()))
        {
            return Err(TlsError::ConfigError {
                message: "enabled email alerts require SMTP server, port, sender, and recipients"
                    .to_string(),
            });
        }
        if let Some(email) = &self.monitor.alerts.email
            && email.enabled
        {
            email.validate_transport_security()?;
            #[cfg(feature = "email")]
            {
                validate_hostname(&email.smtp_server).map_err(|error| TlsError::ConfigError {
                    message: format!("Invalid email smtp_server: {error}"),
                })?;
                email
                    .from_address
                    .parse::<Mailbox>()
                    .map_err(|error| TlsError::ConfigError {
                        message: format!("Invalid email from_address: {error}"),
                    })?;
                for addr in &email.to_addresses {
                    addr.parse::<Mailbox>()
                        .map_err(|error| TlsError::ConfigError {
                            message: format!("Invalid email to_addresses entry: {error}"),
                        })?;
                }
            }
            #[cfg(not(feature = "email"))]
            return Err(TlsError::ConfigError {
                message: "email alerts require the `email` feature".to_string(),
            });
        }
        if let Some(slack) = &self.monitor.alerts.slack
            && slack.enabled
        {
            Self::validate_url("Slack webhook_url", &slack.webhook_url)?;
        }
        if let Some(teams) = &self.monitor.alerts.teams
            && teams.enabled
        {
            Self::validate_url("Teams webhook_url", &teams.webhook_url)?;
        }
        if let Some(pagerduty) = &self.monitor.alerts.pagerduty
            && pagerduty.enabled
            && pagerduty.integration_key.trim().is_empty()
        {
            return Err(TlsError::ConfigError {
                message: "enabled PagerDuty alerts require integration_key".to_string(),
            });
        }
        if let Some(webhook) = &self.monitor.alerts.webhook
            && webhook.enabled
        {
            Self::validate_url("webhook url", &webhook.url)?;
            for (name, value) in &webhook.headers {
                HeaderName::from_bytes(name.as_bytes()).map_err(|error| TlsError::ConfigError {
                    message: format!("Invalid webhook header name '{name}': {error}"),
                })?;
                HeaderValue::from_str(value).map_err(|error| TlsError::ConfigError {
                    message: format!("Invalid webhook header value for '{name}': {error}"),
                })?;
            }
        }
        Ok(())
    }

    fn validate_url(label: &str, value: &str) -> Result<()> {
        if value.trim().is_empty() {
            return Err(TlsError::ConfigError {
                message: format!("enabled {label} must not be empty"),
            });
        }
        if raw_webhook_host(value).is_some_and(looks_like_obfuscated_ip) {
            return Err(TlsError::ConfigError {
                message: format!("Invalid {label}: obfuscated IP notation is not allowed"),
            });
        }
        if raw_webhook_host(value).is_some_and(looks_like_dotted_ip_literal) {
            return Err(TlsError::ConfigError {
                message: format!("Invalid {label}: dotted IP literals are not allowed"),
            });
        }
        let url = reqwest::Url::parse(value).map_err(|error| TlsError::ConfigError {
            message: format!("Invalid {label}: {error}"),
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(TlsError::ConfigError {
                message: format!("Invalid {label}: scheme must be http or https"),
            });
        }
        if matches!(url.port(), Some(0)) {
            return Err(TlsError::ConfigError {
                message: format!("Invalid {label}: port must be between 1 and 65535"),
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(TlsError::ConfigError {
                message: format!("Invalid {label}: must not contain credentials"),
            });
        }
        let host = url
            .host_str()
            .unwrap_or("")
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(url.host_str().unwrap_or(""));
        let host_ip = host.parse::<std::net::IpAddr>().ok();
        if host_ip.is_none() {
            validate_hostname(host).map_err(|error| TlsError::ConfigError {
                message: format!("Invalid {label}: {error}"),
            })?;
        }
        if !host_ip.is_some_and(|ip| ip.is_loopback()) {
            reject_private_webhook_host(host, label)?;
        }
        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = MonitorConfig::default();
        assert_eq!(config.monitor.default_interval_seconds, 3600);
        assert_eq!(config.monitor.max_concurrent_scans, 10);
        assert!(config.monitor.thresholds.expiry_7d);
    }

    #[test]
    fn test_config_serialization() {
        let config = MonitorConfig::default();
        let toml_str = toml::to_string(&config).expect("test assertion should succeed");
        assert!(toml_str.contains("default_interval_seconds"));
        assert!(toml_str.contains("max_concurrent_scans"));
    }

    #[test]
    fn test_config_deserialization_applies_monitor_defaults() {
        let config: MonitorConfig = toml::from_str(
            r#"
[monitor]
default_interval_seconds = 600
"#,
        )
        .expect("partial monitor config should use defaults");

        assert_eq!(config.monitor.default_interval_seconds, 600);
        assert_eq!(config.monitor.max_concurrent_scans, 10);
        assert!(config.monitor.thresholds.expiry_7d);
        assert_eq!(config.monitor.deduplication.window_hours, 24);
    }

    #[test]
    fn test_config_deserialization_applies_partial_threshold_defaults() {
        let config: MonitorConfig = toml::from_str(
            r#"
[monitor]
default_interval_seconds = 600
max_concurrent_scans = 2

[monitor.thresholds]
expiry_7d = false
"#,
        )
        .expect("partial thresholds config should use defaults");

        assert!(!config.monitor.thresholds.expiry_7d);
        assert!(config.monitor.thresholds.expiry_30d);
        assert!(config.monitor.thresholds.on_certificate_change);
    }

    #[test]
    fn test_enabled_channels_none() {
        let config = MonitorConfig::default();
        let channels = config.enabled_channels();
        assert!(channels.is_empty());
    }

    #[test]
    fn test_enabled_channels_email() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.email = Some(EmailConfig {
            enabled: true,
            smtp_server: "smtp.example.com".to_string(),
            smtp_port: 587,
            from_address: "alerts@example.com".to_string(),
            to_addresses: vec!["admin@example.com".to_string()],
            username: "user".to_string(),
            password: "pass".to_string(),
            use_tls: true,
            send_resolved: None,
        });

        let channels = config.enabled_channels();
        assert_eq!(channels, vec!["email"]);
    }

    #[test]
    fn test_enabled_channels_multiple() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.email = Some(EmailConfig {
            enabled: true,
            smtp_server: "smtp.example.com".to_string(),
            smtp_port: 587,
            from_address: "alerts@example.com".to_string(),
            to_addresses: vec!["admin@example.com".to_string()],
            username: "user".to_string(),
            password: "pass".to_string(),
            use_tls: true,
            send_resolved: None,
        });
        config.monitor.alerts.slack = Some(SlackConfig {
            enabled: true,
            webhook_url: "https://example.com".to_string(),
            send_resolved: None,
        });

        let channels = config.enabled_channels();
        assert!(channels.iter().any(|i: &String| i == "email"));
        assert!(channels.iter().any(|i: &String| i == "slack"));
    }

    #[test]
    fn test_deduplication_default_window() {
        let dedup = DeduplicationConfig::default();
        assert_eq!(dedup.window_hours, 24);
    }

    #[test]
    fn test_validate_url_rejects_private_and_local_hosts() {
        assert!(MonitorConfig::validate_url("webhook url", "https://localhost").is_err());
        assert!(MonitorConfig::validate_url("webhook url", "https://localhost.").is_err());
        assert!(MonitorConfig::validate_url("webhook url", "https://ct.internal").is_err());
        assert!(MonitorConfig::validate_url("webhook url", "https://10.0.0.1").is_err());
        assert!(MonitorConfig::validate_url("webhook url", "https://127.0.0.1").is_ok());
        assert!(MonitorConfig::validate_url("webhook url", "https://[::1]").is_ok());
    }

    #[test]
    fn from_file_rejects_unknown_keys_naming_file_and_key() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        // A misspelled alert section used to leave every channel off.
        for (contents, unknown) in [
            (
                "[monitor]\n[monitor.alerts.slak]\nenabled = true\nwebhook_url = \"https://hooks.slack.com/x\"\n",
                "slak",
            ),
            (
                "[monitor]\n[monitor.thresholds]\nexpiry_30 = false\n",
                "expiry_30",
            ),
            (
                "[monitor]\nmax_concurent_scans = 1\n",
                "max_concurent_scans",
            ),
            ("[monitr]\n", "monitr"),
            (
                "[monitor]\n[monitor.alerts.webhook]\nenabled = false\nurl = \"https://x.example\"\nheader = {}\n",
                "header",
            ),
        ] {
            fs::write(&path, contents).expect("test assertion should succeed");
            let message = MonitorConfig::from_file(&path)
                .expect_err("an unknown key must be rejected")
                .to_string();
            assert!(message.contains(unknown), "{message}");
            assert!(message.contains(&path.display().to_string()), "{message}");
        }
    }

    #[test]
    fn shipped_example_config_loads_unchanged() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/monitor.toml");
        let config = MonitorConfig::from_file(path).expect("examples/monitor.toml should load");
        assert!(config.monitor.alerts.slack.is_some());
    }

    #[test]
    fn test_from_file_rejects_zero_interval() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor]
default_interval_seconds = 0
max_concurrent_scans = 1
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("zero interval should fail");

        assert!(err.to_string().contains("default_interval_seconds"));
    }

    #[test]
    fn test_from_file_rejects_zero_concurrency() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor]
default_interval_seconds = 60
max_concurrent_scans = 0
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("zero concurrency should fail");

        assert!(err.to_string().contains("max_concurrent_scans"));
    }

    #[test]
    fn test_from_file_rejects_zero_deduplication_window() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor]
default_interval_seconds = 60
max_concurrent_scans = 1

[monitor.deduplication]
window_hours = 0
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("zero dedup window should fail");

        assert!(err.to_string().contains("window_hours"));
    }

    #[test]
    fn test_from_file_rejects_enabled_slack_without_webhook() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.slack]
enabled = true
webhook_url = " "
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("empty Slack webhook should fail");

        assert!(err.to_string().contains("Slack"));
    }

    #[test]
    fn test_from_file_rejects_oversized_config_before_read() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        let file = fs::File::create(&path).expect("config should be created");
        file.set_len(MAX_MONITOR_CONFIG_BYTES + 1)
            .expect("config should be resized");

        let err = MonitorConfig::from_file(&path).expect_err("oversized config should fail");
        assert!(err.to_string().contains("Monitor config file too large"));
    }

    #[test]
    #[cfg(feature = "email")]
    fn email_use_tls_defaults_on_and_plaintext_is_loopback_only() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        let email = |extra: &str| {
            format!(
                r#"
[monitor.alerts.email]
enabled = true
smtp_server = "smtp.example.com"
smtp_port = 587
from_address = "alerts@example.com"
to_addresses = ["admin@example.com"]
username = "user"
password = "pass"
{extra}
"#
            )
        };

        fs::write(&path, email("")).expect("test assertion should succeed");
        let config = MonitorConfig::from_file(&path).expect("STARTTLS default is valid");
        let email_config = config.monitor.alerts.email.expect("email section");
        assert!(email_config.use_tls);
        assert_eq!(email_config.smtp_security(), SmtpSecurity::StartTls);

        fs::write(&path, email("use_tls = false")).expect("test assertion should succeed");
        let err = MonitorConfig::from_file(&path).expect_err("plaintext to a remote relay");
        assert!(err.to_string().contains("plaintext"), "{err}");
    }

    #[test]
    fn email_credentials_are_optional_but_a_password_needs_a_username() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        let email = |extra: &str| {
            format!(
                r#"
[monitor.alerts.email]
enabled = true
smtp_server = "localhost"
smtp_port = 25
from_address = "alerts@example.com"
to_addresses = ["admin@example.com"]
use_tls = false
{extra}
"#
            )
        };

        fs::write(&path, email("")).expect("test assertion should succeed");
        let config = MonitorConfig::from_file(&path).expect("a relay without AUTH is valid");
        let email_config = config.monitor.alerts.email.expect("email section");
        assert!(email_config.username.is_empty());
        assert!(email_config.password.is_empty());

        fs::write(&path, email("password = \"pass\"")).expect("test assertion should succeed");
        let err = MonitorConfig::from_file(&path).expect_err("password without username");
        assert!(err.to_string().contains("without a username"), "{err}");
    }

    #[test]
    fn test_from_file_rejects_enabled_email_without_recipients() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.email]
enabled = true
smtp_server = "smtp.example.com"
smtp_port = 587
from_address = "alerts@example.com"
to_addresses = []
username = "user"
password = "pass"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("empty email recipients should fail");

        assert!(err.to_string().contains("email alerts"));
    }

    #[test]
    fn test_from_file_rejects_enabled_webhook_without_url() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.webhook]
enabled = true
url = ""
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("empty webhook url should fail");

        assert!(err.to_string().contains("webhook url"));
    }

    #[test]
    fn test_from_file_rejects_enabled_webhook_invalid_header() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.webhook]
enabled = true
url = "https://webhook.example.com/alerts"

[monitor.alerts.webhook.headers]
"Bad Header" = "value"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("bad webhook header should fail");

        assert!(err.to_string().contains("Invalid webhook header name"));
    }

    #[test]
    fn test_from_file_rejects_enabled_slack_invalid_url_scheme() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.slack]
enabled = true
webhook_url = "file:///tmp/hook"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("bad Slack URL should fail");

        assert!(err.to_string().contains("Invalid Slack webhook_url"));
    }

    #[test]
    fn test_from_file_rejects_enabled_slack_obfuscated_ip_url() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.slack]
enabled = true
webhook_url = "https://127.1/services/TEST"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("obfuscated Slack URL should fail");

        assert!(err.to_string().contains("obfuscated IP notation"));
    }

    #[test]
    fn test_from_file_rejects_enabled_slack_dotted_ip_url() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.slack]
enabled = true
webhook_url = "https://10.0.0.1./services/TEST"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("dotted Slack URL should fail");

        assert!(err.to_string().contains("Invalid Slack webhook_url"));
    }

    #[test]
    fn test_from_file_rejects_enabled_slack_zero_port_url() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.slack]
enabled = true
webhook_url = "https://webhook.example.com:0/alerts"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("zero port Slack URL should fail");

        assert!(err.to_string().contains("port must be between 1 and 65535"));
    }

    #[test]
    fn test_from_file_rejects_enabled_email_invalid_addresses() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.email]
enabled = true
smtp_server = "smtp.example.com"
smtp_port = 587
from_address = "invalid sender"
to_addresses = ["admin@example.com"]
username = "user"
password = "pass"
use_tls = true
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("invalid email address should fail");

        assert!(err.to_string().contains("from_address"));
    }

    #[test]
    fn test_from_file_rejects_enabled_teams_credentials() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("monitor.toml");
        fs::write(
            &path,
            r#"
[monitor.alerts.teams]
enabled = true
webhook_url = "https://user:pass@outlook.office.com/webhook/TEST"
"#,
        )
        .expect("test assertion should succeed");

        let err = MonitorConfig::from_file(&path).expect_err("credentials should fail");

        assert!(err.to_string().contains("must not contain credentials"));
    }

    #[test]
    fn save_to_file_round_trips_and_reports_write_errors() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = directory.path().join("monitor.toml");
        let config = MonitorConfig::default();

        // Both calls pass a `PathBuf` so one `save_to_file` instantiation
        // covers the success and write-failure paths.
        config
            .save_to_file(path.clone())
            .expect("monitor configuration should be written");
        assert_eq!(
            MonitorConfig::from_file(&path)
                .expect("saved configuration should load")
                .monitor
                .default_interval_seconds,
            config.monitor.default_interval_seconds
        );
        assert!(
            config
                .save_to_file(directory.path().join("missing/monitor.toml"))
                .is_err()
        );
    }

    #[test]
    fn toml_serialization_errors_are_mapped_to_configuration_errors() {
        struct FailingSerialize;

        impl Serialize for FailingSerialize {
            fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom("synthetic serialization failure"))
            }
        }

        let error = serialize_to_toml(&FailingSerialize).expect_err("serialization should fail");
        assert!(error.to_string().contains("Failed to serialize config"));
    }

    #[test]
    fn enabled_channels_includes_every_configured_alert_type() {
        let mut config = MonitorConfig::default();
        #[cfg(feature = "email")]
        {
            config.monitor.alerts.email = Some(EmailConfig {
                enabled: true,
                smtp_server: "smtp.example.com".to_string(),
                smtp_port: 587,
                from_address: "alerts@example.com".to_string(),
                to_addresses: vec!["admin@example.com".to_string()],
                username: "user".to_string(),
                password: "pass".to_string(),
                use_tls: true,
                send_resolved: None,
            });
        }
        config.monitor.alerts.slack = Some(SlackConfig {
            enabled: true,
            webhook_url: "https://example.com/slack".to_string(),
            send_resolved: None,
        });
        config.monitor.alerts.teams = Some(TeamsConfig {
            enabled: true,
            webhook_url: "https://example.com/teams".to_string(),
            send_resolved: None,
        });
        config.monitor.alerts.pagerduty = Some(PagerDutyConfig {
            enabled: true,
            integration_key: "integration-key".to_string(),
            send_resolved: None,
        });
        config.monitor.alerts.webhook = Some(WebhookConfig {
            enabled: true,
            url: "https://example.com/webhook".to_string(),
            headers: HashMap::new(),
            send_resolved: None,
        });

        let mut expected = Vec::new();
        if cfg!(feature = "email") {
            expected.push("email");
        }
        expected.extend(["slack", "teams", "pagerduty", "webhook"]);
        assert_eq!(config.enabled_channels(), expected);
    }

    #[test]
    #[cfg(feature = "email")]
    fn validates_all_email_recipients_when_email_is_enabled() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.email = Some(EmailConfig {
            enabled: true,
            smtp_server: "smtp.example.com".to_string(),
            smtp_port: 587,
            from_address: "alerts@example.com".to_string(),
            to_addresses: vec![
                "admin@example.com".to_string(),
                "security@example.com".to_string(),
            ],
            username: "user".to_string(),
            password: "pass".to_string(),
            use_tls: true,
            send_resolved: None,
        });

        config
            .validate()
            .expect("valid email configuration and all recipients should pass validation");
    }

    #[test]
    fn rejects_empty_pagerduty_keys_and_invalid_webhook_header_values() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.pagerduty = Some(PagerDutyConfig {
            enabled: true,
            integration_key: " ".to_string(),
            send_resolved: None,
        });
        assert!(config.validate().is_err());

        config.monitor.alerts.pagerduty = None;
        config.monitor.alerts.webhook = Some(WebhookConfig {
            enabled: true,
            url: "https://127.0.0.1/webhook".to_string(),
            headers: HashMap::from([("X-Test".to_string(), "safe\nInjected: true".to_string())]),
            send_resolved: None,
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_url_rejects_unparseable_urls_and_invalid_hostnames() {
        assert!(MonitorConfig::validate_url("webhook", "https://").is_err());
        assert!(MonitorConfig::validate_url("webhook", "://").is_err());
        assert!(MonitorConfig::validate_url("webhook", "file:///tmp/hook").is_err());
        assert!(MonitorConfig::validate_url("webhook", "https://:secret@example.com").is_err());
        assert!(MonitorConfig::validate_url("webhook", "https://bad..example.com").is_err());
    }

    #[test]
    fn validate_url_reports_parse_and_scheme_errors_with_a_host_present() {
        let parse = MonitorConfig::validate_url("webhook", "https://exa mple.com/hook")
            .expect_err("a host with whitespace cannot be parsed");
        assert!(matches!(parse, TlsError::ConfigError { .. }));
        assert!(parse.to_string().contains("Invalid webhook"));

        let scheme = MonitorConfig::validate_url("webhook", "ftp://example.com/hook")
            .expect_err("only HTTP(S) webhooks are allowed");
        assert!(scheme.to_string().contains("scheme must be http or https"));
    }

    #[test]
    fn from_file_reports_missing_and_malformed_configuration() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let missing = directory.path().join("missing.toml");
        assert!(matches!(
            MonitorConfig::from_file(&missing),
            Err(TlsError::FileSystemError { .. })
        ));

        let malformed = directory.path().join("malformed.toml");
        fs::write(&malformed, "[monitor\n").expect("malformed config should be written");
        let error = MonitorConfig::from_file(&malformed)
            .expect_err("invalid TOML should fail before config validation");
        assert!(error.to_string().contains("Failed to parse TOML config"));
    }

    #[test]
    fn from_file_logs_read_failures() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = directory.path().join("invalid-utf8.toml");
        fs::write(&path, [0xff]).expect("invalid UTF-8 config should be written");
        let subscriber = tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .with_max_level(tracing::Level::WARN)
            .finish();

        let error = crate::test_tracing::with_subscriber(subscriber, || {
            MonitorConfig::from_file(&path)
                .expect_err("non-UTF-8 configuration should fail while being read")
        });
        assert!(matches!(error, TlsError::FileSystemError { .. }));
    }

    #[test]
    fn validate_checks_ct_discovery_suffixes() {
        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes = vec!["example.com".to_string()];
        config
            .validate()
            .expect("valid CT discovery suffix should pass validation");

        config.monitor.ct_discovery_suffixes = vec!["bad..example.com".to_string()];
        let error = config
            .validate()
            .expect_err("invalid CT discovery suffix should fail validation");
        assert!(error.to_string().contains("ct_discovery_suffixes"));
    }

    #[test]
    #[cfg(feature = "email")]
    fn validate_rejects_invalid_email_host_and_recipient() {
        let mut config = MonitorConfig::default();
        config.monitor.alerts.email = Some(EmailConfig {
            enabled: true,
            smtp_server: "bad..example.com".to_string(),
            smtp_port: 587,
            from_address: "alerts@example.com".to_string(),
            to_addresses: vec!["admin@example.com".to_string()],
            username: "user".to_string(),
            password: "pass".to_string(),
            use_tls: true,
            send_resolved: None,
        });
        assert!(
            config
                .validate()
                .expect_err("invalid SMTP hostname should fail")
                .to_string()
                .contains("smtp_server")
        );

        let email = config.monitor.alerts.email.as_mut().unwrap();
        email.smtp_server = "smtp.example.com".to_string();
        email.to_addresses = vec!["invalid recipient".to_string()];
        assert!(
            config
                .validate()
                .expect_err("invalid recipient should fail")
                .to_string()
                .contains("to_addresses")
        );
    }

    #[test]
    fn send_resolved_is_optional_and_read_per_channel() {
        let config: MonitorConfig = toml::from_str(
            "[monitor.alerts.pagerduty]\nenabled = true\nintegration_key = \"k\"\nsend_resolved = false\n[monitor.alerts.slack]\nenabled = true\nwebhook_url = \"https://hooks.slack.com/x\"\n",
        )
        .expect("send_resolved parses");
        assert_eq!(
            config.monitor.alerts.pagerduty.unwrap().send_resolved,
            Some(false)
        );
        assert_eq!(config.monitor.alerts.slack.unwrap().send_resolved, None);
    }
}
