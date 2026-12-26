// Certificate Inventory - Domain management

use crate::Result;
use crate::certificates::parser::CertificateInfo;
use crate::error::TlsError;
use crate::security::input_validation::looks_like_dotted_ip_literal;
use crate::security::validate_hostname;
use crate::utils::network::{canonical_target, normalize_dns_hostname, split_target_host_port};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;

pub use crate::monitor::types::AlertThresholds;

/// Maximum file size for domains file (10 MB)
const MAX_FILE_SIZE: u64 = 10 * 1024 * 1024;

/// Maximum number of domains in inventory
const MAX_DOMAINS: usize = 100_000;

fn validate_json_domain_count(domain_count: usize) -> Result<()> {
    if domain_count > MAX_DOMAINS {
        return Err(TlsError::InvalidInput {
            message: format!(
                "Inventory JSON contains {} domains (max {})",
                domain_count, MAX_DOMAINS
            ),
        });
    }

    Ok(())
}

pub(crate) fn canonical_inventory_key(hostname: &str, port: u16) -> String {
    let hostname = hostname
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(hostname);
    let hostname = normalize_dns_hostname(hostname.to_string());
    let normalized_hostname = hostname
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| hostname.to_ascii_lowercase());

    canonical_target(&normalized_hostname, port)
}

pub(crate) fn validate_monitor_interval_seconds(interval_seconds: u64) -> Result<()> {
    monitor_interval_duration(interval_seconds).map(|_| ())
}

pub(crate) fn monitor_interval_duration(interval_seconds: u64) -> Result<Duration> {
    if interval_seconds == 0 {
        return Err(TlsError::InvalidInput {
            message: "Monitored domain interval must be greater than 0 seconds".to_string(),
        });
    }

    let Ok(seconds) = i64::try_from(interval_seconds) else {
        return Err(TlsError::InvalidInput {
            message: "Monitored domain interval is too large".to_string(),
        });
    };
    let Some(duration) = Duration::try_seconds(seconds) else {
        return Err(TlsError::InvalidInput {
            message: "Monitored domain interval is too large".to_string(),
        });
    };
    if Utc::now().checked_add_signed(duration).is_none() {
        return Err(TlsError::InvalidInput {
            message: "Monitored domain interval is too large".to_string(),
        });
    }

    Ok(duration)
}

/// Most per-address certificate baselines kept for one monitored domain.
///
/// Addresses that a DNS answer stops returning keep their baseline (so a
/// round-robin name that returns a different subset of its pool on each
/// query does not re-alert), but only the most recently seen ones are kept.
pub const MAX_ADDRESS_BASELINES: usize = 64;

/// The leaf certificate one resolved address of a monitored domain served.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressCertificate {
    pub address: IpAddr,
    pub certificate: CertificateInfo,
}

/// Monitored domain configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoredDomain {
    pub hostname: String,
    pub port: u16,
    pub enabled: bool,
    pub interval_seconds: u64,
    pub alert_thresholds: AlertThresholds,
    pub last_scan: Option<DateTime<Utc>>,
    /// The certificate expiry alerts were judged on in the last scan: the
    /// earliest-expiring one among the domain's addresses.
    pub last_certificate: Option<CertificateInfo>,
    /// Per-address baselines, most recently seen address first.
    #[serde(default)]
    pub address_certificates: Vec<AddressCertificate>,
}

impl MonitoredDomain {
    /// Create a new monitored domain with default settings
    pub fn new(hostname: String, port: u16) -> Self {
        Self {
            hostname,
            port,
            enabled: true,
            interval_seconds: 3600, // Default 1 hour
            alert_thresholds: AlertThresholds::default(),
            last_scan: None,
            last_certificate: None,
            address_certificates: Vec::new(),
        }
    }

    /// Create with custom interval
    pub fn with_interval(mut self, interval_seconds: u64) -> Self {
        self.interval_seconds = interval_seconds;
        self
    }

    /// Disable this domain
    pub fn disable(mut self) -> Self {
        self.enabled = false;
        self
    }

    /// Update last scan information
    pub fn update_scan(&mut self, certificate: Option<CertificateInfo>) {
        self.last_scan = Some(Utc::now());
        self.last_certificate = certificate;
    }

    /// The baseline certificate of one address, if it was seen before.
    pub fn address_certificate(&self, address: IpAddr) -> Option<&CertificateInfo> {
        self.address_certificates
            .iter()
            .find(|entry| entry.address == address)
            .map(|entry| &entry.certificate)
    }

    /// Record the certificates this scan saw: they become the most recent
    /// baselines, older addresses follow, and the list is capped at
    /// [`MAX_ADDRESS_BASELINES`].
    pub fn record_address_certificates(&mut self, scanned: Vec<AddressCertificate>) {
        let previous = std::mem::take(&mut self.address_certificates);
        let mut merged = scanned;
        for entry in previous {
            if !merged.iter().any(|seen| seen.address == entry.address) {
                merged.push(entry);
            }
        }
        merged.truncate(MAX_ADDRESS_BASELINES);
        self.address_certificates = merged;
    }

    /// Get domain identifier
    pub fn identifier(&self) -> String {
        canonical_inventory_key(&self.hostname, self.port)
    }
}

/// Certificate inventory - manages monitored domains
pub struct CertificateInventory {
    domains: HashMap<String, MonitoredDomain>,
    allow_private_hostnames: bool,
}

impl CertificateInventory {
    /// Create new empty inventory
    pub fn new() -> Self {
        Self {
            domains: HashMap::new(),
            allow_private_hostnames: false,
        }
    }

    /// Admit `localhost`, `*.local` and `*.internal` names, as a scan does
    /// under `--allow-private` / `--allow-cidr`. Their addresses are still
    /// checked against those opt-ins when the domain is scanned.
    pub fn set_allow_private_hostnames(&mut self, allow: bool) {
        self.allow_private_hostnames = allow;
    }

    /// Whether `hostname` is a `localhost`/`*.local`/`*.internal` name that
    /// this inventory refuses without the private-target opt-in.
    pub fn rejects_private_hostname(&self, hostname: &str) -> bool {
        let normalized = hostname.trim_end_matches('.').to_ascii_lowercase();
        !self.allow_private_hostnames
            && (normalized == "localhost"
                || normalized.ends_with(".local")
                || normalized.ends_with(".internal"))
    }

    /// Add a domain to the inventory
    pub fn add_domain(&mut self, mut domain: MonitoredDomain) -> Result<()> {
        if domain.port == 0 {
            return Err(TlsError::InvalidInput {
                message: "Monitored domain port must be between 1 and 65535".to_string(),
            });
        }
        validate_monitor_interval_seconds(domain.interval_seconds)?;

        let (hostname, embedded_port) = split_target_host_port(&domain.hostname)?;
        if embedded_port.is_some() {
            return Err(TlsError::InvalidInput {
                message: "Monitored domain hostname must not include a port".to_string(),
            });
        }
        if looks_like_dotted_ip_literal(&hostname) {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Monitored domain hostname must not be an IP literal with a trailing dot: {}",
                    hostname
                ),
            });
        }
        validate_hostname(&hostname).map_err(|error| TlsError::InvalidInput {
            message: error.to_string(),
        })?;
        if self.rejects_private_hostname(&hostname) {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Monitored domain hostname must not use private/local hostnames: {}",
                    hostname
                ),
            });
        }
        domain.hostname = hostname;

        let key = domain.identifier();
        if !self.domains.contains_key(&key) && self.is_full() {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Monitoring inventory cannot hold more than {MAX_DOMAINS} domains"
                ),
            });
        }
        self.domains.insert(key, domain);
        Ok(())
    }

    /// Whether the inventory holds `MAX_DOMAINS` domains and takes no new
    /// one (CT discovery would otherwise grow it without bound).
    pub fn is_full(&self) -> bool {
        self.domains.len() >= MAX_DOMAINS
    }

    /// Normalize a hostname into a consistent `host:port` key.
    /// If no port is specified, defaults to 443.
    fn normalize_key(hostname: &str) -> Result<String> {
        let (hostname, port) = split_target_host_port(hostname)?;
        Ok(canonical_inventory_key(&hostname, port.unwrap_or(443)))
    }

    /// Remove a domain from the inventory
    pub fn remove_domain(&mut self, hostname: &str) -> Result<()> {
        let key = Self::normalize_key(hostname)?;
        // Try exact key first, then fall back to raw hostname in case it was
        // stored without a port suffix
        if self.domains.remove(&key).is_none() && key != hostname {
            self.domains.remove(hostname);
        }
        Ok(())
    }

    /// Get a domain by hostname
    pub fn get_domain(&self, hostname: &str) -> Option<&MonitoredDomain> {
        let key = Self::normalize_key(hostname).ok()?;
        self.domains.get(&key).or_else(|| {
            if key != hostname {
                self.domains.get(hostname)
            } else {
                None
            }
        })
    }

    /// Get a mutable reference to a domain
    pub fn get_domain_mut(&mut self, hostname: &str) -> Option<&mut MonitoredDomain> {
        let key = Self::normalize_key(hostname).ok()?;
        if self.domains.contains_key(&key) {
            return self.domains.get_mut(&key);
        }
        if key != hostname {
            return self.domains.get_mut(hostname);
        }
        None
    }

    /// Get all enabled domains
    pub fn enabled_domains(&self) -> Vec<&MonitoredDomain> {
        self.domains.values().filter(|d| d.enabled).collect()
    }

    /// Apply alert thresholds to every domain in the inventory.
    ///
    /// The domains-file format carries no per-domain threshold settings, so the
    /// monitoring config's `[thresholds]` section is the single source of truth.
    pub fn apply_default_thresholds(&mut self, thresholds: &AlertThresholds) {
        for domain in self.domains.values_mut() {
            domain.alert_thresholds = thresholds.clone();
        }
    }

    /// Load domains from a file
    ///
    /// File format:
    /// ```text
    /// # Comments start with #
    /// example.com
    /// example.com:443 30m
    /// internal.corp.com:8443 5m
    /// badssl.com 1h
    /// ```
    pub fn load_from_file<P: AsRef<Path>>(
        &mut self,
        path: P,
        default_interval_seconds: u64,
    ) -> Result<()> {
        let path_ref = path.as_ref();

        // Check file size before loading to prevent memory exhaustion
        let metadata = fs::metadata(path_ref).map_err(|e| TlsError::FileSystemError {
            path: path_ref.display().to_string(),
            source: e,
        })?;

        if metadata.len() > MAX_FILE_SIZE {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Domains file too large: {} bytes (max {} bytes)",
                    metadata.len(),
                    MAX_FILE_SIZE
                ),
            });
        }

        let file = fs::File::open(path_ref).map_err(|e| TlsError::FileSystemError {
            path: path_ref.display().to_string(),
            source: e,
        })?;

        let reader = BufReader::new(file);
        self.load_from_reader(reader, default_interval_seconds)
            .map_err(|error| TlsError::InvalidInput {
                message: format!("{}: {error}", path_ref.display()),
            })
    }

    fn load_from_reader<R: BufRead>(
        &mut self,
        reader: R,
        default_interval_seconds: u64,
    ) -> Result<()> {
        let mut domain_count = 0;
        let mut staged = CertificateInventory {
            domains: self.domains.clone(),
            allow_private_hostnames: self.allow_private_hostnames,
        };

        for (index, line) in reader.lines().enumerate() {
            // Name the line: a domains file can hold thousands of entries.
            let at_line = |error: TlsError| TlsError::InvalidInput {
                message: format!("line {}: {error}", index + 1),
            };
            let line = line.map_err(|error| at_line(error.into()))?;
            // Windows editors save UTF-8 with a byte order mark; it is not
            // part of the first line (which may be a `#` comment).
            let line = match index {
                0 => line.strip_prefix('\u{feff}').unwrap_or(&line),
                _ => &line,
            }
            .trim();

            // Skip empty lines and comments
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Check domain count limit
            domain_count += 1;
            if domain_count > MAX_DOMAINS {
                return Err(TlsError::InvalidInput {
                    message: format!("Domains file contains more than {MAX_DOMAINS} entries"),
                });
            }

            // Parse line: hostname[:port] [interval]
            // IPv6 with port must be bracketed, e.g. [2001:db8::1]:443
            let mut parts = line.split_whitespace();
            let host_port = parts.next().unwrap_or(line);

            let (hostname, port) = split_target_host_port(host_port).map_err(at_line)?;
            let port = port.unwrap_or(443);

            // Parse interval if provided; otherwise use the configured default.
            let interval_seconds = if let Some(interval) = parts.next() {
                parse_interval(interval).map_err(at_line)?
            } else {
                default_interval_seconds
            };
            if parts.next().is_some() {
                return Err(at_line(TlsError::InvalidInput {
                    message: format!("Invalid domains file line with extra fields: {line}"),
                }));
            }

            let domain = MonitoredDomain::new(hostname, port).with_interval(interval_seconds);

            staged.add_domain(domain).map_err(at_line)?;
        }

        self.domains = staged.domains;
        Ok(())
    }

    /// Save domains to a file
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let json = serde_json::to_string_pretty(&self.domains)?;

        fs::write(path.as_ref(), json).map_err(|e| TlsError::FileSystemError {
            path: path.as_ref().display().to_string(),
            source: e,
        })?;

        Ok(())
    }

    /// Load domains from JSON file
    pub fn load_from_json<P: AsRef<Path>>(&mut self, path: P) -> Result<()> {
        let path_ref = path.as_ref();

        // Check file size before loading to prevent memory exhaustion
        let metadata = fs::metadata(path_ref).map_err(|e| TlsError::FileSystemError {
            path: path_ref.display().to_string(),
            source: e,
        })?;

        if metadata.len() > MAX_FILE_SIZE {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Inventory JSON file too large: {} bytes (max {} bytes)",
                    metadata.len(),
                    MAX_FILE_SIZE
                ),
            });
        }

        let contents = fs::read_to_string(path_ref).map_err(|e| TlsError::FileSystemError {
            path: path_ref.display().to_string(),
            source: e,
        })?;

        let domains: HashMap<String, MonitoredDomain> = serde_json::from_str(&contents)?;

        validate_json_domain_count(domains.len())?;

        let mut normalized_inventory = Self::new();
        normalized_inventory.set_allow_private_hostnames(self.allow_private_hostnames);
        for domain in domains.into_values() {
            normalized_inventory.add_domain(domain)?;
        }

        self.domains = normalized_inventory.domains;
        Ok(())
    }

    /// Get count of domains
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    /// Check if inventory is empty
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Clear all domains
    pub fn clear(&mut self) {
        self.domains.clear();
    }
}

impl Default for CertificateInventory {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse interval string to seconds
///
/// Supported formats:
/// - "30s" - 30 seconds
/// - "5m" - 5 minutes
/// - "1h" - 1 hour
/// - "2d" - 2 days
/// - "3600" - 3600 seconds (plain number)
fn parse_interval(interval_str: &str) -> Result<u64> {
    if let Ok(seconds) = interval_str.parse::<u64>() {
        return Ok(seconds);
    }

    let interval_str = interval_str.to_lowercase();

    // Split the trailing unit character from the numeric value in a UTF-8-safe
    // way. Byte-slicing `interval_str[len - 1..]` panics when the string ends in
    // a multi-byte character (e.g. "5€"); char_indices yields a real boundary.
    let Some((unit_start, unit)) = interval_str.char_indices().next_back() else {
        return Err(TlsError::InvalidInput {
            message: format!("Invalid interval format: {interval_str}"),
        });
    };
    let value_str = interval_str.get(..unit_start).unwrap_or_default();
    if value_str.is_empty() {
        return Err(TlsError::InvalidInput {
            message: format!("Invalid interval format: {interval_str}"),
        });
    }
    let value = value_str
        .parse::<u64>()
        .map_err(|e| TlsError::InvalidInput {
            message: format!("Invalid interval value: {e}"),
        })?;

    let overflow = || TlsError::InvalidInput {
        message: "Interval overflow: value too large".to_string(),
    };
    let seconds = match unit {
        's' => Ok(value),
        'm' => value.checked_mul(60).ok_or_else(overflow),
        'h' => value.checked_mul(3600).ok_or_else(overflow),
        'd' => value.checked_mul(86400).ok_or_else(overflow),
        _ => {
            return Err(TlsError::InvalidInput {
                message: format!("Invalid interval unit: {unit} (use s, m, h, or d)"),
            });
        }
    }?;

    Ok(seconds)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_monitored_domain_new() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        assert_eq!(domain.hostname, "example.com");
        assert_eq!(domain.port, 443);
        assert!(domain.enabled);
        assert_eq!(domain.interval_seconds, 3600);
    }

    #[test]
    fn test_monitored_domain_identifier() {
        let domain = MonitoredDomain::new("example.com".to_string(), 8443);
        assert_eq!(domain.identifier(), "example.com:8443");
    }

    #[test]
    fn test_monitored_domain_identifier_normalizes_rooted_fqdn() {
        let domain = MonitoredDomain::new("Example.COM.".to_string(), 8443);
        assert_eq!(domain.identifier(), "example.com:8443");
    }

    #[test]
    fn test_monitored_domain_identifier_ipv6_is_bracketed() {
        let domain = MonitoredDomain::new("::1".to_string(), 443);
        assert_eq!(domain.identifier(), "[::1]:443");
    }

    #[test]
    fn test_monitored_domain_identifier_accepts_bracketed_ipv6() {
        let domain = MonitoredDomain::new("[2001:db8::1]".to_string(), 443);
        assert_eq!(domain.identifier(), "[2001:db8::1]:443");
    }

    #[test]
    fn test_monitored_domain_update_scan() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        assert!(domain.last_scan.is_none());
        domain.update_scan(None);
        assert!(domain.last_scan.is_some());
        assert!(domain.last_certificate.is_none());
    }

    #[test]
    fn address_baselines_keep_unseen_addresses_and_are_capped() {
        let entry = |last_octet: u8, serial: &str| AddressCertificate {
            address: IpAddr::from([192, 0, 2, last_octet]),
            certificate: CertificateInfo {
                serial_number: serial.to_string(),
                ..Default::default()
            },
        };
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.record_address_certificates(vec![entry(1, "a"), entry(2, "b")]);
        // A later answer returns only part of the pool, with one renewal.
        domain.record_address_certificates(vec![entry(2, "c")]);
        let serial = |octet: u8| {
            domain
                .address_certificate(IpAddr::from([192, 0, 2, octet]))
                .map(|cert| cert.serial_number.clone())
        };
        assert_eq!(serial(2).as_deref(), Some("c"));
        assert_eq!(serial(1).as_deref(), Some("a"));
        assert_eq!(serial(3), None);
        assert_eq!(
            domain.address_certificates[0].address,
            IpAddr::from([192, 0, 2, 2])
        );

        let pool: Vec<AddressCertificate> = (0..=u8::try_from(MAX_ADDRESS_BASELINES).unwrap())
            .map(|octet| entry(octet, "pool"))
            .collect();
        domain.record_address_certificates(pool);
        assert_eq!(domain.address_certificates.len(), MAX_ADDRESS_BASELINES);
        assert!(
            domain
                .address_certificate(IpAddr::from([192, 0, 2, 0]))
                .is_some()
        );

        // Inventories written before per-address baselines still load.
        let legacy: MonitoredDomain = serde_json::from_value(serde_json::json!({
            "hostname": "example.com", "port": 443, "enabled": true,
            "interval_seconds": 3600,
            "alert_thresholds": {"expiry_30d": true, "expiry_14d": true, "expiry_7d": true, "expiry_1d": true, "on_change": true},
            "last_scan": null, "last_certificate": null
        }))
        .unwrap();
        assert!(legacy.address_certificates.is_empty());
    }

    #[test]
    fn test_inventory_add_remove() {
        let mut inventory = CertificateInventory::new();
        let domain = MonitoredDomain::new("example.com".to_string(), 443);

        inventory
            .add_domain(domain)
            .expect("test assertion should succeed");
        assert_eq!(inventory.len(), 1);

        inventory
            .remove_domain("example.com")
            .expect("test assertion should succeed");
        assert_eq!(inventory.len(), 0);
    }

    #[test]
    fn test_inventory_legacy_raw_key_fallbacks() {
        let domain = MonitoredDomain::new("legacy.example".to_string(), 443);
        let mut inventory = CertificateInventory::new();
        inventory
            .domains
            .insert("legacy.example".to_string(), domain);

        assert!(inventory.get_domain("legacy.example").is_some());
        inventory
            .get_domain_mut("legacy.example")
            .expect("legacy key should be mutable")
            .interval_seconds = 120;
        assert_eq!(inventory.domains["legacy.example"].interval_seconds, 120);
        inventory
            .remove_domain("legacy.example")
            .expect("legacy key should be removable");
        assert!(inventory.is_empty());
    }

    #[test]
    fn test_inventory_default_thresholds_and_clear() -> Result<()> {
        let mut inventory = CertificateInventory::default();
        inventory.add_domain(MonitoredDomain::new("example.com".to_string(), 443))?;
        let thresholds = AlertThresholds {
            expiry_30d: false,
            expiry_14d: true,
            expiry_7d: false,
            expiry_1d: true,
            on_change: false,
            on_validation_failure: false,
        };

        inventory.apply_default_thresholds(&thresholds);
        let applied = &inventory
            .get_domain("example.com")
            .expect("domain should exist")
            .alert_thresholds;
        assert!(!applied.expiry_30d);
        assert!(applied.expiry_14d);
        assert!(!applied.expiry_7d);
        assert!(applied.expiry_1d);
        assert!(!applied.on_change);

        inventory.clear();
        assert!(inventory.is_empty());
        Ok(())
    }

    #[test]
    fn test_inventory_remove_rejects_invalid_identifier() {
        let mut inventory = CertificateInventory::new();

        let err = inventory
            .remove_domain("example.com:notaport")
            .expect_err("invalid target should not be ignored");

        assert!(err.to_string().contains("Invalid port number"));
    }

    #[test]
    fn test_inventory_rejects_unusable_domain() {
        let mut inventory = CertificateInventory::new();
        assert!(
            inventory
                .add_domain(MonitoredDomain::new(String::new(), 443))
                .is_err()
        );
        assert!(
            inventory
                .add_domain(MonitoredDomain::new("example.com".to_string(), 0))
                .is_err()
        );
        assert!(
            inventory
                .add_domain(MonitoredDomain::new("example.com:8443".to_string(), 443))
                .is_err()
        );
        assert!(
            inventory
                .add_domain(MonitoredDomain::new("127.1".to_string(), 443))
                .is_err()
        );
        assert!(
            inventory
                .add_domain(MonitoredDomain::new("2130706433".to_string(), 443))
                .is_err()
        );
        let trailing_dot_ip_error = inventory
            .add_domain(MonitoredDomain::new("127.0.0.1.".to_string(), 443))
            .expect_err("IP literals with a trailing dot should be rejected");
        assert!(
            trailing_dot_ip_error
                .to_string()
                .contains("IP literal with a trailing dot")
        );

        let domain = MonitoredDomain::new("example.com".to_string(), 443).with_interval(0);
        assert!(inventory.add_domain(domain).is_err());
        let domain =
            MonitoredDomain::new("example.com".to_string(), 443).with_interval(i64::MAX as u64);
        assert!(inventory.add_domain(domain).is_err());
        let domain =
            MonitoredDomain::new("example.com".to_string(), 443).with_interval(10_000_000_000_000);
        assert!(inventory.add_domain(domain).is_err());
        let domain = MonitoredDomain::new("example.com".to_string(), 443).with_interval(u64::MAX);
        assert!(inventory.add_domain(domain).is_err());
        assert!(inventory.is_empty());
    }

    #[test]
    fn test_inventory_get_domain() {
        let mut inventory = CertificateInventory::new();
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        inventory
            .add_domain(domain)
            .expect("test assertion should succeed");

        let retrieved = inventory.get_domain("example.com");
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().hostname, "example.com");
        assert!(inventory.get_domain("missing.example:443").is_none());
        assert!(inventory.get_domain("example.com:notaport").is_none());
    }

    #[test]
    fn test_inventory_domain_lookup_and_remove_are_case_insensitive() {
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(MonitoredDomain::new("Example.COM".to_string(), 443))
            .expect("test assertion should succeed");

        assert!(inventory.get_domain("example.com").is_some());
        assert!(inventory.get_domain("EXAMPLE.COM:443").is_some());

        inventory
            .remove_domain("example.com")
            .expect("test assertion should succeed");
        assert_eq!(inventory.len(), 0);
    }

    #[test]
    fn test_inventory_domain_lookup_and_remove_normalize_rooted_fqdn() {
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(MonitoredDomain::new("Example.COM.".to_string(), 443))
            .expect("test assertion should succeed");

        assert!(inventory.get_domain("example.com").is_some());
        assert!(inventory.get_domain("example.com.:443").is_some());

        inventory
            .remove_domain("example.com")
            .expect("test assertion should succeed");
        assert_eq!(inventory.len(), 0);
    }

    #[test]
    fn test_inventory_get_domain_ipv6() {
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(MonitoredDomain::new("::1".to_string(), 443))
            .expect("test assertion should succeed");

        let retrieved = inventory.get_domain("::1");
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().hostname, "::1");

        inventory
            .remove_domain("::1")
            .expect("test assertion should succeed");
        assert_eq!(inventory.len(), 0);
    }

    #[test]
    fn test_inventory_get_domain_mut_updates() {
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(MonitoredDomain::new("example.com".to_string(), 443))
            .expect("test assertion should succeed");

        if let Some(domain) = inventory.get_domain_mut("example.com") {
            domain.interval_seconds = 120;
        }

        let updated = inventory
            .get_domain("example.com")
            .expect("test assertion should succeed");
        assert_eq!(updated.interval_seconds, 120);
        assert!(inventory.get_domain_mut("missing.example").is_none());
        assert!(inventory.get_domain_mut("missing.example:443").is_none());
        assert!(inventory.get_domain_mut("example.com:notaport").is_none());
    }

    #[test]
    fn test_inventory_get_domain_mut_updates_ipv6_identifier() {
        let mut inventory = CertificateInventory::new();
        let domain = MonitoredDomain::new("::1".to_string(), 443);
        let identifier = domain.identifier();
        assert_eq!(identifier, "[::1]:443");

        inventory
            .add_domain(domain)
            .expect("test assertion should succeed");

        if let Some(domain) = inventory.get_domain_mut(&identifier) {
            domain.interval_seconds = 120;
        } else {
            panic!("expected IPv6 domain to be retrievable by identifier");
        }

        let updated = inventory
            .get_domain(&identifier)
            .expect("test assertion should succeed");
        assert_eq!(updated.interval_seconds, 120);
    }

    #[test]
    fn test_inventory_enabled_domains() {
        let mut inventory = CertificateInventory::new();

        let domain1 = MonitoredDomain::new("example.com".to_string(), 443);
        let domain2 = MonitoredDomain::new("disabled.com".to_string(), 443).disable();

        inventory
            .add_domain(domain1)
            .expect("test assertion should succeed");
        inventory
            .add_domain(domain2)
            .expect("test assertion should succeed");

        let enabled = inventory.enabled_domains();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].hostname, "example.com");
    }

    #[test]
    fn test_parse_interval() {
        assert_eq!(parse_interval("30s").unwrap(), 30);
        assert_eq!(parse_interval("5m").unwrap(), 300);
        assert_eq!(parse_interval("1h").unwrap(), 3600);
        assert_eq!(parse_interval("2d").unwrap(), 172800);
        assert_eq!(parse_interval("3600").unwrap(), 3600);
    }

    #[test]
    fn test_parse_interval_invalid() {
        assert!(parse_interval("30x").is_err());
        assert!(parse_interval("abc").is_err());
        assert!(parse_interval("").is_err());
        assert!(parse_interval("m").is_err());
        assert!(parse_interval("18446744073709551615m").is_err());
    }

    #[test]
    fn test_parse_interval_multibyte_unit_does_not_panic() {
        // A trailing multi-byte character must yield an error, not panic from
        // slicing on a non-char boundary.
        assert!(parse_interval("5€").is_err());
        assert!(parse_interval("10µ").is_err());
    }

    #[test]
    fn example_domains_file_loads_without_allow_private() -> Result<()> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/domains.txt");
        let mut inventory = CertificateInventory::new();
        inventory.load_from_file(path, 3600)?;

        assert_eq!(inventory.len(), 7);
        assert!(inventory.get_domain("google.com").is_some());
        Ok(())
    }

    #[test]
    fn test_load_from_file() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(
            temp_file,
            "# Test domains file\nexample.com\ntest.com:8443 30m\nwww.example.org 1h"
        )?;

        let mut inventory = CertificateInventory::new();
        inventory.load_from_file(temp_file.path(), 3600)?;

        assert_eq!(inventory.len(), 3);
        assert!(inventory.get_domain("example.com").is_some());
        assert!(inventory.get_domain("test.com:8443").is_some());
        assert!(inventory.get_domain("www.example.org").is_some());

        let test_domain = inventory
            .get_domain("test.com:8443")
            .expect("test assertion should succeed");
        assert_eq!(test_domain.interval_seconds, 1800); // 30 minutes

        Ok(())
    }

    #[test]
    fn test_load_from_file_with_a_byte_order_mark_and_crlf_lines() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all("\u{feff}# monitored\r\nexample.com 30m\r\n".as_bytes())?;

        let mut inventory = CertificateInventory::new();
        inventory.load_from_file(temp_file.path(), 3600)?;

        assert_eq!(inventory.len(), 1);
        let domain = inventory.get_domain("example.com").expect("domain loaded");
        assert_eq!(domain.interval_seconds, 1800);
        Ok(())
    }

    #[test]
    fn test_load_from_file_rejects_private_hostname() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "localhost")?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_file(temp_file.path(), 3600);

        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn private_hostname_opt_in_admits_local_names_from_every_source() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "localhost\nfiles.corp.internal:8443")?;
        let mut inventory = CertificateInventory::new();
        inventory.set_allow_private_hostnames(true);
        inventory.load_from_file(temp_file.path(), 3600)?;
        inventory.add_domain(MonitoredDomain::new("printer.local".to_string(), 443))?;
        assert_eq!(inventory.len(), 3);

        let json_file = NamedTempFile::new()?;
        inventory.save_to_file(json_file.path())?;
        let mut reloaded = CertificateInventory::new();
        assert!(reloaded.load_from_json(json_file.path()).is_err());
        reloaded.set_allow_private_hostnames(true);
        reloaded.load_from_json(json_file.path())?;
        assert!(reloaded.get_domain("files.corp.internal:8443").is_some());
        Ok(())
    }

    #[test]
    fn test_load_from_file_rejects_invalid_interval_without_mutating_inventory() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "replacement.example 5x")?;

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        let error = inventory
            .load_from_file(temp_file.path(), 3600)
            .expect_err("invalid interval should reject the staged file");

        assert!(error.to_string().contains("Invalid interval"));
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        assert!(inventory.get_domain("replacement.example").is_none());
        Ok(())
    }

    #[test]
    fn test_inventory_loaders_reject_oversized_files_without_mutating_inventory() -> Result<()> {
        let temp_file = NamedTempFile::new()?;
        temp_file.as_file().set_len(MAX_FILE_SIZE + 1)?;

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        let file_error = inventory
            .load_from_file(temp_file.path(), 3600)
            .expect_err("oversized domains file should be rejected");
        assert!(file_error.to_string().contains("Domains file too large"));
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());

        let json_error = inventory
            .load_from_json(temp_file.path())
            .expect_err("oversized inventory JSON should be rejected");
        assert!(
            json_error
                .to_string()
                .contains("Inventory JSON file too large")
        );
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        Ok(())
    }

    #[test]
    fn test_inventory_loaders_preserve_state_when_files_are_missing() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let missing_path = temp_dir.path().join("missing-inventory");
        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        assert!(inventory.load_from_file(&missing_path, 3600).is_err());
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());

        // `&Path`, like the successful loads, so one `load_from_json`
        // instantiation covers both the metadata failure and the happy path.
        assert!(inventory.load_from_json(missing_path.as_path()).is_err());
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_load_from_file_reports_open_failure_after_metadata() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp_file = NamedTempFile::new()?;
        let mut permissions = fs::metadata(temp_file.path())?.permissions();
        permissions.set_mode(0o0);
        fs::set_permissions(temp_file.path(), permissions)?;

        if fs::File::open(temp_file.path()).is_ok() {
            let mut permissions = fs::metadata(temp_file.path())?.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(temp_file.path(), permissions)?;
            return Ok(());
        }

        let error = CertificateInventory::new()
            .load_from_file(temp_file.path(), 3600)
            .expect_err("unreadable file should fail after metadata validation");
        let mut permissions = fs::metadata(temp_file.path())?.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(temp_file.path(), permissions)?;

        assert!(matches!(error, TlsError::FileSystemError { .. }));
        Ok(())
    }

    #[test]
    fn test_load_from_reader_preserves_state_after_a_read_failure() -> Result<()> {
        struct FailingAfterLine {
            line_emitted: bool,
        }

        impl std::io::Read for FailingAfterLine {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.line_emitted {
                    return Err(std::io::Error::other("injected read failure"));
                }

                let line = b"new.example\n";
                buffer[..line.len()].copy_from_slice(line);
                self.line_emitted = true;
                Ok(line.len())
            }
        }

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        let reader = BufReader::new(FailingAfterLine {
            line_emitted: false,
        });
        assert!(inventory.load_from_reader(reader, 3600).is_err());
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        assert!(inventory.get_domain("new.example").is_none());
        Ok(())
    }

    #[test]
    fn test_inventory_io_errors_preserve_state() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        assert!(inventory.load_from_file(temp_dir.path(), 3600).is_err());
        assert!(inventory.load_from_json(temp_dir.path()).is_err());
        assert!(inventory.save_to_file(temp_dir.path()).is_err());
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        Ok(())
    }

    #[test]
    fn test_load_from_file_applies_configured_default_interval() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        // No explicit interval, so the configured default must be applied.
        writeln!(temp_file, "example.com")?;

        let mut inventory = CertificateInventory::new();
        inventory.load_from_file(temp_file.path(), 600)?;

        let domain = inventory
            .get_domain("example.com")
            .expect("domain should load");
        assert_eq!(domain.interval_seconds, 600);
        Ok(())
    }

    #[test]
    fn test_load_from_file_with_bracketed_ipv6() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "[::1]:443 30m")?;

        let mut inventory = CertificateInventory::new();
        inventory.load_from_file(temp_file.path(), 3600)?;

        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("::1").is_some());
        assert!(inventory.get_domain("[::1]:443").is_some());
        Ok(())
    }

    #[test]
    fn domains_file_errors_name_the_file_and_line() -> Result<()> {
        for (contents, expected) in [
            ("# header\nok.example\nbad.example 5x\n", "line 3: "),
            ("ok.example\nbad.example:99999\n", "line 2: "),
            ("ok.example 1h extra\n", "line 1: "),
            ("ok.example\n127.1\n", "line 2: "),
        ] {
            let mut temp_file = NamedTempFile::new()?;
            write!(temp_file, "{contents}")?;
            let message = CertificateInventory::new()
                .load_from_file(temp_file.path(), 3600)
                .expect_err("an invalid line must be rejected")
                .to_string();
            assert!(message.contains(expected), "{message}");
            assert!(
                message.contains(&temp_file.path().display().to_string()),
                "{message}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_load_from_file_invalid_port() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "example.com:notaport")?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_file(temp_file.path(), 3600);

        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn test_load_from_file_invalid_target_format() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "example.com:443:extra")?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_file(temp_file.path(), 3600);

        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn test_load_from_file_rejects_extra_fields() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "example.com 30m unexpected")?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_file(temp_file.path(), 3600);

        assert!(result.is_err());
        assert!(inventory.is_empty());
        Ok(())
    }

    #[test]
    fn test_load_from_file_rejects_obfuscated_ip_notation() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "127.1")?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_file(temp_file.path(), 3600);

        assert!(result.is_err());
        assert!(inventory.is_empty());
        Ok(())
    }

    #[test]
    fn test_load_from_file_error_keeps_existing_inventory_unchanged() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "new.example\nbad.example 30m unexpected")?;

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        let result = inventory.load_from_file(temp_file.path(), 3600);

        assert!(result.is_err());
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        assert!(inventory.get_domain("new.example").is_none());
        Ok(())
    }

    #[test]
    fn a_domains_file_over_the_inventory_limit_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("domains.txt");
        let lines: String = (0..=MAX_DOMAINS)
            .map(|index| format!("h{index}.example\n"))
            .collect();
        std::fs::write(&path, lines).unwrap();
        let error = CertificateInventory::new()
            .load_from_file(&path, 3600)
            .expect_err("one domain over the limit is refused");
        assert!(
            error.to_string().contains("more than 100000 entries"),
            "{error}"
        );
    }

    #[test]
    fn add_domain_stops_at_the_inventory_limit_but_updates_known_domains() -> Result<()> {
        let mut inventory = CertificateInventory::new();
        for index in 0..MAX_DOMAINS {
            inventory.add_domain(MonitoredDomain::new(format!("host{index}.example"), 443))?;
        }
        assert!(inventory.is_full());
        let error = inventory
            .add_domain(MonitoredDomain::new("one-more.example".to_string(), 443))
            .expect_err("a full inventory takes no new domain");
        assert!(error.to_string().contains("more than 100000"), "{error}");
        inventory
            .add_domain(MonitoredDomain::new("host0.example".to_string(), 443).with_interval(60))?;
        assert_eq!(inventory.len(), MAX_DOMAINS);
        assert_eq!(
            inventory
                .get_domain("host0.example")
                .unwrap()
                .interval_seconds,
            60
        );
        Ok(())
    }

    #[test]
    fn test_load_from_file_rejects_too_many_domains_without_partial_load() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        for index in 0..=MAX_DOMAINS {
            writeln!(temp_file, "host{index}.example")?;
        }

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        let err = inventory
            .load_from_file(temp_file.path(), 3600)
            .expect_err("oversized inventory should fail");

        assert!(err.to_string().contains("more than"));
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        assert!(inventory.get_domain("host0.example").is_none());
        Ok(())
    }

    #[test]
    fn test_json_domain_count_limit_accepts_boundary_and_rejects_excess() {
        assert!(validate_json_domain_count(MAX_DOMAINS).is_ok());

        let error = validate_json_domain_count(MAX_DOMAINS + 1)
            .expect_err("JSON inventory should reject more than the configured domain limit");
        assert!(
            error
                .to_string()
                .contains("Inventory JSON contains 100001 domains")
        );
    }

    #[test]
    fn test_save_and_load_json() -> Result<()> {
        let temp_file = NamedTempFile::new()?;

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("example.com".to_string(), 443))?;
        inventory.add_domain(MonitoredDomain::new("test.com".to_string(), 8443))?;

        inventory.save_to_file(temp_file.path())?;

        let mut loaded_inventory = CertificateInventory::new();
        loaded_inventory.load_from_json(temp_file.path())?;

        assert_eq!(loaded_inventory.len(), 2);
        assert!(loaded_inventory.get_domain("example.com").is_some());
        assert!(loaded_inventory.get_domain("test.com:8443").is_some());

        Ok(())
    }

    #[test]
    fn test_load_json_rejects_invalid_domain() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(
            temp_file,
            r#"{{
                "bad": {{
                    "hostname": "",
                    "port": 443,
                    "enabled": true,
                    "interval_seconds": 3600,
                    "alert_thresholds": {{
                        "expiry_30d": true,
                        "expiry_14d": true,
                        "expiry_7d": true,
                        "expiry_1d": true,
                        "on_change": true
                    }},
                    "last_scan": null,
                    "last_certificate": null
                }}
            }}"#
        )?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_json(temp_file.path());

        assert!(result.is_err());
        assert!(inventory.is_empty());
        Ok(())
    }

    #[test]
    fn test_load_json_rejects_malformed_json_without_mutating_inventory() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "{{invalid json}}")?;

        let mut inventory = CertificateInventory::new();
        inventory.add_domain(MonitoredDomain::new("existing.example".to_string(), 443))?;

        assert!(inventory.load_from_json(temp_file.path()).is_err());
        assert_eq!(inventory.len(), 1);
        assert!(inventory.get_domain("existing.example").is_some());
        Ok(())
    }

    #[test]
    fn test_load_json_rejects_obfuscated_ip_notation() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        writeln!(
            temp_file,
            r#"{{
                "127.1:443": {{
                    "hostname": "127.1",
                    "port": 443,
                    "enabled": true,
                    "interval_seconds": 3600,
                    "alert_thresholds": {{
                        "expiry_30d": true,
                        "expiry_14d": true,
                        "expiry_7d": true,
                        "expiry_1d": true,
                        "on_change": true
                    }},
                    "last_scan": null,
                    "last_certificate": null
                }}
            }}"#
        )?;

        let mut inventory = CertificateInventory::new();
        let result = inventory.load_from_json(temp_file.path());

        assert!(result.is_err());
        assert!(inventory.is_empty());
        Ok(())
    }
}
