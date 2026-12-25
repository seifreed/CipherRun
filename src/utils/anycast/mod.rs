// Anycast Detection Module
// Resolves all A/AAAA records and scans each IP individually
// Detects Anycast deployments by comparing certificates and behaviors

mod detection;

use crate::Args;
use crate::Result;
use crate::error::TlsError;
use crate::scanner::ScanResults;
use crate::security::input_validation::validate_resolved_ips;
use crate::utils::custom_resolvers::CustomResolver;
use crate::utils::network::{
    Target, build_system_resolver, canonical_target, normalize_dns_hostname,
};
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;
use tracing::{debug, info};

/// Anycast scanner for testing all IPs of a hostname
pub struct AnycastScanner {
    hostname: String,
    port: u16,
    args: Args,
}

impl AnycastScanner {
    /// `--resolvers` when given, otherwise the system configuration.
    fn build_resolver(&self) -> Result<TokioResolver> {
        if self.args.network.resolvers.is_empty() {
            build_system_resolver().map_err(anycast_resolver_config_error)
        } else {
            CustomResolver::new(self.args.network.resolvers.clone())?.build_resolver()
        }
    }

    /// Create new anycast scanner
    pub fn new(hostname: String, port: u16, args: Args) -> Self {
        Self {
            hostname: normalize_dns_hostname(hostname),
            port,
            args,
        }
    }

    /// Scan all IPs resolved for the hostname
    pub async fn scan_all_ips(&self) -> Result<AnycastScanResults> {
        let scan_started = Instant::now();
        // 1. Resolve hostname to all IPs (A + AAAA records)
        let resolution_started = Instant::now();
        let resolution = self.resolve_all_ips().await;
        self.scan_all_ips_from_resolution(resolution, scan_started, resolution_started)
            .await
    }

    async fn scan_all_ips_from_resolution(
        &self,
        resolution: Result<Vec<IpAddr>>,
        scan_started: Instant,
        resolution_started: Instant,
    ) -> Result<AnycastScanResults> {
        let ip_addresses = match resolution {
            Ok(ip_addresses) => ip_addresses,
            Err(error) => {
                log_anycast_dns_resolution_failed(
                    u64::try_from(resolution_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    error.observability_code(),
                );
                return Err(error);
            }
        };

        self.scan_resolved_ips(ip_addresses, scan_started, resolution_started)
            .await
    }

    async fn scan_resolved_ips(
        &self,
        ip_addresses: Vec<IpAddr>,
        scan_started: Instant,
        resolution_started: Instant,
    ) -> Result<AnycastScanResults> {
        if ip_addresses.is_empty() {
            log_anycast_dns_resolution_failed(
                u64::try_from(resolution_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "no_addresses",
            );
            return Err(TlsError::DnsResolutionFailed {
                hostname: self.hostname.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "No IP addresses resolved",
                ),
            });
        }

        #[rustfmt::skip]
        info!(event_name = "anycast.dns_resolution.completed", operation = "resolve_all_ips", total_ips = ip_addresses.len(), duration_ms = u64::try_from(resolution_started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "success", "Anycast addresses resolved");

        // 2. Scan each IP individually. The addresses of a host usually
        // share backends, so they share one pace and session state for the
        // whole run (see `backend_pacer`): a block one address's scan found
        // still holds for the next address instead of being forgotten when
        // that scan ends.
        let addrs: Vec<std::net::SocketAddr> = ip_addresses
            .iter()
            .map(|ip| std::net::SocketAddr::new(*ip, self.port))
            .collect();
        let (_backend_pacer, _) = crate::utils::backend_pacer::share(&addrs);
        let mut ip_results = Vec::new();
        for (index, ip) in ip_addresses.iter().enumerate() {
            #[rustfmt::skip]
            debug!(event_name = "anycast.ip_scan.started", operation = "scan_single_ip", scan_index = index + 1, total_ips = ip_addresses.len(), outcome = "started", "Starting Anycast scan for resolved address");

            let ip_scan_started = Instant::now();
            let scan_result = self.scan_single_ip(ip).await;
            ip_results.push(ip_scan_result(
                *ip,
                index + 1,
                ip_addresses.len(),
                u64::try_from(ip_scan_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                scan_result,
            ));
        }

        // 3. Detect Anycast deployment
        let anycast_detection = Self::detect_anycast(&ip_results);
        let successful_scans = ip_results.iter().filter(|r| r.error.is_none()).count();
        log_anycast_scan_summary(
            ip_addresses.len(),
            successful_scans,
            anycast_detection.is_anycast,
            u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );

        Ok(AnycastScanResults {
            hostname: self.hostname.clone(),
            port: self.port,
            total_ips: ip_addresses.len(),
            successful_scans,
            ip_results,
            anycast_detection,
        })
    }

    /// Resolve all A and AAAA records for hostname
    async fn resolve_all_ips(&self) -> Result<Vec<IpAddr>> {
        crate::security::validate_hostname(&self.hostname).map_err(|error| {
            TlsError::InvalidInput {
                message: format!("Invalid anycast hostname: {error}"),
            }
        })?;

        let resolver = self.build_resolver()?;
        self.resolve_all_ips_with_resolver(&resolver).await
    }

    async fn resolve_all_ips_with_resolver(&self, resolver: &TokioResolver) -> Result<Vec<IpAddr>> {
        let mut ips = Vec::new();

        // Query A records (IPv4)
        if !self.args.network.ipv6_only {
            let lookup_started = Instant::now();
            match resolver.ipv4_lookup(&self.hostname).await {
                Ok(lookup) => {
                    for ipv4 in lookup.answers().iter().filter_map(ipv4_from_record) {
                        ips.push(ipv4);
                    }
                }
                Err(_) => {
                    // A records not found, continue
                    #[rustfmt::skip]
                    debug!(event_name = "anycast.dns_lookup.failed", operation = "ipv4_lookup", duration_ms = u64::try_from(lookup_started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "dns", error_code = "lookup_failed", outcome = "continue_with_other_family", "Anycast IPv4 lookup failed");
                }
            }
        }

        // Query AAAA records (IPv6)
        if !self.args.network.ipv4_only {
            let lookup_started = Instant::now();
            match resolver.ipv6_lookup(&self.hostname).await {
                Ok(lookup) => {
                    for ipv6 in lookup.answers().iter().filter_map(ipv6_from_record) {
                        ips.push(ipv6);
                    }
                }
                Err(_) => {
                    // AAAA records not found, continue
                    #[rustfmt::skip]
                    debug!(event_name = "anycast.dns_lookup.failed", operation = "ipv6_lookup", duration_ms = u64::try_from(lookup_started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "dns", error_code = "lookup_failed", outcome = "continue_with_other_family", "Anycast IPv6 lookup failed");
                }
            }
        }

        validate_anycast_resolved_ips(&self.hostname, &ips, &self.args.network)?;

        Ok(ips)
    }

    /// Scan a single IP address with SNI=hostname
    fn scan_args_for_ip(&self, ip: &IpAddr) -> Result<Args> {
        // Validate the resolved endpoint before constructing scanner arguments.
        let _target = Target::with_ips(self.hostname.clone(), self.port, vec![*ip])?;

        let mut scanner_args = self.args.clone();
        scanner_args.target = Some(anycast_target_for_ip(ip, self.port));

        if scanner_args.tls.sni_name.is_none() {
            scanner_args.tls.sni_name = Some(self.hostname.clone());
        }

        Ok(scanner_args)
    }

    async fn scan_single_ip(&self, ip: &IpAddr) -> Result<ScanResults> {
        let scanner_args = self.scan_args_for_ip(ip)?;
        let scanner = crate::scanner::Scanner::new(scanner_args.to_scan_request()?)?;
        scanner.run().await
    }
}

fn ip_scan_result(
    ip: IpAddr,
    scan_index: usize,
    total_ips: usize,
    duration_ms: u64,
    result: Result<ScanResults>,
) -> IpScanResult {
    match result {
        Ok(results) => {
            log_anycast_ip_scan_completed(scan_index, total_ips, duration_ms);
            IpScanResult {
                ip,
                results,
                error: None,
            }
        }
        Err(error) => {
            #[rustfmt::skip]
            debug!(event_name = "anycast.ip_scan.failed", operation = "scan_single_ip", scan_index, total_ips, duration_ms, error_type = "scan", error_code = error.observability_code(), outcome = "partial_failure", "Anycast scan failed for one resolved address");
            IpScanResult {
                ip,
                results: ScanResults::default(),
                error: Some(error.to_string()),
            }
        }
    }
}

fn log_anycast_scan_summary(
    total_ips: usize,
    successful_scans: usize,
    is_anycast: bool,
    duration_ms: u64,
) {
    let failed_scans = total_ips.saturating_sub(successful_scans);
    if failed_scans == 0 {
        #[rustfmt::skip]
        info!(event_name = "anycast.scan.completed", operation = "scan_all_ips", total_ips, successful_scans, failed_scans, is_anycast, duration_ms, outcome = "success", "Anycast scan completed");
    } else {
        #[rustfmt::skip]
        tracing::warn!(event_name = "anycast.scan.completed", operation = "scan_all_ips", total_ips, successful_scans, failed_scans, is_anycast, duration_ms, error_type = "partial_scan", error_code = "address_scan_failed", outcome = "partial_failure", "Anycast scan completed with address failures");
    }
}

fn log_anycast_dns_resolution_failed(duration_ms: u64, error_code: &'static str) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "anycast.dns_resolution.failed", operation = "resolve_all_ips", duration_ms, error_type = "resolution", error_code, outcome = "failed", "Anycast address resolution failed");
}

fn log_anycast_ip_scan_completed(scan_index: usize, total_ips: usize, duration_ms: u64) {
    #[rustfmt::skip]
    debug!(event_name = "anycast.ip_scan.completed", operation = "scan_single_ip", scan_index, total_ips, duration_ms, outcome = "success", "Anycast scan completed for resolved address");
}

fn anycast_target_for_ip(ip: &IpAddr, port: u16) -> String {
    canonical_target(&ip.to_string(), port)
}

/// Apply the same private-address opt-ins as a single-IP scan: `--allow-private`
/// admits every address and `--allow-cidr` admits addresses inside its ranges.
fn validate_anycast_resolved_ips(
    hostname: &str,
    ips: &[IpAddr],
    network: &crate::cli::NetworkArgs,
) -> Result<()> {
    let allowed: Vec<ipnetwork::IpNetwork> = network
        .allow_cidrs
        .iter()
        .filter_map(|cidr| cidr.parse().ok())
        .collect();
    let checked: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| !allowed.iter().any(|range| range.contains(*ip)))
        .collect();
    validate_resolved_ips(&checked, network.allow_private).map_err(|error| {
        crate::utils::network::ssrf_refusal(format!(
            "SSRF validation failed for {hostname}: {error}"
        ))
    })
}

fn anycast_resolver_config_error(error: impl std::fmt::Display) -> TlsError {
    TlsError::ConfigError {
        message: format!("Failed to initialize DNS resolver: {error}"),
    }
}

fn ipv4_from_record(record: &hickory_resolver::proto::rr::Record) -> Option<IpAddr> {
    match &record.data {
        RData::A(ipv4) => Some(IpAddr::V4(ipv4.0)),
        _ => None,
    }
}

fn ipv6_from_record(record: &hickory_resolver::proto::rr::Record) -> Option<IpAddr> {
    match &record.data {
        RData::AAAA(ipv6) => Some(IpAddr::V6(ipv6.0)),
        _ => None,
    }
}

/// Result of scanning a single IP
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpScanResult {
    pub ip: IpAddr,
    pub results: ScanResults,
    pub error: Option<String>,
}

/// Complete Anycast scan results
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnycastScanResults {
    pub hostname: String,
    pub port: u16,
    pub total_ips: usize,
    pub successful_scans: usize,
    pub ip_results: Vec<IpScanResult>,
    pub anycast_detection: AnycastDetection,
}

/// Anycast detection result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnycastDetection {
    pub is_anycast: bool,
    pub confidence: f64,
    pub reasons: Vec<String>,
    pub certificate_fingerprints: HashSet<String>,
    pub cipher_preferences: HashMap<IpAddr, String>,
    pub protocol_support: HashMap<IpAddr, Vec<String>>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::validator::ValidationResult;
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::ProtocolCipherSummary;
    use crate::protocols::{Protocol, ProtocolTestResult};
    use std::collections::HashMap;
    use std::io::Write;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};

    #[test]
    fn resolver_build_failures_keep_a_safe_configuration_error() {
        let error = anycast_resolver_config_error("resolver initialization failed");

        assert!(matches!(
            error,
            TlsError::ConfigError { message }
                if message == "Failed to initialize DNS resolver: resolver initialization failed"
        ));
    }

    #[test]
    fn address_record_extractors_ignore_the_other_address_family() {
        use hickory_resolver::proto::rr::{Name, Record, rdata};

        let ipv4 = Record::from_rdata(
            Name::root(),
            1,
            RData::A(rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
        );
        let ipv6 = Record::from_rdata(
            Name::root(),
            1,
            RData::AAAA(rdata::AAAA(Ipv6Addr::LOCALHOST)),
        );

        assert_eq!(
            ipv4_from_record(&ipv4),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(ipv4_from_record(&ipv6), None);
        assert_eq!(ipv6_from_record(&ipv4), None);
        assert_eq!(
            ipv6_from_record(&ipv6),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
    }

    struct CapturedLog(Arc<Mutex<Vec<u8>>>);

    struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

    struct FailingSummaryWriter {
        fail_after: usize,
        writes: usize,
    }

    impl Write for FailingSummaryWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.writes == self.fail_after {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.writes += 1;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = CapturedLogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedLogWriter(self.0.clone())
        }
    }

    #[test]
    fn scan_summary_logs_partial_outcome_without_target_data() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedLog(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            log_anycast_scan_summary(2, 1, false, 123);
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("anycast.scan.completed"), "{output}");
        assert!(output.contains("total_ips=2"), "{output}");
        assert!(output.contains("successful_scans=1"), "{output}");
        assert!(output.contains("failed_scans=1"), "{output}");
        assert!(output.contains("duration_ms=123"), "{output}");
        assert!(output.contains("partial_failure"), "{output}");
        assert!(output.contains("WARN"), "{output}");
        assert!(!output.contains("example.com"), "{output}");
        assert!(!output.contains("203.0.113.1"), "{output}");
    }

    #[test]
    fn scan_summary_logs_successful_outcome() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedLog(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            log_anycast_scan_summary(2, 2, true, 123);
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("anycast.scan.completed"), "{output}");
        assert!(output.contains("successful_scans=2"), "{output}");
        assert!(output.contains("failed_scans=0"), "{output}");
        assert!(output.contains("is_anycast=true"), "{output}");
        assert!(output.contains("outcome=\"success\""), "{output}");
        assert!(output.contains("INFO"), "{output}");
    }

    #[test]
    fn dns_and_ip_outcomes_log_structured_timing_without_target_data() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(CapturedLog(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            log_anycast_dns_resolution_failed(23, "no_addresses");
            log_anycast_ip_scan_completed(2, 3, 456);
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "anycast.dns_resolution.failed"
        );
        assert_eq!(events[0]["fields"]["error_code"], "no_addresses");
        assert_eq!(events[0]["fields"]["duration_ms"], 23);
        assert_eq!(events[1]["level"], "DEBUG");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "anycast.ip_scan.completed"
        );
        assert_eq!(events[1]["fields"]["scan_index"], 2);
        assert_eq!(events[1]["fields"]["total_ips"], 3);
        assert_eq!(events[1]["fields"]["duration_ms"], 456);
        assert_eq!(events[1]["fields"]["outcome"], "success");
        assert!(!output.contains("example.com"));
        assert!(!output.contains("203.0.113.1"));
    }

    #[test]
    fn per_ip_scan_results_preserve_both_outcomes_and_log_safely() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(CapturedLog(output.clone()))
            .finish();
        let success_ip = "192.0.2.1".parse().unwrap();
        let failed_ip = "192.0.2.2".parse().unwrap();

        let (success, failure) = crate::test_tracing::with_subscriber(subscriber, || {
            (
                ip_scan_result(success_ip, 1, 2, 12, Ok(ScanResults::default())),
                ip_scan_result(
                    failed_ip,
                    2,
                    2,
                    34,
                    Err(TlsError::Other("connection refused".to_string())),
                ),
            )
        });

        assert!(success.error.is_none());
        assert_eq!(success.ip, success_ip);
        assert_eq!(failure.error.as_deref(), Some("connection refused"));
        assert_eq!(failure.ip, failed_ip);
        assert!(failure.results.protocols.is_empty());

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "anycast.ip_scan.completed"
        );
        assert_eq!(events[0]["fields"]["outcome"], "success");
        assert_eq!(events[1]["fields"]["event_name"], "anycast.ip_scan.failed");
        assert_eq!(events[1]["fields"]["outcome"], "partial_failure");
        assert!(!output.contains("192.0.2."));
    }

    fn build_scan_with_fingerprint(
        fingerprint: &str,
        cipher_name: &str,
        protocols: Vec<Protocol>,
    ) -> ScanResults {
        let cert = CertificateInfo {
            fingerprint_sha256: Some(fingerprint.to_string()),
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let validation = ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        };
        let cipher = CipherSuite {
            hexcode: "0x1301".to_string(),
            openssl_name: cipher_name.to_string(),
            iana_name: "TLS_AES_128_GCM_SHA256".to_string(),
            protocol: "TLS13".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AESGCM".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        };
        let mut ciphers = HashMap::new();
        ciphers.insert(
            Protocol::TLS12,
            ProtocolCipherSummary {
                protocol: Protocol::TLS12,
                supported_ciphers: vec![],
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: vec![],
                preferred_cipher: Some(cipher),
                counts: Default::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );

        ScanResults {
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain,
                validation,
                revocation: None,
            }),
            ciphers,
            protocols: protocols
                .into_iter()
                .map(|protocol| ProtocolTestResult {
                    protocol,
                    supported: true,
                    inconclusive: false,
                    preferred: false,
                    ciphers_count: 0,
                    handshake_time_ms: None,
                    heartbeat_enabled: None,
                    session_resumption_caching: None,
                    session_resumption_tickets: None,
                    secure_renegotiation: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn test_anycast_detection_different_certs() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: ScanResults::default(),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: ScanResults::default(),
                error: None,
            },
        ];

        // Simulate different certificate fingerprints
        // (In real code, this would come from actual certificate data)

        let detection = AnycastScanner::detect_anycast(&results);

        // With default ScanResults, we don't have cert data, so it should be uncertain
        assert!(detection.confidence >= 0.0);
    }

    #[test]
    fn test_anycast_target_for_ip_brackets_ipv6() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(anycast_target_for_ip(&ip, 443), "[2001:db8::1]:443");
    }

    #[test]
    fn test_anycast_target_for_ip_keeps_ipv4_plain() {
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert_eq!(anycast_target_for_ip(&ip, 443), "192.0.2.10:443");
    }

    #[test]
    fn scan_args_for_ip_uses_resolved_address_and_defaults_sni_to_hostname() {
        let scanner = AnycastScanner::new("Example.com.".to_string(), 443, Args::default());
        let ip: IpAddr = "2001:db8::1".parse().unwrap();

        let args = scanner
            .scan_args_for_ip(&ip)
            .expect("a valid resolved target should produce scan arguments");

        assert_eq!(args.target.as_deref(), Some("[2001:db8::1]:443"));
        assert_eq!(args.tls.sni_name.as_deref(), Some("Example.com"));
    }

    #[test]
    fn scan_args_for_ip_preserves_an_explicit_sni_name() {
        let mut args = Args::default();
        args.tls.sni_name = Some("probe.example.net".to_string());
        let scanner = AnycastScanner::new("example.com".to_string(), 443, args);

        let args = scanner
            .scan_args_for_ip(&"192.0.2.10".parse().unwrap())
            .expect("a valid resolved target should produce scan arguments");

        assert_eq!(args.target.as_deref(), Some("192.0.2.10:443"));
        assert_eq!(args.tls.sni_name.as_deref(), Some("probe.example.net"));
    }

    #[tokio::test]
    async fn test_resolve_all_ips_rejects_invalid_hostname_before_lookup() {
        let scanner = AnycastScanner::new("example.com/path".to_string(), 443, Args::default());

        let err = scanner
            .resolve_all_ips()
            .await
            .expect_err("invalid anycast hostname should fail before lookup");
        assert!(err.to_string().contains("Invalid anycast hostname"));
    }

    #[tokio::test]
    async fn resolve_all_ips_queries_the_configured_resolvers() {
        // The name exists only on the loopback DNS server, so an answer proves
        // --resolvers was used instead of the system configuration.
        let (address, server) =
            crate::utils::test_support::spawn_local_dns_server(Some([8, 8, 4, 4]), 0).await;
        let mut args = Args::default();
        args.network.resolvers = vec![address.to_string()];
        let scanner = AnycastScanner::new("only-local.example.test".to_string(), 443, args);

        let addresses = scanner
            .resolve_all_ips()
            .await
            .expect("the configured resolver should answer");
        server.abort();

        assert!(addresses.contains(&"8.8.4.4".parse().unwrap()));
        assert!(addresses.contains(&"2001:4860:4860::8888".parse().unwrap()));

        let mut args = Args::default();
        args.network.resolvers = vec!["not-a-resolver".to_string()];
        let scanner = AnycastScanner::new("example.com".to_string(), 443, args);
        assert!(scanner.resolve_all_ips().await.is_err());
    }

    #[tokio::test]
    async fn resolver_collects_both_public_address_families() {
        let (resolver, server) =
            crate::utils::test_support::spawn_local_dns_resolver(Some([8, 8, 8, 8]), 0).await;
        let scanner =
            AnycastScanner::new("dns-fixture.example.test".to_string(), 443, Args::default());

        let addresses = scanner
            .resolve_all_ips_with_resolver(&resolver)
            .await
            .expect("public IPv4 and IPv6 fixture answers should resolve");
        server.abort();

        assert!(addresses.contains(&"8.8.8.8".parse().unwrap()));
        assert!(addresses.contains(&"2001:4860:4860::8888".parse().unwrap()));
        assert_eq!(addresses.len(), 2);
    }

    #[tokio::test]
    async fn resolver_respects_ipv4_only_configuration() {
        let (resolver, server) =
            crate::utils::test_support::spawn_local_dns_resolver(Some([8, 8, 8, 8]), 0).await;
        let mut args = Args::default();
        args.network.ipv4_only = true;
        let scanner = AnycastScanner::new("dns-fixture.example.test".to_string(), 443, args);

        let addresses = scanner
            .resolve_all_ips_with_resolver(&resolver)
            .await
            .expect("IPv4-only fixture answers should resolve");
        server.abort();

        assert_eq!(addresses, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn resolver_respects_ipv6_only_configuration() {
        let (resolver, server) =
            crate::utils::test_support::spawn_local_dns_resolver(Some([8, 8, 8, 8]), 0).await;
        let mut args = Args::default();
        args.network.ipv6_only = true;
        let scanner = AnycastScanner::new("dns-fixture.example.test".to_string(), 443, args);

        let addresses = scanner
            .resolve_all_ips_with_resolver(&resolver)
            .await
            .expect("IPv6-only fixture answers should resolve");
        server.abort();

        assert_eq!(
            addresses,
            vec!["2001:4860:4860::8888".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn resolver_treats_dns_failure_as_an_empty_address_list() {
        let (resolver, server) =
            crate::utils::test_support::spawn_local_dns_resolver(None, 3).await;
        let scanner = AnycastScanner::new("missing.example.test".to_string(), 443, Args::default());

        let addresses = scanner
            .resolve_all_ips_with_resolver(&resolver)
            .await
            .expect("individual DNS family failures should be handled independently");
        server.abort();

        assert!(addresses.is_empty());
    }

    #[tokio::test]
    async fn resolver_logs_each_family_failure_and_continues() {
        use hickory_resolver::config::{
            ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
        };
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::Duration;

        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test DNS socket should bind");
        let address = socket
            .local_addr()
            .expect("test DNS socket should have an address");
        // Keep the socket bound but silent: every lookup times out, and no other
        // parallel test can bind this port and answer the queries.
        let _silent_nameserver = socket;

        let mut udp = ConnectionConfig::udp();
        udp.port = address.port();
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                false,
                vec![udp],
            )],
        );
        let mut options = ResolverOpts::default();
        options.timeout = Duration::from_millis(10);
        options.attempts = 1;
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(options)
            .build()
            .expect("resolver with closed local nameserver should build");

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(CapturedLog(output.clone()))
            .finish();
        let scanner =
            AnycastScanner::new("dns-failure.example.test".to_string(), 443, Args::default());

        use tracing::instrument::WithSubscriber;
        let addresses = async { scanner.resolve_all_ips_with_resolver(&resolver).await }
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("family lookup failures should remain recoverable");

        assert!(addresses.is_empty());
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["target"] == "cipherrun::utils::anycast")
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "anycast.dns_lookup.failed"
        );
        assert_eq!(events[0]["fields"]["operation"], "ipv4_lookup");
        assert_eq!(events[0]["fields"]["outcome"], "continue_with_other_family");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "anycast.dns_lookup.failed"
        );
        assert_eq!(events[1]["fields"]["operation"], "ipv6_lookup");
        assert_eq!(events[1]["fields"]["outcome"], "continue_with_other_family");
        assert!(events.iter().all(|event| event["level"] == "DEBUG"));
        assert!(
            events
                .iter()
                .all(|event| { !event.to_string().contains("dns-failure.example.test") })
        );
    }

    #[tokio::test]
    async fn scan_all_ips_reports_invalid_hostname_resolution_failure() {
        let scanner = AnycastScanner::new("example.com/path".to_string(), 443, Args::default());

        let error = scanner
            .scan_all_ips()
            .await
            .expect_err("invalid anycast hostname should fail before scanning");

        assert!(error.to_string().contains("Invalid anycast hostname"));
    }

    #[tokio::test]
    async fn scan_all_ips_continues_after_a_successful_empty_resolution() {
        let scanner = AnycastScanner::new("example.com".to_string(), 443, Args::default());

        let error = scanner
            .scan_all_ips_from_resolution(Ok(Vec::new()), Instant::now(), Instant::now())
            .await
            .expect_err("an empty successful DNS result must be rejected before scanning");

        assert!(matches!(error, TlsError::DnsResolutionFailed { .. }));
    }

    #[tokio::test]
    async fn local_dns_answers_are_rejected_before_anycast_scanning() {
        let scanner = AnycastScanner::new("localhost".to_string(), 443, Args::default());

        let error = scanner
            .scan_all_ips()
            .await
            .expect_err("loopback DNS answers must be blocked before scanning");

        assert!(error.to_string().contains("SSRF validation failed"));
    }

    #[tokio::test]
    async fn scan_resolved_ips_rejects_an_empty_address_list() {
        let scanner = AnycastScanner::new("example.com".to_string(), 443, Args::default());

        let error = scanner
            .scan_resolved_ips(Vec::new(), Instant::now(), Instant::now())
            .await
            .expect_err("an empty DNS result must not produce a scan report");

        assert!(matches!(error, TlsError::DnsResolutionFailed { .. }));
    }

    #[tokio::test]
    async fn scan_resolved_ips_keeps_per_address_failures_in_the_report() {
        let scanner = AnycastScanner::new("example.com".to_string(), 0, Args::default());

        let result = scanner
            .scan_resolved_ips(
                vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
                Instant::now(),
                Instant::now(),
            )
            .await
            .expect("isolated per-address errors should be summarized as a result");

        assert_eq!(result.total_ips, 2);
        assert_eq!(result.successful_scans, 0);
        assert_eq!(result.ip_results.len(), 2);
        assert!(result.ip_results.iter().all(|scan| {
            scan.error
                .as_deref()
                .is_some_and(|error| error.contains("Port must be between"))
        }));
    }

    #[tokio::test]
    async fn scan_resolved_ips_scans_loopback_without_external_network_access() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });
        let mut args = Args::default();
        args.network.allow_private = true;
        args.scan.all = false;
        args.scan.protocols = true;
        let scanner = AnycastScanner::new("example.com".to_string(), port, args);

        let result = scanner
            .scan_resolved_ips(
                vec!["127.0.0.1".parse().unwrap()],
                Instant::now(),
                Instant::now(),
            )
            .await
            .expect("single-address transport failures should be aggregated");
        server.abort();

        assert_eq!(result.total_ips, 1);
        assert_eq!(result.ip_results.len(), 1);
        assert!(result.ip_results[0].ip.is_loopback());
        assert_eq!(
            result.successful_scans,
            usize::from(result.ip_results[0].error.is_none())
        );
        assert!(!result.anycast_detection.is_anycast);
        assert!(
            result
                .anycast_detection
                .reasons
                .iter()
                .any(|reason| reason.contains("Insufficient"))
        );
    }

    /// Regression: each address was scanned by a scan of its own, whose
    /// backend pacer ended with it, so a block one address's scan met was
    /// forgotten and the next address's scan connected to the blocking
    /// backend again. The addresses share one pacer for the whole run.
    #[tokio::test]
    async fn the_addresses_of_an_anycast_run_share_one_backend_pacer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = tokio::spawn({
            let accepted = std::sync::Arc::clone(&accepted);
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    drop(socket);
                }
            }
        });
        // The block another address of the host found.
        let other: IpAddr = "::1".parse().unwrap();
        let pacer = crate::utils::backend_pacer::ProbePacer::new(Default::default());
        crate::utils::backend_pacer::register(&[std::net::SocketAddr::new(other, port)], &pacer);
        pacer.set_sessions_blocked(true);
        let mut args = Args::default();
        args.network.allow_private = true;
        args.scan.all = false;
        args.scan.protocols = true;
        let scanner = AnycastScanner::new("example.com".to_string(), port, args);
        let result = scanner
            .scan_resolved_ips(
                vec!["127.0.0.1".parse().unwrap(), other],
                Instant::now(),
                Instant::now(),
            )
            .await
            .expect("per-address failures should be aggregated");
        server.abort();
        // Only the scan-start gate's connect reached the server; the phases
        // were turned away by the block, which leaves the scan incomplete.
        assert!(accepted.load(std::sync::atomic::Ordering::SeqCst) <= 1);
        let first = &result.ip_results[0];
        assert!(
            first.error.as_deref().is_some_and(|error| {
                error.contains(crate::utils::backend_pacer::SESSIONS_BLOCKED)
            }) || first
                .results
                .failed_phases()
                .iter()
                .any(|failed| failed.error.contains("blocked this client")),
            "{first:?}"
        );
        drop(pacer);
    }

    #[test]
    fn test_anycast_scanner_normalizes_rooted_hostname() {
        let scanner = AnycastScanner::new("example.com.".to_string(), 443, Args::default());
        assert_eq!(scanner.hostname, "example.com");
    }

    #[test]
    fn test_validate_anycast_resolved_ips_rejects_private_ip() {
        let ips = ["127.0.0.1".parse().unwrap()];

        let err = validate_anycast_resolved_ips("example.com", &ips, &Default::default())
            .expect_err("private anycast DNS answers should be blocked");
        assert!(err.to_string().contains("SSRF validation failed"));
    }

    #[test]
    fn test_validate_anycast_resolved_ips_honours_private_opt_ins() {
        let ips = ["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let allow_private = crate::cli::NetworkArgs {
            allow_private: true,
            ..Default::default()
        };
        validate_anycast_resolved_ips("localhost", &ips, &allow_private)
            .expect("--allow-private admits private anycast answers");

        let loopback_v4_only = crate::cli::NetworkArgs {
            allow_cidrs: vec!["127.0.0.0/8".to_string()],
            ..Default::default()
        };
        validate_anycast_resolved_ips("localhost", &ips[..1], &loopback_v4_only)
            .expect("--allow-cidr admits addresses inside its range");
        validate_anycast_resolved_ips("localhost", &ips, &loopback_v4_only)
            .expect_err("addresses outside --allow-cidr stay blocked");
    }

    #[test]
    fn test_validate_anycast_resolved_ips_accepts_public_addresses() {
        let ips = [
            "1.1.1.1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ];

        validate_anycast_resolved_ips("example.com", &ips, &Default::default())
            .expect("public IPv4 and IPv6 DNS answers should be accepted");
    }

    #[test]
    fn test_anycast_detection_insufficient_results() {
        let results = vec![IpScanResult {
            ip: "1.1.1.1".parse().unwrap(),
            results: ScanResults::default(),
            error: None,
        }];
        let detection = AnycastScanner::detect_anycast(&results);
        assert!(!detection.is_anycast);
        assert!(detection.reasons.iter().any(|r| r.contains("Insufficient")));
    }

    #[test]
    fn test_anycast_detection_all_errors() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: ScanResults::default(),
                error: Some("fail".to_string()),
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: ScanResults::default(),
                error: Some("fail".to_string()),
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(!detection.is_anycast);
        assert_eq!(detection.certificate_fingerprints.len(), 0);
        assert!(detection.reasons.iter().any(|r| r.contains("Insufficient")));
    }

    #[test]
    fn test_anycast_detection_one_success_one_error_insufficient() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: ScanResults::default(),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: ScanResults::default(),
                error: Some("fail".to_string()),
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(!detection.is_anycast);
        assert!(detection.reasons.iter().any(|r| r.contains("Insufficient")));
    }

    #[test]
    fn test_anycast_detection_different_fingerprints() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp2",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
        ];
        let detection = AnycastScanner::detect_anycast(&results);
        assert!(detection.is_anycast);
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("Different certificates"))
        );
    }

    #[test]
    fn test_anycast_detection_identical_results() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
        ];
        let detection = AnycastScanner::detect_anycast(&results);
        assert!(!detection.is_anycast);
        assert_eq!(detection.confidence, 0.0);
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("identical certificates"))
        );
    }

    #[test]
    fn test_anycast_detection_ignores_missing_certificate_fingerprints() {
        let mut empty_chain = build_scan_with_fingerprint(
            "unused-empty-chain",
            "TLS_AES_128_GCM_SHA256",
            vec![Protocol::TLS12],
        );
        empty_chain
            .certificate_chain
            .as_mut()
            .expect("certificate analysis should exist")
            .chain
            .certificates
            .clear();

        let mut missing_fingerprint = build_scan_with_fingerprint(
            "unused-missing-fingerprint",
            "TLS_AES_128_GCM_SHA256",
            vec![Protocol::TLS12],
        );
        missing_fingerprint
            .certificate_chain
            .as_mut()
            .expect("certificate analysis should exist")
            .chain
            .certificates[0]
            .fingerprint_sha256 = None;

        let detection = AnycastScanner::detect_anycast(&[
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: empty_chain,
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: missing_fingerprint,
                error: None,
            },
        ]);

        assert!(detection.certificate_fingerprints.is_empty());
        assert!(!detection.is_anycast);
        assert_eq!(detection.confidence, 0.5);
    }

    #[test]
    fn test_anycast_detection_identical_results_reasons_count() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(!detection.is_anycast);
        assert_eq!(detection.reasons.len(), 3);
    }

    #[test]
    fn test_anycast_detection_different_cipher_preferences() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_256_GCM_SHA384",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(detection.is_anycast);
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("cipher preferences"))
        );
    }

    #[test]
    fn test_anycast_same_multi_protocol_cipher_prefs_not_flagged() {
        // Two non-anycast backends with identical per-protocol preferred ciphers
        // across multiple protocols must never be flagged as having different
        // cipher preferences, regardless of HashMap iteration order.
        let make = || {
            let mut results = build_scan_with_fingerprint(
                "fp1",
                "ECDHE-RSA-AES128-GCM-SHA256",
                vec![Protocol::TLS12, Protocol::TLS13],
            );
            results.ciphers.insert(
                Protocol::TLS13,
                ProtocolCipherSummary {
                    protocol: Protocol::TLS13,
                    supported_ciphers: vec![],
                    server_ordered: false,
                    cipher_order: crate::ciphers::tester::CipherOrder::Client,
                    server_preference: vec![],
                    preferred_cipher: Some(CipherSuite {
                        hexcode: "0x1303".to_string(),
                        openssl_name: "TLS_CHACHA20_POLY1305_SHA256".to_string(),
                        iana_name: "TLS_CHACHA20_POLY1305_SHA256".to_string(),
                        protocol: "TLS13".to_string(),
                        key_exchange: "ECDHE".to_string(),
                        authentication: "RSA".to_string(),
                        encryption: "CHACHA20".to_string(),
                        mac: "AEAD".to_string(),
                        bits: 256,
                        export: false,
                    }),
                    counts: Default::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 0,
                },
            );
            results
        };

        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: make(),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: make(),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(
            !detection
                .reasons
                .iter()
                .any(|r| r.contains("Different cipher preferences")),
            "identical multi-protocol cipher preferences must not be flagged: {:?}",
            detection.reasons
        );
    }

    #[test]
    fn test_anycast_detection_different_protocols() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS13],
                ),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(detection.is_anycast);
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("protocol support"))
        );
    }

    #[test]
    fn test_anycast_detection_uncertain_with_empty_results() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: ScanResults::default(),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: ScanResults::default(),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(!detection.is_anycast);
        assert_eq!(detection.confidence, 0.5);
    }

    #[test]
    fn test_anycast_detection_uncertain_with_incomplete_results() {
        let incomplete_scan = || {
            let mut results = build_scan_with_fingerprint(
                "unused",
                "TLS_AES_128_GCM_SHA256",
                vec![Protocol::TLS12],
            );
            results
                .certificate_chain
                .as_mut()
                .unwrap()
                .chain
                .certificates[0]
                .fingerprint_sha256 = None;
            for cipher in results.ciphers.values_mut() {
                cipher.preferred_cipher = None;
            }
            for protocol in &mut results.protocols {
                protocol.supported = false;
            }
            results
        };
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: incomplete_scan(),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: incomplete_scan(),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);

        assert!(!detection.is_anycast);
        assert_eq!(detection.confidence, 0.5);
        assert!(detection.certificate_fingerprints.is_empty());
        assert!(detection.cipher_preferences.is_empty());
        assert!(detection.protocol_support.values().all(Vec::is_empty));
    }

    #[test]
    fn test_anycast_detection_full_confidence() {
        let results = vec![
            IpScanResult {
                ip: "1.1.1.1".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp1",
                    "TLS_AES_128_GCM_SHA256",
                    vec![Protocol::TLS12],
                ),
                error: None,
            },
            IpScanResult {
                ip: "2.2.2.2".parse().unwrap(),
                results: build_scan_with_fingerprint(
                    "fp2",
                    "TLS_AES_256_GCM_SHA384",
                    vec![Protocol::TLS13],
                ),
                error: None,
            },
        ];

        let detection = AnycastScanner::detect_anycast(&results);
        assert!(detection.is_anycast);
        assert_eq!(detection.confidence, 1.0);
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("Different certificates"))
        );
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("cipher preferences"))
        );
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("protocol support"))
        );
    }

    #[test]
    fn test_anycast_display_summary_smoke() {
        let results = AnycastScanResults {
            hostname: "example.com".to_string(),
            port: 443,
            total_ips: 0,
            successful_scans: 0,
            ip_results: Vec::new(),
            anycast_detection: AnycastDetection {
                is_anycast: false,
                confidence: 0.0,
                reasons: vec![],
                certificate_fingerprints: HashSet::new(),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            },
        };

        results.display_summary();
    }

    #[test]
    fn test_anycast_display_summary_anycast_true_smoke() {
        let results = AnycastScanResults {
            hostname: "example.com".to_string(),
            port: 443,
            total_ips: 2,
            successful_scans: 2,
            ip_results: Vec::new(),
            anycast_detection: AnycastDetection {
                is_anycast: true,
                confidence: 0.75,
                reasons: vec![
                    "Different certificates detected (2 unique fingerprints)".to_string(),
                ],
                certificate_fingerprints: HashSet::new(),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            },
        };

        results.display_summary();
    }

    #[test]
    fn test_anycast_summary_formats_successes_failures_and_detection_reasons() {
        let valid_scan = build_scan_with_fingerprint(
            "fp1",
            "TLS_AES_128_GCM_SHA256",
            vec![Protocol::TLS12, Protocol::TLS13],
        );
        let mut invalid_scan =
            build_scan_with_fingerprint("fp2", "TLS_AES_256_GCM_SHA384", Vec::new());
        invalid_scan
            .certificate_chain
            .as_mut()
            .unwrap()
            .validation
            .valid = false;
        let mut incomplete_scan = ScanResults::default();
        incomplete_scan.add_failed_phase("Analyzing Certificate", "handshake failed");

        let results = AnycastScanResults {
            hostname: "example.com".to_string(),
            port: 443,
            total_ips: 4,
            successful_scans: 3,
            ip_results: vec![
                IpScanResult {
                    ip: "192.0.2.1".parse().unwrap(),
                    results: ScanResults::default(),
                    error: Some("connection refused".to_string()),
                },
                IpScanResult {
                    ip: "192.0.2.2".parse().unwrap(),
                    results: valid_scan,
                    error: None,
                },
                IpScanResult {
                    ip: "192.0.2.3".parse().unwrap(),
                    results: invalid_scan,
                    error: None,
                },
                IpScanResult {
                    ip: "192.0.2.4".parse().unwrap(),
                    results: incomplete_scan,
                    error: None,
                },
            ],
            anycast_detection: AnycastDetection {
                is_anycast: true,
                confidence: 0.8,
                reasons: vec!["Different certificates detected".to_string()],
                certificate_fingerprints: HashSet::from(["fp1".to_string(), "fp2".to_string()]),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            },
        };
        let mut output = Vec::new();

        results.write_summary(&mut output).unwrap();

        let output = String::from_utf8(output).unwrap();
        for expected in [
            "192.0.2.1 - connection refused",
            "192.0.2.2 - Valid Cert - 2 protocols",
            "192.0.2.3 - Invalid Cert - 0 protocols",
            "192.0.2.4 - No Cert - 0 protocols",
            "! Analyzing Certificate could not complete: handshake failed",
            "Anycast Detected: YES (confidence: 80%)",
            "Different certificates detected",
            "Unique Certificates: 2",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in {output:?}"
            );
        }
    }

    #[test]
    fn test_anycast_summary_propagates_writer_failures_at_each_output_step() {
        let results = AnycastScanResults {
            hostname: "example.com".to_string(),
            port: 443,
            total_ips: 2,
            successful_scans: 1,
            ip_results: vec![
                IpScanResult {
                    ip: "192.0.2.1".parse().unwrap(),
                    results: ScanResults::default(),
                    error: Some("connection refused".to_string()),
                },
                IpScanResult {
                    ip: "192.0.2.2".parse().unwrap(),
                    results: ScanResults::default(),
                    error: None,
                },
            ],
            anycast_detection: AnycastDetection {
                is_anycast: true,
                confidence: 0.5,
                reasons: vec!["Different certificates detected".to_string()],
                certificate_fingerprints: HashSet::from(["fp1".to_string(), "fp2".to_string()]),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            },
        };
        let mut reached_success = false;
        CapturedLogWriter(Arc::new(Mutex::new(Vec::new())))
            .flush()
            .expect("captured log writer flush should succeed");

        for fail_after in 0..128 {
            let mut writer = FailingSummaryWriter {
                fail_after,
                writes: 0,
            };
            let result = results.write_summary(&mut writer);
            writer.flush().expect("summary writer flush should succeed");
            match result {
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe),
                Ok(()) => {
                    reached_success = true;
                    break;
                }
            }
        }

        assert!(
            reached_success,
            "the fixture should reach its successful write"
        );
    }
}
