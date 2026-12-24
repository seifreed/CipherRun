// Multi-IP Scanner - Parallel scanning of multiple IP addresses
// Copyright (C) 2024 Marc Rivero López
// Licensed under GPL-3.0
//
// This module implements parallel scanning of multiple IP addresses for the same hostname,
// which is essential for testing Anycast deployments, load-balanced servers, and CDNs.
//
// Phase 3 additions:
// - Inconsistency detection across backends
// - Conservative aggregation of results
// - Detailed reporting with per-IP breakdowns

#[path = "multi_ip/progress.rs"]
mod progress;

pub use progress::{
    IpScanProgress, MultiIpProgressCallback, MultiIpScanSummary, SilentMultiIpProgress,
    TerminalMultiIpProgress,
};

use crate::Result;
use crate::application::ScanRequest;
use crate::scanner::aggregation::{AggregatedScanResult, ConservativeAggregator};
use crate::scanner::inconsistency::{Inconsistency, InconsistencyDetector};
use crate::scanner::{ScanResults, Scanner};
use crate::utils::network::Target;
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;

/// Multi-IP scanner that scans multiple IP addresses in parallel
pub struct MultiIpScanner {
    pub target: Target,
    pub request: ScanRequest,
    pub max_concurrent_scans: usize,
    callback: Option<Arc<dyn MultiIpProgressCallback>>,
    /// Addresses that already failed the scan's reachability gate, with the
    /// error a scan of each would report; recorded without a second probe.
    unanswered: HashMap<IpAddr, String>,
}

/// Result from scanning a single IP address
///
/// Note: This is re-exported from scanner::inconsistency for public API compatibility
pub type SingleIpScanResult = crate::scanner::inconsistency::SingleIpScanResult;

#[cfg_attr(coverage_nightly, inline(never))]
fn single_ip_scan_result(
    ip: IpAddr,
    started: Instant,
    result: Result<ScanResults>,
) -> SingleIpScanResult {
    match result {
        Ok(scan_result) => SingleIpScanResult {
            ip,
            scan_result,
            scan_duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            error: None,
        },
        Err(error) => SingleIpScanResult {
            ip,
            scan_result: ScanResults::default(),
            scan_duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            error: Some(error.to_string()),
        },
    }
}

/// A failed scan of an address that did not pass the reachability gate.
fn unanswered_ip_result(ip: IpAddr, error: String) -> SingleIpScanResult {
    #[rustfmt::skip]
    tracing::debug!(event_name = "scan.multi_ip.address_unanswered", operation = "scan_all_ips", ip = %ip, outcome = "failed", "Address failed the reachability probe; recorded as a failed scan without probing it again");
    SingleIpScanResult {
        ip,
        scan_result: ScanResults::default(),
        scan_duration_ms: 0,
        error: Some(error),
    }
}

/// An address scan's share of the host's backend: concurrent with the
/// other addresses while nothing throttles the client, alone once the
/// backend paces or blocks it. Held for the address scan.
struct ScanTurn {
    _shared: Option<tokio::sync::OwnedRwLockReadGuard<()>>,
    _alone: Option<tokio::sync::OwnedRwLockWriteGuard<()>>,
}

impl ScanTurn {
    async fn take(
        pacer: &crate::utils::backend_pacer::ProbePacer,
        lock: &Arc<tokio::sync::RwLock<()>>,
        ip: IpAddr,
    ) -> Self {
        if !pacer.throttled() {
            return Self {
                _shared: Some(Arc::clone(lock).read_owned().await),
                _alone: None,
            };
        }
        #[rustfmt::skip]
        tracing::info!(event_name = "scan.multi_ip.address_serialized", operation = "scan_all_ips", ip = %ip, outcome = "waiting", "The host's backend throttles this client; scanning this address alone after the scans in progress");
        Self {
            _shared: None,
            _alone: Some(Arc::clone(lock).write_owned().await),
        }
    }
}

/// Report containing results from all IP addresses with inconsistency detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiIpScanReport {
    pub target: Target,
    #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
    pub per_ip_results: HashMap<IpAddr, SingleIpScanResult>,
    pub total_ips: usize,
    pub successful_scans: usize,
    pub failed_scans: usize,
    pub total_duration_ms: u64,

    // Phase 3 additions
    pub inconsistencies: Vec<Inconsistency>,
    pub aggregated: AggregatedScanResult,
}

impl MultiIpScanner {
    /// Create a new multi-IP scanner
    pub fn new(target: Target, request: ScanRequest) -> Self {
        Self {
            target,
            request,
            max_concurrent_scans: 4, // Default to 4 concurrent scans
            callback: None,
            unanswered: HashMap::new(),
        }
    }

    /// Record addresses that failed the reachability gate as failed scans
    /// (with the given error) instead of scanning them, which would wait
    /// for the same connect or reply timeout again.
    pub(crate) fn with_unanswered(mut self, unanswered: Vec<(IpAddr, String)>) -> Self {
        self.unanswered = unanswered.into_iter().collect();
        self
    }

    /// Set progress callback for receiving scan updates
    pub fn with_callback(mut self, callback: Arc<dyn MultiIpProgressCallback>) -> Self {
        self.callback = Some(callback);
        self
    }

    /// Set terminal progress callback (convenience method)
    pub fn with_terminal_progress(self) -> Self {
        self.with_callback(Arc::new(TerminalMultiIpProgress::new()))
    }

    /// Addresses scanned at once: STARTTLS services one at a time, since
    /// mail servers limit sessions per client and a host's addresses
    /// usually reach the same backends (SSL Labs tests a host's endpoints
    /// in turn, testssl.sh scans its addresses one after another).
    fn address_concurrency(&self) -> usize {
        if self.request.starttls_protocol().is_some() {
            1
        } else {
            self.max_concurrent_scans.max(1)
        }
    }

    /// Scan all IP addresses in parallel with inconsistency detection
    #[cfg_attr(coverage_nightly, inline(never))]
    pub async fn scan_all_ips(&self) -> Result<MultiIpScanReport> {
        let total_start = Instant::now();
        let total_ips = self.target.ip_addresses.len();

        // Notify callback of scan start
        if let Some(ref callback) = self.callback {
            callback.on_scan_start(total_ips);
        }

        // The addresses of a host usually share backends, so they share
        // one pace and session state (see `backend_pacer`).
        let (pacer, _) = crate::utils::backend_pacer::share(&self.target.socket_addrs());
        // Once that backend throttles the client, each further address is
        // scanned alone, after the scans in progress.
        let alone = Arc::new(tokio::sync::RwLock::new(()));
        let semaphore = Arc::new(Semaphore::new(self.address_concurrency()));
        let mut futures = FuturesUnordered::new();

        // Performance optimization: Use Arc to avoid cloning Target and request for each scan
        let target_arc = Arc::new(self.target.clone());
        let request_arc = Arc::new(self.request.clone());
        let callback_arc = self.callback.clone();

        // Create futures for each IP (without spawning)
        for (index, ip) in self.target.ip_addresses.iter().enumerate() {
            let sem = Arc::clone(&semaphore);
            let ip = *ip;
            let target = Arc::clone(&target_arc);
            let request = Arc::clone(&request_arc);
            let callback = callback_arc.clone();
            let total = total_ips;
            let task_index = index + 1;
            let gate_error = self.unanswered.get(&ip).cloned();
            let (pacer, alone) = (pacer.clone(), Arc::clone(&alone));

            // Create an async block future (no tokio::spawn)
            let future = async move {
                // This semaphore is local to scan_all_ips and is never closed.
                let _permit = sem
                    .acquire()
                    .await
                    .expect("local scan semaphore remains open");
                let _turn = ScanTurn::take(&pacer, &alone, ip).await;

                // Notify callback of IP scan start
                if let Some(ref cb) = callback {
                    cb.on_ip_start(&ip.to_string(), task_index, total);
                }

                // Scan this IP (dereference Arc to pass owned values), unless
                // it already failed the reachability gate.
                let result = match gate_error {
                    Some(error) => unanswered_ip_result(ip, error),
                    None => Self::scan_single_ip(ip, (*target).clone(), (*request).clone()).await,
                };

                // Notify callback of IP scan completion
                if let Some(ref cb) = callback {
                    let ip_str = ip.to_string();
                    let progress = IpScanProgress {
                        ip: &ip_str,
                        index: task_index,
                        total,
                        success: result.error.is_none(),
                        duration_secs: result.scan_duration_ms as f64 / 1000.0,
                        error: result.error.as_deref(),
                    };
                    cb.on_ip_complete(&progress);
                }

                result
            };

            futures.push(future);
        }

        // Wait for all futures to complete. They share one DNSSEC memo, so the
        // hostname's zone is assessed once and every IP reports the same result.
        let per_ip_results = crate::pqc::dnssec_memo::scope(async {
            let mut per_ip_results = HashMap::new();
            while let Some(result) = futures.next().await {
                if per_ip_results.contains_key(&result.ip) {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "scan.multi_ip.duplicate_result", "Duplicate IP result received; overwriting previous result");
                }
                per_ip_results.insert(result.ip, result);
            }
            per_ip_results
        })
        .await;

        let total_duration_ms =
            u64::try_from(total_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let successful_scans = per_ip_results
            .values()
            .filter(|r| r.error.is_none())
            .count();
        let failed_scans = per_ip_results.len().saturating_sub(successful_scans);
        if failed_scans > 0 {
            #[rustfmt::skip]
            tracing::warn!(event_name = "scan.multi_ip.partial_failure", operation = "scan_all_ips", total_ips, successful_scans, failed_scans, outcome = "partial_failure", "Some addresses of a multi-IP target could not be scanned");
        }

        // Notify callback of scan summary
        if let Some(ref callback) = self.callback {
            let failed_results: Vec<(IpAddr, String)> = per_ip_results
                .values()
                .filter_map(|r| r.error.as_ref().map(|err| (r.ip, err.clone())))
                .collect();
            let summary = MultiIpScanSummary {
                total_ips,
                successful: successful_scans,
                failed: failed_scans,
                duration_secs: total_duration_ms as f64 / 1000.0,
                failed_results: &failed_results,
            };
            callback.on_scan_summary(&summary);
        }

        // Phase 3: Detect inconsistencies
        if let Some(ref callback) = self.callback {
            callback.on_consistency_analysis_start();
        }
        let detector = InconsistencyDetector::new(per_ip_results.clone());
        let inconsistencies = detector.detect_all();

        if let Some(ref callback) = self.callback {
            callback.on_consistency_analysis_complete(&inconsistencies);
        }

        // Phase 3: Perform conservative aggregation
        if let Some(ref callback) = self.callback {
            callback.on_aggregation_start();
        }
        let aggregator =
            ConservativeAggregator::new(per_ip_results.clone(), inconsistencies.clone());
        let aggregated = aggregator.aggregate();

        Ok(MultiIpScanReport {
            target: self.target.clone(),
            per_ip_results,
            total_ips,
            successful_scans,
            failed_scans,
            total_duration_ms,
            inconsistencies,
            aggregated,
        })
    }

    /// Scan a single IP address
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn scan_single_ip(
        ip: IpAddr,
        target: Target,
        request: ScanRequest,
    ) -> SingleIpScanResult {
        let start = Instant::now();

        // Create a target specific for this IP
        let mut ip_target = target;
        ip_target.ip_addresses = vec![ip];

        // Create scanner for this IP
        let scanner = match Scanner::new(request) {
            Ok(scanner) => scanner,
            Err(e) => {
                return SingleIpScanResult {
                    ip,
                    scan_result: ScanResults::default(),
                    scan_duration_ms: u64::try_from(start.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                    error: Some(format!("Failed to create scanner: {}", e)),
                };
            }
        };

        // Override the target with our single-IP target
        scanner.set_target(ip_target);

        // Run the scan
        single_ip_scan_result(ip, start, scanner.run().await)
    }
}

impl MultiIpScanReport {
    /// Get successful scan results
    pub fn successful_results(&self) -> Vec<&SingleIpScanResult> {
        self.per_ip_results
            .values()
            .filter(|r| r.error.is_none())
            .collect()
    }

    /// Get failed scan results
    pub fn failed_results(&self) -> Vec<&SingleIpScanResult> {
        self.per_ip_results
            .values()
            .filter(|r| r.error.is_some())
            .collect()
    }

    /// Get average scan duration for successful scans
    pub fn avg_scan_duration_ms(&self) -> Option<u64> {
        let successful: Vec<_> = self.successful_results();
        if successful.is_empty() {
            return None;
        }

        let total = successful
            .iter()
            .map(|r| r.scan_duration_ms)
            .fold(0u64, u64::saturating_add);
        Some(total / successful.len() as u64)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::test_support::empty_aggregated_result;
    use tracing::instrument::WithSubscriber;

    fn target_with_ips(ips: &[&str]) -> Target {
        Target::with_ips(
            "example.com".to_string(),
            443,
            ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        )
        .unwrap()
    }

    #[test]
    fn starttls_hosts_scan_their_addresses_one_at_a_time() {
        let target = target_with_ips(&["192.0.2.1", "192.0.2.2"]);
        let scanner = MultiIpScanner::new(target.clone(), ScanRequest::default());
        assert_eq!(scanner.address_concurrency(), 4);
        let mut request = ScanRequest::default();
        request.starttls.smtp = true;
        assert_eq!(
            MultiIpScanner::new(target, request).address_concurrency(),
            1
        );
    }

    /// Once the host's backend throttles the client, an address scan waits
    /// for the scans in progress and runs alone.
    #[tokio::test]
    async fn a_throttled_backend_scans_each_further_address_alone() {
        let pacer = crate::utils::backend_pacer::share(&[std::net::SocketAddr::from((
            [192, 0, 2, 77],
            443,
        ))])
        .0;
        let lock = Arc::new(tokio::sync::RwLock::new(()));
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        let first = ScanTurn::take(&pacer, &lock, ip).await;
        let second = ScanTurn::take(&pacer, &lock, ip).await;
        pacer.slow_down();
        let alone = tokio::spawn({
            let (pacer, lock) = (pacer.clone(), Arc::clone(&lock));
            async move {
                let _turn = ScanTurn::take(&pacer, &lock, ip).await;
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!alone.is_finished(), "waits for the scans in progress");
        drop((first, second));
        tokio::time::timeout(std::time::Duration::from_secs(1), alone)
            .await
            .expect("runs once the others finished")
            .unwrap();
    }

    #[test]
    fn test_multi_ip_report_successful_results() {
        let target = target_with_ips(&["93.184.216.34"]);

        let mut per_ip_results = HashMap::new();
        per_ip_results.insert(
            "93.184.216.34".parse().unwrap(),
            SingleIpScanResult {
                ip: "93.184.216.34".parse().unwrap(),
                scan_result: ScanResults::default(),
                scan_duration_ms: 1000,
                error: None,
            },
        );

        let report = MultiIpScanReport {
            target,
            per_ip_results,
            total_ips: 1,
            successful_scans: 1,
            failed_scans: 0,
            total_duration_ms: 1000,
            aggregated: empty_aggregated_result(),
            inconsistencies: Vec::new(),
        };

        assert_eq!(report.successful_results().len(), 1);
        assert_eq!(report.failed_results().len(), 0);
        assert_eq!(report.avg_scan_duration_ms(), Some(1000));
    }

    #[test]
    fn test_multi_ip_report_with_failures() {
        let target = target_with_ips(&["93.184.216.34", "93.184.216.35"]);

        let mut per_ip_results = HashMap::new();
        per_ip_results.insert(
            "93.184.216.34".parse().unwrap(),
            SingleIpScanResult {
                ip: "93.184.216.34".parse().unwrap(),
                scan_result: ScanResults::default(),
                scan_duration_ms: 1200,
                error: None,
            },
        );
        per_ip_results.insert(
            "93.184.216.35".parse().unwrap(),
            SingleIpScanResult {
                ip: "93.184.216.35".parse().unwrap(),
                scan_result: ScanResults::default(),
                scan_duration_ms: 800,
                error: Some("timeout".to_string()),
            },
        );

        let report = MultiIpScanReport {
            target,
            per_ip_results,
            total_ips: 2,
            successful_scans: 1,
            failed_scans: 1,
            total_duration_ms: 2000,
            aggregated: empty_aggregated_result(),
            inconsistencies: Vec::new(),
        };

        assert_eq!(report.successful_results().len(), 1);
        assert_eq!(report.failed_results().len(), 1);
        assert_eq!(report.avg_scan_duration_ms(), Some(1200));
    }

    #[test]
    fn test_terminal_progress_callbacks() {
        let progress = TerminalMultiIpProgress::new();
        let default_progress = <TerminalMultiIpProgress as Default>::default();

        progress.on_scan_start(2);
        default_progress.on_scan_start(0);
        progress.on_ip_start("127.0.0.1", 1, 2);

        let ok = IpScanProgress {
            ip: "127.0.0.1",
            index: 1,
            total: 2,
            success: true,
            duration_secs: 0.5,
            error: None,
        };
        progress.on_ip_complete(&ok);

        let failed = IpScanProgress {
            ip: "127.0.0.2",
            index: 2,
            total: 2,
            success: false,
            duration_secs: 1.2,
            error: Some("timeout"),
        };
        progress.on_ip_complete(&failed);

        let summary_ok = MultiIpScanSummary {
            total_ips: 1,
            successful: 1,
            failed: 0,
            duration_secs: 1.0,
            failed_results: &[],
        };
        progress.on_scan_summary(&summary_ok);

        let failed_results: Vec<(IpAddr, String)> =
            vec![("127.0.0.2".parse().unwrap(), "timeout".to_string())];
        let summary_warn = MultiIpScanSummary {
            total_ips: 2,
            successful: 1,
            failed: 1,
            duration_secs: 2.0,
            failed_results: &failed_results,
        };
        progress.on_scan_summary(&summary_warn);

        progress.on_consistency_analysis_start();
        progress.on_consistency_analysis_complete(&[]);
        let inconsistency = Inconsistency {
            inconsistency_type: crate::scanner::inconsistency::InconsistencyType::ProtocolSupport,
            severity: crate::vulnerabilities::Severity::Medium,
            description: "Protocol support differs across backends".to_string(),
            ips_affected: vec!["127.0.0.1".parse().unwrap()],
            details: crate::scanner::inconsistency::InconsistencyDetails::Protocols {
                protocol: crate::protocols::Protocol::TLS12,
                ips_with_support: vec!["127.0.0.1".parse().unwrap()],
                ips_without_support: vec!["127.0.0.2".parse().unwrap()],
            },
        };
        progress.on_consistency_analysis_complete(std::slice::from_ref(&inconsistency));
        progress.on_consistency_analysis_complete(&[inconsistency.clone(), inconsistency]);
        progress.on_aggregation_start();
    }

    #[test]
    fn test_avg_scan_duration_none_when_no_success() {
        let target = target_with_ips(&["93.184.216.34"]);

        let mut per_ip_results = HashMap::new();
        per_ip_results.insert(
            "93.184.216.34".parse().unwrap(),
            SingleIpScanResult {
                ip: "93.184.216.34".parse().unwrap(),
                scan_result: ScanResults::default(),
                scan_duration_ms: 1200,
                error: Some("failed".to_string()),
            },
        );

        let report = MultiIpScanReport {
            target,
            per_ip_results,
            total_ips: 1,
            successful_scans: 0,
            failed_scans: 1,
            total_duration_ms: 1200,
            aggregated: empty_aggregated_result(),
            inconsistencies: Vec::new(),
        };

        assert_eq!(report.avg_scan_duration_ms(), None);
    }

    #[test]
    fn test_avg_scan_duration_saturates_overflowing_total() {
        let target = target_with_ips(&["93.184.216.34", "93.184.216.35"]);

        let mut per_ip_results = HashMap::new();
        per_ip_results.insert(
            "93.184.216.34".parse().unwrap(),
            SingleIpScanResult {
                ip: "93.184.216.34".parse().unwrap(),
                scan_result: ScanResults::default(),
                scan_duration_ms: u64::MAX,
                error: None,
            },
        );
        per_ip_results.insert(
            "93.184.216.35".parse().unwrap(),
            SingleIpScanResult {
                ip: "93.184.216.35".parse().unwrap(),
                scan_result: ScanResults::default(),
                scan_duration_ms: 1,
                error: None,
            },
        );

        let report = MultiIpScanReport {
            target,
            per_ip_results,
            total_ips: 2,
            successful_scans: 2,
            failed_scans: 0,
            total_duration_ms: u64::MAX,
            aggregated: empty_aggregated_result(),
            inconsistencies: Vec::new(),
        };

        assert_eq!(report.avg_scan_duration_ms(), Some(u64::MAX / 2));
    }

    #[tokio::test]
    async fn test_scan_single_ip_reports_scanner_creation_errors() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let result = MultiIpScanner::scan_single_ip(
            ip,
            target_with_ips(&["127.0.0.1"]),
            ScanRequest::default(),
        )
        .await;

        assert_eq!(result.ip, ip);
        assert!(result.scan_result.vulnerabilities.is_empty());
        assert!(result.error.as_deref().is_some_and(|error| {
            error.contains("Failed to create scanner") && error.contains("target")
        }));
    }

    #[tokio::test]
    async fn test_scan_single_ip_returns_successful_scan_result() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut request = ScanRequest {
            target: Some("example.com".to_string()),
            ..ScanRequest::default()
        };
        request.scan.prefs.probe_status = true;

        let result =
            MultiIpScanner::scan_single_ip(ip, target_with_ips(&["127.0.0.1"]), request).await;

        assert_eq!(result.ip, ip);
        assert!(result.error.is_none(), "unexpected scan error: {result:?}");
    }

    #[test]
    fn single_ip_scan_result_preserves_runtime_error_and_empty_results() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let result = single_ip_scan_result(
            ip,
            Instant::now(),
            Err(crate::TlsError::Other("scan failed".to_string())),
        );

        assert_eq!(result.ip, ip);
        assert!(result.scan_result.vulnerabilities.is_empty());
        assert_eq!(result.error.as_deref(), Some("scan failed"));
    }

    #[tokio::test]
    async fn test_scan_all_ips_overwrites_duplicate_address_results() {
        let target = target_with_ips(&["127.0.0.1", "127.0.0.1"]);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish();
        let report = MultiIpScanner::new(target, ScanRequest::default())
            .scan_all_ips()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("scanner creation failures should be returned as per-IP results");

        assert_eq!(report.total_ips, 2);
        assert_eq!(report.per_ip_results.len(), 1);
        assert_eq!(report.failed_scans, 1);
        assert!(
            report.per_ip_results[&"127.0.0.1".parse().unwrap()]
                .error
                .is_some()
        );
    }

    #[tokio::test]
    async fn test_scan_all_ips_shares_one_dnssec_assessment_across_addresses() {
        #[derive(Clone)]
        struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Logs {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // A listener that accepts and closes every connection keeps the
        // reachability gate open; an IP-literal hostname has no zone, so the
        // assessment needs no DNS.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap(), "127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let mut request = ScanRequest {
            target: Some(format!("127.0.0.1:{port}")),
            ..ScanRequest::default()
        };
        request.scan.ciphers.pqc_readiness = true;
        let logs = Logs(Arc::new(std::sync::Mutex::new(Vec::new())));
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();

        let report = MultiIpScanner::new(target, request)
            .scan_all_ips()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("loopback scans should be reported");

        assert_eq!(report.total_ips, 2);
        // Both addresses are the same loopback IP, so the map keeps one entry.
        assert_eq!(report.successful_scans, 1, "{:?}", report.per_ip_results);
        let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let reused = text
            .lines()
            .filter(|line| line.contains("\"pqc.dnssec.assessment.reused\""))
            .count();
        assert_eq!(
            reused, 1,
            "the second address must reuse the first assessment"
        );
        server.abort();
    }

    #[test]
    fn test_multi_ip_scanner_sets_callback() {
        let target = target_with_ips(&["93.184.216.34"]);
        let request = ScanRequest::default();

        let scanner = MultiIpScanner::new(target, request).with_terminal_progress();
        assert!(scanner.callback.is_some());
    }

    struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn scan_all_ips_collects_scanner_creation_failures_without_network_access() {
        let target = target_with_ips(&["192.0.2.1", "192.0.2.2"]);
        let mut scanner = MultiIpScanner::new(target, ScanRequest::default())
            .with_callback(Arc::new(SilentMultiIpProgress));
        scanner.max_concurrent_scans = 0;
        let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || CapturedLogs(Arc::clone(&writer)))
            .finish();

        let report = scanner
            .scan_all_ips()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("per-IP scanner creation failures should be reported");

        // The partial failure is logged with counts, never the addresses.
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "scan.multi_ip.partial_failure")
            .expect("partial failure event");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["failed_scans"], 2);
        assert_eq!(event["fields"]["total_ips"], 2);
        assert!(!text.contains("192.0.2.1"), "{text}");

        assert_eq!(report.total_ips, 2);
        assert_eq!(report.per_ip_results.len(), 2);
        assert_eq!(report.successful_scans, 0);
        assert_eq!(report.failed_scans, 2);
        assert_eq!(report.failed_results().len(), 2);
        assert!(report.avg_scan_duration_ms().is_none());
        assert!(report.per_ip_results.values().all(|result| {
            result
                .error
                .as_deref()
                .is_some_and(|error| error.starts_with("Failed to create scanner:"))
        }));
    }
}
