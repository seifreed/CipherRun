// Mass Scanner - Parallel and serial scanning of multiple targets

#[path = "mass/progress.rs"]
mod progress;

pub use progress::{
    MassScanProgressCallback, SilentMassProgress, TargetScanProgress, TerminalMassProgress,
};

use crate::Result;
use crate::application::{CertificateFilters, ScanRequest};
use crate::certificates::status::CertificateStatus;
use crate::scanner::{ScanResults, Scanner};
use crate::utils::network_runtime;
use colored::Colorize;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;

type ScanTask = (
    String,
    tokio::task::JoinHandle<(String, Result<ScanResults>)>,
);

const MAX_TARGET_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Mass scanner for scanning multiple targets
///
/// Performance optimization: Uses `Arc<ScanRequest>` to avoid expensive cloning
/// in parallel scanning operations.
#[derive(Debug, Clone)]
pub struct MassScanConfig {
    pub max_parallel: usize,
    pub certificate_filters: CertificateFilters,
}

/// Maximum number of target scanners allowed to run concurrently.
pub const MAX_MASS_PARALLEL: usize = 20;

impl Default for MassScanConfig {
    fn default() -> Self {
        Self {
            max_parallel: 20,
            certificate_filters: CertificateFilters::default(),
        }
    }
}

pub struct MassScanner {
    request: Arc<ScanRequest>,
    config: MassScanConfig,
    pub targets: Vec<String>,
    callback: Option<Arc<dyn MassScanProgressCallback>>,
}

impl MassScanner {
    /// Create a new mass scanner
    pub fn new(request: ScanRequest, config: MassScanConfig, targets: Vec<String>) -> Self {
        let targets = unique_targets(&request, targets);
        Self {
            request: Arc::new(request),
            config,
            targets,
            callback: None,
        }
    }

    /// Load targets from file
    pub fn from_file(
        request: ScanRequest,
        config: MassScanConfig,
        file_path: &Path,
    ) -> Result<Self> {
        let file_size = std::fs::metadata(file_path)
            .map_err(|source| crate::error::TlsError::file(file_path, source))?
            .len();
        if file_size > MAX_TARGET_FILE_BYTES {
            return Err(crate::error::TlsError::InvalidInput {
                message: format!(
                    "Target file too large: {} bytes (max {})",
                    file_size, MAX_TARGET_FILE_BYTES
                ),
            });
        }
        let content = std::fs::read_to_string(file_path)
            .map_err(|source| crate::error::TlsError::file(file_path, source))?;
        // Windows editors save UTF-8 with a byte order mark; it is not part of
        // the first line (which may be a `#` comment).
        let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
        let targets: Vec<String> = content
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
            .map(|line| line.trim().to_string())
            .collect();

        if targets.is_empty() {
            return Err(crate::error::TlsError::InvalidInput {
                message: format!("No targets found in file: {}", file_path.display()),
            });
        }

        Ok(Self::new(request, config, targets))
    }

    /// Set progress callback for receiving scan updates
    pub fn with_callback(mut self, callback: Arc<dyn MassScanProgressCallback>) -> Self {
        self.callback = Some(callback);
        self
    }

    /// Set terminal progress callback (convenience method)
    pub fn with_terminal_progress(self) -> Self {
        self.with_callback(Arc::new(TerminalMassProgress::new()))
    }

    /// Scan all targets serially
    pub async fn scan_serial(&self) -> Result<Vec<(String, Result<ScanResults>)>> {
        let total = self.targets.len();

        // Notify callback of scan start
        if let Some(ref callback) = self.callback {
            callback.on_serial_scan_start(total);
        }

        let mut results = Vec::new();

        for (idx, target) in self.targets.iter().enumerate() {
            let index = idx + 1;

            // Notify callback of target start
            if let Some(ref callback) = self.callback {
                callback.on_target_start(target, index, total);
            }

            let start = std::time::Instant::now();
            let result = self.scan_single_target(target).await;
            let duration = start.elapsed();

            // Notify callback of target completion
            if let Some(ref callback) = self.callback {
                let progress = TargetScanProgress {
                    target,
                    index,
                    total,
                    result: &result,
                    duration,
                };
                callback.on_target_complete(&progress);
            }

            results.push((target.clone(), result));
        }

        Ok(results)
    }

    /// Scan all targets in parallel
    pub async fn scan_parallel(&self) -> Result<Vec<(String, Result<ScanResults>)>> {
        // ponytail: fixed 20-scan ceiling; replace with resource-aware budgeting if phase fan-out grows.
        let max_parallel = self.config.max_parallel.clamp(1, MAX_MASS_PARALLEL);
        let total = self.targets.len();

        if let Some(ref callback) = self.callback {
            callback.on_parallel_scan_start(total, max_parallel);
        }

        let (multi_progress, main_pb) = Self::create_scan_progress_bars(total);
        let semaphore = Arc::new(Semaphore::new(max_parallel.max(1)));
        let tasks = self.spawn_scan_tasks(&semaphore, &multi_progress);
        let results = self.collect_scan_results(tasks, &main_pb, total).await;

        main_pb.finish_with_message("All scans completed");
        if let Some(ref callback) = self.callback {
            callback.on_all_scans_complete();
        }

        Ok(results)
    }

    fn create_scan_progress_bars(total: usize) -> (Arc<MultiProgress>, ProgressBar) {
        let multi_progress = Arc::new(MultiProgress::new());
        let main_pb = multi_progress.add(ProgressBar::new(total as u64));
        main_pb.set_style(
            ProgressStyle::default_bar()
                .template("[{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} {msg}")
                .expect("static progress-bar template is valid")
                .progress_chars("=>-"),
        );
        (multi_progress, main_pb)
    }

    fn spawn_scan_tasks(
        &self,
        semaphore: &Arc<Semaphore>,
        multi_progress: &Arc<MultiProgress>,
    ) -> Vec<ScanTask> {
        let mut tasks = Vec::new();

        for target in &self.targets {
            let target_for_task = target.clone();
            let target_for_tracking = target.clone();
            let semaphore = Arc::clone(semaphore);
            let request = Arc::clone(&self.request);
            let multi_progress = Arc::clone(multi_progress);

            let task = crate::utils::task::spawn_with_current_span(async move {
                let _permit = match semaphore.acquire().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        return (
                            target_for_task,
                            Err(crate::error::TlsError::ParseError {
                                message: "Scanner shutdown - semaphore closed".to_string(),
                            }),
                        );
                    }
                };

                let pb = multi_progress.add(ProgressBar::new_spinner());
                pb.set_style(
                    ProgressStyle::default_spinner()
                        .template("{spinner:.green} {msg}")
                        .expect("static progress-spinner template is valid"),
                );
                pb.set_message(format!("Scanning {}", target_for_task));

                let result: Result<_> =
                    network_runtime::scope_proxy(request.network.proxy.clone(), async {
                        match MassScanner::create_scanner(&request, &target_for_task) {
                            Ok(s) => s.run().await,
                            Err(e) => Err(e),
                        }
                    })
                    .await;

                pb.finish_and_clear();
                (target_for_task, result)
            });

            tasks.push((target_for_tracking, task));
        }

        tasks
    }

    async fn collect_scan_results(
        &self,
        tasks: Vec<ScanTask>,
        main_pb: &ProgressBar,
        total: usize,
    ) -> Vec<(String, Result<ScanResults>)> {
        let mut results = Vec::new();

        for (target_name, task) in tasks {
            let (target, result) = match task.await {
                Ok(r) => r,
                Err(join_err) => {
                    #[rustfmt::skip]
                    tracing::error!(event_name = "scan.target.task.failed", error_type = if join_err.is_panic() { "panic" } else { "cancelled" }, error_code = if join_err.is_panic() { "task_panicked" } else { "task_cancelled" }, outcome = "failed", "Scan task failed before returning a result");
                    main_pb.inc(1);
                    if let Some(ref callback) = self.callback {
                        callback.on_parallel_progress(results.len() + 1, total, &target_name);
                    }
                    results.push((
                        target_name.clone(),
                        Err(crate::error::TlsError::ParseError {
                            message: if join_err.is_panic() {
                                "Scan task panicked".to_string()
                            } else {
                                "Scan task was cancelled".to_string()
                            },
                        }),
                    ));
                    main_pb.set_message(format!("Failed: {}", target_name));
                    continue;
                }
            };

            main_pb.inc(1);
            if let Some(ref callback) = self.callback {
                callback.on_parallel_progress(results.len() + 1, total, &target);
            }
            main_pb.set_message(format!("Completed: {}", target));
            results.push((target, result));
        }

        results
    }

    /// Scan a single target
    async fn scan_single_target(&self, target: &str) -> Result<ScanResults> {
        let scanner = Self::create_scanner(&self.request, target)?;
        scanner.run().await
    }

    /// Create a scanner for a specific target
    fn create_scanner(request: &Arc<ScanRequest>, target: &str) -> Result<Scanner> {
        let mut scan_request = (**request).clone();
        scan_request.target = Some(target.to_string());
        Scanner::new(scan_request)
    }

    /// Filter results based on certificate validation filters
    ///
    /// Returns true if the scan result should be included in output.
    /// If no certificate filters are active, all results pass.
    /// If filters are active, only results matching the filter criteria pass.
    fn should_include_result(filters: &CertificateFilters, scan_result: &ScanResults) -> bool {
        // If no certificate filters are active, include everything
        if !filters.has_filters() {
            return true;
        }

        // Check if certificate analysis exists
        let cert_analysis = match &scan_result.certificate_chain {
            Some(analysis) => analysis,
            None => return false, // No certificate data, filter out
        };

        // Get certificate info and validation result
        let cert = match cert_analysis.chain.leaf() {
            Some(c) => c,
            None => return false, // No leaf certificate, filter out
        };

        // Create certificate status
        let cert_status = CertificateStatus::from_validation_result(
            &cert_analysis.validation,
            cert,
            cert_analysis.revocation.as_ref(),
        );

        // Check if status matches any active filters
        cert_status.matches_filter(filters)
    }

    /// Filter a collection of scan results based on certificate filters
    ///
    /// Returns only the results that match the active certificate filters.
    /// If no filters are active, returns all results.
    pub fn filter_results(
        filters: &CertificateFilters,
        results: Vec<(String, Result<ScanResults>)>,
    ) -> Vec<(String, Result<ScanResults>)> {
        // If no certificate filters are active, return all results
        if !filters.has_filters() {
            return results;
        }

        // Filter results based on certificate status
        results
            .into_iter()
            .filter(|(_, result)| match result {
                Ok(scan_result) => Self::should_include_result(filters, scan_result),
                Err(_) => true,
            })
            .collect()
    }

    /// Generate summary report
    pub fn generate_summary(results: &[(String, Result<ScanResults>)]) -> String {
        let total = results.len();
        let successful = results.iter().filter(|(_, r)| r.is_ok()).count();
        let failed = total - successful;
        // A target scanned on some of its addresses only, or with a phase
        // that could not complete, makes the run exit 1 too; the header says
        // how many, the rows and scan warnings say what is missing.
        let incomplete = results
            .iter()
            .filter(|(_, result)| result.as_ref().is_ok_and(ScanResults::is_incomplete))
            .count();

        let mut summary = Self::format_summary_header(total, successful, failed);
        if incomplete > 0 {
            summary.push_str(&format!(
                "{}: {incomplete} (some addresses or phases could not be scanned)\n\n",
                "Incomplete".yellow().bold()
            ));
        }
        summary.push_str(&Self::format_grade_distribution(results));
        summary.push_str(&Self::format_individual_results(results));
        summary.push_str(&"=".repeat(80));
        summary.push('\n');
        summary
    }

    fn format_summary_header(total: usize, successful: usize, failed: usize) -> String {
        let mut header = String::new();
        header.push('\n');
        header.push_str(&"=".repeat(80));
        header.push_str(&format!("\n{}\n", "MASS SCAN SUMMARY".cyan().bold()));
        header.push_str(&"=".repeat(80));
        header.push_str("\n\n");
        header.push_str(&format!(
            "{}: {} | {}: {} | {}: {}\n\n",
            "Total".bold(),
            total,
            "Successful".green().bold(),
            successful,
            "Failed".red().bold(),
            failed
        ));
        header
    }

    fn format_grade_distribution(results: &[(String, Result<ScanResults>)]) -> String {
        let mut grade_counts = std::collections::HashMap::new();
        for (_, result) in results {
            if let Ok(scan_result) = result
                && let Some(rating) = scan_result.ssl_rating()
            {
                *grade_counts.entry(format!("{}", rating.grade)).or_insert(0) += 1;
            }
        }

        if grade_counts.is_empty() {
            return String::new();
        }

        let mut section = format!("{}\n", "SSL Labs Grade Distribution:".bold());
        let mut grades: Vec<_> = grade_counts.iter().collect();
        // Most frequent first; equal counts by grade so the order is stable.
        grades.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (grade, count) in grades {
            section.push_str(&format!("  {}: {}\n", grade, count));
        }
        section.push('\n');
        section
    }

    fn format_individual_results(results: &[(String, Result<ScanResults>)]) -> String {
        let mut section = format!("{}\n", "Individual Results:".bold());
        section.push_str(&"-".repeat(80));
        section.push('\n');

        for (target, result) in results {
            match result {
                Ok(scan_result) => {
                    let grade = scan_result
                        .ssl_rating()
                        .map(|r| format!("{}", r.grade))
                        .unwrap_or_else(|| "N/A".to_string());

                    let cert_status = scan_result
                        .certificate_chain
                        .as_ref()
                        .map(|c| {
                            if c.validation.valid {
                                "OK".green()
                            } else {
                                "INVALID".red()
                            }
                        })
                        .unwrap_or_else(|| "?".yellow());

                    let unscanned = scan_result
                        .failed_addresses()
                        .into_iter()
                        .map(|(ip, _)| ip.to_string())
                        .collect::<Vec<_>>();
                    let unscanned = if unscanned.is_empty() {
                        String::new()
                    } else {
                        format!(" | {}: {}", "Unscanned".yellow(), unscanned.join(", "))
                    };
                    section.push_str(&format!(
                        "{:<40} | Grade: {:<4} | Cert: {} | Vulns: {}{unscanned}\n",
                        target.green(),
                        grade,
                        cert_status,
                        crate::vulnerabilities::summary_cell(&scan_result.vulnerabilities)
                    ));
                    // Why a target is incomplete or shows "Grade N/A" (a
                    // phase that could not complete, a lost target), as the
                    // --mx summary says: the per-target report is not printed.
                    for warning in &scan_result.scan_metadata.human_warnings {
                        section.push_str(&format!("    ! {}\n", warning.yellow()));
                    }
                }
                Err(e) => {
                    section.push_str(&format!(
                        "{:<40} | {}: {}\n",
                        target.red(),
                        "ERROR".red().bold(),
                        e
                    ));
                }
            }
        }

        section
    }

    /// Export all results to JSON
    pub fn export_all_json(
        results: &[(String, Result<ScanResults>)],
        file_path: &str,
        pretty: bool,
    ) -> Result<()> {
        let json_data = Self::collection_json(results)?;
        let json_string = if pretty {
            serde_json::to_string_pretty(&json_data)?
        } else {
            serde_json::to_string(&json_data)?
        };

        std::fs::write(file_path, json_string)?;
        Ok(())
    }

    /// The `mass_scan` JSON collection of `results`
    pub fn collection_json(results: &[(String, Result<ScanResults>)]) -> Result<serde_json::Value> {
        use serde_json::json;

        let json_results = Self::collection_entries(results)?;

        Ok(json!({
            "scan_type": "mass_scan",
            "total_targets": results.len(),
            "successful_scans": results.iter().filter(|(_, r)| r.is_ok()).count(),
            "failed_scans": results.iter().filter(|(_, r)| r.is_err()).count(),
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "results": json_results,
        }))
    }

    /// One `mass_scan` entry per target: each result as in `--json`, whose
    /// findings name the endpoint they were observed on.
    fn collection_entries(
        results: &[(String, Result<ScanResults>)],
    ) -> Result<Vec<serde_json::Value>> {
        results
            .iter()
            .map(|(target, result)| {
                let scan_result = result
                    .as_ref()
                    .ok()
                    .map(crate::output::json::scan_result_value)
                    .transpose()?;
                Ok(serde_json::json!({
                    "target": target,
                    "success": result.is_ok(),
                    "results": scan_result,
                    "error": result.as_ref().err().map(|e| e.to_string()),
                }))
            })
            .collect()
    }
}

/// `targets` in their original order with repeats removed. A targets file
/// may list a host twice and an ASN often announces a prefix together with
/// more-specific ones, which expanded the same address twice: each copy was
/// scanned again and counted twice in the summary and the JSON export.
fn unique_targets(request: &ScanRequest, targets: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let total = targets.len();
    let unique: Vec<String> = targets
        .into_iter()
        .filter(|target| seen.insert(target_endpoint(request, target)))
        .collect();
    if unique.len() < total {
        #[rustfmt::skip]
        tracing::info!(event_name = "mass_scan.targets.deduplicated", duplicate_count = total - unique.len(), target_count = unique.len(), "Removed repeated mass scan targets");
    }
    unique
}

/// The `host:port` a target line is scanned at, so that spellings of the same
/// endpoint (`Example.com`, `example.com:443`, `https://example.com/`) are
/// scanned once. A line that does not parse keys on its own text and is kept,
/// so its scan reports the parse error.
fn target_endpoint(request: &ScanRequest, target: &str) -> String {
    match crate::utils::network::split_target_host_port(target) {
        // A line whose port conflicts with --port keeps its own text, so
        // its scan reports the conflict instead of merging with another line.
        Ok((_, port))
            if crate::utils::network::reject_port_conflict(target, port, request.port).is_err() =>
        {
            target.to_string()
        }
        Ok((host, port)) => {
            let host = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => ip.to_string(),
                Err(_) => crate::utils::network::normalize_dns_hostname(host).to_ascii_lowercase(),
            };
            crate::utils::network::canonical_target(&host, Scanner::effective_port(request, port))
        }
        Err(_) => target.to_string(),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

    use crate::application::ScanRequest;
    use crate::rating::grader::Grade;
    use crate::rating::scoring::RatingResult;
    use crate::scanner::RatingResults;
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
    use tempfile::tempdir;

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

    #[tokio::test]
    async fn parallel_task_panic_is_categorized_without_payload_or_target() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let mut request = ScanRequest::default();
        request.scan.scope.all = true;
        let scanner = MassScanner::new(request, MassScanConfig::default(), Vec::new());
        let task = tokio::spawn(async {
            panic!("SyntheticSecretPanicPayload");
        });
        let main_pb = ProgressBar::hidden();

        let results = scanner
            .collect_scan_results(
                vec![("private-target.example".to_string(), task)],
                &main_pb,
                1,
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(results[0].1.is_err());
        assert_eq!(
            results[0].1.as_ref().unwrap_err().to_string(),
            "Parse error: Scan task panicked"
        );
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "scan.target.task.failed");
        assert_eq!(event["fields"]["error_type"], "panic");
        assert_eq!(event["fields"]["error_code"], "task_panicked");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(!output.contains("SyntheticSecretPanicPayload"));
        assert!(!output.contains("private-target.example"));
    }

    #[tokio::test]
    async fn parallel_task_cancellation_is_categorized_and_reports_progress() {
        use tracing::instrument::WithSubscriber;

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let scanner = MassScanner::new(
            ScanRequest::default(),
            MassScanConfig::default(),
            Vec::new(),
        )
        .with_callback(Arc::new(SilentMassProgress));
        let task = tokio::spawn(std::future::pending());
        task.abort();

        let results = scanner
            .collect_scan_results(
                vec![("cancelled-target.example".to_string(), task)],
                &ProgressBar::hidden(),
                1,
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(results[0].1.is_err());
        assert_eq!(
            results[0].1.as_ref().unwrap_err().to_string(),
            "Parse error: Scan task was cancelled"
        );
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "scan.target.task.failed");
        assert_eq!(event["fields"]["error_type"], "cancelled");
        assert_eq!(event["fields"]["error_code"], "task_cancelled");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(!output.contains("cancelled-target.example"));
    }

    #[test]
    fn test_effective_parallel_limit() {
        assert_eq!(0usize.clamp(1, MAX_MASS_PARALLEL), 1);
        assert_eq!(MAX_MASS_PARALLEL, 20);
        assert_eq!(50usize.clamp(1, MAX_MASS_PARALLEL), MAX_MASS_PARALLEL);
    }

    #[tokio::test]
    async fn closed_semaphore_returns_a_scan_error_without_starting_the_task() {
        let scanner = MassScanner::new(
            ScanRequest::default(),
            MassScanConfig::default(),
            vec!["unused-target.example".to_string()],
        );
        let semaphore = Arc::new(Semaphore::new(1));
        semaphore.close();
        let progress = Arc::new(MultiProgress::new());

        let mut tasks = scanner.spawn_scan_tasks(&semaphore, &progress);
        let (target, result) = tasks
            .pop()
            .expect("one target should produce one task")
            .1
            .await
            .expect("closed semaphore should be returned as a scan result");

        assert_eq!(target, "unused-target.example");
        assert_eq!(
            result
                .expect_err("closed semaphore should fail the scan")
                .to_string(),
            "Parse error: Scanner shutdown - semaphore closed"
        );
    }

    fn build_scan_with_expired_cert(expired: bool) -> ScanResults {
        use crate::certificates::parser::{CertificateChain, CertificateInfo};
        use crate::certificates::validator::ValidationResult;

        let mut validation = ValidationResult {
            verified_path: None,
            valid: false,
            issues: Vec::new(),
            trust_chain_valid: false,
            hostname_match: true,
            not_expired: !expired,
            signature_valid: false,
            trusted_ca: None,
            platform_trust: None,
        };
        if expired {
            validation.not_expired = false;
        }

        let cert = CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Example CA".to_string(),
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain,
                validation,
                revocation: None,
            }),
            ..Default::default()
        }
    }

    fn build_scan_with_rating(grade: Grade, score: u8, valid_cert: bool) -> ScanResults {
        use crate::certificates::parser::{CertificateChain, CertificateInfo};
        use crate::certificates::validator::ValidationResult;

        let validation = ValidationResult {
            verified_path: None,
            valid: valid_cert,
            issues: Vec::new(),
            trust_chain_valid: valid_cert,
            hostname_match: true,
            not_expired: true,
            signature_valid: valid_cert,
            trusted_ca: None,
            platform_trust: None,
        };
        let cert = CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Example CA".to_string(),
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let rating = RatingResult {
            grade,
            score,
            certificate_score: score,
            protocol_score: score,
            key_exchange_score: score,
            cipher_strength_score: score,
            warnings: Vec::new(),
        };

        ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain,
                validation,
                revocation: None,
            }),
            rating: Some(RatingResults {
                ssl_rating: Some(rating),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_mass_scanner_creation() {
        let mut request = ScanRequest::default();
        request.scan.scope.all = true;
        let targets = vec!["example.com:443".to_string(), "google.com:443".to_string()];
        let scanner = MassScanner::new(request, MassScanConfig::default(), targets);
        assert_eq!(scanner.targets.len(), 2);
    }

    #[test]
    fn terminal_progress_installs_a_callback() {
        let scanner = MassScanner::new(
            ScanRequest::default(),
            MassScanConfig::default(),
            Vec::new(),
        )
        .with_terminal_progress();

        assert!(scanner.callback.is_some());
    }

    fn invalid_target_scanner(targets: Vec<String>) -> MassScanner {
        let mut request = ScanRequest::default();
        request.scan.scope.all = true;
        MassScanner::new(request, MassScanConfig::default(), targets)
            .with_callback(Arc::new(SilentMassProgress))
    }

    #[tokio::test]
    async fn serial_scan_reports_each_invalid_target_without_network_access() {
        let scanner = invalid_target_scanner(vec![String::new(), "not a target".to_string()]);

        let results = scanner
            .scan_serial()
            .await
            .expect("per-target failures should be returned as scan results");

        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|(_, result)| result.is_err()));
        assert_eq!(results[0].0, "");
        assert_eq!(results[1].0, "not a target");
    }

    #[tokio::test]
    async fn target_lines_whose_port_conflicts_with_port_flag_are_each_rejected() {
        let mut request = ScanRequest::default();
        request.scan.scope.all = true;
        request.port = Some(8443);
        let scanner = MassScanner::new(
            request,
            MassScanConfig::default(),
            ["example.com:443", "example.com:8080", "example.com:8443"]
                .map(String::from)
                .to_vec(),
        )
        .with_callback(Arc::new(SilentMassProgress));
        // Conflicting lines are neither merged with each other nor with the
        // line that matches --port.
        assert_eq!(scanner.targets.len(), 3);

        let mut scanner = scanner;
        scanner.targets.truncate(2);
        let results = scanner.scan_serial().await.unwrap();
        for ((_, result), written) in results.iter().zip([443, 8080]) {
            let error = result.as_ref().unwrap_err().to_string();
            assert!(
                error.contains(&format!(
                    "the target names port {written} but --port is 8443"
                )),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn parallel_scan_reports_each_invalid_target_without_network_access() {
        let scanner = invalid_target_scanner(vec![String::new(), "not a target".to_string()]);

        let results = scanner
            .scan_parallel()
            .await
            .expect("per-target failures should be returned as scan results");

        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|(_, result)| result.is_err()));
        assert_eq!(results[0].0, "");
        assert_eq!(results[1].0, "not a target");
    }

    #[tokio::test]
    async fn serial_and_parallel_scans_run_valid_probe_status_targets() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener
            .local_addr()
            .expect("listener address should exist")
            .port();
        drop(listener);

        let mut request = ScanRequest::default();
        request.scan.scope.all = true;
        request.scan.prefs.probe_status = true;
        request.network.allow_private = true;
        let scanner = MassScanner::new(
            request,
            MassScanConfig::default(),
            vec![format!("127.0.0.1:{port}")],
        );

        let serial = scanner
            .scan_serial()
            .await
            .expect("serial probe status should return a result");
        let parallel = scanner
            .scan_parallel()
            .await
            .expect("parallel probe status should return a result");

        assert!(serial[0].1.is_ok());
        assert!(parallel[0].1.is_ok());
        assert!(
            !serial[0]
                .1
                .as_ref()
                .unwrap()
                .scan_metadata
                .probe_status
                .success
        );
        assert!(
            !parallel[0]
                .1
                .as_ref()
                .unwrap()
                .scan_metadata
                .probe_status
                .success
        );
    }

    #[test]
    fn test_mass_scanner_from_file_parses_targets() {
        let mut path = std::env::temp_dir();
        path.push("cipherrun_targets.txt");
        std::fs::write(
            &path,
            "example.com:443\n# comment\n\n  mail.example.com:25  \n",
        )
        .expect("test file should be created");

        let scanner =
            MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &path)
                .expect("should parse targets");
        assert_eq!(scanner.targets.len(), 2);
        assert_eq!(scanner.targets[0], "example.com:443");
        assert_eq!(scanner.targets[1], "mail.example.com:25");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn targets_file_with_a_byte_order_mark_and_crlf_lines() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("targets-bom.txt");
        std::fs::write(
            &path,
            "\u{feff}# production\r\nexample.com:443\r\n\r\nb.example\r\n",
        )
        .unwrap();

        let scanner =
            MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &path)
                .unwrap();
        assert_eq!(scanner.targets, ["example.com:443", "b.example"]);
    }

    #[test]
    fn repeated_targets_are_scanned_once_in_their_first_position() {
        let mut path = std::env::temp_dir();
        path.push(format!("cipherrun_dup_targets_{}.txt", std::process::id()));
        std::fs::write(&path, "b.example:443\na.example:443\nb.example:443\n")
            .expect("test file should be created");
        let scanner =
            MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &path)
                .expect("should parse targets");
        std::fs::remove_file(&path).expect("test file should be removed");
        assert_eq!(scanner.targets, vec!["b.example:443", "a.example:443"]);

        // Overlapping ASN prefixes expand the same address twice.
        let scanner = MassScanner::new(
            ScanRequest::default(),
            MassScanConfig::default(),
            vec!["192.0.2.1:443".to_string(), "192.0.2.1:443".to_string()],
        );
        assert_eq!(scanner.targets, vec!["192.0.2.1:443"]);
    }

    #[test]
    fn spellings_of_the_same_endpoint_are_scanned_once() {
        let scanner = MassScanner::new(
            ScanRequest::default(),
            MassScanConfig::default(),
            [
                "Example.com",
                "example.com:443",
                "https://example.com/",
                "example.com.",
                "http://example.com",
                "[2001:DB8:0::1]",
                "2001:db8::1",
                "not a host",
                "not a host",
            ]
            .map(String::from)
            .to_vec(),
        );
        assert_eq!(
            scanner.targets,
            vec![
                "Example.com",
                "http://example.com",
                "[2001:DB8:0::1]",
                "not a host"
            ]
        );

        // The default port follows the request: with SMTP STARTTLS a bare host
        // is scanned on 25, so it differs from host:443.
        let mut smtp = ScanRequest::default();
        smtp.starttls.smtp = true;
        let scanner = MassScanner::new(
            smtp,
            MassScanConfig::default(),
            ["mx.example.com", "mx.example.com:25", "mx.example.com:443"]
                .map(String::from)
                .to_vec(),
        );
        assert_eq!(
            scanner.targets,
            vec!["mx.example.com", "mx.example.com:443"]
        );
    }

    #[test]
    fn grade_distribution_orders_equal_counts_by_grade() {
        let results: Vec<_> = [Grade::B, Grade::A, Grade::C, Grade::A]
            .into_iter()
            .map(|grade| {
                (
                    "host.example:443".to_string(),
                    Ok(build_scan_with_rating(grade, 80, true)),
                )
            })
            .collect();
        let section = MassScanner::format_grade_distribution(&results);
        let lines: Vec<_> = section.lines().skip(1).filter(|l| !l.is_empty()).collect();
        assert_eq!(lines, vec!["  A: 2", "  B: 1", "  C: 1"]);
    }

    #[test]
    fn test_mass_scanner_from_file_empty_fails() {
        let mut path = std::env::temp_dir();
        path.push("cipherrun_targets_empty.txt");
        std::fs::write(&path, "  \n# only comment\n").expect("test file should be created");

        let err = MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &path)
            .err()
            .expect("result should be an error");
        let msg = err.to_string();
        assert!(matches!(err, crate::error::TlsError::InvalidInput { .. }));
        assert!(msg.contains("No targets found"));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_mass_scanner_from_file_read_errors_name_the_file() {
        let dir = tempdir().expect("tempdir should be created");
        let missing = dir.path().join("missing-targets.txt");
        let err =
            MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &missing)
                .err()
                .expect("missing target file should fail");
        assert!(matches!(
            err,
            crate::error::TlsError::FileSystemError { .. }
        ));
        assert!(err.to_string().contains("missing-targets.txt"));

        let binary = dir.path().join("binary-targets.txt");
        std::fs::write(&binary, [0xff, 0xfe]).expect("test file should be written");
        let err =
            MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &binary)
                .err()
                .expect("non-UTF-8 target file should fail");
        assert!(matches!(
            err,
            crate::error::TlsError::FileSystemError { .. }
        ));
        assert!(err.to_string().contains("binary-targets.txt"));
    }

    #[test]
    fn test_mass_scanner_from_file_rejects_oversized_file_before_read() {
        let dir = tempdir().expect("tempdir should be created");
        let path = dir.path().join("targets.txt");
        let file = std::fs::File::create(&path).expect("test file should be created");
        file.set_len(MAX_TARGET_FILE_BYTES + 1)
            .expect("test file should be resized");

        let err = match MassScanner::from_file(
            ScanRequest::default(),
            MassScanConfig::default(),
            &path,
        ) {
            Ok(_) => panic!("oversized target file should fail before read"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("Target file too large"));
    }

    #[cfg(unix)]
    #[test]
    fn test_mass_scanner_from_file_does_not_pre_reject_non_utf8_path() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let dir = tempdir().expect("tempdir should be created");
        let path = dir.path().join(OsString::from_vec(vec![
            b't', b'a', b'r', b'g', b'e', b't', b's', 0xff, b'.', b't', b'x', b't',
        ]));

        let err = match MassScanner::from_file(
            ScanRequest::default(),
            MassScanConfig::default(),
            &path,
        ) {
            Ok(_) => panic!("missing non-UTF-8 path should produce a filesystem error"),
            Err(err) => err,
        };

        assert!(!err.to_string().contains("Invalid input file path"));
    }

    #[test]
    fn test_filter_results_no_filters_returns_all() {
        let filters = CertificateFilters::default();
        assert!(MassScanner::should_include_result(
            &filters,
            &ScanResults::default()
        ));
        let results = vec![
            ("one".to_string(), Ok(ScanResults::default())),
            (
                "two".to_string(),
                Err(crate::error::TlsError::Other("fail".to_string())),
            ),
        ];
        let filtered = MassScanner::filter_results(&filters, results);
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn test_filter_results_expired_only() {
        let filters = CertificateFilters {
            expired: true,
            ..Default::default()
        };

        let results = vec![
            (
                "expired".to_string(),
                Ok(build_scan_with_expired_cert(true)),
            ),
            ("valid".to_string(), Ok(build_scan_with_expired_cert(false))),
            (
                "error".to_string(),
                Err(crate::error::TlsError::Other("fail".to_string())),
            ),
        ];
        let filtered = MassScanner::filter_results(&filters, results);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].0, "expired");
        assert_eq!(filtered[1].0, "error");
        assert!(filtered[1].1.is_err());
    }

    #[test]
    fn test_filter_results_with_missing_certificate_chain() {
        let filters = CertificateFilters {
            expired: true,
            ..Default::default()
        };

        let results = vec![("no-cert".to_string(), Ok(ScanResults::default()))];
        let filtered = MassScanner::filter_results(&filters, results);
        assert!(filtered.is_empty());

        let mut no_leaf = build_scan_with_expired_cert(false);
        no_leaf
            .certificate_chain
            .as_mut()
            .expect("certificate analysis should exist")
            .chain
            .certificates
            .clear();
        assert!(!MassScanner::should_include_result(&filters, &no_leaf));
    }

    #[test]
    fn test_create_scanner_sets_target_and_quiet() {
        let request = Arc::new(ScanRequest {
            scan: crate::application::scan_request::ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        });
        let scanner =
            MassScanner::create_scanner(&request, "example.com:443").expect("should build scanner");
        assert_eq!(scanner.request.target.as_deref(), Some("example.com:443"));
    }

    #[test]
    fn test_generate_summary_includes_grades_and_errors() {
        let mut ok_scan = build_scan_with_rating(Grade::A, 90, true);
        ok_scan.vulnerabilities.push(VulnerabilityResult {
            vuln_type: VulnerabilityType::ROBOT,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "Detected".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::High,
        });

        let results = vec![
            ("ok.example:443".to_string(), Ok(ok_scan)),
            (
                "fail.example:443".to_string(),
                Err(crate::error::TlsError::Other("fail".to_string())),
            ),
            (
                "ok2.example:443".to_string(),
                Ok(build_scan_with_rating(Grade::B, 80, false)),
            ),
        ];

        let summary = MassScanner::generate_summary(&results);
        assert!(summary.contains("MASS SCAN SUMMARY"));
        assert!(summary.contains("Grade Distribution"));
        assert!(summary.contains("ERROR"));
        assert!(summary.contains("Vulns"));
    }

    #[test]
    fn summary_names_the_addresses_a_target_left_unscanned() {
        colored::control::set_override(false);
        let results = vec![
            (
                "partial.example:443".to_string(),
                Ok(
                    crate::scanner::test_support::multi_ip_scan_with_failed_addresses(&[
                        ("::1", "refused"),
                        ("192.0.2.9", "timed out"),
                    ]),
                ),
            ),
            (
                "complete.example:443".to_string(),
                Ok(ScanResults::default()),
            ),
        ];

        let summary = MassScanner::generate_summary(&results);
        assert!(
            summary.contains("Total: 2 | Successful: 2 | Failed: 0\n\nIncomplete: 1 (some addresses or phases could not be scanned)\n"),
            "{summary}"
        );
        assert!(
            summary.contains("| Vulns: not tested | Unscanned: 192.0.2.9, ::1\n"),
            "{summary}"
        );
        assert_eq!(summary.matches("Unscanned").count(), 1, "{summary}");

        let complete = MassScanner::generate_summary(&results[1..]);
        assert!(!complete.contains("Incomplete"), "{complete}");
    }

    /// Regression: the summary said a target was incomplete but not why
    /// (the --mx summary lists each host's scan warnings; a mass scan prints
    /// no per-target report).
    #[test]
    fn summary_lists_each_targets_scan_warnings() {
        colored::control::set_override(false);
        let mut lost = ScanResults::default();
        lost.scan_metadata.human_warnings = vec![
            "Testing Vulnerabilities could not complete: the target stopped answering".to_string(),
        ];
        let results = vec![
            ("lost.example:443".to_string(), Ok(lost)),
            (
                "complete.example:443".to_string(),
                Ok(ScanResults::default()),
            ),
        ];
        let summary = MassScanner::generate_summary(&results);
        assert!(
            summary.contains(
                "| Vulns: not tested\n    ! Testing Vulnerabilities could not complete: the target stopped answering\ncomplete.example:443"
            ),
            "{summary}"
        );
    }

    #[test]
    fn summary_without_ratings_omits_grade_distribution_and_shows_missing_details() {
        let results = vec![
            (
                "unrated.example:443".to_string(),
                Ok(ScanResults::default()),
            ),
            (
                "failed.example:443".to_string(),
                Err(crate::error::TlsError::Other("scan failed".to_string())),
            ),
        ];

        let summary = MassScanner::generate_summary(&results);

        assert!(!summary.contains("SSL Labs Grade Distribution"));
        assert!(summary.contains("unrated.example:443"));
        assert!(summary.contains("Grade: N/A"));
        assert!(summary.contains("Cert: ?"));
        assert!(summary.contains("failed.example:443"));
    }

    #[test]
    fn test_export_all_json_writes_file() {
        let dir = tempdir().expect("test assertion should succeed");
        let path = dir.path().join("mass_scan.json");

        let results = vec![("example.com:443".to_string(), Ok(ScanResults::default()))];
        MassScanner::export_all_json(
            &results,
            path.to_str().expect("test path should be valid UTF-8"),
            true,
        )
        .expect("test assertion should succeed");

        let contents = std::fs::read_to_string(&path).expect("test assertion should succeed");
        assert!(contents.contains("\"scan_type\""));
        assert!(contents.contains("\"mass_scan\""));

        MassScanner::export_all_json(
            &results,
            path.to_str().expect("test path should be valid UTF-8"),
            false,
        )
        .expect("compact JSON export should succeed");
        let compact = std::fs::read_to_string(&path).expect("compact JSON should be readable");
        assert!(!compact.contains('\n'));
    }

    #[test]
    fn export_all_json_records_failed_targets_with_their_error() {
        let dir = tempdir().expect("test assertion should succeed");
        let path = dir.path().join("mass_scan_failures.json");
        let results = vec![
            (
                "ok.example:443".to_string(),
                Ok(ScanResults {
                    target: "ok.example:8443".to_string(),
                    vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                        vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                        vulnerable: false,
                        not_executed: false,
                        inconclusive: false,
                        details: "no memory leak".to_string(),
                        cve: None,
                        cwe: None,
                        severity: crate::vulnerabilities::Severity::Info,
                    }],
                    scan_metadata: crate::scanner::ScanMetadata {
                        scanned_ip: Some("192.0.2.7".parse().unwrap()),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            ),
            (
                "failed.example:443".to_string(),
                Err(crate::TlsError::Other("connection refused".to_string())),
            ),
        ];

        MassScanner::export_all_json(
            &results,
            path.to_str().expect("test path should be valid UTF-8"),
            false,
        )
        .expect("export should succeed");

        let exported: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&path).expect("export should be readable"),
        )
        .expect("export is JSON");
        assert_eq!(exported["failed_scans"], 1);
        // Findings name their endpoint, as in a single-target --json file.
        let evidence = &exported["results"][0]["results"]["vulnerabilities"][0]["evidence"];
        assert_eq!(evidence["affected_ip"], "192.0.2.7");
        assert_eq!(evidence["port"], 8443);
        assert_eq!(evidence["sni"], "ok.example");
        let failed = &exported["results"][1];
        assert_eq!(failed["target"], "failed.example:443");
        assert_eq!(failed["success"], false);
        assert!(
            failed["error"]
                .as_str()
                .is_some_and(|error| error.contains("connection refused"))
        );
    }

    #[test]
    fn test_from_file_with_only_comments_returns_error() {
        let dir = tempdir().expect("test assertion should succeed");
        let path = dir.path().join("targets.txt");
        std::fs::write(&path, "# comment only\n\n   \n").expect("test file should be created");

        let err = MassScanner::from_file(ScanRequest::default(), MassScanConfig::default(), &path)
            .err()
            .expect("result should be an error");
        assert!(err.to_string().contains("No targets found"));
    }
}
