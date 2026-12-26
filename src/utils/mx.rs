// MX Record Testing - Scan all mail servers for a domain

use crate::Result;
use crate::application::ScanRequest;
// SMTP relay port that MX hosts accept mail on (plaintext, then STARTTLS).
use crate::mail_security::SMTP_RELAY_PORT;
use crate::rating::{Grade, RatingResult};
use crate::scanner::{
    CertificateAnalysisResult, RatingResults,
    aggregation::{ConservativeAggregator, grade_rank},
    inconsistency::SingleIpScanResult,
};
use crate::scanner::{ScanResults, Scanner};
use crate::security::input_validation::looks_like_obfuscated_ip;
use crate::utils::custom_resolvers::CustomResolver;
use crate::utils::network::{canonical_target, normalize_dns_hostname};
use crate::vulnerabilities::{VulnerabilityResult, merge_vulnerability_result};
use colored::Colorize;
use futures::stream::{self, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::process::Command;
use std::str;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// SMTPS: SMTP over implicit TLS (RFC 8314 section 3.3).
const SMTPS_PORT: u16 = 465;

/// MX record information
#[derive(Debug, Clone)]
pub struct MxRecord {
    pub priority: u16,
    pub hostname: String,
}

/// MX Record tester for mail domains
pub struct MxTester {
    domain: String,
    resolvers: Vec<String>,
}

impl MxTester {
    pub fn new(domain: String) -> Self {
        Self::with_resolvers(domain, Vec::new())
    }

    pub fn with_resolvers(domain: String, resolvers: Vec<String>) -> Self {
        let domain = normalize_dns_hostname(domain);
        Self { domain, resolvers }
    }

    /// Query MX records for the domain
    pub async fn query_mx_records(&self) -> Result<Vec<MxRecord>> {
        let started = Instant::now();
        let result = self.query_mx_records_inner(started).await;
        if let Err(error) = &result {
            #[rustfmt::skip]
            warn!(event_name = "dns.mx.lookup.failed", operation = "query_mx_records", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "mx_lookup", error_code = error.observability_code(), outcome = "failed", "MX record lookup failed");
        }
        result
    }

    async fn query_mx_records_inner(&self, started: Instant) -> Result<Vec<MxRecord>> {
        crate::security::validate_hostname(&self.domain).map_err(|error| {
            crate::error::TlsError::InvalidInput {
                message: format!("Invalid MX domain: {error}"),
            }
        })?;

        #[rustfmt::skip]
        debug!(event_name = "dns.mx.lookup.started", operation = "query_mx_records", "Starting MX record lookup");

        let (mx_records, resolver) = if self.resolvers.is_empty() {
            // Use dig or nslookup to get MX records
            let output = Command::new("dig")
                .args(["+short", "MX", &self.domain])
                .output();

            if let Ok(ref output) = output
                && output.status.success()
            {
                (self.parse_dig_output(&output.stdout)?, "dig")
            } else {
                let reason_code = match &output {
                    Ok(_) => "nonzero_exit",
                    Err(_) => "command_unavailable",
                };
                #[rustfmt::skip]
                tracing::debug!(event_name = "dns.mx.lookup.fallback", from_resolver = "dig", to_resolver = "nslookup", reason_code, "Falling back to alternate MX resolver");
                // Fallback to nslookup if dig is not available
                let output = Command::new("nslookup")
                    .args(["-type=MX", &self.domain])
                    .output()?;

                (self.parse_nslookup_output(&output.stdout)?, "nslookup")
            }
        } else {
            let resolver = CustomResolver::new(self.resolvers.clone())?;
            (
                resolver
                    .lookup_mx(&self.domain)
                    .await?
                    .into_iter()
                    .map(|(priority, hostname)| MxRecord { priority, hostname })
                    .collect(),
                "custom",
            )
        };

        if mx_records.is_empty() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "dns.mx.lookup.completed", resolver, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), record_count = 0, outcome = "no_records", "MX lookup completed without records");
            return Err(crate::utils::custom_resolvers::no_mx_records_error(
                &self.domain,
            ));
        }

        // Lowest priority first; equal priorities by name, since dig/nslookup
        // print them in the resolver's (rotating) answer order.
        let mut sorted_records = mx_records;
        sorted_records.sort_by(|a, b| (a.priority, &a.hostname).cmp(&(b.priority, &b.hostname)));
        sorted_records.dedup_by(|a, b| (a.priority, &a.hostname) == (b.priority, &b.hostname));

        #[rustfmt::skip]
        tracing::debug!(event_name = "dns.mx.lookup.completed", resolver, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), record_count = sorted_records.len(), outcome = "success", "MX lookup completed");

        Ok(sorted_records)
    }

    /// Parse dig output
    fn parse_dig_output(&self, output: &[u8]) -> Result<Vec<MxRecord>> {
        let output_str = str::from_utf8(output)?;
        let mut records = Vec::new();

        for line in output_str.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let priority_str = parts.next().unwrap_or_default();
            // `dig +short` prints the CNAME target before the MX records it
            // leads to (RFC 5321 section 5.1 follows the alias): a lone
            // absolute name is that alias, not a malformed MX line.
            if parts.clone().next().is_none() && priority_str.ends_with('.') {
                #[rustfmt::skip]
                tracing::debug!(event_name = "dns.mx.lookup.cname_skipped", resolver = "dig", "Skipped the CNAME target dig printed before the MX records");
                continue;
            }
            let Some(hostname_raw) = parts.next() else {
                return Err(crate::error::TlsError::ParseError {
                    message: format!("Malformed dig MX line: {line}"),
                });
            };
            let priority =
                priority_str
                    .parse::<u16>()
                    .map_err(|_| crate::error::TlsError::ParseError {
                        message: format!("Invalid dig MX priority: {priority_str}"),
                    })?;

            if let Some(hostname) = normalize_mx_hostname(hostname_raw)? {
                records.push(MxRecord { priority, hostname });
            }
        }

        Ok(records)
    }

    /// Parse nslookup output
    fn parse_nslookup_output(&self, output: &[u8]) -> Result<Vec<MxRecord>> {
        let output_str = str::from_utf8(output)?;
        let mut records = Vec::new();

        for line in output_str.lines() {
            if line.to_ascii_lowercase().contains("mail exchanger =") {
                // Format: "example.com    mail exchanger = 10 mx.example.com."
                let right_side = line
                    .split_once('=')
                    .map_or("", |(_, right_side)| right_side);
                let mut mx_parts = right_side.split_whitespace();
                let Some(priority_str) = mx_parts.next() else {
                    return Err(crate::error::TlsError::ParseError {
                        message: format!("Malformed nslookup MX line: {line}"),
                    });
                };
                let Some(hostname_raw) = mx_parts.next() else {
                    return Err(crate::error::TlsError::ParseError {
                        message: format!("Malformed nslookup MX line: {line}"),
                    });
                };
                let priority = priority_str.parse::<u16>().map_err(|_| {
                    crate::error::TlsError::ParseError {
                        message: format!("Invalid nslookup MX priority: {priority_str}"),
                    }
                })?;

                if let Some(hostname) = normalize_mx_hostname(hostname_raw)? {
                    records.push(MxRecord { priority, hostname });
                }
            }
        }

        Ok(records)
    }

    /// Scan all MX records
    ///
    /// `base_request` is the domain scan request (built once by the caller from
    /// its own configuration); each MX host is scanned by cloning it and
    /// retargeting to `<hostname>:<port>` (see `Self::mx_scan_request`). `parallel`/`max_parallel` control the MX
    /// fan-out concurrency and are orchestration concerns, not part of the
    /// per-scan request.
    pub async fn scan_all_mx(
        &self,
        base_request: &ScanRequest,
        parallel: bool,
        max_parallel: usize,
    ) -> Result<Vec<(MxRecord, Result<ScanResults>)>> {
        let started = Instant::now();
        let mx_records = self.query_mx_records().await?;

        #[rustfmt::skip]
        info!(event_name = "dns.mx.scan.started", operation = "scan_all_mx", record_count = mx_records.len(), parallel, max_parallel = max_parallel.max(1), "Starting MX server scans");

        let results = if parallel {
            self.scan_all_mx_parallel(&mx_records, base_request, max_parallel.max(1))
                .await?
        } else {
            self.scan_all_mx_serial(&mx_records, base_request).await?
        };

        let successful_scans = results.iter().filter(|(_, result)| result.is_ok()).count();
        log_mx_scan_summary(
            results.len(),
            successful_scans,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );

        Ok(results)
    }

    async fn scan_all_mx_serial(
        &self,
        mx_records: &[MxRecord],
        base_request: &ScanRequest,
    ) -> Result<Vec<(MxRecord, Result<ScanResults>)>> {
        let mut results = Vec::new();

        for (idx, record) in mx_records.iter().enumerate() {
            #[rustfmt::skip]
            debug!(event_name = "dns.mx.server_scan.started", operation = "scan_mx_record", scan_index = idx + 1, total_records = mx_records.len(), priority = record.priority, "Starting MX server scan");

            let started = Instant::now();
            let result = Self::scan_mx_record(base_request, record).await;
            log_mx_server_scan(
                idx + 1,
                mx_records.len(),
                record.priority,
                started.elapsed(),
                &result,
            );
            results.push((record.clone(), result));
        }

        Ok(results)
    }

    async fn scan_all_mx_parallel(
        &self,
        mx_records: &[MxRecord],
        base_request: &ScanRequest,
        max_parallel: usize,
    ) -> Result<Vec<(MxRecord, Result<ScanResults>)>> {
        let total_records = mx_records.len();

        let mut results =
            stream::iter(mx_records.iter().cloned().enumerate().map(|(idx, record)| {
                let request = base_request.clone();
                async move {
                    let started = Instant::now();
                    #[rustfmt::skip]
                    debug!(event_name = "dns.mx.server_scan.started", operation = "scan_mx_record", scan_index = idx + 1, total_records, priority = record.priority, "Starting MX server scan");
                    let result = Self::scan_mx_record(&request, &record).await;
                    log_mx_server_scan(
                        idx + 1,
                        total_records,
                        record.priority,
                        started.elapsed(),
                        &result,
                    );
                    (idx, record, result)
                }
            }))
            .buffer_unordered(max_parallel);

        let mut collected = Vec::with_capacity(mx_records.len());
        while let Some((idx, record, result)) = results.next().await {
            collected.push((idx, record, result));
        }

        collected.sort_by_key(|(idx, _, _)| *idx);
        Ok(collected
            .into_iter()
            .map(|(_, record, result)| (record, result))
            .collect())
    }

    /// Port scanned on every MX host: `--port` when given, else SMTP relay (25).
    pub(crate) fn mx_port(port: Option<u16>) -> u16 {
        port.unwrap_or(SMTP_RELAY_PORT)
    }

    /// Per-MX scan request: `<mx>:<port>` (25 unless `--port` is given),
    /// negotiated with SMTP STARTTLS unless the caller chose a STARTTLS mode or
    /// the port is 465. Port 25 and 587 MTAs speak plaintext SMTP first, so a
    /// raw TLS handshake there fails every phase; port 465 is SMTPS, where TLS
    /// starts immediately (implicit TLS, RFC 8314 section 3.3). Mail hosts do
    /// not speak HTTP, so the baseline header analysis is skipped.
    pub(crate) fn mx_scan_request(base_request: &ScanRequest, record: &MxRecord) -> ScanRequest {
        let mut request = base_request.clone();
        let port = Self::mx_port(request.port);
        request.target = Some(canonical_target(&record.hostname, port));
        request.http.non_http_service = true;
        if !request.has_starttls_negotiation_request() && port != SMTPS_PORT {
            request.starttls.smtp = true;
        }
        request
    }

    async fn scan_mx_record(base_request: &ScanRequest, record: &MxRecord) -> Result<ScanResults> {
        let request = Self::mx_scan_request(base_request, record);

        match Scanner::new(request) {
            Ok(scanner) => scanner.run().await,
            Err(e) => Err(e),
        }
    }

    /// Generate MX scan summary
    pub fn generate_mx_summary(results: &[(MxRecord, Result<ScanResults>)]) -> String {
        let mut summary = String::new();

        summary.push_str(&format!("\n{}\n", "=".repeat(80)));
        summary.push_str(&format!("{}\n", "MX RECORDS SCAN SUMMARY".cyan().bold()));
        summary.push_str(&format!("{}\n\n", "=".repeat(80)));

        let total = results.len();
        let successful = results.iter().filter(|(_, r)| r.is_ok()).count();
        let failed = total - successful;

        summary.push_str(&format!(
            "{}: {} | {}: {} | {}: {}\n\n",
            "Total MX Servers".bold(),
            total,
            "Successful".green().bold(),
            successful,
            "Failed".red().bold(),
            failed
        ));

        // Grade distribution
        let mut grade_counts = std::collections::HashMap::new();
        for (_, result) in results {
            if let Ok(scan_result) = result
                && let Some(rating) = scan_result.ssl_rating()
            {
                *grade_counts.entry(rating.grade.to_string()).or_insert(0) += 1;
            }
        }

        if !grade_counts.is_empty() {
            summary.push_str(&format!("{}:\n", "SSL Labs Grade Distribution".bold()));
            let mut grades: Vec<_> = grade_counts.iter().collect();
            grades.sort_by(|a, b| b.1.cmp(a.1));
            for (grade, count) in grades {
                summary.push_str(&format!("  {}: {}\n", grade, count));
            }
            summary.push('\n');
        }

        // Individual results
        summary.push_str(&format!("{}:\n", "Individual MX Server Results".bold()));
        summary.push_str(&format!("{}\n", "-".repeat(80)));

        for (mx_record, result) in results {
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
                                "✓".green()
                            } else {
                                "✗".red()
                            }
                        })
                        .unwrap_or_else(|| "?".yellow());

                    // Count only confirmed vulnerabilities: inconclusive findings
                    // are shown in the per-host detail but must not inflate the
                    // red summary count (consistent with the grade and compliance,
                    // which also exclude unconfirmed findings).
                    let vuln_count = scan_result
                        .vulnerabilities
                        .iter()
                        .filter(|v| v.vulnerable && !v.inconclusive)
                        .count();

                    summary.push_str(&format!(
                        "Priority {:<3} | {:<40} | Grade: {:<4} | Cert: {} | Vulns: {}\n",
                        mx_record.priority.to_string().cyan(),
                        mx_record.hostname.green(),
                        grade,
                        cert_status,
                        if vuln_count > 0 {
                            vuln_count.to_string().red()
                        } else {
                            vuln_count.to_string().green()
                        }
                    ));
                    // Why a host shows "Grade Unverified" or "Cert ?" (e.g. its
                    // certificate fetch refused with SMTP "454 too many new TLS
                    // sessions"): the per-host report is not printed by --mx.
                    for warning in &scan_result.scan_metadata.human_warnings {
                        summary.push_str(&format!("    ! {}\n", warning.yellow()));
                    }
                }
                Err(e) => {
                    summary.push_str(&format!(
                        "Priority {:<3} | {:<40} | {}: {}\n",
                        mx_record.priority.to_string().cyan(),
                        mx_record.hostname.red(),
                        "ERROR".red().bold(),
                        e
                    ));
                }
            }
        }

        summary.push_str(&format!("{}\n", "=".repeat(80)));

        summary
    }

    /// Build a conservative aggregated scan result across all successful MX hosts.
    ///
    /// The aggregate is used for post-processing features such as compliance,
    /// policy evaluation, storage and non-JSON exports.
    /// `port` is the port the MX hosts were scanned on.
    pub fn aggregate_scan_results(
        &self,
        port: u16,
        results: &[(MxRecord, Result<ScanResults>)],
    ) -> Result<ScanResults> {
        Self::aggregate_scan_results_for_domain(&self.domain, port, results)
    }

    pub fn aggregate_scan_results_for_domain(
        domain: &str,
        port: u16,
        results: &[(MxRecord, Result<ScanResults>)],
    ) -> Result<ScanResults> {
        let successful_results: Vec<&ScanResults> = results
            .iter()
            .filter_map(|(_, result)| result.as_ref().ok())
            .collect();

        if successful_results.is_empty() {
            return Err(crate::error::TlsError::Other(format!(
                "All MX scans failed for domain: {}",
                domain
            )));
        }

        let mut per_backend_results = HashMap::new();
        for (index, scan_result) in successful_results.iter().enumerate() {
            let ip = synthetic_backend_ip(index);
            per_backend_results.insert(
                ip,
                SingleIpScanResult {
                    ip,
                    scan_result: (*scan_result).clone(),
                    scan_duration_ms: scan_result.scan_time_ms,
                    error: None,
                },
            );
        }

        // Groups and PQC readiness come from the weakest MX host, so a domain
        // is never reported as more PQC-ready than its weakest mail server.
        let backends: Vec<&SingleIpScanResult> = per_backend_results.values().collect();
        let advanced = Scanner::conservative_advanced_results(&backends);
        let aggregated = ConservativeAggregator::new(per_backend_results, Vec::new()).aggregate();
        let certificate_chain = select_common_certificate_chain(&successful_results);
        let vulnerabilities = aggregate_vulnerabilities(results);
        let incomplete_coverage = results.iter().any(|(_, result)| result.is_err());

        let mut aggregate = ScanResults {
            target: canonical_target(&normalize_dns_hostname(domain.to_string()), port),
            scan_time_ms: successful_results
                .iter()
                .map(|result| result.scan_time_ms)
                .fold(0u64, u64::saturating_add),
            protocols: aggregated.protocols,
            ciphers: aggregated.ciphers,
            certificate_chain,
            vulnerabilities,
            advanced,
            // The weakest MX host's DH group, as for multi-IP targets.
            dh_group: successful_results
                .iter()
                .filter_map(|result| result.dh_group.clone())
                .reduce(crate::protocols::intolerance::DhGroupSize::worst),
            ..Default::default()
        };

        aggregate.scan_metadata.mx_hosts = results
            .iter()
            .filter_map(|(mx, result)| Some((mx.hostname.clone(), result.as_ref().ok()?.clone())))
            .collect();

        if incomplete_coverage {
            aggregate.add_human_warning(
                "Incomplete MX coverage - at least one MX host failed during scanning",
            );
        }
        for warning in host_scan_warnings(results) {
            aggregate.add_human_warning(warning);
        }
        aggregate.scan_metadata.failed_mx_endpoints = failed_mx_endpoints(results);
        for (endpoint, error) in aggregate.scan_metadata.failed_mx_endpoints.clone() {
            aggregate.add_human_warning(crate::scanner::results::failed_mx_endpoint_warning(
                &endpoint, &error,
            ));
        }

        aggregate.rating = weakest_mx_rating(&successful_results).map(|rating| RatingResults {
            ssl_rating: Some(rating),
        });

        aggregate.attach_pqc_migration_roadmap();
        Ok(aggregate)
    }
}

/// Each scanned MX host's own scan warnings (a cipher list not enumerated
/// under rate limiting, a phase that could not complete, a skipped address
/// family), prefixed with the host: the SARIF, JUnit and file reports built
/// from the aggregate must not read a partial host scan as complete. A
/// host's failed addresses are left to [`failed_mx_endpoints`].
fn host_scan_warnings(results: &[(MxRecord, Result<ScanResults>)]) -> Vec<String> {
    let mut warnings = Vec::new();
    for (mx, result) in results {
        let Ok(host) = result else { continue };
        let failed: Vec<String> = host
            .failed_addresses()
            .into_iter()
            .map(|(ip, error)| crate::scanner::results::failed_address_warning(ip, error))
            .collect();
        warnings.extend(
            host.scan_metadata
                .human_warnings
                .iter()
                .filter(|warning| !failed.contains(warning))
                .map(|warning| format!("{}: {warning}", mx.hostname)),
        );
    }
    warnings
}

/// Every MX host that failed, and every address a scanned host could not
/// scan, with its error: the run exits 1 for each (exit-code precedence), so
/// SARIF and JUnit report them as failures of the run, not as a clean scan.
fn failed_mx_endpoints(results: &[(MxRecord, Result<ScanResults>)]) -> Vec<(String, String)> {
    let mut failed = Vec::new();
    for (mx, result) in results {
        match result {
            Err(error) => failed.push((mx.hostname.clone(), error.to_string())),
            Ok(host) => failed.extend(
                host.failed_addresses()
                    .into_iter()
                    .map(|(ip, error)| (format!("{} ({ip})", mx.hostname), error.to_string())),
            ),
        }
    }
    failed
}

/// The domain's grade: the weakest MX host's own rating (lower grade, then
/// lower score; earlier host on ties), as SSL Labs grades every endpoint on
/// its own. Each host was graded by the scanner with the user's options
/// (`--no-check-certificate`, `--hardfail`, revocation, its own certificate
/// and DH group); the aggregate keeps only the protocols every host accepts
/// and one representative certificate, so grading it again hid weak hosts or
/// re-judged trust the user asked to ignore. A host that could not be
/// assessed (Unverified) is not a weakness of the domain and is skipped,
/// unless no host could be assessed: then the domain is Unverified too. No
/// rating when the hosts were not graded (`--disable-rating`).
fn weakest_mx_rating(hosts: &[&ScanResults]) -> Option<RatingResult> {
    let rank = |rating: &&RatingResult| (grade_rank(rating.grade), rating.score);
    let rated: Vec<&RatingResult> = hosts.iter().filter_map(|host| host.ssl_rating()).collect();
    rated
        .iter()
        .copied()
        .filter(|rating| rating.grade != Grade::Unverified)
        .min_by_key(rank)
        .or_else(|| rated.first().copied())
        .cloned()
}

fn normalize_mx_hostname(hostname: &str) -> Result<Option<String>> {
    let hostname = hostname.trim();
    if hostname == "." {
        return Ok(None);
    }
    let hostname = hostname.trim_end_matches('.').to_string();
    crate::security::validate_hostname(&hostname).map_err(|error| {
        crate::error::TlsError::InvalidInput {
            message: format!("Invalid MX hostname: {error}"),
        }
    })?;
    let normalized_host = hostname.to_ascii_lowercase();
    if normalized_host == "localhost"
        || normalized_host.ends_with(".local")
        || normalized_host.ends_with(".internal")
    {
        return Err(crate::error::TlsError::InvalidInput {
            message: format!("Invalid MX hostname: private/local host {hostname}"),
        });
    }
    if hostname.parse::<IpAddr>().is_ok() || looks_like_obfuscated_ip(&hostname) {
        return Err(crate::error::TlsError::InvalidInput {
            message: format!("Invalid MX hostname: IP-like host {hostname}"),
        });
    }
    Ok(Some(hostname))
}

fn synthetic_backend_ip(index: usize) -> IpAddr {
    let value = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
    let [high_a, high_b, low_a, low_b] = value.to_be_bytes();
    let high = u16::from_be_bytes([high_a, high_b]);
    let low = u16::from_be_bytes([low_a, low_b]);
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, high, low))
}

fn select_common_certificate_chain(results: &[&ScanResults]) -> Option<CertificateAnalysisResult> {
    let mut chains: HashMap<String, (usize, CertificateAnalysisResult)> = HashMap::new();

    for result in results {
        let Some(chain) = result.certificate_chain.as_ref() else {
            continue;
        };
        let signature = certificate_chain_signature(chain);
        let entry = chains
            .entry(signature)
            .or_insert_with(|| (0, chain.clone()));
        entry.0 += 1;
    }

    // Ties go to the lexicographically first chain signature, as in the
    // multi-IP aggregator, so the result does not depend on hash order.
    chains
        .into_iter()
        .max_by(|(signature_a, (count_a, _)), (signature_b, (count_b, _))| {
            count_a
                .cmp(count_b)
                .then_with(|| signature_b.cmp(signature_a))
        })
        .map(|(_, (_, chain))| chain)
}

fn certificate_chain_signature(chain: &CertificateAnalysisResult) -> String {
    if chain.chain.certificates.is_empty() {
        return "<empty>".to_string();
    }

    chain
        .chain
        .certificates
        .iter()
        .map(|certificate| {
            if let Some(fingerprint) = certificate.fingerprint_sha256.as_ref() {
                return format!("fp:{fingerprint}");
            }

            if !certificate.der_bytes.is_empty() {
                return format!("der:{}", hex::encode(&certificate.der_bytes));
            }

            format!(
                "subject={};issuer={};serial={};not_before={};not_after={}",
                certificate.subject,
                certificate.issuer,
                certificate.serial_number,
                certificate.not_before,
                certificate.not_after
            )
        })
        .collect::<Vec<_>>()
        .join("\u{1f}")
}

fn aggregate_vulnerabilities(
    results: &[(MxRecord, Result<ScanResults>)],
) -> Vec<VulnerabilityResult> {
    let mut aggregated: Vec<VulnerabilityResult> = Vec::new();
    let incomplete_coverage = results.iter().any(|(_, result)| result.is_err());
    let scanned: Vec<(&MxRecord, &ScanResults)> = results
        .iter()
        .filter_map(|(mx, result)| result.as_ref().ok().map(|scan| (mx, scan)))
        .collect();
    // A host whose vulnerability phase could not complete has the checks it
    // never ran as not executed.
    let host_vulnerabilities = crate::vulnerabilities::aggregation::with_unrun_checks(
        &scanned
            .iter()
            .map(|(_, scan)| {
                (
                    scan.vulnerabilities.as_slice(),
                    scan.vulnerability_phase_failure(),
                )
            })
            .collect::<Vec<_>>(),
    );
    // MX hosts that disagree about a check name themselves in its details.
    let differing = crate::vulnerabilities::aggregation::types_with_differing_details(
        host_vulnerabilities.iter().map(Vec::as_slice),
    );

    for ((mx, _), vulnerabilities) in scanned.into_iter().zip(&host_vulnerabilities) {
        for vulnerability in vulnerabilities {
            let vulnerability = &crate::vulnerabilities::aggregation::labeled_by_backend(
                vulnerability,
                &mx.hostname,
                &differing,
            );
            if let Some(existing) = aggregated
                .iter_mut()
                .find(|item| item.vuln_type == vulnerability.vuln_type)
            {
                merge_vulnerability_result(existing, vulnerability);
            } else {
                aggregated.push(vulnerability.clone());
            }
        }
    }

    if incomplete_coverage {
        for vulnerability in &mut aggregated {
            // A failed MX host may be vulnerable, so a negative verdict is no
            // longer conclusive; one confirmed on a scanned host stays
            // confirmed (and graded, stored and checked by compliance).
            vulnerability.inconclusive |= !vulnerability.vulnerable;
            if !vulnerability.details.contains("incomplete MX coverage") {
                vulnerability.details = format!(
                    "{}; incomplete MX coverage - at least one MX host failed during scanning",
                    vulnerability.details
                );
            }
        }
    }

    aggregated.sort_by_key(|vulnerability| vulnerability.vuln_type.sort_key());
    aggregated
}

fn log_mx_server_scan(
    scan_index: usize,
    total_records: usize,
    priority: u16,
    duration: Duration,
    result: &Result<ScanResults>,
) {
    let duration_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    match result {
        Ok(_) => {
            #[rustfmt::skip]
            info!(event_name = "dns.mx.server_scan.completed", operation = "scan_mx_record", scan_index, total_records, priority, duration_ms, outcome = "success", "MX server scan completed");
        }
        Err(error) => {
            #[rustfmt::skip]
            warn!(event_name = "dns.mx.server_scan.failed", operation = "scan_mx_record", scan_index, total_records, priority, duration_ms, error_type = "scan", error_code = error.observability_code(), outcome = "failed", "MX server scan failed");
        }
    }
}

fn log_mx_scan_summary(total_records: usize, successful_scans: usize, duration_ms: u64) {
    let failed_scans = total_records.saturating_sub(successful_scans);
    if failed_scans == 0 {
        #[rustfmt::skip]
        info!(event_name = "dns.mx.scan.completed", operation = "scan_all_mx", total_records, successful_scans, failed_scans, duration_ms, outcome = "success", "MX scan completed");
    } else {
        #[rustfmt::skip]
        warn!(event_name = "dns.mx.scan.completed", operation = "scan_all_mx", total_records, successful_scans, failed_scans, duration_ms, error_type = "partial_scan", error_code = "mx_server_scan_failed", outcome = "partial_failure", "MX scan completed with server failures");
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "mx_tests.rs"]
mod tests;
