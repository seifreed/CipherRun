// POODLE (Padding Oracle On Downgraded Legacy Encryption) Vulnerability Test
// CVE-2014-3566 (SSL 3.0 POODLE)
// CVE-2014-8730 (TLS POODLE)
// CVE-2019-5592 (Zombie POODLE, GOLDENDOODLE, Sleeping POODLE)
// CVE-2011-4576 (OpenSSL 0-Length Fragment)
//
// POODLE exploits flaws in CBC padding validation in SSL 3.0 and some TLS implementations.
// This module implements detection for multiple POODLE variants:
//
// 1. Classic POODLE (SSLv3) - CVE-2014-3566
// 2. TLS POODLE - CVE-2014-8730
// 3. Zombie POODLE - Observable MAC validity oracle despite invalid padding
// 4. GOLDENDOODLE - Padding oracle with specific error responses
// 5. Sleeping POODLE - Timing-based padding oracle
// 6. OpenSSL 0-Length - CVE-2011-4576 - Zero-length fragment vulnerability
//
// Detection methodology based on Tripwire padcheck and SSL Labs approach:
// Send deliberately malformed TLS records with different padding/MAC combinations
// and analyze server responses for observable differences (padding oracles).

mod network_probes;
mod oracle_detection;
mod record_builder;
mod result;

use crate::Result;
use crate::utils::network::Target;
use crate::utils::timing::{TimingOracleConfig, TimingSampleSet, detect_timing_oracle};
use std::sync::Arc;
use std::time::Duration;

pub use result::{PoodleTestResult, PoodleVariant, PoodleVariantResult, TimingData};

/// POODLE vulnerability tester
pub struct PoodleTester<'a> {
    target: &'a Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    /// Run the padding-oracle probes against every resolved IP (`--test-all-ips`).
    test_all_ips: bool,
    probe_backend: Arc<dyn network_probes::ProbeBackend>,
}

/// Padding-oracle probe outcomes for one target (one IP with `--test-all-ips`).
struct OracleProbes {
    tls_poodle: Option<bool>,
    variants: [PoodleVariantResult; 4],
}

impl<'a> PoodleTester<'a> {
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            sni_hostname: None,
            test_all_ips: false,
            probe_backend: Arc::new(network_probes::NetworkProbeBackend),
        }
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    fn with_probe_backend(mut self, probe_backend: Arc<dyn network_probes::ProbeBackend>) -> Self {
        self.probe_backend = probe_backend;
        self
    }

    /// Configure STARTTLS negotiation before each POODLE probe.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
        server_mode: bool,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self.starttls_server_mode = server_mode;
        self
    }

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Probe every resolved IP instead of only the first one.
    pub fn with_test_all_ips(mut self, test_all_ips: bool) -> Self {
        self.test_all_ips = test_all_ips;
        self
    }

    fn probe_options(&self) -> network_probes::ProbeOptions<'_> {
        network_probes::ProbeOptions {
            starttls: self.starttls,
            starttls_hostname: self.starttls_hostname.as_deref(),
            starttls_server_mode: self.starttls_server_mode,
            sni_hostname: self.sni_hostname.as_deref(),
        }
    }

    /// Test for all POODLE vulnerability variants
    pub async fn test(&self) -> Result<PoodleTestResult> {
        let ssl3_supported = self.test_ssl3().await?;
        let tls_poodle = self.test_tls_poodle(self.target).await?;

        Ok(PoodleTestResult::from_basic_probes(
            ssl3_supported,
            tls_poodle,
        ))
    }

    /// Test for all POODLE variants including newer CBC padding oracles
    pub async fn test_all_variants(&self) -> Result<PoodleTestResult> {
        let ssl3_supported = self.test_ssl3().await?;

        // The padding-oracle probes connect to one address. With
        // `--test-all-ips` they run once per IP and the per-IP outcomes are
        // merged; otherwise they run against the first IP as before.
        let ip_targets = self.oracle_targets()?;
        let mut per_ip = Vec::with_capacity(ip_targets.len());
        for (label, target) in &ip_targets {
            per_ip.push((*label, self.oracle_probes(target, ssl3_supported).await?));
        }
        let tls_poodle = merge_tls_poodle(per_ip.iter().map(|(_, probes)| probes.tls_poodle));
        let [zombie, golden, sleeping, openssl_0len] = merge_oracle_variants(per_ip);

        let variants = vec![
            Self::ssl3_variant_result(ssl3_supported),
            Self::tls_variant_result(tls_poodle),
            zombie,
            golden,
            sleeping,
            openssl_0len,
        ];

        Ok(PoodleTestResult::from_variant_results(
            ssl3_supported,
            tls_poodle,
            variants,
        ))
    }

    /// Targets the padding-oracle probes run against, labelled with their IP
    /// when every IP is probed separately.
    fn oracle_targets(&self) -> Result<Vec<(Option<std::net::IpAddr>, Target)>> {
        if !self.test_all_ips {
            return Ok(vec![(None, self.target.clone())]);
        }
        let addrs = self.target.socket_addrs();
        if addrs.is_empty() {
            return Err(crate::TlsError::NoSocketAddresses);
        }
        addrs
            .into_iter()
            .map(|addr| {
                Target::with_ips(self.target.hostname.clone(), addr.port(), vec![addr.ip()])
                    .map(|target| (Some(addr.ip()), target))
            })
            .collect()
    }

    /// Run every padding-oracle probe against `target`.
    async fn oracle_probes(
        &self,
        target: &Target,
        ssl3_supported: Option<bool>,
    ) -> Result<OracleProbes> {
        // Check CBC connectivity once (same check test_tls_poodle does internally).
        let cbc_connected = self
            .probe_backend
            .cbc_connection_outcome(target, self.probe_options())
            .await?;

        // Run each sub-test once and reuse results for both tls_poodle and variants list.
        let zombie = self.test_zombie_poodle(target).await?;
        let golden = self.test_goldendoodle(target).await?;
        let sleeping = self.test_sleeping_poodle(target).await?;
        let openssl_0len = self.test_openssl_0length(target, ssl3_supported).await?;

        let tls_poodle = if cbc_connected == Some(true) {
            Some(zombie.vulnerable || golden.vulnerable || sleeping.vulnerable)
        } else {
            None
        };

        Ok(OracleProbes {
            tls_poodle,
            variants: [zombie, golden, sleeping, openssl_0len],
        })
    }

    fn ssl3_variant_result(supported: Option<bool>) -> PoodleVariantResult {
        PoodleVariantResult {
            variant: PoodleVariant::SslV3,
            vulnerable: supported == Some(true),
            inconclusive: supported.is_none(),
            details: if supported == Some(true) {
                "SSL 3.0 is supported - vulnerable to classic POODLE attack".to_string()
            } else if supported.is_none() {
                "SSL 3.0 support inconclusive".to_string()
            } else {
                "SSL 3.0 is not supported".to_string()
            },
            timing_data: None,
        }
    }

    fn tls_variant_result(result: Option<bool>) -> PoodleVariantResult {
        PoodleVariantResult {
            variant: PoodleVariant::Tls,
            vulnerable: result == Some(true),
            inconclusive: result.is_none(),
            details: match result {
                Some(true) => {
                    "TLS implementation vulnerable to POODLE-style attack".to_string()
                }
                None => "TLS POODLE test inconclusive - no CBC cipher connection could be established to probe for a padding oracle".to_string(),
                Some(false) => "TLS implementation not vulnerable to POODLE because CBC-based TLS negotiation was not observed".to_string(),
            },
            timing_data: None,
        }
    }

    /// Test if SSL 3.0 is supported
    async fn test_ssl3(&self) -> Result<Option<bool>> {
        self.probe_backend
            .ssl3_supported(self.target, self.probe_options())
            .await
    }

    /// Test for TLS POODLE vulnerability
    async fn test_tls_poodle(&self, target: &Target) -> Result<Option<bool>> {
        let connected = self
            .probe_backend
            .cbc_connection_outcome(target, self.probe_options())
            .await?;

        if connected != Some(true) {
            return Ok(None);
        }

        let zombie = self.test_zombie_poodle(target).await?;
        let golden = self.test_goldendoodle(target).await?;
        let sleeping = self.test_sleeping_poodle(target).await?;

        Ok(Some(
            zombie.vulnerable || golden.vulnerable || sleeping.vulnerable,
        ))
    }

    /// Test for Zombie POODLE - Observable MAC validity oracle
    async fn test_zombie_poodle(&self, target: &Target) -> Result<PoodleVariantResult> {
        self.test_response_oracle_variant(
            target,
            PoodleVariant::ZombiePoodle,
            MalformedRecordType::InvalidPaddingValidMac,
            MalformedRecordType::InvalidPaddingInvalidMac,
            "Vulnerable to Zombie POODLE - Observable MAC validity oracle detected",
            "Not vulnerable to Zombie POODLE - No observable MAC oracle",
        )
        .await
    }

    /// Test for GOLDENDOODLE - Padding oracle with error response differentiation
    async fn test_goldendoodle(&self, target: &Target) -> Result<PoodleVariantResult> {
        self.test_response_oracle_variant(
            target,
            PoodleVariant::GoldenDoodle,
            MalformedRecordType::ValidPaddingInvalidMac,
            MalformedRecordType::InvalidPaddingInvalidMac,
            "Vulnerable to GOLDENDOODLE - Padding oracle detected via error differentiation",
            "Not vulnerable to GOLDENDOODLE - No padding oracle detected",
        )
        .await
    }

    /// Shared implementation for response-oracle-based POODLE variant tests.
    async fn test_response_oracle_variant(
        &self,
        target: &Target,
        variant: PoodleVariant,
        record_type_a: MalformedRecordType,
        record_type_b: MalformedRecordType,
        vulnerable_msg: &str,
        not_vulnerable_msg: &str,
    ) -> Result<PoodleVariantResult> {
        match self
            .probe_backend
            .supports_cbc_ciphers(target, self.probe_options())
            .await?
        {
            Some(true) => {}
            Some(false) => return Ok(Self::cbc_not_supported_result(variant)),
            None => return Ok(Self::cbc_inconclusive_result(variant)),
        }

        // Increased from 5 to 10 for better statistical significance
        const ITERATIONS: usize = 10;
        let mut responses_a = Vec::new();
        let mut responses_b = Vec::new();

        for _ in 0..ITERATIONS {
            responses_a.extend(
                self.probe_backend
                    .send_malformed_record(target, record_type_a, self.probe_options())
                    .await
                    .ok(),
            );
            responses_b.extend(
                self.probe_backend
                    .send_malformed_record(target, record_type_b, self.probe_options())
                    .await
                    .ok(),
            );
        }

        Ok(Self::response_oracle_result(
            variant,
            &responses_a,
            &responses_b,
            vulnerable_msg,
            not_vulnerable_msg,
        ))
    }

    fn response_oracle_result(
        variant: PoodleVariant,
        responses_a: &[ServerResponse],
        responses_b: &[ServerResponse],
        vulnerable_msg: &str,
        not_vulnerable_msg: &str,
    ) -> PoodleVariantResult {
        let oracle_detected = oracle_detection::detect_response_oracle(responses_a, responses_b);
        // Sample floor mirrors the MIN_TIMING_SAMPLES guard inside detect_response_oracle.
        // Below this, we cannot distinguish "no oracle" from "not enough data".
        const MIN_SAMPLES_FOR_VERDICT: usize = 3;
        let enough_samples = responses_a.len() >= MIN_SAMPLES_FOR_VERDICT
            && responses_b.len() >= MIN_SAMPLES_FOR_VERDICT;

        PoodleVariantResult {
            variant,
            vulnerable: oracle_detected,
            inconclusive: !oracle_detected && !enough_samples,
            details: if oracle_detected {
                format!(
                    "{} ({} iterations)",
                    vulnerable_msg,
                    responses_a.len().min(responses_b.len())
                )
            } else if !enough_samples {
                format!(
                    "Inconclusive - insufficient probe samples (valid: {}, invalid: {}, need ≥{} each)",
                    responses_a.len(),
                    responses_b.len(),
                    MIN_SAMPLES_FOR_VERDICT,
                )
            } else {
                not_vulnerable_msg.to_string()
            },
            timing_data: None,
        }
    }

    /// Test for Sleeping POODLE - Timing-based padding oracle
    async fn test_sleeping_poodle(&self, target: &Target) -> Result<PoodleVariantResult> {
        match self
            .probe_backend
            .supports_cbc_ciphers(target, self.probe_options())
            .await?
        {
            Some(true) => {}
            Some(false) => {
                return Ok(Self::cbc_not_supported_result(
                    PoodleVariant::SleepingPoodle,
                ));
            }
            None => return Ok(Self::cbc_inconclusive_result(PoodleVariant::SleepingPoodle)),
        }

        // Increased from 20 to 30 for better statistical confidence
        const SAMPLES: usize = 30;
        let mut valid_timings = TimingSampleSet::with_capacity(SAMPLES);
        let mut invalid_timings = TimingSampleSet::with_capacity(SAMPLES);

        for _ in 0..SAMPLES {
            let _ = self
                .probe_backend
                .measure_response_time(
                    target,
                    MalformedRecordType::ValidPaddingInvalidMac,
                    self.probe_options(),
                )
                .await
                .map(|timing| valid_timings.push(timing));
            let _ = self
                .probe_backend
                .measure_response_time(
                    target,
                    MalformedRecordType::InvalidPaddingInvalidMac,
                    self.probe_options(),
                )
                .await
                .map(|timing| invalid_timings.push(timing));
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        Ok(Self::sleeping_poodle_result(
            &valid_timings,
            &invalid_timings,
        ))
    }

    fn sleeping_poodle_result(
        valid_timings: &TimingSampleSet,
        invalid_timings: &TimingSampleSet,
    ) -> PoodleVariantResult {
        const TIMING_THRESHOLD_MS: f64 = 15.0;

        if valid_timings.is_empty() || invalid_timings.is_empty() {
            return PoodleVariantResult {
                variant: PoodleVariant::SleepingPoodle,
                vulnerable: false,
                inconclusive: true,
                details: "Inconclusive - could not collect timing samples".to_string(),
                timing_data: None,
            };
        }

        // Adaptive threshold based on coefficient of variation
        let cv_estimate = valid_timings
            .compute_statistics()
            .map(|s| s.coefficient_of_variation)
            .unwrap_or(0.5);

        let adaptive_threshold = if cv_estimate > 0.3 {
            // High variance network - increase threshold
            TIMING_THRESHOLD_MS * (1.0 + cv_estimate)
        } else {
            TIMING_THRESHOLD_MS
        };

        let config = TimingOracleConfig {
            min_samples: 10, // Increased from 5 for better reliability
            timing_threshold_ms: adaptive_threshold,
            cv_max: 0.5,
            significance_base_ms: 10.0,
        };

        let analysis = match detect_timing_oracle(valid_timings, invalid_timings, &config) {
            Some(result) => result,
            None => {
                return PoodleVariantResult {
                    variant: PoodleVariant::SleepingPoodle,
                    vulnerable: false,
                    // V3 fix: explicit inconclusive flag replaces the previous
                    // string-match approach in `checks.rs` that missed the
                    // "Insufficient timing samples" message.
                    inconclusive: true,
                    details: format!(
                        "Inconclusive - insufficient timing samples (valid: {}, invalid: {}). Need at least 10 samples for reliable detection.",
                        valid_timings.len(),
                        invalid_timings.len()
                    ),
                    timing_data: None,
                };
            }
        };

        let vs = &analysis.valid_stats;
        let is = &analysis.invalid_stats;
        let min_samples = vs.count.min(is.count);

        let timing_data = Some(TimingData {
            valid_padding_avg_ms: vs.mean,
            invalid_padding_avg_ms: is.mean,
            valid_padding_median_ms: vs.median,
            invalid_padding_median_ms: is.median,
            valid_padding_p95_ms: vs.p95,
            invalid_padding_p95_ms: is.p95,
            timing_difference_ms: analysis.timing_diff_ms,
            timing_difference_confidence_interval_95_ms: analysis
                .difference_confidence_interval_95_ms,
            samples_collected: min_samples,
        });

        let details = if analysis.oracle_detected {
            format!(
                "Suspected Sleeping POODLE timing oracle (INCONCLUSIVE) - valid mean/median/p95={:.2}/{:.2}/{:.2}ms, \
                 invalid mean/median/p95={:.2}/{:.2}/{:.2}ms, diff={:.2}ms (95% CI {:.2}-{:.2}ms; threshold: {:.1}ms). A remote timing \
                 difference cannot conclusively confirm the oracle (network jitter dwarfs the MAC \
                 timing signal); confirm with a local/low-latency test.",
                vs.mean,
                vs.median,
                vs.p95,
                is.mean,
                is.median,
                is.p95,
                analysis.timing_diff_ms,
                analysis.difference_confidence_interval_95_ms.0,
                analysis.difference_confidence_interval_95_ms.1,
                adaptive_threshold
            )
        } else if !analysis.timing_reliable {
            format!(
                "Inconclusive - Timing measurement unreliable (CV valid={:.2}, invalid={:.2}). \
                 Diff={:.2}ms - high variance suggests network jitter, not timing oracle.",
                vs.coefficient_of_variation, is.coefficient_of_variation, analysis.timing_diff_ms
            )
        } else if analysis.timing_diff_ms <= adaptive_threshold {
            format!(
                "Not vulnerable to Sleeping POODLE - Timing diff ({:.2}ms) below threshold ({:.1}ms). \
                 Valid={:.2}ms, Invalid={:.2}ms",
                analysis.timing_diff_ms, adaptive_threshold, vs.mean, is.mean
            )
        } else {
            format!(
                "Not vulnerable to Sleeping POODLE - Timing difference ({:.2}ms) not statistically significant. \
                 Valid={:.2}ms (σ={:.2}ms), Invalid={:.2}ms (σ={:.2}ms)",
                analysis.timing_diff_ms, vs.mean, vs.stddev, is.mean, is.stddev
            )
        };

        PoodleVariantResult {
            variant: PoodleVariant::SleepingPoodle,
            // A remote timing difference cannot conclusively confirm the oracle
            // (network jitter is orders of magnitude larger than the MAC-timing
            // signal — the same limitation that keeps Lucky13 inconclusive), so a
            // positive detection is reported as suspected/inconclusive, never as a
            // hard vulnerable verdict, to avoid false positives on hardened hosts.
            vulnerable: false,
            inconclusive: analysis.oracle_detected || !analysis.timing_reliable,
            details,
            timing_data,
        }
    }

    /// Test for OpenSSL 0-Length Fragment vulnerability (CVE-2011-4576)
    async fn test_openssl_0length(
        &self,
        target: &Target,
        ssl3_supported: Option<bool>,
    ) -> Result<PoodleVariantResult> {
        // CVE-2011-4576 is specific to SSL 3.0 CBC record processing in old
        // OpenSSL; a server that does not negotiate SSL 3.0 cannot be affected.
        // Accepting a zero-length application-data record over TLS is normal,
        // RFC-permitted behaviour and is NOT evidence of this vulnerability — the
        // previous heuristic keyed on `connection_accepted`, which is set true
        // whenever the handshake completes, so it flagged every CBC-capable
        // server (Cloudflare, Google, ...) as vulnerable.
        if ssl3_supported == Some(false) {
            return Ok(PoodleVariantResult {
                variant: PoodleVariant::OpenSsl0Length,
                vulnerable: false,
                inconclusive: false,
                details: "Not vulnerable to OpenSSL 0-Length Fragment (CVE-2011-4576) - SSL 3.0 is not supported, so the SSL 3.0-only flaw cannot apply".to_string(),
                timing_data: None,
            });
        }
        if ssl3_supported.is_none() {
            return Ok(PoodleVariantResult {
                variant: PoodleVariant::OpenSsl0Length,
                vulnerable: false,
                inconclusive: true,
                details: "OpenSSL 0-Length Fragment (CVE-2011-4576) inconclusive - SSL 3.0 support could not be determined".to_string(),
                timing_data: None,
            });
        }

        match self
            .probe_backend
            .supports_cbc_ciphers(target, self.probe_options())
            .await?
        {
            Some(true) => {}
            Some(false) => {
                return Ok(Self::cbc_not_supported_result(
                    PoodleVariant::OpenSsl0Length,
                ));
            }
            None => return Ok(Self::cbc_inconclusive_result(PoodleVariant::OpenSsl0Length)),
        }

        // SSL 3.0 with CBC is offered. Send the zero-length fragment and treat
        // only an abnormal reaction (the handshake/probe failing to complete) as
        // a signal — normal acceptance is not the flaw. Even so, confirming the
        // memory-disclosure conclusively requires observing leaked plaintext,
        // which is not feasible remotely, so a normally-handled probe is reported
        // inconclusive rather than vulnerable.
        const ITERATIONS: usize = 3;
        let mut probe_anomalies = 0;
        for _ in 0..ITERATIONS {
            match self
                .probe_backend
                .send_malformed_record(
                    target,
                    MalformedRecordType::ZeroLengthFragment,
                    self.probe_options(),
                )
                .await
            {
                Ok(response)
                    if !response.connection_accepted || response.shows_differential_behavior =>
                {
                    probe_anomalies += 1
                }
                _ => {}
            }
        }

        Ok(PoodleVariantResult {
            variant: PoodleVariant::OpenSsl0Length,
            vulnerable: false,
            inconclusive: true,
            details: format!(
                "OpenSSL 0-Length Fragment (CVE-2011-4576) inconclusive - SSL 3.0 with CBC is offered; \
                 confirming the memory-disclosure flaw requires observing leaked plaintext, which a remote \
                 probe cannot do reliably ({}/{} probes saw an abnormal reaction). Disable SSL 3.0.",
                probe_anomalies, ITERATIONS
            ),
            timing_data: None,
        })
    }

    fn cbc_not_supported_result(variant: PoodleVariant) -> PoodleVariantResult {
        PoodleVariantResult {
            variant,
            vulnerable: false,
            inconclusive: false,
            details: "CBC ciphers not supported - not vulnerable".to_string(),
            timing_data: None,
        }
    }

    fn cbc_inconclusive_result(variant: PoodleVariant) -> PoodleVariantResult {
        PoodleVariantResult {
            variant,
            vulnerable: false,
            inconclusive: true,
            details: "CBC cipher support probe inconclusive - could not complete TLS connection"
                .to_string(),
            timing_data: None,
        }
    }
}

/// Merge per-IP TLS POODLE outcomes: vulnerable if any IP is, not vulnerable
/// if any IP answered, inconclusive only when no IP gave an answer.
fn merge_tls_poodle(outcomes: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    outcomes.fold(None, |merged, outcome| match (merged, outcome) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    })
}

/// Merge each padding-oracle variant across IPs with the same rule as
/// [`merge_tls_poodle`]. A single unlabelled target keeps its results as-is;
/// per-IP results carry their IP in the details.
fn merge_oracle_variants(
    per_ip: Vec<(Option<std::net::IpAddr>, OracleProbes)>,
) -> [PoodleVariantResult; 4] {
    let mut columns: [Vec<PoodleVariantResult>; 4] = Default::default();
    for (label, probes) in per_ip {
        for (column, mut variant) in columns.iter_mut().zip(probes.variants) {
            if let Some(ip) = label {
                variant.details = format!("{ip}: {}", variant.details);
            }
            column.push(variant);
        }
    }
    columns.map(merge_variant_across_ips)
}

/// `results` holds one entry per probed target, so it is never empty.
fn merge_variant_across_ips(mut results: Vec<PoodleVariantResult>) -> PoodleVariantResult {
    // Vulnerable first, then any definitive answer, else the first IP's
    // inconclusive result.
    let position = results
        .iter()
        .position(|result| result.vulnerable)
        .or_else(|| results.iter().position(|result| !result.inconclusive))
        .unwrap_or(0);
    results.swap_remove(position)
}

// ── Internal types ──────────────────────────────────────────────────────────

/// Types of malformed TLS records for oracle detection
#[derive(Debug, Clone, Copy)]
pub(crate) enum MalformedRecordType {
    InvalidPaddingValidMac,
    ValidPaddingInvalidMac,
    InvalidPaddingInvalidMac,
    ZeroLengthFragment,
}

/// Server response to malformed record
#[derive(Debug, Clone)]
pub(crate) struct ServerResponse {
    pub connection_accepted: bool,
    pub alert_type: Option<u8>,
    pub response_time_ms: f64,
    pub shows_differential_behavior: bool,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
