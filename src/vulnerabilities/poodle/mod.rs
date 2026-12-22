// POODLE (Padding Oracle On Downgraded Legacy Encryption) Vulnerability Test
// CVE-2014-3566 (SSL 3.0 POODLE)
// CVE-2014-8730 (TLS POODLE)
// CVE-2019-5592 (Zombie POODLE, GOLDENDOODLE, Sleeping POODLE)
// CVE-2019-1559 (OpenSSL 0-Length padding oracle)
//
// POODLE exploits flaws in CBC padding validation in SSL 3.0 and some TLS implementations.
// This module implements detection for multiple POODLE variants:
//
// 1. Classic POODLE (SSLv3) - CVE-2014-3566
// 2. TLS POODLE - CVE-2014-8730
// 3. Zombie POODLE - Observable MAC validity oracle despite invalid padding
// 4. GOLDENDOODLE - Padding oracle with specific error responses
// 5. Sleeping POODLE - Timing-based padding oracle
// 6. OpenSSL 0-Length - CVE-2019-1559 - Zero-length record padding oracle
//
// The 0-Length check completes a real handshake and sends encrypted records
// (zero_length.rs); the other response oracles use the record builder.
// Detection methodology based on Tripwire padcheck and SSL Labs approach:
// Send deliberately malformed TLS records with different padding/MAC combinations
// and analyze server responses for observable differences (padding oracles).

mod network_probes;
mod oracle_detection;
mod record_builder;
mod result;
mod zero_length;

use crate::Result;
use crate::utils::network::Target;
use crate::utils::timing::{TimingOracleConfig, TimingSampleSet, detect_timing_oracle};
use std::sync::Arc;
use std::time::Duration;

pub use result::{PoodleTestResult, PoodleVariant, PoodleVariantResult, TimingData};
use zero_length::{ZeroLengthReaction, ZeroLengthSuites};

/// POODLE vulnerability tester
pub struct PoodleTester<'a> {
    target: &'a Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    probe_backend: Arc<dyn network_probes::ProbeBackend>,
}

/// Padding-oracle probe outcomes for the target.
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

        // The padding-oracle probes connect to the target's first address; a
        // multi-address target is scanned once per address by the scanner,
        // which merges the per-address verdicts.
        let OracleProbes {
            tls_poodle,
            variants: [zombie, golden, sleeping, openssl_0len],
        } = self.oracle_probes(self.target).await?;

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

    /// Run every padding-oracle probe against `target`.
    async fn oracle_probes(&self, target: &Target) -> Result<OracleProbes> {
        // Check CBC connectivity once (same check test_tls_poodle does internally).
        let cbc_connected = self
            .probe_backend
            .cbc_connection_outcome(target, self.probe_options())
            .await?;

        // Run each sub-test once and reuse results for both tls_poodle and variants list.
        let zombie = self.test_zombie_poodle(target).await?;
        let golden = self.test_goldendoodle(target).await?;
        let sleeping = self.test_sleeping_poodle(target).await?;
        let openssl_0len = self.test_openssl_0length(target).await?;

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
            MalformedRecordType::ValidMacOnly,
            MalformedRecordType::BothInvalid,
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
            MalformedRecordType::ValidPaddingOnly,
            MalformedRecordType::BothInvalid,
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

        // Only responses from connections that reached the malformed record
        // count as samples; failed connections would look like identical
        // silent answers and fake a "no oracle" verdict.
        for _ in 0..ITERATIONS {
            responses_a.extend(
                self.probe_backend
                    .send_malformed_record(target, record_type_a, self.probe_options())
                    .await
                    .ok()
                    .filter(|response| response.connection_accepted),
            );
            responses_b.extend(
                self.probe_backend
                    .send_malformed_record(target, record_type_b, self.probe_options())
                    .await
                    .ok()
                    .filter(|response| response.connection_accepted),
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
                    MalformedRecordType::ValidPaddingOnly,
                    self.probe_options(),
                )
                .await
                .map(|timing| valid_timings.push(timing));
            let _ = self
                .probe_backend
                .measure_response_time(
                    target,
                    MalformedRecordType::BothInvalid,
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

    /// Test for the OpenSSL 0-Length padding oracle (CVE-2019-1559).
    ///
    /// OpenSSL 1.0.2 before 1.0.2r, used by an application that calls
    /// `SSL_shutdown()` twice after a protocol error, keeps the connection
    /// open after rejecting a zero-length CBC record with valid padding and
    /// closes it at once when the padding is invalid (see `zero_length.rs`).
    /// Each round sends both records on fresh, fully handshaken connections.
    async fn test_openssl_0length(&self, target: &Target) -> Result<PoodleVariantResult> {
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

        let mut suites = ZeroLengthSuites::Sha384;
        let mut rounds = Vec::with_capacity(ZERO_LENGTH_ROUNDS);
        for _ in 0..ZERO_LENGTH_ROUNDS {
            let valid = self.zero_length_reaction(target, true, &mut suites).await;
            let invalid = self.zero_length_reaction(target, false, &mut suites).await;
            match (valid, invalid) {
                (Ok(valid), Ok(invalid)) => rounds.push((valid, invalid)),
                (Err(reason), _) | (_, Err(reason)) => {
                    return Ok(zero_length_inconclusive(reason));
                }
            }
        }
        Ok(zero_length_result(&rounds))
    }

    /// One zero-length probe, falling back from the SHA-384 suites to any
    /// AES-CBC suite when the server negotiates none of them.
    async fn zero_length_reaction(
        &self,
        target: &Target,
        valid_padding: bool,
        suites: &mut ZeroLengthSuites,
    ) -> std::result::Result<ZeroLengthReaction, String> {
        loop {
            let outcome = self
                .probe_backend
                .zero_length_record_reaction(target, valid_padding, *suites, self.probe_options())
                .await;
            match outcome {
                Ok(Some(reaction)) => return Ok(reaction),
                Ok(None) if *suites == ZeroLengthSuites::Sha384 => {
                    *suites = ZeroLengthSuites::AnyAesCbc;
                }
                Ok(None) => {
                    return Err("no AES-CBC suite could be negotiated over TLS 1.1/1.2".to_string());
                }
                Err(error) => {
                    log_zero_length_probe_failed(&error);
                    return Err(format!("a probe connection failed: {error}"));
                }
            }
        }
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

/// Rounds of (valid padding, invalid padding) probes per verdict.
const ZERO_LENGTH_ROUNDS: usize = 3;

/// Record a zero-length record probe that could not complete.
fn log_zero_length_probe_failed(error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.poodle.openssl_0length.probe_failed", error_code = error.observability_code(), outcome = "inconclusive", "OpenSSL 0-Length zero-length record probe failed");
}

fn zero_length_inconclusive(reason: String) -> PoodleVariantResult {
    PoodleVariantResult {
        variant: PoodleVariant::OpenSsl0Length,
        vulnerable: false,
        inconclusive: true,
        details: format!("OpenSSL 0-Length (CVE-2019-1559) inconclusive - {reason}"),
        timing_data: None,
    }
}

/// Verdict from (valid padding, invalid padding) reactions: vulnerable only
/// when every round shows the CVE-2019-1559 signature (both records rejected
/// with an alert, the connection left open for valid padding and closed for
/// invalid padding); not vulnerable when the two records always get the same
/// reaction; inconclusive otherwise.
fn zero_length_result(rounds: &[(ZeroLengthReaction, ZeroLengthReaction)]) -> PoodleVariantResult {
    let signature = rounds.iter().filter(|(valid, invalid)| {
        valid.alerted && invalid.alerted && !valid.closed && invalid.closed
    });
    let identical = rounds.iter().filter(|(valid, invalid)| valid == invalid);
    let (signature, identical) = (signature.count(), identical.count());
    let total = rounds.len();
    let (vulnerable, inconclusive, details) = if signature == total {
        (
            true,
            false,
            format!(
                "Vulnerable to OpenSSL 0-Length (CVE-2019-1559) - in {total}/{total} rounds the server rejected a zero-length CBC record but kept the connection open when its padding was valid and closed it when the padding was invalid (OpenSSL 1.0.2 before 1.0.2r); upgrade OpenSSL and prefer AEAD suites"
            ),
        )
    } else if identical == total {
        (
            false,
            false,
            format!(
                "Not vulnerable to OpenSSL 0-Length (CVE-2019-1559) - zero-length CBC records with valid and invalid padding got the same reaction in {total}/{total} rounds"
            ),
        )
    } else {
        (
            false,
            true,
            format!(
                "OpenSSL 0-Length (CVE-2019-1559) inconclusive - inconsistent reactions ({signature}/{total} rounds matched the oracle signature, {identical}/{total} were identical)"
            ),
        )
    };
    log_zero_length_verdict(vulnerable, inconclusive, signature, identical);
    PoodleVariantResult {
        variant: PoodleVariant::OpenSsl0Length,
        vulnerable,
        inconclusive,
        details,
        timing_data: None,
    }
}

fn log_zero_length_verdict(vulnerable: bool, inconclusive: bool, matched: usize, same: usize) {
    #[rustfmt::skip]
    tracing::info!(event_name = "vulnerability.poodle.openssl_0length.verdict", vulnerable, inconclusive, matched, same, "OpenSSL 0-Length verdict");
}

// ── Internal types ──────────────────────────────────────────────────────────

/// Types of malformed TLS records for oracle detection
#[derive(Debug, Clone, Copy)]
pub(crate) enum MalformedRecordType {
    /// Invalid padding, valid MAC.
    ValidMacOnly,
    /// Valid padding, invalid MAC.
    ValidPaddingOnly,
    /// Invalid padding and invalid MAC.
    BothInvalid,
}

/// Server response to malformed record
#[derive(Debug, Clone)]
pub(crate) struct ServerResponse {
    pub connection_accepted: bool,
    pub alert_type: Option<u8>,
    pub response_time_ms: f64,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
