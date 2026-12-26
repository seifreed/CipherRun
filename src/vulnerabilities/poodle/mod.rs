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
// 4. GOLDENDOODLE - Padding validity oracle despite an invalid MAC
// 5. Sleeping POODLE - Timing-based padding oracle
// 6. OpenSSL 0-Length - CVE-2019-1559 - Zero-length record padding oracle
//
// Detection follows Tripwire's padcheck (Craig Young, Black Hat Asia 2019)
// and RUB-NDS TLS-Padding-Oracles (Merget et al., USENIX Security 2019):
// complete a real TLS 1.0-1.2 CBC handshake (raw_handshake.rs), send one
// encrypted record with a chosen MAC/padding defect (record_builder.rs,
// encrypted_probe.rs) and compare how the server reacts to the different
// defects, for every CBC family (protocol, cipher, MAC) the server accepts
// (families.rs).

mod block_ciphers;
mod cbc_suites;
mod encrypted_probe;
mod families;
mod network_probes;
mod raw_handshake;
mod record_builder;
mod record_layer;
mod result;
mod seed;

use crate::Result;
use crate::utils::network::Target;
use crate::utils::timing::{TimingOracleConfig, TimingSampleSet, detect_timing_oracle};
use std::sync::Arc;
use std::time::Duration;

use cbc_suites::CbcFamily;
use encrypted_probe::{OBSERVE_WINDOW, RecordObservation, RecordReaction};
use families::{FamilyScan, combine_family_results};
use record_builder::CraftedRecord;
pub use result::{PoodleTestResult, PoodleVariant, PoodleVariantResult, TimingData};

/// The CBC handshake and record layer, for the CVE-2016-2107 check
/// (`padding_oracle_2016`), which sends its record the same way.
pub(crate) mod crafted_cbc_record {
    pub(crate) use super::cbc_suites::{CbcFamily, CbcProtocol, CipherKind, Mac};
    pub(crate) use super::encrypted_probe::RecordReaction;
    use super::encrypted_probe::{OBSERVE_WINDOW, crafted_record_reaction};
    use super::network_probes::ProbeOptions;
    use super::record_builder::CraftedRecord;
    use crate::Result;
    use crate::utils::network::Target;

    /// Handshake with a suite of `family`, send the CVE-2016-2107 record (two
    /// blocks of valid padding, no room for a MAC) and observe the reaction.
    /// `Ok(None)`: the server negotiated no suite of `family`.
    pub(crate) async fn padding_only_reaction(
        target: &Target,
        family: CbcFamily,
        starttls: Option<crate::starttls::StarttlsProtocol>,
        starttls_hostname: Option<&str>,
        starttls_server_mode: bool,
        sni_hostname: Option<&str>,
    ) -> Result<Option<RecordReaction>> {
        let options = ProbeOptions {
            starttls,
            starttls_hostname,
            starttls_server_mode,
            sni_hostname,
            refused_protocols: &[],
        };
        let observation = crafted_record_reaction(
            target,
            CraftedRecord::PaddingOnly,
            family,
            options,
            OBSERVE_WINDOW,
        )
        .await?;
        Ok(observation.map(|observation| observation.reaction))
    }
}

/// POODLE vulnerability tester
pub struct PoodleTester<'a> {
    target: &'a Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    probe_backend: Arc<dyn network_probes::ProbeBackend>,
    /// CBC families the server accepts, discovered on first use.
    cbc_families: tokio::sync::OnceCell<FamilyScan>,
    /// Versions the protocol scan found refused.
    refused_protocols: Vec<crate::protocols::Protocol>,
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
            cbc_families: tokio::sync::OnceCell::new(),
            refused_protocols: Vec::new(),
        }
    }

    /// The versions the protocol scan found conclusively refused: an
    /// unanswered CBC support probe in one of them is a refusal.
    pub fn with_refused_protocols(mut self, refused: Vec<crate::protocols::Protocol>) -> Self {
        self.refused_protocols = refused;
        self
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
            refused_protocols: &self.refused_protocols,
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
        // Check CBC support once (same check test_tls_poodle does internally).
        let cbc_gate = self.cbc_gate(target).await?;

        // Run each sub-test once and reuse results for both tls_poodle and variants list.
        let zombie = self.test_zombie_poodle(target).await?;
        let golden = self.test_goldendoodle(target).await?;
        let sleeping = self.test_sleeping_poodle(target).await?;
        let openssl_0len = self.test_openssl_0length(target).await?;

        let tls_poodle = match cbc_gate {
            Some(true) => tls_poodle_verdict(&[&zombie, &golden, &sleeping]),
            other => other,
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
                None => "TLS POODLE test inconclusive - no CBC suite could be negotiated to probe for a padding oracle".to_string(),
                Some(false) => "TLS implementation not vulnerable to POODLE: no CBC suite is accepted over TLS 1.0-1.2, or no CBC family showed a padding oracle".to_string(),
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
        let gate = self.cbc_gate(target).await?;
        if gate != Some(true) {
            return Ok(gate);
        }

        let zombie = self.test_zombie_poodle(target).await?;
        let golden = self.test_goldendoodle(target).await?;
        let sleeping = self.test_sleeping_poodle(target).await?;

        Ok(tls_poodle_verdict(&[&zombie, &golden, &sleeping]))
    }

    /// Test for Zombie POODLE: a MAC validity oracle on records whose
    /// padding is invalid (valid MAC vs invalid MAC, same POODLE padding).
    async fn test_zombie_poodle(&self, target: &Target) -> Result<PoodleVariantResult> {
        self.test_response_oracle_variant(
            target,
            PoodleVariant::ZombiePoodle,
            MalformedRecordType::ValidMacOnly,
            MalformedRecordType::BothInvalid,
        )
        .await
    }

    /// Test for GOLDENDOODLE: a padding validity oracle on records whose MAC
    /// is invalid (valid padding vs invalid padding).
    async fn test_goldendoodle(&self, target: &Target) -> Result<PoodleVariantResult> {
        self.test_response_oracle_variant(
            target,
            PoodleVariant::GoldenDoodle,
            MalformedRecordType::ValidPaddingOnly,
            MalformedRecordType::BothInvalid,
        )
        .await
    }

    /// Send the `oracle` and `control` records on fresh, fully handshaken
    /// connections, `ORACLE_ROUNDS` times per accepted CBC family, and
    /// compare the reactions.
    async fn test_response_oracle_variant(
        &self,
        target: &Target,
        variant: PoodleVariant,
        oracle: MalformedRecordType,
        control: MalformedRecordType,
    ) -> Result<PoodleVariantResult> {
        let scan = match self.testable_families(target, variant).await? {
            Ok(scan) => scan,
            Err(result) => return Ok(result),
        };
        let mut results = Vec::with_capacity(scan.tested.len());
        for &family in &scan.tested {
            let rounds = self
                .record_rounds(
                    target,
                    variant,
                    family,
                    [
                        CraftedRecord::Oracle(oracle),
                        CraftedRecord::Oracle(control),
                    ],
                    ORACLE_ROUNDS,
                )
                .await;
            let result = match rounds {
                Ok(rounds) => response_oracle_result(variant, family, oracle, control, &rounds),
                Err(reason) => crafted_record_inconclusive(variant, &reason),
            };
            results.push((family, result));
        }
        Ok(combine_family_results(variant, results, scan))
    }

    /// Send each of `records` on a fresh connection over `family`, `rounds`
    /// times; `Err` holds the reason a probe could not complete.
    async fn record_rounds(
        &self,
        target: &Target,
        variant: PoodleVariant,
        family: CbcFamily,
        [first, second]: [CraftedRecord; 2],
        rounds: usize,
    ) -> std::result::Result<Vec<(RecordReaction, RecordReaction)>, String> {
        let mut reactions = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let first = self
                .crafted_reaction(target, variant, first, family, OBSERVE_WINDOW)
                .await?;
            let second = self
                .crafted_reaction(target, variant, second, family, OBSERVE_WINDOW)
                .await?;
            reactions.push((first.reaction, second.reaction));
        }
        Ok(reactions)
    }

    /// Test for Sleeping POODLE - Timing-based padding oracle
    /// over the first accepted CBC family (a remote timing difference is never
    /// more than suspected, so one family bounds the cost).
    async fn test_sleeping_poodle(&self, target: &Target) -> Result<PoodleVariantResult> {
        let variant = PoodleVariant::SleepingPoodle;
        let family = match self.testable_families(target, variant).await? {
            Ok(scan) => scan.tested[0],
            Err(result) => return Ok(result),
        };

        // Increased from 20 to 30 for better statistical confidence
        const SAMPLES: usize = 30;
        let mut valid_timings = TimingSampleSet::with_capacity(SAMPLES);
        let mut invalid_timings = TimingSampleSet::with_capacity(SAMPLES);

        for _ in 0..SAMPLES {
            let valid = self
                .crafted_reaction(
                    target,
                    variant,
                    CraftedRecord::Oracle(MalformedRecordType::ValidPaddingOnly),
                    family,
                    SLEEPING_WINDOW,
                )
                .await;
            let invalid = self
                .crafted_reaction(
                    target,
                    variant,
                    CraftedRecord::Oracle(MalformedRecordType::BothInvalid),
                    family,
                    SLEEPING_WINDOW,
                )
                .await;
            match (valid, invalid) {
                (Ok(valid), Ok(invalid)) => {
                    valid_timings.push(valid.response_ms);
                    invalid_timings.push(invalid.response_ms);
                }
                (Err(reason), _) | (_, Err(reason)) => {
                    return Ok(crafted_record_inconclusive(variant, &reason));
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        let mut result = Self::sleeping_poodle_result(&valid_timings, &invalid_timings);
        result.details.push_str(&format!(" [{family}]"));
        Ok(result)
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

        // Not vulnerable only when the whole 95% confidence interval of the
        // difference lies below the oracle threshold: the samples then rule an
        // oracle out whatever their relative spread (a loopback server answering
        // in about 1 ms has a large coefficient of variation from
        // sub-millisecond jitter alone), and a difference jitter could hide is
        // never read as its absence.
        let ruled_out = analysis.difference_confidence_interval_95_ms.1 <= TIMING_THRESHOLD_MS;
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
        } else if ruled_out {
            format!(
                "Not vulnerable to Sleeping POODLE - Timing diff ({:.2}ms, 95% CI {:.2}-{:.2}ms) below threshold ({:.1}ms). \
                 Valid={:.2}ms, Invalid={:.2}ms",
                analysis.timing_diff_ms,
                analysis.difference_confidence_interval_95_ms.0,
                analysis.difference_confidence_interval_95_ms.1,
                TIMING_THRESHOLD_MS,
                vs.mean,
                is.mean
            )
        } else if !analysis.timing_reliable {
            format!(
                "Inconclusive - Timing measurement unreliable (CV valid={:.2}, invalid={:.2}). \
                 Diff={:.2}ms (95% CI {:.2}-{:.2}ms) - high variance suggests network jitter, not timing oracle.",
                vs.coefficient_of_variation,
                is.coefficient_of_variation,
                analysis.timing_diff_ms,
                analysis.difference_confidence_interval_95_ms.0,
                analysis.difference_confidence_interval_95_ms.1
            )
        } else {
            // Neither an oracle nor its absence is shown: the interval still
            // reaches the threshold, so jitter could hide (or fake) a difference.
            format!(
                "Inconclusive - Timing difference ({:.2}ms, 95% CI {:.2}-{:.2}ms) neither significant nor ruled out below \
                 the {:.1}ms threshold. Valid={:.2}ms (σ={:.2}ms), Invalid={:.2}ms (σ={:.2}ms)",
                analysis.timing_diff_ms,
                analysis.difference_confidence_interval_95_ms.0,
                analysis.difference_confidence_interval_95_ms.1,
                TIMING_THRESHOLD_MS,
                vs.mean,
                vs.stddev,
                is.mean,
                is.stddev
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
            inconclusive: analysis.oracle_detected || !ruled_out,
            details,
            timing_data,
        }
    }

    /// Test for the OpenSSL 0-Length padding oracle (CVE-2019-1559).
    ///
    /// OpenSSL 1.0.2 before 1.0.2r, used by an application that calls
    /// `SSL_shutdown()` twice after a protocol error, keeps the connection
    /// open after rejecting a zero-length CBC record with valid padding and
    /// closes it at once when the padding is invalid. The oracle only shows
    /// on suites without a stitched AES-NI implementation (SHA-384 MACs,
    /// 3DES, Camellia), so every accepted CBC family is tested. Each round
    /// sends both records on fresh, fully handshaken connections.
    async fn test_openssl_0length(&self, target: &Target) -> Result<PoodleVariantResult> {
        let variant = PoodleVariant::OpenSsl0Length;
        let scan = match self.testable_families(target, variant).await? {
            Ok(scan) => scan,
            Err(result) => return Ok(result),
        };
        let records = [
            CraftedRecord::ZeroLength {
                valid_padding: true,
            },
            CraftedRecord::ZeroLength {
                valid_padding: false,
            },
        ];
        let mut results = Vec::with_capacity(scan.tested.len());
        for &family in &scan.tested {
            let rounds = self
                .record_rounds(target, variant, family, records, ZERO_LENGTH_ROUNDS)
                .await;
            let result = match rounds {
                Ok(rounds) => zero_length_result(family, &rounds),
                Err(reason) => crafted_record_inconclusive(variant, &reason),
            };
            results.push((family, result));
        }
        Ok(combine_family_results(variant, results, scan))
    }

    /// One crafted-record probe over `family`, retried once after a
    /// transport failure (a lost packet or a slow handshake among the many
    /// probe connections). `Err` holds the reason the probe could not complete.
    async fn crafted_reaction(
        &self,
        target: &Target,
        variant: PoodleVariant,
        record: CraftedRecord,
        family: CbcFamily,
        window: Duration,
    ) -> std::result::Result<RecordObservation, String> {
        let mut retried = false;
        loop {
            let outcome = self
                .probe_backend
                .crafted_record_reaction(target, record, family, self.probe_options(), window)
                .await;
            match outcome {
                Ok(Some(observation)) => return Ok(observation),
                Ok(None) => {
                    return Err(format!(
                        "the server refused the {family} suites it had accepted during discovery"
                    ));
                }
                Err(error) => {
                    log_crafted_record_probe_failed(variant, &error, retried);
                    if retried {
                        return Err(format!("a probe connection failed twice: {error}"));
                    }
                    retried = true;
                }
            }
        }
    }

    fn cbc_not_supported_result(variant: PoodleVariant) -> PoodleVariantResult {
        PoodleVariantResult {
            variant,
            vulnerable: false,
            inconclusive: false,
            details: "No CBC suite accepted over TLS 1.0-1.2, which this TLS padding oracle needs - not vulnerable".to_string(),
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
/// Rounds of (oracle record, control record) probes per Zombie POODLE /
/// GOLDENDOODLE verdict.
const ORACLE_ROUNDS: usize = 3;
/// How long a Sleeping POODLE sample waits for the server's reaction.
const SLEEPING_WINDOW: Duration = Duration::from_secs(2);

/// Record a crafted-record probe that could not complete.
fn log_crafted_record_probe_failed(variant: PoodleVariant, error: &crate::TlsError, retried: bool) {
    let outcome = if retried { "inconclusive" } else { "retrying" };
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.poodle.crafted_record.probe_failed", variant = variant.name(), error_code = error.observability_code(), retried, outcome, "POODLE crafted-record probe failed");
}

/// TLS POODLE from its padding-oracle checks: vulnerable when one is, not
/// vulnerable only when every check completed, else unknown.
fn tls_poodle_verdict(checks: &[&PoodleVariantResult]) -> Option<bool> {
    if checks.iter().any(|check| check.vulnerable) {
        Some(true)
    } else if checks.iter().any(|check| check.inconclusive) {
        None
    } else {
        Some(false)
    }
}

fn crafted_record_inconclusive(variant: PoodleVariant, reason: &str) -> PoodleVariantResult {
    PoodleVariantResult {
        variant,
        vulnerable: false,
        inconclusive: true,
        details: format!(
            "{} ({}) inconclusive - {reason}",
            variant.name(),
            variant.cve()
        ),
        timing_data: None,
    }
}

/// Short description of a reaction for verdict details.
fn describe_reaction(reaction: &RecordReaction) -> String {
    let alert = match (reaction.alerted, reaction.alert_description) {
        (false, _) => "no alert".to_string(),
        (true, Some(description)) => format!("alert {description}"),
        (true, None) => "undecryptable alert".to_string(),
    };
    let data = if reaction.app_data {
        ", application data"
    } else {
        ""
    };
    let close = if reaction.closed {
        "closed"
    } else {
        "left open"
    };
    format!("{alert}{data}, {close}")
}

/// Verdict from (oracle record, control record) reactions: vulnerable when
/// every round shows the same difference between the two records, not
/// vulnerable when the two records always get the same reaction,
/// inconclusive otherwise.
fn response_oracle_result(
    variant: PoodleVariant,
    family: CbcFamily,
    oracle: MalformedRecordType,
    control: MalformedRecordType,
    rounds: &[(RecordReaction, RecordReaction)],
) -> PoodleVariantResult {
    let total = rounds.len();
    let differing = rounds.iter().filter(|(a, b)| a != b).count();
    let identical = total - differing;
    let consistent = rounds.iter().all(|round| Some(round) == rounds.first());
    let name = variant.name();
    let (vulnerable, inconclusive, details) = match rounds.first() {
        Some((a, b)) if differing == total && consistent => (
            true,
            false,
            format!(
                "Vulnerable to {name} ({}) - encrypted {oracle:?} and {control:?} CBC records got different reactions in {total}/{total} rounds ({} vs {}): the server leaks {} validity",
                variant.cve(),
                describe_reaction(a),
                describe_reaction(b),
                match oracle {
                    MalformedRecordType::ValidMacOnly => "MAC",
                    _ => "padding",
                },
            ),
        ),
        Some((a, _)) if identical == total => (
            false,
            false,
            format!(
                "Not vulnerable to {name} - encrypted {oracle:?} and {control:?} CBC records got the same reaction ({}) in {total}/{total} rounds",
                describe_reaction(a),
            ),
        ),
        _ => (
            false,
            true,
            format!(
                "{name} inconclusive - inconsistent reactions to encrypted {oracle:?} and {control:?} CBC records ({differing}/{total} rounds differed, {identical}/{total} were identical)"
            ),
        ),
    };
    log_response_oracle_verdict(
        variant,
        family,
        vulnerable,
        inconclusive,
        differing,
        identical,
    );
    PoodleVariantResult {
        variant,
        vulnerable,
        inconclusive,
        details,
        timing_data: None,
    }
}

fn log_response_oracle_verdict(
    variant: PoodleVariant,
    family: CbcFamily,
    vulnerable: bool,
    inconclusive: bool,
    differing: usize,
    same: usize,
) {
    #[rustfmt::skip]
    tracing::info!(event_name = "vulnerability.poodle.response_oracle.verdict", variant = variant.name(), family = %family, vulnerable, inconclusive, differing, same, "POODLE response-oracle verdict");
}

/// Verdict from (valid padding, invalid padding) reactions: vulnerable only
/// when every round shows the CVE-2019-1559 signature (both records rejected
/// with an alert, the connection left open for valid padding and closed for
/// invalid padding); not vulnerable when the two records always get the same
/// reaction; inconclusive otherwise.
fn zero_length_result(
    family: CbcFamily,
    rounds: &[(RecordReaction, RecordReaction)],
) -> PoodleVariantResult {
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
    log_zero_length_verdict(family, vulnerable, inconclusive, signature, identical);
    PoodleVariantResult {
        variant: PoodleVariant::OpenSsl0Length,
        vulnerable,
        inconclusive,
        details,
        timing_data: None,
    }
}

fn log_zero_length_verdict(
    family: CbcFamily,
    vulnerable: bool,
    inconclusive: bool,
    matched: usize,
    same: usize,
) {
    #[rustfmt::skip]
    tracing::info!(event_name = "vulnerability.poodle.openssl_0length.verdict", family = %family, vulnerable, inconclusive, matched, same, "OpenSSL 0-Length verdict");
}

// ── Internal types ──────────────────────────────────────────────────────────

/// Padding/MAC defects of the padcheck record vectors (see `record_builder.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MalformedRecordType {
    /// Invalid padding, valid MAC.
    ValidMacOnly,
    /// Valid padding, invalid MAC.
    ValidPaddingOnly,
    /// Invalid padding and invalid MAC.
    BothInvalid,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod test_servers;
