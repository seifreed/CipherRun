use super::{Protocol, VulnerabilityResult, VulnerabilityScanner, VulnerabilityType, liveness};
use crate::Result;
use crate::vulnerabilities::Severity;
use std::time::Instant;

fn log_vulnerability_test_completed(test_name: &str, result: &VulnerabilityResult) {
    let outcome = match (result.vulnerable, result.inconclusive) {
        (true, true) => "potential_exposure",
        (true, false) => "vulnerable",
        (false, true) => "inconclusive",
        (false, false) => "not_vulnerable",
    };
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.test.completed", test = test_name, finding_id = result.finding_id(), outcome, "Vulnerability test completed");
}

/// A test that failed is a WARN; one that never started because the target
/// stopped answering is DEBUG: `target.liveness.aborted` already warned
/// once for every test it skipped.
fn log_vulnerability_test_failed(test_name: &str, error: &crate::TlsError) {
    let error_code = error.observability_code();
    if matches!(error, crate::TlsError::NotRun { .. }) {
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.test.not_run", test = test_name, error_type = "TlsError", error_code, outcome = "not_executed", "Vulnerability test not run");
    } else {
        #[rustfmt::skip]
        tracing::warn!(event_name = "vulnerability.test.failed", test = test_name, error_type = "TlsError", error_code, "Vulnerability test failed");
    }
}

fn log_vulnerability_tests_started(max_concurrent_tests: usize) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.tests.started", operation = "test_requested", max_concurrent_tests, "Running requested vulnerability tests");
}

fn log_vulnerability_tests_completed(
    results: &[VulnerabilityResult],
    duration_ms: u64,
    max_concurrent_tests: usize,
) {
    let vulnerable_count = results.iter().filter(|result| result.vulnerable).count();
    let inconclusive_count = results.iter().filter(|result| result.inconclusive).count();
    let not_executed_count = results.iter().filter(|result| result.not_executed).count();
    let outcome = if inconclusive_count == 0 {
        "success"
    } else {
        "partial"
    };
    #[rustfmt::skip]
    tracing::info!(event_name = "vulnerability.tests.completed", operation = "test_requested", test_count = results.len(), vulnerable_count, inconclusive_count, not_executed_count, duration_ms, max_concurrent_tests, outcome, "Requested vulnerability tests completed");
}

/// The result of a test that failed with `error`: inconclusive, or not
/// executed when the test never started (the target stopped answering
/// first), which is no failure of the test itself.
fn inconclusive_test_error(
    vuln_type: VulnerabilityType,
    error: &crate::TlsError,
) -> VulnerabilityResult {
    if let crate::TlsError::NotRun { reason } = error {
        return VulnerabilityResult::not_executed(vuln_type, &format!("Not run: {reason}"));
    }
    VulnerabilityResult {
        vuln_type,
        vulnerable: false,
        not_executed: false,
        inconclusive: true,
        details: format!(
            "Test error: {} - unable to determine vulnerability status",
            error
        ),
        cve: None,
        cwe: None,
        severity: Severity::Info,
    }
}

/// Findings produced by the renegotiation test.
const RENEGOTIATION_FINDINGS: [VulnerabilityType; 2] = [
    VulnerabilityType::Renegotiation,
    VulnerabilityType::ClientInitiatedRenegotiation,
];

pub(super) fn collect_result(
    results: &mut Vec<VulnerabilityResult>,
    result: Result<VulnerabilityResult>,
    vuln_type: VulnerabilityType,
    test_name: &str,
) {
    match result {
        Ok(r) => {
            log_vulnerability_test_completed(test_name, &r);
            results.push(r);
        }
        Err(e) => {
            log_vulnerability_test_failed(test_name, &e);
            // Add an inconclusive (or not executed) result so the user knows the test did not settle
            results.push(inconclusive_test_error(vuln_type, &e));
        }
    }
}

/// Collect multiple vulnerability results from a test that returns a vector.
/// On error, creates inconclusive results for each expected vulnerability type.
pub(super) fn collect_results(
    results: &mut Vec<VulnerabilityResult>,
    result: Result<Vec<VulnerabilityResult>>,
    vuln_types: &[VulnerabilityType],
    test_name: &str,
) {
    match result {
        Ok(r) => {
            for result in &r {
                log_vulnerability_test_completed(test_name, result);
            }
            results.extend(r);
        }
        Err(e) => {
            log_vulnerability_test_failed(test_name, &e);
            // Add inconclusive (or not executed) results for each expected
            // vulnerability type so users know these tests did not settle
            for vuln_type in vuln_types {
                results.push(inconclusive_test_error(*vuln_type, &e));
            }
        }
    }
}

pub(super) fn collect_optional_result(
    results: &mut Vec<VulnerabilityResult>,
    result: Result<Option<VulnerabilityResult>>,
    vuln_type: VulnerabilityType,
    test_name: &str,
) {
    match result {
        Ok(Some(r)) => {
            log_vulnerability_test_completed(test_name, &r);
            results.push(r);
        }
        Ok(None) => {}
        Err(e) => {
            log_vulnerability_test_failed(test_name, &e);
            // Add an inconclusive (or not executed) result so the user knows the test did not settle
            results.push(inconclusive_test_error(vuln_type, &e));
        }
    }
}

/// Run one test in a slot: a recheck of the target may stop it (it then
/// starts again, or is not run once the target is gone), and its outcome
/// counts toward the next recheck. Individually selected checks run one at a
/// time through it as well, so a target that goes silent is rechecked alone.
macro_rules! liveness_test {
    // A test that does not apply to this scan (disabled by its flag, or a
    // STARTTLS check of a direct-TLS scan) is left out before it takes a
    // slot, so a target found gone does not list it as not run.
    ($scanner:ident, $label:literal, $unanswered:ident, when $applies:expr, $test:expr) => {
        async {
            if !$applies {
                return Ok(Default::default());
            }
            liveness_test!($scanner, $label, $unanswered, $test).await
        }
    };
    ($scanner:ident, $label:literal, $unanswered:ident, $test:expr) => {
        async {
            // A test left with an unsettled verdict while the server was
            // found to serve one connection at a time runs once more, at the
            // server's pace. One left so otherwise waits for the end of the
            // round of tests, whose last test checks whether the server
            // serves one connection at a time; found so, it runs once more,
            // alone.
            let mut round = $scanner.serial_round.enter($scanner.requested_test_concurrency() > 1);
            let mut rerun = false;
            let mut _alone = None;
            // The verdict of the run a rerun repeats: it stands when the
            // target is found gone before the rerun ends.
            let mut first = None;
            loop {
                let paced = $scanner.service_epoch();
                let result = loop {
                    let mut run = match ($scanner.test_slot().await, first.take()) {
                        (Ok(run), kept) => {
                            first = kept;
                            run
                        }
                        (Err(_), Some(first)) => break Err(first),
                        (Err(error), None) => return Err(error),
                    };
                    tokio::select! {
                        result = $test => break Ok(result),
                        () = run.cancelled() => {}
                    }
                };
                let result = match result {
                    Ok(result) => result,
                    Err(first) => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "vulnerability.test.rerun_not_run", test = $label, outcome = "first_verdict_kept", "Target stopped answering before the test's rerun; keeping the verdict of its first run");
                        break first;
                    }
                };
                let unanswered = liveness::$unanswered(&result);
                $scanner.liveness.finished($label, unanswered).await;
                let unsettled = liveness::Unsettled::unsettled(&result)
                    && !rerun
                    && !$scanner.liveness.is_lost();
                if unsettled && $scanner.service_epoch() != paced {
                    rerun = true;
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.test.rerun_paced", test = $label, outcome = "retrying", "Test went unanswered before the server was found to serve one connection at a time; running it again at its pace");
                    first = Some(result);
                    continue;
                }
                if round.leave(unsettled, &$scanner.liveness).await
                    && $scanner.service_epoch() != paced
                {
                    rerun = true;
                    _alone = Some($scanner.serial_round.alone().await);
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.test.rerun_alone", test = $label, outcome = "retrying", "Test was left unsettled before the server was found to serve one connection at a time; running it again alone, at its pace");
                    first = Some(result);
                    continue;
                }
                break result;
            }
        }
    };
}

impl VulnerabilityScanner {
    pub async fn test_requested(&self) -> Result<Vec<VulnerabilityResult>> {
        self.test_requested_with_protocols(&[]).await
    }

    /// [`Self::test_requested`] for a caller that already scanned the
    /// target's protocols (empty when it did not): a TLS 1.3-only result
    /// settles inconclusive TLS 1.2-and-lower checks as not vulnerable, and
    /// without one the scanner makes its own protocol scan when needed.
    pub async fn test_requested_with_protocols(
        &self,
        known_protocols: &[crate::protocols::ProtocolTestResult],
    ) -> Result<Vec<VulnerabilityResult>> {
        let started = Instant::now();
        if !known_protocols.is_empty() {
            self.record_refused_protocols(known_protocols);
        }
        let max_concurrent_tests = self.requested_test_concurrency();
        log_vulnerability_tests_started(max_concurrent_tests);
        let (mut results, scanned) = if self.runs_broad_scan() {
            let protocols = self.broad_scan_protocols(known_protocols).await?;
            let results = if self.fast_mode {
                self.run_fast_vulnerability_tests(&protocols).await
            } else {
                self.run_vulnerability_tests(&protocols).await
            };
            (results, protocols)
        } else {
            (self.run_selected_tests().await?, known_protocols.to_vec())
        };
        // A broad scan's own protocol scan settles them too; no second one.
        let protocols = self.protocols_for_settling(&scanned, &results).await?;
        super::tls13_only::settle_tls12_and_lower_checks(&mut results, &protocols);
        log_vulnerability_tests_completed(
            &results,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            max_concurrent_tests,
        );
        Ok(results)
    }

    fn runs_broad_scan(&self) -> bool {
        self.broad_scan || !self.selected_checks.any()
    }

    /// Tests run against the target at once: the configured limit for a
    /// broad scan, one for individually selected checks (run in turn).
    fn requested_test_concurrency(&self) -> usize {
        if self.runs_broad_scan() {
            self.max_concurrent_tests
        } else {
            1
        }
    }

    /// Wait for one of the `max_concurrent_tests` slots and for no recheck
    /// of the target to run; the returned run frees the slot when the test
    /// ends. `Err` once the target was found gone: the test is not run.
    fn service_epoch(&self) -> u64 {
        crate::utils::backend_pacer::service_epoch(&self.target)
    }

    async fn test_slot(&self) -> Result<crate::utils::target_liveness::TestRun<'_>> {
        let permit = self.test_slots.acquire().await.map_err(|error| {
            crate::TlsError::Other(format!("Vulnerability test slot unavailable: {error}"))
        })?;
        self.liveness.start(permit).await
    }

    pub async fn test_all(&self) -> Result<Vec<VulnerabilityResult>> {
        let protocols = self.broad_scan_protocols(&[]).await?;
        Ok(self.run_vulnerability_tests(&protocols).await)
    }

    pub async fn test_fast(&self) -> Result<Vec<VulnerabilityResult>> {
        let protocols = self.broad_scan_protocols(&[]).await?;
        Ok(self.run_fast_vulnerability_tests(&protocols).await)
    }

    /// The protocol scan a broad scan's checks read: `known`, the scan's
    /// protocol phase, when it probed every version (no `--tls12`-style
    /// filter), otherwise a scan of its own.
    pub(super) async fn broad_scan_protocols(
        &self,
        known: &[crate::protocols::ProtocolTestResult],
    ) -> Result<Vec<crate::protocols::ProtocolTestResult>> {
        if covers_every_protocol(known) {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.protocol_scan.reused", outcome = "reused", "Reusing the protocol phase's results instead of scanning the protocols again");
            return Ok(known.to_vec());
        }
        let protocol_results = self.protocol_tester.test_all_protocols().await?;
        self.record_refused_protocols(&protocol_results);
        Ok(protocol_results)
    }

    /// Keep the versions `results` show conclusively refused, unless a
    /// protocol scan was already recorded.
    fn record_refused_protocols(&self, results: &[crate::protocols::ProtocolTestResult]) {
        let refused = self
            .refused_protocols
            .get_or_init(|| refused_protocols(results));
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.refused_protocols.recorded", refused = ?refused, "Unanswered weak-cipher probes in the protocols the server refuses count as refusals");
    }

    /// The versions the protocol scan found conclusively refused; empty when
    /// no protocol scan ran (individually selected checks), so an unanswered
    /// probe stays inconclusive.
    pub(super) fn refused_protocols(&self) -> &[Protocol] {
        self.refused_protocols.get().map_or(&[], Vec::as_slice)
    }

    /// The suites `protocol` accepts: the cipher phase's enumeration when it
    /// settled every probe of that protocol, otherwise a new enumeration
    /// (the phase did not enumerate it, or some of its probes failed and the
    /// list may be missing suites).
    pub(super) async fn protocol_cipher_summary(
        &self,
        protocol: Protocol,
    ) -> Result<crate::ciphers::tester::ProtocolCipherSummary> {
        if let Some(summary) = self
            .enumerated_ciphers
            .get(&protocol)
            .filter(|summary| summary.failed_probes == 0)
        {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.cipher_enumeration.reused", protocol = %protocol, supported_ciphers = summary.supported_ciphers.len(), outcome = "reused", "Reusing the cipher phase's enumeration instead of probing the suites again");
            return Ok(summary.clone());
        }
        self.cipher_tester
            .test_supported_protocol_ciphers(protocol)
            .await
    }

    async fn run_vulnerability_tests(
        &self,
        protocols: &[crate::protocols::ProtocolTestResult],
    ) -> Vec<VulnerabilityResult> {
        let mut results = Vec::new();

        // Every test enters the round before any can end it.
        let mut joined = None;
        self.serial_round
            .run(
                self.requested_test_concurrency() > 1,
                &self.liveness,
                std::pin::pin!(async {
                    joined = Some(tokio::join!(
                        liveness_test!(self, "drown", single_unanswered, self.test_drown()),
                        liveness_test!(
                            self,
                            "poodle_ssl",
                            single_unanswered,
                            self.test_poodle_ssl()
                        ),
                        liveness_test!(
                            self,
                            "poodle_variants",
                            many_unanswered,
                            self.test_poodle_variants()
                        ),
                        liveness_test!(self, "rc4", single_unanswered, self.test_rc4()),
                        liveness_test!(
                            self,
                            "null_ciphers",
                            single_unanswered,
                            self.test_null_ciphers()
                        ),
                        liveness_test!(
                            self,
                            "beast",
                            single_unanswered,
                            self.test_beast_with_protocols(protocols)
                        ),
                        liveness_test!(
                            self,
                            "renegotiation_if_enabled",
                            many_unanswered,
                            when !self.skip_renegotiation,
                            self.test_renegotiation_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "fallback_if_enabled",
                            optional_unanswered,
                            when !self.skip_fallback,
                            self.test_fallback_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "compression_if_enabled",
                            optional_unanswered,
                            when !self.skip_compression,
                            self.test_compression_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "heartbleed_if_enabled",
                            optional_unanswered,
                            when !self.skip_heartbleed,
                            self.test_heartbleed_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "early_data",
                            single_unanswered,
                            self.test_early_data()
                        ),
                        liveness_test!(
                            self,
                            "padding_oracle_2016",
                            single_unanswered,
                            self.test_padding_oracle_2016()
                        ),
                        liveness_test!(self, "opossum", single_unanswered, self.test_opossum()),
                        liveness_test!(self, "grease", single_unanswered, self.test_grease()),
                        liveness_test!(self, "ccs", single_unanswered, self.test_ccs()),
                        liveness_test!(
                            self,
                            "ticketbleed",
                            single_unanswered,
                            self.test_ticketbleed()
                        ),
                        liveness_test!(self, "robot", single_unanswered, self.test_robot()),
                        liveness_test!(self, "breach", single_unanswered, self.test_breach()),
                        liveness_test!(self, "sweet32", single_unanswered, self.test_sweet32()),
                        liveness_test!(self, "freak", single_unanswered, self.test_freak()),
                        liveness_test!(self, "logjam", single_unanswered, self.test_logjam()),
                        liveness_test!(self, "lucky13", single_unanswered, self.test_lucky13()),
                        liveness_test!(self, "winshock", single_unanswered, self.test_winshock()),
                        liveness_test!(
                            self,
                            "starttls_injection",
                            optional_unanswered,
                            when self.runs_starttls_injection_in_broad_scan(),
                            async { self.test_starttls_injection().await.map(Some) }
                        ),
                    ));
                }),
            )
            .await;
        let (
            drown_result,
            poodle_ssl_result,
            poodle_variants_result,
            rc4_result,
            null_result,
            beast_result,
            renegotiation_result,
            fallback_result,
            compression_result,
            heartbleed_result,
            early_data_result,
            padding_oracle_result,
            opossum_result,
            grease_result,
            ccs_result,
            ticketbleed_result,
            robot_result,
            breach_result,
            sweet32_result,
            freak_result,
            logjam_result,
            lucky13_result,
            winshock_result,
            starttls_injection_result,
        ) = joined.expect("a round runs its tests to completion");

        collect_result(
            &mut results,
            drown_result,
            VulnerabilityType::DROWN,
            "DROWN",
        );
        collect_result(
            &mut results,
            poodle_ssl_result,
            VulnerabilityType::POODLE,
            "POODLE SSL",
        );
        collect_results(
            &mut results,
            poodle_variants_result,
            &[
                VulnerabilityType::ZombiePoodle,
                VulnerabilityType::GoldenDoodle,
                VulnerabilityType::SleepingPoodle,
                VulnerabilityType::OpenSsl0Length,
            ],
            "POODLE variants",
        );
        collect_result(&mut results, rc4_result, VulnerabilityType::RC4, "RC4");
        collect_result(
            &mut results,
            null_result,
            VulnerabilityType::NullCipher,
            "NULL ciphers",
        );
        collect_result(
            &mut results,
            beast_result,
            VulnerabilityType::BEAST,
            "BEAST",
        );
        collect_results(
            &mut results,
            renegotiation_result,
            &RENEGOTIATION_FINDINGS,
            "Renegotiation",
        );
        collect_optional_result(
            &mut results,
            fallback_result,
            VulnerabilityType::TLSFallback,
            "TLS Fallback",
        );
        collect_optional_result(
            &mut results,
            compression_result,
            VulnerabilityType::CRIME,
            "Compression",
        );
        collect_optional_result(
            &mut results,
            heartbleed_result,
            VulnerabilityType::Heartbleed,
            "Heartbleed",
        );
        collect_result(
            &mut results,
            early_data_result,
            VulnerabilityType::EarlyDataReplay,
            "Early data",
        );
        collect_result(
            &mut results,
            padding_oracle_result,
            VulnerabilityType::PaddingOracle2016,
            "Padding oracle",
        );
        collect_result(
            &mut results,
            opossum_result,
            VulnerabilityType::Opossum,
            "Opossum",
        );
        collect_result(
            &mut results,
            grease_result,
            VulnerabilityType::GREASE,
            "GREASE",
        );
        collect_result(
            &mut results,
            ccs_result,
            VulnerabilityType::CCSInjection,
            "CCS",
        );
        collect_result(
            &mut results,
            ticketbleed_result,
            VulnerabilityType::Ticketbleed,
            "Ticketbleed",
        );
        collect_result(
            &mut results,
            robot_result,
            VulnerabilityType::ROBOT,
            "ROBOT",
        );
        collect_result(
            &mut results,
            breach_result,
            VulnerabilityType::BREACH,
            "BREACH",
        );
        collect_result(
            &mut results,
            sweet32_result,
            VulnerabilityType::SWEET32,
            "Sweet32",
        );
        collect_result(
            &mut results,
            freak_result,
            VulnerabilityType::FREAK,
            "FREAK",
        );
        collect_result(
            &mut results,
            logjam_result,
            VulnerabilityType::LOGJAM,
            "LOGJAM",
        );
        collect_result(
            &mut results,
            lucky13_result,
            VulnerabilityType::LUCKY13,
            "Lucky13",
        );
        collect_result(
            &mut results,
            winshock_result,
            VulnerabilityType::Winshock,
            "Winshock",
        );
        collect_optional_result(
            &mut results,
            starttls_injection_result,
            VulnerabilityType::StarttlsInjection,
            "STARTTLS injection",
        );

        results
    }

    async fn run_fast_vulnerability_tests(
        &self,
        protocols: &[crate::protocols::ProtocolTestResult],
    ) -> Vec<VulnerabilityResult> {
        let mut results = Vec::new();

        // Every test enters the round before any can end it.
        let mut joined = None;
        self.serial_round
            .run(
                self.requested_test_concurrency() > 1,
                &self.liveness,
                std::pin::pin!(async {
                    joined = Some(tokio::join!(
                        liveness_test!(self, "drown", single_unanswered, self.test_drown()),
                        liveness_test!(
                            self,
                            "poodle_ssl",
                            single_unanswered,
                            self.test_poodle_ssl()
                        ),
                        liveness_test!(
                            self,
                            "poodle_variants",
                            many_unanswered,
                            self.test_poodle_variants()
                        ),
                        liveness_test!(self, "rc4", single_unanswered, self.test_rc4()),
                        liveness_test!(
                            self,
                            "null_ciphers",
                            single_unanswered,
                            self.test_null_ciphers()
                        ),
                        liveness_test!(
                            self,
                            "beast",
                            single_unanswered,
                            self.test_beast_with_protocols(protocols)
                        ),
                        liveness_test!(
                            self,
                            "renegotiation_if_enabled",
                            many_unanswered,
                            when !self.skip_renegotiation,
                            self.test_renegotiation_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "fallback_if_enabled",
                            optional_unanswered,
                            when !self.skip_fallback,
                            self.test_fallback_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "compression_if_enabled",
                            optional_unanswered,
                            when !self.skip_compression,
                            self.test_compression_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "heartbleed_if_enabled",
                            optional_unanswered,
                            when !self.skip_heartbleed,
                            self.test_heartbleed_if_enabled()
                        ),
                        liveness_test!(
                            self,
                            "early_data",
                            single_unanswered,
                            self.test_early_data()
                        ),
                        liveness_test!(self, "ccs", single_unanswered, self.test_ccs()),
                        liveness_test!(
                            self,
                            "starttls_injection",
                            optional_unanswered,
                            when self.runs_starttls_injection_in_broad_scan(),
                            async { self.test_starttls_injection().await.map(Some) }
                        ),
                    ));
                }),
            )
            .await;
        let (
            drown_result,
            poodle_ssl_result,
            poodle_variants_result,
            rc4_result,
            null_result,
            beast_result,
            renegotiation_result,
            fallback_result,
            compression_result,
            heartbleed_result,
            early_data_result,
            ccs_result,
            starttls_injection_result,
        ) = joined.expect("a round runs its tests to completion");

        collect_result(
            &mut results,
            drown_result,
            VulnerabilityType::DROWN,
            "DROWN",
        );
        collect_result(
            &mut results,
            poodle_ssl_result,
            VulnerabilityType::POODLE,
            "POODLE SSL",
        );
        collect_results(
            &mut results,
            poodle_variants_result,
            &[
                VulnerabilityType::ZombiePoodle,
                VulnerabilityType::GoldenDoodle,
                VulnerabilityType::SleepingPoodle,
                VulnerabilityType::OpenSsl0Length,
            ],
            "POODLE variants",
        );
        collect_result(&mut results, rc4_result, VulnerabilityType::RC4, "RC4");
        collect_result(
            &mut results,
            null_result,
            VulnerabilityType::NullCipher,
            "NULL ciphers",
        );
        collect_result(
            &mut results,
            beast_result,
            VulnerabilityType::BEAST,
            "BEAST",
        );
        collect_results(
            &mut results,
            renegotiation_result,
            &RENEGOTIATION_FINDINGS,
            "Renegotiation",
        );
        collect_optional_result(
            &mut results,
            fallback_result,
            VulnerabilityType::TLSFallback,
            "TLS Fallback",
        );
        collect_optional_result(
            &mut results,
            compression_result,
            VulnerabilityType::CRIME,
            "Compression",
        );
        collect_optional_result(
            &mut results,
            heartbleed_result,
            VulnerabilityType::Heartbleed,
            "Heartbleed",
        );
        collect_result(
            &mut results,
            early_data_result,
            VulnerabilityType::EarlyDataReplay,
            "Early data",
        );
        collect_result(
            &mut results,
            ccs_result,
            VulnerabilityType::CCSInjection,
            "CCS",
        );
        collect_optional_result(
            &mut results,
            starttls_injection_result,
            VulnerabilityType::StarttlsInjection,
            "STARTTLS injection",
        );

        results
    }

    async fn run_selected_tests(&self) -> Result<Vec<VulnerabilityResult>> {
        let mut results = Vec::new();

        if self.selected_checks.is_enabled(&VulnerabilityType::DROWN) {
            collect_result(
                &mut results,
                liveness_test!(self, "drown", single_unanswered, self.test_drown()).await,
                VulnerabilityType::DROWN,
                "DROWN",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::POODLE) {
            collect_result(
                &mut results,
                liveness_test!(
                    self,
                    "poodle_ssl",
                    single_unanswered,
                    self.test_poodle_ssl()
                )
                .await,
                VulnerabilityType::POODLE,
                "POODLE SSL",
            );
            collect_results(
                &mut results,
                liveness_test!(
                    self,
                    "poodle_variants",
                    many_unanswered,
                    self.test_poodle_variants()
                )
                .await,
                &[
                    VulnerabilityType::ZombiePoodle,
                    VulnerabilityType::GoldenDoodle,
                    VulnerabilityType::SleepingPoodle,
                    VulnerabilityType::OpenSsl0Length,
                ],
                "POODLE variants",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::BEAST) {
            collect_result(
                &mut results,
                liveness_test!(self, "beast", single_unanswered, self.test_beast()).await,
                VulnerabilityType::BEAST,
                "BEAST",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::Renegotiation)
        {
            collect_results(
                &mut results,
                liveness_test!(
                    self,
                    "renegotiation_if_enabled",
                    many_unanswered,
                    self.test_renegotiation_if_enabled()
                )
                .await,
                &RENEGOTIATION_FINDINGS,
                "Renegotiation",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::TLSFallback)
        {
            collect_optional_result(
                &mut results,
                liveness_test!(
                    self,
                    "fallback_if_enabled",
                    optional_unanswered,
                    self.test_fallback_if_enabled()
                )
                .await,
                VulnerabilityType::TLSFallback,
                "TLS Fallback",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::StarttlsInjection)
        {
            collect_result(
                &mut results,
                liveness_test!(
                    self,
                    "starttls_injection",
                    single_unanswered,
                    self.test_starttls_injection()
                )
                .await,
                VulnerabilityType::StarttlsInjection,
                "STARTTLS injection",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::CRIME) {
            collect_optional_result(
                &mut results,
                liveness_test!(
                    self,
                    "compression_if_enabled",
                    optional_unanswered,
                    self.test_compression_if_enabled()
                )
                .await,
                VulnerabilityType::CRIME,
                "Compression",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::Heartbleed)
        {
            collect_optional_result(
                &mut results,
                liveness_test!(
                    self,
                    "heartbleed_if_enabled",
                    optional_unanswered,
                    self.test_heartbleed_if_enabled()
                )
                .await,
                VulnerabilityType::Heartbleed,
                "Heartbleed",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::EarlyDataReplay)
        {
            collect_result(
                &mut results,
                liveness_test!(
                    self,
                    "early_data",
                    single_unanswered,
                    self.test_early_data()
                )
                .await,
                VulnerabilityType::EarlyDataReplay,
                "Early data",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::GREASE) {
            collect_result(
                &mut results,
                liveness_test!(self, "grease", single_unanswered, self.test_grease()).await,
                VulnerabilityType::GREASE,
                "GREASE",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::CCSInjection)
        {
            collect_result(
                &mut results,
                liveness_test!(self, "ccs", single_unanswered, self.test_ccs()).await,
                VulnerabilityType::CCSInjection,
                "CCS",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::Ticketbleed)
        {
            collect_result(
                &mut results,
                liveness_test!(
                    self,
                    "ticketbleed",
                    single_unanswered,
                    self.test_ticketbleed()
                )
                .await,
                VulnerabilityType::Ticketbleed,
                "Ticketbleed",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::ROBOT) {
            collect_result(
                &mut results,
                liveness_test!(self, "robot", single_unanswered, self.test_robot()).await,
                VulnerabilityType::ROBOT,
                "ROBOT",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::BREACH) {
            collect_result(
                &mut results,
                liveness_test!(self, "breach", single_unanswered, self.test_breach()).await,
                VulnerabilityType::BREACH,
                "BREACH",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::SWEET32) {
            collect_result(
                &mut results,
                liveness_test!(self, "sweet32", single_unanswered, self.test_sweet32()).await,
                VulnerabilityType::SWEET32,
                "Sweet32",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::FREAK) {
            collect_result(
                &mut results,
                liveness_test!(self, "freak", single_unanswered, self.test_freak()).await,
                VulnerabilityType::FREAK,
                "FREAK",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::LOGJAM) {
            collect_result(
                &mut results,
                liveness_test!(self, "logjam", single_unanswered, self.test_logjam()).await,
                VulnerabilityType::LOGJAM,
                "LOGJAM",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::LUCKY13) {
            collect_result(
                &mut results,
                liveness_test!(self, "lucky13", single_unanswered, self.test_lucky13()).await,
                VulnerabilityType::LUCKY13,
                "Lucky13",
            );
        }
        if self
            .selected_checks
            .is_enabled(&VulnerabilityType::Winshock)
        {
            collect_result(
                &mut results,
                liveness_test!(self, "winshock", single_unanswered, self.test_winshock()).await,
                VulnerabilityType::Winshock,
                "Winshock",
            );
        }

        Ok(results)
    }

    pub(super) async fn test_renegotiation_if_enabled(&self) -> Result<Vec<VulnerabilityResult>> {
        if self.skip_renegotiation {
            return Ok(Vec::new());
        }
        self.test_renegotiation().await
    }

    pub(super) async fn test_fallback_if_enabled(&self) -> Result<Option<VulnerabilityResult>> {
        if self.skip_fallback {
            return Ok(None);
        }
        self.test_tls_fallback().await.map(Some)
    }

    pub(super) async fn test_compression_if_enabled(&self) -> Result<Option<VulnerabilityResult>> {
        if self.skip_compression {
            return Ok(None);
        }
        self.test_compression().await.map(Some)
    }

    pub(super) async fn test_heartbleed_if_enabled(&self) -> Result<Option<VulnerabilityResult>> {
        if self.skip_heartbleed {
            return Ok(None);
        }
        self.test_heartbleed().await.map(Some)
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(super) async fn test_export_ciphers_cached(
        &self,
        cipher_cache: &std::collections::HashMap<
            Protocol,
            crate::ciphers::tester::ProtocolCipherSummary,
        >,
    ) -> Result<VulnerabilityResult> {
        Ok(super::cipher_checks::evaluate_export(
            cipher_cache
                .iter()
                .map(|(protocol, summary)| (*protocol, summary)),
        ))
    }
}

/// Versions tested and refused: neither supported nor inconclusive.
fn refused_protocols(results: &[crate::protocols::ProtocolTestResult]) -> Vec<Protocol> {
    results
        .iter()
        .filter(|result| !result.supported && !result.inconclusive)
        .map(|result| result.protocol)
        .collect()
}

/// Whether `results` hold a verdict for every protocol version.
fn covers_every_protocol(results: &[crate::protocols::ProtocolTestResult]) -> bool {
    Protocol::all()
        .into_iter()
        .all(|protocol| results.iter().any(|result| result.protocol == protocol))
}

#[cfg(test)]
mod production_coverage_tests {
    use super::*;

    /// The first protocol scan recorded wins; only conclusive refusals
    /// count, and nothing is refused before a scan.
    #[test]
    fn refused_protocols_keep_the_first_scan_and_only_conclusive_refusals() {
        use crate::protocols::test_support::protocol_result;
        let scanner = VulnerabilityScanner::new(
            crate::utils::network::Target::with_ips(
                "localhost".to_string(),
                443,
                vec!["127.0.0.1".parse().unwrap()],
            )
            .unwrap(),
        );
        assert!(scanner.refused_protocols().is_empty());
        let mut unknown = protocol_result(Protocol::TLS11, false);
        unknown.inconclusive = true;
        scanner.record_refused_protocols(&[
            protocol_result(Protocol::TLS10, false),
            unknown,
            protocol_result(Protocol::TLS12, true),
        ]);
        scanner.record_refused_protocols(&[protocol_result(Protocol::TLS12, false)]);
        assert_eq!(scanner.refused_protocols(), [Protocol::TLS10]);
    }

    /// Only a scan of every version stands in for the checks' own.
    #[test]
    fn only_a_scan_of_every_protocol_is_reused() {
        use crate::protocols::test_support::protocol_result;
        let every: Vec<_> = Protocol::all()
            .into_iter()
            .map(|protocol| protocol_result(protocol, false))
            .collect();
        assert!(covers_every_protocol(&every));
        assert!(!covers_every_protocol(&every[1..]));
        assert!(!covers_every_protocol(&[]));
    }

    // In this instrumented module so the liveness_test! expansion's rerun
    // branch counts toward coverage (macro code is attributed to its
    // expansion site).
    /// A test that went unanswered while the server was found to serve one
    /// connection at a time (its probes waited behind the scan's other
    /// connections) runs once more, at the pace set for the server; a test
    /// unanswered without such a finding keeps its verdict.
    #[tokio::test]
    async fn a_test_unanswered_before_the_server_was_paced_runs_again() {
        let verdict = |inconclusive| VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable: false,
            not_executed: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: crate::vulnerabilities::Severity::Info,
        };
        // A documentation address no other test shares a pacer for.
        let target = crate::utils::network::Target::with_ips(
            "serial.example".to_string(),
            443,
            vec!["192.0.2.77".parse().unwrap()],
        )
        .unwrap();
        let addr = crate::utils::target_addrs::first_socket_addr(&target).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        pacer.handshake_answered(addr, std::time::Duration::from_secs(2), 0);
        let scanner = VulnerabilityScanner::new(target);
        let runs = std::sync::atomic::AtomicUsize::new(0);

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let result: Result<VulnerabilityResult> =
            liveness_test!(scanner, "heartbleed", single_unanswered, async {
                if runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    // The server is found serial while this test waits.
                    pacer.handshake_answered(
                        addr,
                        std::time::Duration::from_secs(30),
                        pacer.opened(),
                    );
                    return Ok(verdict(true));
                }
                Ok(verdict(false))
            })
            .await;
        drop(guard);
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(
            !result.unwrap().inconclusive,
            "answered at the server's pace"
        );
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let rerun: serde_json::Value = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "vulnerability.test.rerun_paced")
            .expect("rerun logged");
        assert_eq!(rerun["level"], "DEBUG");
        assert_eq!(rerun["fields"]["test"], "heartbleed");

        // Unanswered with the pace already set: the verdict stands.
        let result: Result<VulnerabilityResult> =
            liveness_test!(scanner, "heartbleed", single_unanswered, async {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(verdict(true))
            })
            .await;
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(result.unwrap().inconclusive);
    }

    /// Regression: the POODLE oracle checks' CBC family discovery timed out
    /// behind the other tests' connections to a single-threaded OpenSSL
    /// 1.0.2 `s_server`, leaving Zombie POODLE, GOLDENDOODLE and OpenSSL
    /// 0-Length inconclusive while Sleeping POODLE settled; the test was not
    /// run again at the server's pace because one of its verdicts was
    /// answered. Any unsettled verdict of a multi-verdict test now counts.
    #[tokio::test]
    async fn a_partly_settled_test_unanswered_before_the_server_was_paced_runs_again() {
        let verdict = |inconclusive| VulnerabilityResult {
            vuln_type: VulnerabilityType::ZombiePoodle,
            vulnerable: false,
            not_executed: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: crate::vulnerabilities::Severity::Info,
        };
        let target = crate::utils::network::Target::with_ips(
            "serial-poodle.example".to_string(),
            443,
            vec!["192.0.2.78".parse().unwrap()],
        )
        .unwrap();
        let addr = crate::utils::target_addrs::first_socket_addr(&target).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        pacer.handshake_answered(addr, std::time::Duration::from_secs(2), 0);
        let scanner = VulnerabilityScanner::new(target);
        let runs = std::sync::atomic::AtomicUsize::new(0);

        let result: Result<Vec<VulnerabilityResult>> =
            liveness_test!(scanner, "poodle_variants", many_unanswered, async {
                if runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    pacer.handshake_answered(
                        addr,
                        std::time::Duration::from_secs(30),
                        pacer.opened(),
                    );
                    return Ok(vec![verdict(true), verdict(false)]);
                }
                Ok(vec![verdict(false), verdict(false)])
            })
            .await;
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(result.unwrap().iter().all(|result| !result.inconclusive));
    }

    /// Regression (`--full` against a single-threaded OpenSSL 1.0.2
    /// `s_server`): the POODLE oracle checks and the NULL cipher probes
    /// timed out behind other tests' idle connections, but with the protocol
    /// and cipher results taken from earlier phases no probe counted toward
    /// a recheck, the one recheck came once the queue had drained, and the
    /// server was never found serial: the tests stayed inconclusive. A test
    /// left unsettled now waits for the round's last test, which checks the
    /// server; found serial, the test runs once more, alone. A server that
    /// is not found serial keeps the round's verdicts.
    #[tokio::test]
    async fn an_unsettled_test_runs_again_alone_once_the_round_finds_the_server_serial() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let verdict = |inconclusive| VulnerabilityResult {
            vuln_type: VulnerabilityType::NullCipher,
            vulnerable: false,
            not_executed: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: crate::vulnerabilities::Severity::Info,
        };
        for serial in [true, false] {
            let target = crate::utils::network::Target::with_ips(
                "serial-round.example".to_string(),
                443,
                vec!["192.0.2.80".parse().unwrap()],
            )
            .unwrap();
            let addr = crate::utils::target_addrs::first_socket_addr(&target).unwrap();
            let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
            pacer.handshake_answered(addr, std::time::Duration::from_millis(5), 0);
            let checks = std::sync::Arc::new(AtomicUsize::new(0));
            let check: super::super::SerialCheck = {
                let (pacer, checks) = (pacer.clone(), std::sync::Arc::clone(&checks));
                std::sync::Arc::new(move || {
                    checks.fetch_add(1, Ordering::SeqCst);
                    let found = serial
                        && pacer.held_connection_blocked(addr, std::time::Duration::from_secs(1));
                    Box::pin(async move { Ok(found) })
                })
            };
            let scanner = VulnerabilityScanner::new(target).with_serial_check(check);
            let (null_runs, rc4_runs) = (AtomicUsize::new(0), AtomicUsize::new(0));
            let (logs, guard) = crate::test_tracing::capture_json_logs();
            let (null, rc4): (Result<VulnerabilityResult>, Result<VulnerabilityResult>) = tokio::join!(
                liveness_test!(scanner, "null_ciphers", single_unanswered, async {
                    // Both tests have entered the round before either ends.
                    tokio::task::yield_now().await;
                    Ok(verdict(null_runs.fetch_add(1, Ordering::SeqCst) == 0))
                }),
                liveness_test!(scanner, "rc4", single_unanswered, async {
                    rc4_runs.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(verdict(false))
                }),
            );
            drop(guard);
            let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
            let event = |name: &str| {
                logs.lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .find(|event| event["fields"]["event_name"] == name)
            };
            let checked = event("vulnerability.serial_check.completed").expect("check logged");
            assert_eq!(checked["level"], "DEBUG");
            assert_eq!(checked["fields"]["serial"], serial);
            let rerun = event("vulnerability.test.rerun_alone");
            assert_eq!(rerun.is_some(), serial);
            if let Some(rerun) = rerun {
                assert_eq!(rerun["level"], "DEBUG");
                assert_eq!(rerun["fields"]["test"], "null_ciphers");
                assert_eq!(rerun["fields"]["outcome"], "retrying");
            }
            assert_eq!(
                checks.load(Ordering::SeqCst),
                1,
                "checked once, by the last test"
            );
            assert_eq!(rc4_runs.load(Ordering::SeqCst), 1);
            assert_eq!(null_runs.load(Ordering::SeqCst), if serial { 2 } else { 1 });
            assert_eq!(null.unwrap().inconclusive, !serial);
            assert!(!rc4.unwrap().inconclusive);
        }
    }

    /// Regression: a test left unsettled whose rerun found the target gone
    /// (the server was found serial, then stopped answering before the
    /// rerun's turn) lost the verdict of the run it had made and was
    /// reported as not run. The first run's verdict now stands.
    #[tokio::test]
    async fn a_rerun_the_target_was_lost_before_keeps_the_first_verdict() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let target = crate::utils::network::Target::with_ips(
            "serial-lost.example".to_string(),
            443,
            vec!["192.0.2.82".parse().unwrap()],
        )
        .unwrap();
        let addr = crate::utils::target_addrs::first_socket_addr(&target).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        pacer.handshake_answered(addr, std::time::Duration::from_millis(5), 0);
        let liveness = std::sync::Arc::new(std::sync::OnceLock::<
            std::sync::Arc<crate::utils::target_liveness::TargetLiveness>,
        >::new());
        // Found serial, then the target stops answering.
        let check: super::super::SerialCheck = {
            let (pacer, liveness) = (pacer.clone(), std::sync::Arc::clone(&liveness));
            std::sync::Arc::new(move || {
                let found = pacer.held_connection_blocked(addr, std::time::Duration::from_secs(1));
                let liveness = std::sync::Arc::clone(liveness.get().expect("scanner built"));
                Box::pin(async move {
                    liveness.finished("drown", true).await;
                    liveness.finished("ccs", true).await;
                    Ok(found)
                })
            })
        };
        let rechecks = std::sync::Arc::new(AtomicUsize::new(0));
        let silent: crate::utils::target_liveness::LivenessCheck = {
            let rechecks = std::sync::Arc::clone(&rechecks);
            std::sync::Arc::new(move |_| {
                rechecks.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(crate::TlsError::Other("silent".to_string())) })
            })
        };
        let scanner = VulnerabilityScanner::new(target)
            .with_liveness_check(silent)
            .with_serial_check(check);
        assert!(
            liveness
                .set(std::sync::Arc::clone(&scanner.liveness))
                .is_ok(),
            "set once"
        );
        let runs = AtomicUsize::new(0);
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let result: Result<VulnerabilityResult> =
            liveness_test!(scanner, "null_ciphers", single_unanswered, async {
                runs.fetch_add(1, Ordering::SeqCst);
                Ok(VulnerabilityResult {
                    vuln_type: VulnerabilityType::NullCipher,
                    vulnerable: false,
                    not_executed: false,
                    inconclusive: true,
                    details: "first run".to_string(),
                    cve: None,
                    cwe: None,
                    severity: crate::vulnerabilities::Severity::Info,
                })
            })
            .await;
        drop(guard);
        assert!(scanner.liveness.is_lost());
        assert!(
            rechecks.load(Ordering::SeqCst) > 0,
            "the target was found lost by its rechecks"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the rerun was not run");
        let result = result.expect("the first run's verdict");
        assert!(result.inconclusive);
        assert!(!result.not_executed);
        assert_eq!(result.details, "first run");
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "vulnerability.test.rerun_not_run")
            .unwrap_or_else(|| panic!("kept verdict not logged: {logs}"));
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["test"], "null_ciphers");
        assert_eq!(event["fields"]["outcome"], "first_verdict_kept");
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod logging_tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedOutputWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedOutputWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedOutputWriter(self.0.clone())
        }
    }

    impl Write for CapturedOutputWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn vulnerability_summary_event_reports_counts_without_finding_details() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let results = [
            VulnerabilityResult {
                vuln_type: VulnerabilityType::DROWN,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "sensitive target and response data".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "private diagnostic details".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Info,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::ROBOT,
                vulnerable: true,
                not_executed: false,
                inconclusive: true,
                details: "potential exposure private data".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::BEAST,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "not vulnerable private data".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Info,
            },
        ];

        crate::test_tracing::with_subscriber(subscriber, || {
            for result in &results {
                log_vulnerability_test_completed("probe", result);
            }
            log_vulnerability_tests_completed(&results, 125, 5);
            log_vulnerability_tests_completed(&[], 2, 1);
            log_vulnerability_tests_started(3);
        });

        let output = output.0.lock().unwrap();
        let events: Vec<serde_json::Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).expect("event should be JSON"))
            .collect();
        assert_eq!(events.len(), 7);
        assert_eq!(events[0]["level"], "DEBUG");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "vulnerability.test.completed"
        );
        assert_eq!(events[0]["fields"]["test"], "probe");
        assert_eq!(events[0]["fields"]["finding_id"], "CR-TLS-DROWN-001");
        assert_eq!(events[0]["fields"]["outcome"], "vulnerable");
        assert_eq!(events[1]["fields"]["outcome"], "inconclusive");
        assert_eq!(events[2]["fields"]["outcome"], "potential_exposure");
        assert_eq!(events[3]["fields"]["outcome"], "not_vulnerable");
        assert_eq!(events[4]["level"], "INFO");
        assert_eq!(
            events[4]["fields"]["event_name"],
            "vulnerability.tests.completed"
        );
        assert_eq!(events[4]["fields"]["test_count"], 4);
        assert_eq!(events[4]["fields"]["vulnerable_count"], 2);
        assert_eq!(events[4]["fields"]["inconclusive_count"], 2);
        assert_eq!(events[4]["fields"]["duration_ms"], 125);
        assert_eq!(events[4]["fields"]["outcome"], "partial");
        assert_eq!(events[4]["fields"]["max_concurrent_tests"], 5);
        assert_eq!(events[5]["fields"]["test_count"], 0);
        assert_eq!(events[5]["fields"]["outcome"], "success");
        assert_eq!(events[5]["fields"]["max_concurrent_tests"], 1);
        assert_eq!(events[6]["level"], "DEBUG");
        assert_eq!(
            events[6]["fields"]["event_name"],
            "vulnerability.tests.started"
        );
        assert_eq!(events[6]["fields"]["max_concurrent_tests"], 3);
        let output = String::from_utf8_lossy(&output);
        assert!(!output.contains("sensitive target"));
        assert!(!output.contains("private diagnostic"));
        assert!(!output.contains("potential exposure private data"));
        assert!(!output.contains("not vulnerable private data"));
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod concurrency_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A server that holds every connection for a moment without answering
    /// and reports the most connections it had open at once.
    async fn spawn_counting_server() -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let peak_seen = peak.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                // Let the tasks of connections the client already closed see
                // their EOF first, so a closed one is not counted as open.
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                let now_open = open.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now_open, Ordering::SeqCst);
                let open = open.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    // Hold the connection until the client closes it or a
                    // moment passes, reading (and ignoring) what it sends.
                    let hold = tokio::time::sleep(std::time::Duration::from_millis(50));
                    tokio::pin!(hold);
                    let mut buf = [0u8; 1024];
                    loop {
                        tokio::select! {
                            _ = &mut hold => break,
                            read = stream.read(&mut buf) => {
                                if !matches!(read, Ok(n) if n > 0) {
                                    break;
                                }
                            }
                        }
                    }
                    // Count the connection closed before the client sees EOF.
                    open.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                });
            }
        });
        (port, peak_seen)
    }

    async fn peak_connections(max_concurrent_tests: usize) -> usize {
        let (port, peak) = spawn_counting_server().await;
        let scanner = VulnerabilityScanner::new(crate::utils::test_support::localhost_target(port))
            .with_max_concurrent_tests(max_concurrent_tests);
        let results = scanner.run_vulnerability_tests(&[]).await;
        assert!(!results.is_empty());
        peak.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn broad_scan_runs_one_test_at_a_time_when_limited_to_one() {
        assert_eq!(peak_connections(1).await, 1);
    }

    #[tokio::test]
    async fn cipher_cache_enumerates_with_the_scan_cipher_concurrency() {
        let (port, peak) = spawn_counting_server().await;
        let mut request = crate::application::ScanRequest::default();
        request.scan.vulns.vulnerabilities = true;
        request.network.max_concurrent_ciphers = 1;
        let scanner = VulnerabilityScanner::with_args(
            crate::utils::test_support::localhost_target(port),
            &request,
        );
        scanner
            .protocol_cipher_summary(Protocol::TLS13)
            .await
            .unwrap();
        assert_eq!(peak.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn protocol_detection_opens_no_more_connections_than_the_tests() {
        let (port, peak) = spawn_counting_server().await;
        let scanner = VulnerabilityScanner::new(crate::utils::test_support::localhost_target(port))
            .with_max_concurrent_tests(1);
        scanner.broad_scan_protocols(&[]).await.unwrap();
        assert_eq!(peak.load(Ordering::SeqCst), 1);
    }

    /// A server that closes every connection at once, counting them.
    async fn spawn_closing_server() -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        (port, accepted)
    }

    /// A protocol phase that probed every version stands in for the broad
    /// scan's own protocol scan, which opens one connection per version or
    /// more; a filtered one (`--tls12`) does not.
    #[tokio::test]
    async fn a_protocol_phase_of_every_version_is_not_scanned_again() {
        use crate::protocols::test_support::protocol_result;
        let (port, accepted) = spawn_closing_server().await;
        let scanner = VulnerabilityScanner::new(crate::utils::test_support::localhost_target(port));
        let every: Vec<_> = Protocol::all()
            .into_iter()
            .map(|protocol| protocol_result(protocol, protocol == Protocol::TLS12))
            .collect();

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let reused = scanner.broad_scan_protocols(&every).await.unwrap();
        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = logs
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .find(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "vulnerability.protocol_scan.reused"
            })
            .expect("reuse event");
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["outcome"], "reused");
        let protocols = |results: &[crate::protocols::ProtocolTestResult]| {
            results
                .iter()
                .map(|result| (result.protocol, result.supported))
                .collect::<Vec<_>>()
        };
        assert_eq!(protocols(&reused), protocols(&every));
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        let scanned = scanner.broad_scan_protocols(&every[4..]).await.unwrap();
        assert_eq!(scanned.len(), Protocol::all().len());
        assert!(accepted.load(Ordering::SeqCst) >= Protocol::all().len());
    }

    /// A broad scan of a TLS 1.2-only server enumerates no cipher suite:
    /// only BEAST reads an enumeration, and only of TLS 1.0 and SSL 3.0.
    /// Against this server the other tests open about 380 connections, and
    /// enumerating TLS 1.2 as well, as the scan used to, 356 more. Its
    /// verdict comes from the protocol phase, as when BEAST runs alone.
    #[tokio::test]
    async fn a_broad_scan_enumerates_only_the_suites_beast_reads() {
        use crate::protocols::test_support::protocol_result;
        let (port, accepted) = spawn_closing_server().await;
        let scanner = VulnerabilityScanner::new(crate::utils::test_support::localhost_target(port));
        let tls12_only: Vec<_> = Protocol::all()
            .into_iter()
            .map(|protocol| protocol_result(protocol, protocol == Protocol::TLS12))
            .collect();

        let results = scanner
            .test_requested_with_protocols(&tls12_only)
            .await
            .unwrap();

        let beast = results
            .iter()
            .find(|result| result.vuln_type == VulnerabilityType::BEAST)
            .expect("BEAST result");
        assert!(!beast.vulnerable && !beast.inconclusive, "{beast:?}");
        assert_eq!(beast.details, "Server does not support TLS 1.0 or SSL 3.0");
        let opened = accepted.load(Ordering::SeqCst);
        assert!(opened < 550, "{opened} connections");
    }

    /// TLS 1.0 support the protocol scan could not settle leaves BEAST
    /// undetermined, as when it runs on its own, never a clean pass.
    #[tokio::test]
    async fn beast_from_an_undetermined_tls10_probe_is_inconclusive() {
        use crate::protocols::test_support::protocol_result;
        let (port, _accepted) = spawn_closing_server().await;
        let scanner = VulnerabilityScanner::new(crate::utils::test_support::localhost_target(port));
        let mut tls10 = protocol_result(Protocol::TLS10, false);
        tls10.inconclusive = true;

        let result = scanner
            .test_beast_with_protocols(&[
                tls10,
                protocol_result(Protocol::SSLv3, false),
                protocol_result(Protocol::TLS12, true),
            ])
            .await
            .unwrap();

        assert!(result.inconclusive && !result.vulnerable, "{result:?}");
    }

    #[tokio::test]
    async fn broad_scan_keeps_concurrent_tests_within_the_limit() {
        let peak = peak_connections(3).await;
        assert!((2..=3).contains(&peak), "peak {peak}");
    }

    #[test]
    fn requested_concurrency_is_the_limit_for_broad_scans_and_one_otherwise() {
        let target = crate::utils::test_support::localhost_target(443);
        let broad = VulnerabilityScanner::new(target.clone()).with_max_concurrent_tests(0);
        assert_eq!(broad.requested_test_concurrency(), 1);
        assert_eq!(
            VulnerabilityScanner::new(target.clone()).requested_test_concurrency(),
            crate::application::scan_request::DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS
        );

        let mut request = crate::application::ScanRequest::default();
        request.scan.vulns.heartbleed = true;
        request.network.max_concurrent_vulnerability_tests = 4;
        let selected = VulnerabilityScanner::with_args(target.clone(), &request);
        assert_eq!(selected.max_concurrent_tests, 4);
        assert_eq!(selected.requested_test_concurrency(), 1);
    }

    #[tokio::test]
    async fn closed_test_slots_fail_the_test_instead_of_running_it() {
        let scanner = VulnerabilityScanner::new(crate::utils::test_support::localhost_target(443));
        scanner.test_slots.close();
        let error = scanner.test_slot().await.err().expect("closed slots");
        assert!(
            error
                .to_string()
                .contains("Vulnerability test slot unavailable"),
            "{error}"
        );
    }
}
