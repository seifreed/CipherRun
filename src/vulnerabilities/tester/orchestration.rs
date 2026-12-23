use super::{Protocol, VulnerabilityResult, VulnerabilityScanner, VulnerabilityType};
use crate::Result;
use crate::vulnerabilities::Severity;
use std::collections::HashMap;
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

fn log_vulnerability_tests_completed(results: &[VulnerabilityResult], duration_ms: u64) {
    let vulnerable_count = results.iter().filter(|result| result.vulnerable).count();
    let inconclusive_count = results.iter().filter(|result| result.inconclusive).count();
    let outcome = if inconclusive_count == 0 {
        "success"
    } else {
        "partial"
    };
    #[rustfmt::skip]
    tracing::info!(event_name = "vulnerability.tests.completed", operation = "test_requested", test_count = results.len(), vulnerable_count, inconclusive_count, duration_ms, outcome, "Requested vulnerability tests completed");
}

fn inconclusive_test_error(
    vuln_type: VulnerabilityType,
    error: &crate::TlsError,
) -> VulnerabilityResult {
    VulnerabilityResult {
        vuln_type,
        vulnerable: false,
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
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.test.failed", test = test_name, error_type = "TlsError", error_code = e.observability_code(), "Vulnerability test failed");
            // Add inconclusive result so user knows the test was attempted but failed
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
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.test.failed", test = test_name, error_type = "TlsError", error_code = e.observability_code(), "Vulnerability test failed");
            // Add inconclusive results for each expected vulnerability type
            // so users know these tests were attempted but failed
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
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.test.failed", test = test_name, error_type = "TlsError", error_code = e.observability_code(), "Vulnerability test failed");
            // Add inconclusive result so user knows the test was attempted but failed
            results.push(inconclusive_test_error(vuln_type, &e));
        }
    }
}

impl VulnerabilityScanner {
    pub async fn test_requested(&self) -> Result<Vec<VulnerabilityResult>> {
        let started = Instant::now();
        let results = if self.broad_scan || !self.selected_checks.any() {
            if self.fast_mode {
                self.test_fast().await?
            } else {
                self.test_all().await?
            }
        } else {
            self.run_selected_tests().await?
        };
        log_vulnerability_tests_completed(
            &results,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        Ok(results)
    }

    pub async fn test_all(&self) -> Result<Vec<VulnerabilityResult>> {
        let protocols = self.detect_protocols().await?;
        let cipher_cache = self.cache_ciphers(&protocols).await?;
        Ok(self.run_vulnerability_tests(&cipher_cache).await)
    }

    pub async fn test_fast(&self) -> Result<Vec<VulnerabilityResult>> {
        let protocols = self.detect_protocols().await?;
        let cipher_cache = self.cache_ciphers(&protocols).await?;
        Ok(self.run_fast_vulnerability_tests(&cipher_cache).await)
    }

    pub(super) async fn detect_protocols(&self) -> Result<Vec<Protocol>> {
        let protocol_results = self.protocol_tester.test_all_protocols().await?;
        Ok(supported_protocols(&protocol_results))
    }

    pub(super) async fn cache_ciphers(
        &self,
        protocols: &[Protocol],
    ) -> Result<HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>> {
        let mut cipher_cache = HashMap::new();

        for protocol in protocols {
            if matches!(protocol, Protocol::QUIC) {
                continue;
            }

            let cipher_summary = self.cipher_tester.test_protocol_ciphers(*protocol).await?;
            cipher_cache.insert(*protocol, cipher_summary);
        }

        Ok(cipher_cache)
    }

    async fn run_vulnerability_tests(
        &self,
        cipher_cache: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    ) -> Vec<VulnerabilityResult> {
        let mut results = Vec::new();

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
        ) = tokio::join!(
            self.test_drown(),
            self.test_poodle_ssl(),
            self.test_poodle_variants(),
            self.test_rc4_cached(cipher_cache),
            self.test_null_ciphers_cached(cipher_cache),
            self.test_beast_cached(cipher_cache),
            self.test_renegotiation_if_enabled(),
            self.test_fallback_if_enabled(),
            self.test_compression_if_enabled(),
            self.test_heartbleed_if_enabled(),
            self.test_early_data(),
            self.test_padding_oracle_2016(),
            self.test_opossum(),
            self.test_grease(),
            self.test_ccs(),
            self.test_ticketbleed(),
            self.test_robot(),
            self.test_breach(),
            self.test_sweet32(),
            self.test_freak(),
            self.test_logjam(),
            self.test_lucky13(),
            self.test_winshock(),
            self.test_starttls_injection_if_applicable(),
        );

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
        cipher_cache: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    ) -> Vec<VulnerabilityResult> {
        let mut results = Vec::new();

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
        ) = tokio::join!(
            self.test_drown(),
            self.test_poodle_ssl(),
            self.test_poodle_variants(),
            self.test_rc4_cached(cipher_cache),
            self.test_null_ciphers_cached(cipher_cache),
            self.test_beast_cached(cipher_cache),
            self.test_renegotiation_if_enabled(),
            self.test_fallback_if_enabled(),
            self.test_compression_if_enabled(),
            self.test_heartbleed_if_enabled(),
            self.test_early_data(),
            self.test_ccs(),
            self.test_starttls_injection_if_applicable(),
        );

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
                self.test_drown().await,
                VulnerabilityType::DROWN,
                "DROWN",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::POODLE) {
            collect_result(
                &mut results,
                self.test_poodle_ssl().await,
                VulnerabilityType::POODLE,
                "POODLE SSL",
            );
            collect_results(
                &mut results,
                self.test_poodle_variants().await,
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
                self.test_beast().await,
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
                self.test_renegotiation_if_enabled().await,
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
                self.test_fallback_if_enabled().await,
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
                self.test_starttls_injection().await,
                VulnerabilityType::StarttlsInjection,
                "STARTTLS injection",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::CRIME) {
            collect_optional_result(
                &mut results,
                self.test_compression_if_enabled().await,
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
                self.test_heartbleed_if_enabled().await,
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
                self.test_early_data().await,
                VulnerabilityType::EarlyDataReplay,
                "Early data",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::GREASE) {
            collect_result(
                &mut results,
                self.test_grease().await,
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
                self.test_ccs().await,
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
                self.test_ticketbleed().await,
                VulnerabilityType::Ticketbleed,
                "Ticketbleed",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::ROBOT) {
            collect_result(
                &mut results,
                self.test_robot().await,
                VulnerabilityType::ROBOT,
                "ROBOT",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::BREACH) {
            collect_result(
                &mut results,
                self.test_breach().await,
                VulnerabilityType::BREACH,
                "BREACH",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::SWEET32) {
            collect_result(
                &mut results,
                self.test_sweet32().await,
                VulnerabilityType::SWEET32,
                "Sweet32",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::FREAK) {
            collect_result(
                &mut results,
                self.test_freak().await,
                VulnerabilityType::FREAK,
                "FREAK",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::LOGJAM) {
            collect_result(
                &mut results,
                self.test_logjam().await,
                VulnerabilityType::LOGJAM,
                "LOGJAM",
            );
        }
        if self.selected_checks.is_enabled(&VulnerabilityType::LUCKY13) {
            collect_result(
                &mut results,
                self.test_lucky13().await,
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
                self.test_winshock().await,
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

    /// STARTTLS injection (CVE-2011-0411) in a broad scan: run, as
    /// testssl.sh's `-U` does, when the scan negotiates SMTP, IMAP or POP3
    /// STARTTLS (the protocols with an injection probe) or when it was
    /// requested with `--starttls-injection`.
    pub(super) async fn test_starttls_injection_if_applicable(
        &self,
    ) -> Result<Option<VulnerabilityResult>> {
        if !self.runs_starttls_injection_in_broad_scan() {
            return Ok(None);
        }
        self.test_starttls_injection().await.map(Some)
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

    pub(super) async fn test_rc4_cached(
        &self,
        _cipher_cache: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    ) -> Result<VulnerabilityResult> {
        // RC4 is detected by a dedicated wire-ID probe, not the cipher
        // enumeration cache: the default enumeration excludes RC4 (and the
        // vendored OpenSSL cannot offer it), so the cache can never reveal it.
        self.test_rc4().await
    }

    pub(super) async fn test_null_ciphers_cached(
        &self,
        _cipher_cache: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    ) -> Result<VulnerabilityResult> {
        // NULL ciphers are detected by a dedicated wire-ID probe for the same
        // reason as RC4 (see test_rc4_cached).
        self.test_null_ciphers().await
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(super) async fn test_export_ciphers_cached(
        &self,
        cipher_cache: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    ) -> Result<VulnerabilityResult> {
        Ok(super::cipher_checks::evaluate_export(
            cipher_cache
                .iter()
                .map(|(protocol, summary)| (*protocol, summary)),
        ))
    }

    pub(super) async fn test_beast_cached(
        &self,
        cipher_cache: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    ) -> Result<VulnerabilityResult> {
        const NO_CIPHER_EVIDENCE: &str =
            "BEAST test inconclusive - no successful TLS 1.0/SSL 3.0 cipher enumeration results";

        let mut result = super::cipher_checks::evaluate_beast(
            cipher_cache.get(&Protocol::TLS10),
            cipher_cache.get(&Protocol::SSLv3),
        );

        if !result.vulnerable {
            let has_any_cipher_evidence = cipher_cache
                .values()
                .any(super::cipher_checks::summary_has_cipher_evidence);
            let legacy_protocol_present = cipher_cache.contains_key(&Protocol::TLS10)
                || cipher_cache.contains_key(&Protocol::SSLv3);
            let has_legacy_cipher_evidence = [Protocol::TLS10, Protocol::SSLv3]
                .into_iter()
                .filter_map(|protocol| cipher_cache.get(&protocol))
                .any(super::cipher_checks::summary_has_cipher_evidence);

            if !has_any_cipher_evidence || (legacy_protocol_present && !has_legacy_cipher_evidence)
            {
                result.inconclusive = true;
                result.details = NO_CIPHER_EVIDENCE.to_owned();
            }
        }

        Ok(result)
    }
}

fn supported_protocols(results: &[crate::protocols::ProtocolTestResult]) -> Vec<Protocol> {
    results
        .iter()
        .filter(|result| result.supported)
        .map(|result| result.protocol)
        .collect()
}

#[cfg(test)]
mod production_coverage_tests {
    use super::*;

    #[test]
    fn protocol_detection_keeps_only_supported_results() {
        let results = [
            crate::protocols::test_support::protocol_result(Protocol::TLS12, true),
            crate::protocols::test_support::protocol_result(Protocol::TLS13, false),
        ];

        assert_eq!(supported_protocols(&results), [Protocol::TLS12]);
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
                inconclusive: false,
                details: "sensitive target and response data".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                inconclusive: true,
                details: "private diagnostic details".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Info,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::ROBOT,
                vulnerable: true,
                inconclusive: true,
                details: "potential exposure private data".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::BEAST,
                vulnerable: false,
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
            log_vulnerability_tests_completed(&results, 125);
            log_vulnerability_tests_completed(&[], 2);
        });

        let output = output.0.lock().unwrap();
        let events: Vec<serde_json::Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).expect("event should be JSON"))
            .collect();
        assert_eq!(events.len(), 6);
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
        assert_eq!(events[5]["fields"]["test_count"], 0);
        assert_eq!(events[5]["fields"]["outcome"], "success");
        let output = String::from_utf8_lossy(&output);
        assert!(!output.contains("sensitive target"));
        assert!(!output.contains("private diagnostic"));
        assert!(!output.contains("potential exposure private data"));
        assert!(!output.contains("not vulnerable private data"));
    }
}
