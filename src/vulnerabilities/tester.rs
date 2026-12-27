// Vulnerability tester façade. Public API, constructors, summary and tests stay here.

#[path = "tester/checks.rs"]
mod checks;
#[path = "tester/cipher_checks.rs"]
mod cipher_checks;
#[path = "tester/liveness.rs"]
mod liveness;
#[path = "tester/orchestration.rs"]
mod orchestration;
#[path = "tester/serial_round.rs"]
mod serial_round;
#[path = "tester/tls13_only.rs"]
mod tls13_only;

use super::{Severity, VulnerabilityResult, VulnerabilityType};
use crate::application::ScanRequest;
use crate::application::scan_request::DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS;
use crate::ciphers::tester::{CipherTester, ProtocolCipherSummary};
use crate::protocols::{Protocol, tester::ProtocolTester};
use crate::utils::network::Target;
pub use crate::utils::target_liveness::LivenessCheck;
use crate::utils::target_liveness::TargetLiveness;
pub use serial_round::SerialCheck;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
struct SelectedVulnerabilityChecks {
    enabled: HashSet<VulnerabilityType>,
}

impl SelectedVulnerabilityChecks {
    fn from_request(args: &ScanRequest) -> Self {
        let mut enabled = HashSet::new();
        if args.scan.vulns.heartbleed {
            enabled.insert(VulnerabilityType::Heartbleed);
        }
        if args.scan.vulns.ccs {
            enabled.insert(VulnerabilityType::CCSInjection);
        }
        if args.scan.vulns.ticketbleed {
            enabled.insert(VulnerabilityType::Ticketbleed);
        }
        if args.scan.vulns.robot {
            enabled.insert(VulnerabilityType::ROBOT);
        }
        if args.scan.vulns.renegotiation {
            enabled.insert(VulnerabilityType::Renegotiation);
        }
        if args.scan.vulns.crime {
            enabled.insert(VulnerabilityType::CRIME);
        }
        if args.scan.vulns.breach {
            enabled.insert(VulnerabilityType::BREACH);
        }
        if args.scan.vulns.poodle {
            enabled.insert(VulnerabilityType::POODLE);
        }
        if args.scan.vulns.fallback {
            enabled.insert(VulnerabilityType::TLSFallback);
        }
        if args.scan.vulns.starttls_injection {
            enabled.insert(VulnerabilityType::StarttlsInjection);
        }
        if args.scan.vulns.sweet32 {
            enabled.insert(VulnerabilityType::SWEET32);
        }
        if args.scan.vulns.beast {
            enabled.insert(VulnerabilityType::BEAST);
        }
        if args.scan.vulns.lucky13 {
            enabled.insert(VulnerabilityType::LUCKY13);
        }
        if args.scan.vulns.freak {
            enabled.insert(VulnerabilityType::FREAK);
        }
        if args.scan.vulns.logjam {
            enabled.insert(VulnerabilityType::LOGJAM);
        }
        if args.scan.vulns.drown {
            enabled.insert(VulnerabilityType::DROWN);
        }
        if args.scan.vulns.early_data {
            enabled.insert(VulnerabilityType::EarlyDataReplay);
        }
        if args.scan.vulns.grease {
            enabled.insert(VulnerabilityType::GREASE);
        }
        if args.scan.vulns.winshock {
            enabled.insert(VulnerabilityType::Winshock);
        }
        Self { enabled }
    }

    fn any(&self) -> bool {
        !self.enabled.is_empty()
    }

    fn count(&self) -> usize {
        self.enabled
            .iter()
            .map(|v| match v {
                VulnerabilityType::POODLE => 5,
                // Insecure and client-initiated renegotiation findings.
                VulnerabilityType::Renegotiation => RENEGOTIATION_FINDING_COUNT,
                _ => 1,
            })
            .sum()
    }

    fn is_enabled(&self, vtype: &VulnerabilityType) -> bool {
        self.enabled.contains(vtype)
    }
}

/// The renegotiation test reports CVE-2009-3555 and CVE-2011-1473 separately.
const RENEGOTIATION_FINDING_COUNT: usize = 2;
const FULL_SCAN_TEST_COUNT: usize = 27;
const FAST_SCAN_TEST_COUNT: usize = 16;

/// Main vulnerability scanner
pub struct VulnerabilityScanner {
    target: Target,
    protocol_tester: ProtocolTester,
    cipher_tester: CipherTester,
    sni_hostname: Option<String>,
    broad_scan: bool,
    fast_mode: bool,
    selected_checks: SelectedVulnerabilityChecks,
    skip_fallback: bool,
    skip_compression: bool,
    skip_heartbleed: bool,
    skip_renegotiation: bool,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    http_user_agent: Option<String>,
    http_extra_headers: Vec<(String, String)>,
    /// Tests of a broad scan that may run against the target at once
    /// (`--max-concurrent-vuln-tests`, sslyze's per-server connection limit).
    max_concurrent_tests: usize,
    test_slots: tokio::sync::Semaphore,
    /// Whether the target still answers while a broad scan's tests run.
    /// Shared with `cipher_tester`: its enumeration's unanswered batches
    /// count toward the same recheck, and a target found gone there runs no
    /// test.
    liveness: std::sync::Arc<TargetLiveness>,
    /// The end of a broad scan's round of tests: whether the server serves
    /// one connection at a time, checked once when tests were left
    /// unsettled, and their reruns one at a time.
    serial_round: serial_round::SerialRound,
    /// Versions the protocol scan found conclusively refused (supported and
    /// inconclusive both false), set once from the caller's protocol scan or
    /// the scanner's own; the weak-cipher probes read an unanswered probe
    /// in them as a refusal.
    refused_protocols: std::sync::OnceLock<Vec<Protocol>>,
    /// Every-suite cipher enumeration the scan's cipher phase already made
    /// of this target with the same SNI and STARTTLS settings, by protocol
    /// (see [`Self::with_enumerated_ciphers`]).
    enumerated_ciphers: HashMap<Protocol, ProtocolCipherSummary>,
    /// The weak DH group the LOGJAM test measured (see
    /// [`Self::logjam_dh_group`]).
    logjam_dh_group: std::sync::OnceLock<crate::protocols::intolerance::DhGroupSize>,
}

/// Cipher tester for the summary-based checks (BEAST, EXPORT, cached
/// verdicts). It enumerates every suite: the recommended set excludes 3DES,
/// DES, RC4, EXPORT and NULL, so a server offering only such legacy CBC suites
/// would show no cipher evidence and BEAST could never be confirmed.
fn vulnerability_cipher_tester(target: &Target) -> CipherTester {
    CipherTester::new(target.clone()).test_all(true)
}

impl VulnerabilityScanner {
    pub fn new(target: Target) -> Self {
        let protocol_tester = ProtocolTester::new(target.clone());
        let cipher_tester = vulnerability_cipher_tester(&target);

        Self {
            target,
            protocol_tester,
            cipher_tester,
            sni_hostname: None,
            broad_scan: true,
            fast_mode: false,
            selected_checks: SelectedVulnerabilityChecks::default(),
            skip_fallback: false,
            skip_compression: false,
            skip_heartbleed: false,
            skip_renegotiation: false,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            http_user_agent: None,
            http_extra_headers: Vec::new(),
            max_concurrent_tests: DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS,
            test_slots: tokio::sync::Semaphore::new(DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS),
            liveness: std::sync::Arc::new(TargetLiveness::new("vulnerability", None)),
            serial_round: serial_round::SerialRound::new(None),
            refused_protocols: std::sync::OnceLock::new(),
            enumerated_ciphers: HashMap::new(),
            logjam_dh_group: std::sync::OnceLock::new(),
        }
    }

    pub fn with_args(target: Target, args: &ScanRequest) -> Self {
        let mut protocol_tester = ProtocolTester::new(target.clone());
        // The cipher checks enumerate suites with the scan's own
        // --max-concurrent-ciphers, as the cipher phase does.
        let mut cipher_tester = vulnerability_cipher_tester(&target)
            .with_max_concurrent_tests(args.network.max_concurrent_ciphers);

        let sni_hostname = args.tls.sni_name.clone();
        protocol_tester = protocol_tester.with_sni(sni_hostname.clone());
        cipher_tester = cipher_tester.with_sni(sni_hostname.clone());

        let starttls = args.starttls_protocol();
        let starttls_server_mode = args.starttls_server_mode();
        let starttls_hostname = args.starttls.xmpphost.clone();
        if let Some(protocol) = starttls {
            protocol_tester = protocol_tester.with_starttls(Some(protocol));
            protocol_tester = protocol_tester.with_starttls_server_mode(starttls_server_mode);
            protocol_tester = protocol_tester.with_starttls_hostname(starttls_hostname.clone());
            cipher_tester = cipher_tester.with_starttls(Some(protocol));
            cipher_tester = cipher_tester.with_starttls_server_mode(starttls_server_mode);
            cipher_tester = cipher_tester.with_starttls_hostname(starttls_hostname.clone());
        }

        Self {
            target,
            protocol_tester,
            cipher_tester,
            sni_hostname,
            broad_scan: args.scan.vulns.vulnerabilities || args.scan.scope.full,
            fast_mode: args.scan.prefs.fast,
            selected_checks: SelectedVulnerabilityChecks::from_request(args),
            skip_fallback: args.scan.vulns.no_fallback,
            skip_compression: args.scan.vulns.no_compression,
            skip_heartbleed: args.scan.vulns.no_heartbleed,
            skip_renegotiation: args.scan.vulns.no_renegotiation,
            starttls,
            starttls_server_mode,
            starttls_hostname,
            http_user_agent: args.http.user_agent.clone(),
            http_extra_headers: args.http.extra_request_headers(),
            max_concurrent_tests: DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS,
            test_slots: tokio::sync::Semaphore::new(DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS),
            liveness: std::sync::Arc::new(TargetLiveness::new("vulnerability", None)),
            serial_round: serial_round::SerialRound::new(None),
            refused_protocols: std::sync::OnceLock::new(),
            enumerated_ciphers: HashMap::new(),
            logjam_dh_group: std::sync::OnceLock::new(),
        }
        .with_max_concurrent_tests(args.network.max_concurrent_vulnerability_tests)
    }

    /// Recheck the target with `check` once a broad scan's tests keep ending
    /// without an answer, and skip the tests not yet started when it no
    /// longer answers (see [`Self::take_lost_target`]).
    pub fn with_liveness_check(mut self, check: LivenessCheck) -> Self {
        self.liveness = std::sync::Arc::new(TargetLiveness::new("vulnerability", Some(check)));
        self.cipher_tester = self
            .cipher_tester
            .with_liveness(std::sync::Arc::clone(&self.liveness));
        self
    }

    /// Check with `check`, when a broad scan's round of tests ends with some
    /// left unsettled, whether the server serves one connection at a time,
    /// and run those tests again one at a time when it does.
    pub fn with_serial_check(mut self, check: SerialCheck) -> Self {
        self.serial_round = serial_round::SerialRound::new(Some(check));
        self
    }

    /// Reuse the cipher phase's enumeration of every suite (`ciphers`, one
    /// summary per protocol it enumerated, empty lists included) instead of
    /// enumerating the same suites again: the summary-based checks then
    /// enumerate only the protocols it did not settle, those it did not
    /// enumerate and those with failed probes.
    pub fn with_enumerated_ciphers(
        mut self,
        ciphers: HashMap<Protocol, ProtocolCipherSummary>,
    ) -> Self {
        self.enumerated_ciphers = ciphers;
        self
    }

    /// Why the liveness check found the target gone during the tests, taken
    /// once; `None` when it kept answering or was never rechecked.
    pub fn take_lost_target(&self) -> Option<crate::TlsError> {
        self.liveness.take_lost()
    }

    /// The DH group below 2048 bits the LOGJAM test measured, if it ran and
    /// read one: the group a scan without the cipher phase's DH measurement
    /// reports as weak DH parameters.
    pub fn logjam_dh_group(&self) -> Option<crate::protocols::intolerance::DhGroupSize> {
        self.logjam_dh_group.get().cloned()
    }

    /// Run at most `max` tests of a broad scan at once (at least one), so a
    /// server that accepts few simultaneous connections is not answered with
    /// refused or timed-out probes.
    pub fn with_max_concurrent_tests(mut self, max: usize) -> Self {
        self.max_concurrent_tests = max.max(1);
        self.test_slots = tokio::sync::Semaphore::new(self.max_concurrent_tests);
        // Protocol detection runs before the tests and opens no more
        // connections than they may.
        self.protocol_tester = self
            .protocol_tester
            .with_max_concurrent_probes(self.max_concurrent_tests);
        self
    }

    pub fn summarize_results(results: &[VulnerabilityResult]) -> VulnerabilitySummary {
        Self::summarize_results_with_expected(results, results.len())
    }

    pub fn summarize_execution(&self, results: &[VulnerabilityResult]) -> VulnerabilitySummary {
        Self::summarize_results_with_expected(results, self.planned_test_count())
    }

    fn summarize_results_with_expected(
        results: &[VulnerabilityResult],
        total_expected: usize,
    ) -> VulnerabilitySummary {
        let mut summary = VulnerabilitySummary::default();
        let mut not_run = 0;

        for result in results {
            // A test that never started was not executed, not tested.
            if result.not_executed {
                not_run += 1;
                continue;
            }
            if result.inconclusive {
                summary.total_inconclusive += 1;
                continue;
            }

            if result.vulnerable {
                summary.total_vulnerable += 1;
                match result.severity {
                    Severity::Critical => summary.critical += 1,
                    Severity::High => summary.high += 1,
                    Severity::Medium => summary.medium += 1,
                    Severity::Low => summary.low += 1,
                    Severity::Info => summary.info += 1,
                }
            }
        }

        summary.total_tested = results.len() - not_run;
        summary.total_expected = total_expected;
        summary.total_not_executed = total_expected.saturating_sub(summary.total_tested);
        summary
    }

    fn planned_test_count(&self) -> usize {
        if !self.broad_scan && self.selected_checks.any() {
            return self.selected_checks.count();
        }

        let mut planned = if self.fast_mode {
            FAST_SCAN_TEST_COUNT
        } else {
            FULL_SCAN_TEST_COUNT
        };
        if self.skip_renegotiation {
            planned = planned.saturating_sub(RENEGOTIATION_FINDING_COUNT);
        }
        if self.skip_fallback {
            planned = planned.saturating_sub(1);
        }
        if self.skip_compression {
            planned = planned.saturating_sub(1);
        }
        if self.skip_heartbleed {
            planned = planned.saturating_sub(1);
        }
        if self.runs_starttls_injection_in_broad_scan() {
            planned += 1;
        }
        planned
    }

    /// Whether a broad (`-U`/`--full`) scan adds the STARTTLS injection
    /// check: the scan negotiates a STARTTLS protocol that has an injection
    /// probe, or the check was requested explicitly.
    fn runs_starttls_injection_in_broad_scan(&self) -> bool {
        use crate::starttls::StarttlsProtocol;
        matches!(
            self.starttls,
            Some(StarttlsProtocol::SMTP | StarttlsProtocol::IMAP | StarttlsProtocol::POP3)
        ) || self
            .selected_checks
            .is_enabled(&VulnerabilityType::StarttlsInjection)
    }
}

/// Vulnerability scan summary
#[derive(Debug, Clone, Default)]
pub struct VulnerabilitySummary {
    pub total_expected: usize,
    pub total_tested: usize,
    pub total_not_executed: usize,
    pub total_vulnerable: usize,
    pub total_inconclusive: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl std::fmt::Display for VulnerabilitySummary {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Vulnerability Scan Summary:")?;
        writeln!(f, "  Planned Checks: {}", self.total_expected)?;
        writeln!(f, "  Executed Checks: {}", self.total_tested)?;
        writeln!(f, "  Not Executed: {}", self.total_not_executed)?;
        writeln!(f, "  Vulnerabilities Found: {}", self.total_vulnerable)?;
        writeln!(f, "  Inconclusive Checks: {}", self.total_inconclusive)?;
        writeln!(f)?;

        if self.total_vulnerable > 0 {
            writeln!(f, "  By Severity:")?;
            for (severity, count) in [
                ("Critical", self.critical),
                ("High", self.high),
                ("Medium", self.medium),
                ("Low", self.low),
                ("Info", self.info),
            ] {
                if count > 0 {
                    #[rustfmt::skip]
                    writeln!(f, "    {severity}:{:width$}{count}", "", width = 9 - severity.len())?;
                }
            }
        }

        if self.total_inconclusive > 0 {
            #[rustfmt::skip]
            f.write_str("  Review inconclusive checks before treating the scan as a clean pass.\n")?;
        }
        if self.total_not_executed > 0 {
            #[rustfmt::skip]
            f.write_str("  Some checks were skipped or failed before producing a result.\n")?;
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_target;
    use crate::vulnerabilities::FindingStatus;
    use std::collections::HashMap;
    use std::net::TcpListener;

    #[test]
    fn vulnerability_summary_formats_severity_and_incomplete_check_counts() {
        let summary = VulnerabilitySummary {
            total_expected: 7,
            total_tested: 5,
            total_not_executed: 2,
            total_vulnerable: 5,
            total_inconclusive: 1,
            critical: 1,
            high: 1,
            medium: 1,
            low: 1,
            info: 1,
        };

        let formatted = summary.to_string();

        assert!(formatted.contains("Planned Checks: 7"));
        assert!(formatted.contains("Executed Checks: 5"));
        assert!(formatted.contains("Critical: 1"));
        assert!(formatted.contains("High:     1"));
        assert!(formatted.contains("Medium:   1"));
        assert!(formatted.contains("Low:      1"));
        assert!(formatted.contains("Info:     1"));
        assert!(formatted.contains("Review inconclusive checks"));
        assert!(formatted.contains("Some checks were skipped"));
    }

    #[test]
    fn vulnerability_summary_omits_empty_severity_and_review_sections() {
        let summary = VulnerabilitySummary {
            total_vulnerable: 1,
            ..VulnerabilitySummary::default()
        };

        let formatted = summary.to_string();
        assert!(formatted.contains("By Severity:"));
        assert!(!formatted.contains("Critical:"));
        assert!(!formatted.contains("Review inconclusive checks"));
        assert!(!formatted.contains("Some checks were skipped"));
    }

    #[test]
    fn empty_vulnerability_summary_omits_all_optional_sections() {
        let formatted = VulnerabilitySummary::default().to_string();

        assert!(!formatted.contains("By Severity:"));
        assert!(!formatted.contains("Review inconclusive checks"));
        assert!(!formatted.contains("Some checks were skipped"));
    }

    fn inactive_target() -> Target {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("test assertion should succeed")
    }

    fn make_cipher(encryption: &str) -> crate::ciphers::CipherSuite {
        crate::ciphers::CipherSuite {
            hexcode: "0001".to_string(),
            openssl_name: "OPENSSL_TEST".to_string(),
            iana_name: "IANA_TEST".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "RSA".to_string(),
            authentication: "RSA".to_string(),
            encryption: encryption.to_string(),
            mac: "SHA256".to_string(),
            bits: 128,
            export: false,
        }
    }

    fn make_summary(
        protocol: Protocol,
        ciphers: Vec<crate::ciphers::CipherSuite>,
        counts: crate::ciphers::tester::CipherCounts,
    ) -> crate::ciphers::tester::ProtocolCipherSummary {
        crate::ciphers::tester::ProtocolCipherSummary {
            protocol,
            supported_ciphers: ciphers,
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts,
            avg_handshake_time_ms: None,
            failed_probes: 0,
        }
    }

    fn sample_result() -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type: VulnerabilityType::DROWN,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: "details".to_string(),
            cve: Some("CVE".to_string()),
            cwe: Some("CWE".to_string()),
            severity: Severity::High,
        }
    }

    fn summary_result(severity: Severity, vulnerable: bool) -> VulnerabilityResult {
        VulnerabilityResult {
            vulnerable,
            severity,
            ..sample_result()
        }
    }

    #[test]
    fn test_collect_result_ok_and_err() {
        let mut results = Vec::new();
        orchestration::collect_result(
            &mut results,
            Ok(sample_result()),
            VulnerabilityType::Heartbleed,
            "sample",
        );
        orchestration::collect_result(
            &mut results,
            Err(crate::TlsError::Other("boom".to_string())),
            VulnerabilityType::Heartbleed,
            "sample",
        );
        // Should have 2 results: one success and one inconclusive for the error
        assert_eq!(results.len(), 2);
        assert!(!results[0].inconclusive);
        assert!(results[1].inconclusive);
    }

    #[test]
    fn test_collect_results_and_optional() {
        let mut results = Vec::new();
        orchestration::collect_results(
            &mut results,
            Ok(vec![sample_result()]),
            &[VulnerabilityType::Heartbleed],
            "sample",
        );
        orchestration::collect_optional_result(
            &mut results,
            Ok(Some(sample_result())),
            VulnerabilityType::Heartbleed,
            "sample",
        );
        orchestration::collect_optional_result(
            &mut results,
            Ok(None),
            VulnerabilityType::Heartbleed,
            "sample",
        );
        orchestration::collect_results(
            &mut results,
            Err(crate::TlsError::Other(
                "multiple probe failures".to_string(),
            )),
            &[VulnerabilityType::DROWN, VulnerabilityType::POODLE],
            "sample",
        );
        orchestration::collect_optional_result(
            &mut results,
            Err(crate::TlsError::Other("optional probe failure".to_string())),
            VulnerabilityType::BREACH,
            "sample",
        );

        assert_eq!(results.len(), 5);
        assert!(results[2..].iter().all(|result| result.inconclusive));
    }

    #[tokio::test]
    async fn test_cached_export_cipher_vulnerability_from_summary() {
        // EXPORT detection still reads the cipher-enumeration cache. RC4 and
        // NULL no longer do — they use dedicated wire-ID probes (the default
        // enumeration excludes those suites), so they cannot be unit-tested from
        // a synthetic cache; their verdict logic is covered by
        // rc4_probe_verdict / null_probe_verdict in checks_tests.rs.
        let scanner = VulnerabilityScanner::new(example_target());
        let mut cache = HashMap::new();
        cache.insert(
            Protocol::TLS12,
            make_summary(
                Protocol::TLS12,
                vec![make_cipher("EXPORT")],
                crate::ciphers::tester::CipherCounts {
                    total: 1,
                    export_ciphers: 1,
                    low_strength: 1,
                    ..Default::default()
                },
            ),
        );

        assert!(
            scanner
                .test_export_ciphers_cached(&cache)
                .await
                .expect("ok")
                .vulnerable
        );
    }

    #[tokio::test]
    async fn test_cached_cipher_checks_without_protocol_evidence_are_inconclusive() {
        let scanner = VulnerabilityScanner::new(inactive_target());

        let rc4 = scanner.test_rc4().await.expect("ok");
        let null = scanner.test_null_ciphers().await.expect("ok");
        let beast = scanner.test_beast_with_protocols(&[]).await.expect("ok");

        assert!(
            rc4.inconclusive,
            "empty cache must not be reported as a clean RC4 pass: {}",
            rc4.details
        );
        assert!(
            null.inconclusive,
            "empty cache must not be reported as a clean NULL-cipher pass: {}",
            null.details
        );
        assert!(
            beast.inconclusive,
            "empty cache must not be reported as a clean BEAST pass: {}",
            beast.details
        );
    }

    /// A protocol the cipher phase settled is not probed again; one it did
    /// not enumerate, or whose probes failed, is enumerated anew (against a
    /// closed port, which leaves every probe failed).
    #[tokio::test]
    async fn the_cipher_phase_enumeration_is_reused_only_when_it_settled_every_probe() {
        let settled = make_summary(
            Protocol::TLS10,
            vec![make_cipher("AES128-CBC")],
            crate::ciphers::tester::CipherCounts {
                total: 1,
                ..Default::default()
            },
        );
        let mut unsettled = make_summary(
            Protocol::TLS12,
            vec![make_cipher("AES128-GCM")],
            crate::ciphers::tester::CipherCounts::default(),
        );
        unsettled.failed_probes = 3;
        let scanner =
            VulnerabilityScanner::new(inactive_target()).with_enumerated_ciphers(HashMap::from([
                (Protocol::TLS10, settled),
                (Protocol::TLS12, unsettled),
            ]));

        let reused = scanner
            .protocol_cipher_summary(Protocol::TLS10)
            .await
            .expect("reused");
        assert_eq!(reused.supported_ciphers.len(), 1);
        assert_eq!(reused.failed_probes, 0);
        for protocol in [Protocol::TLS12, Protocol::TLS11] {
            let summary = scanner
                .protocol_cipher_summary(protocol)
                .await
                .expect("enumerated");
            assert!(summary.not_enumerated(), "{protocol}: {summary:?}");
        }
    }

    #[tokio::test]
    async fn test_beast_cached_with_tls10_and_ssl3() {
        let mut cache = HashMap::new();
        cache.insert(
            Protocol::TLS10,
            make_summary(
                Protocol::TLS10,
                vec![make_cipher("AES128-CBC")],
                crate::ciphers::tester::CipherCounts {
                    total: 1,
                    null_ciphers: 0,
                    export_ciphers: 0,
                    low_strength: 0,
                    medium_strength: 1,
                    high_strength: 0,
                    forward_secrecy: 0,
                    aead: 0,
                },
            ),
        );
        cache.insert(
            Protocol::SSLv3,
            make_summary(
                Protocol::SSLv3,
                vec![make_cipher("AES128-CBC")],
                crate::ciphers::tester::CipherCounts {
                    total: 1,
                    medium_strength: 1,
                    ..Default::default()
                },
            ),
        );

        // The cipher phase's enumeration is read; nothing is probed.
        let scanner = VulnerabilityScanner::new(inactive_target()).with_enumerated_ciphers(cache);
        let protocols = [
            crate::protocols::test_support::protocol_result(Protocol::TLS10, true),
            crate::protocols::test_support::protocol_result(Protocol::SSLv3, true),
        ];
        let result = scanner
            .test_beast_with_protocols(&protocols)
            .await
            .expect("ok");
        assert!(result.vulnerable, "{result:?}");
        assert!(
            result.details.contains("TLS 1.0 (1 CBC ciphers)")
                && result.details.contains("SSL 3.0 (1 CBC ciphers)"),
            "{}",
            result.details
        );
    }

    #[test]
    fn test_beast_ssl3_without_cbc_is_not_vulnerable() {
        let ssl3_summary = make_summary(
            Protocol::SSLv3,
            vec![make_cipher("AES128-GCM")],
            crate::ciphers::tester::CipherCounts {
                total: 1,
                ..Default::default()
            },
        );

        let result = cipher_checks::evaluate_beast(None, Some(&ssl3_summary), &[]);

        assert!(!result.vulnerable);
    }

    #[test]
    fn test_summarize_results_counts() {
        let results = vec![
            summary_result(Severity::Critical, true),
            summary_result(Severity::High, true),
            summary_result(Severity::Medium, true),
            summary_result(Severity::Low, true),
            summary_result(Severity::Info, true),
            summary_result(Severity::High, false),
        ];

        let summary = VulnerabilityScanner::summarize_results(&results);
        assert_eq!(summary.total_expected, 6);
        assert_eq!(summary.total_tested, 6);
        assert_eq!(summary.total_not_executed, 0);
        assert_eq!(summary.total_vulnerable, 5);
        assert_eq!(summary.total_inconclusive, 0);
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.high, 1);
        assert_eq!(summary.medium, 1);
        assert_eq!(summary.low, 1);
        assert_eq!(summary.info, 1);
    }

    #[test]
    fn test_vulnerability_summary_displays_severity_and_review_notices() {
        let summary = VulnerabilitySummary {
            total_expected: 7,
            total_tested: 5,
            total_not_executed: 2,
            total_vulnerable: 5,
            total_inconclusive: 1,
            critical: 1,
            high: 1,
            medium: 1,
            low: 1,
            info: 1,
        };

        let output = summary.to_string();
        for expected in [
            "Planned Checks: 7",
            "Executed Checks: 5",
            "Not Executed: 2",
            "Vulnerabilities Found: 5",
            "Inconclusive Checks: 1",
            "Critical: 1",
            "High:     1",
            "Medium:   1",
            "Low:      1",
            "Info:     1",
            "Review inconclusive checks before treating the scan as a clean pass.",
            "Some checks were skipped or failed before producing a result.",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in:\n{output}"
            );
        }
    }

    #[test]
    fn test_summarize_results_counts_inconclusive() {
        let results = vec![VulnerabilityResult {
            vulnerable: false,
            inconclusive: true,
            details: "Inconclusive".to_string(),
            severity: Severity::Info,
            ..sample_result()
        }];

        let summary = VulnerabilityScanner::summarize_results(&results);
        assert_eq!(summary.total_expected, 1);
        assert_eq!(summary.total_tested, 1);
        assert_eq!(summary.total_not_executed, 0);
        assert_eq!(summary.total_vulnerable, 0);
        assert_eq!(summary.total_inconclusive, 1);
    }

    #[test]
    fn test_summarize_results_does_not_count_inconclusive_positive_as_confirmed() {
        let results = vec![VulnerabilityResult {
            inconclusive: true,
            details: "Possibly vulnerable from partial scan".to_string(),
            ..sample_result()
        }];

        let summary = VulnerabilityScanner::summarize_results(&results);
        assert_eq!(summary.total_expected, 1);
        assert_eq!(summary.total_tested, 1);
        assert_eq!(summary.total_vulnerable, 0);
        assert_eq!(summary.total_inconclusive, 1);
        assert_eq!(summary.high, 0);
    }

    #[test]
    fn test_summarize_execution_reports_not_executed_checks() {
        let mut scanner = VulnerabilityScanner::new(example_target());
        scanner.skip_fallback = true;
        scanner.skip_compression = true;
        scanner.skip_heartbleed = true;
        scanner.skip_renegotiation = true;

        let summary = scanner.summarize_execution(&[]);
        assert_eq!(summary.total_expected, 22);
        assert_eq!(summary.total_tested, 0);
        assert_eq!(summary.total_not_executed, 22);
    }

    #[test]
    fn test_collect_helpers() {
        let mut results = Vec::new();
        orchestration::collect_result(
            &mut results,
            Ok(sample_result()),
            VulnerabilityType::Heartbleed,
            "ok",
        );
        orchestration::collect_results(
            &mut results,
            Ok(vec![sample_result()]),
            &[VulnerabilityType::Heartbleed],
            "ok",
        );
        orchestration::collect_optional_result(
            &mut results,
            Ok(Some(sample_result())),
            VulnerabilityType::Heartbleed,
            "ok",
        );
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn a_test_skipped_for_a_lost_target_is_not_executed_not_a_test_error() {
        // Regression: tests skipped once the target stopped answering read
        // "Test error: Not run: ..." with status inconclusive, and
        // `not_executed` was never produced.
        let error = || crate::TlsError::NotRun {
            reason: "the target stopped answering during the scan".to_string(),
        };
        let mut results = Vec::new();
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        orchestration::collect_result(
            &mut results,
            Err(error()),
            VulnerabilityType::Heartbleed,
            "a",
        );
        orchestration::collect_results(
            &mut results,
            Err(error()),
            &[VulnerabilityType::Renegotiation],
            "b",
        );
        orchestration::collect_optional_result(
            &mut results,
            Err(error()),
            VulnerabilityType::CRIME,
            "c",
        );
        drop(guard);
        assert_eq!(results.len(), 3);
        for result in &results {
            assert_eq!(result.status(), FindingStatus::NotExecuted, "{result:?}");
            assert_eq!(
                result.details,
                "Not run: the target stopped answering during the scan"
            );
            // Legacy flags keep reading it as unsettled.
            assert!(result.inconclusive && !result.vulnerable);
        }
        let output = String::from_utf8(logs.lock().expect("logs").clone()).expect("utf-8");
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect();
        assert!(
            events
                .iter()
                .all(|event| event["fields"]["event_name"] != "vulnerability.test.failed"),
            "{output}"
        );
        let skipped: Vec<_> = events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "vulnerability.test.not_run")
            .collect();
        assert_eq!(skipped.len(), 3, "{output}");
        assert_eq!(skipped[0]["level"], "DEBUG");
        assert_eq!(skipped[0]["fields"]["outcome"], "not_executed");
        assert_eq!(skipped[0]["fields"]["error_code"], "not_run");

        // A test that ran and failed stays a test error.
        let mut failed = Vec::new();
        orchestration::collect_result(
            &mut failed,
            Err(crate::TlsError::Other("boom".to_string())),
            VulnerabilityType::Heartbleed,
            "d",
        );
        assert_eq!(failed[0].status(), FindingStatus::Inconclusive);
        assert!(failed[0].details.starts_with("Test error: boom"));

        let summary = VulnerabilityScanner::summarize_results(&results);
        assert_eq!(summary.total_tested, 0);
        assert_eq!(summary.total_not_executed, 3);
        assert_eq!(summary.total_inconclusive, 0);
    }

    #[tokio::test]
    async fn test_skip_flags_short_circuit() {
        let mut scanner = VulnerabilityScanner::new(example_target());
        scanner.skip_fallback = true;
        scanner.skip_compression = true;
        scanner.skip_heartbleed = true;
        scanner.skip_renegotiation = true;

        assert!(
            scanner
                .test_fallback_if_enabled()
                .await
                .expect("ok")
                .is_none()
        );
        assert!(
            scanner
                .test_compression_if_enabled()
                .await
                .expect("ok")
                .is_none()
        );
        assert!(
            scanner
                .test_heartbleed_if_enabled()
                .await
                .expect("ok")
                .is_none()
        );
        assert!(
            scanner
                .test_renegotiation_if_enabled()
                .await
                .expect("ok")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_requested_returns_empty_for_selected_checks_that_are_skipped() {
        let mut request = ScanRequest::default();
        request.scan.vulns.renegotiation = true;
        request.scan.vulns.no_renegotiation = true;
        request.scan.vulns.fallback = true;
        request.scan.vulns.no_fallback = true;
        request.scan.vulns.crime = true;
        request.scan.vulns.no_compression = true;
        request.scan.vulns.heartbleed = true;
        request.scan.vulns.no_heartbleed = true;
        let scanner = VulnerabilityScanner::with_args(example_target(), &request);
        assert_eq!(scanner.planned_test_count(), 5);

        let results = scanner
            .test_requested()
            .await
            .expect("selected scan should succeed");

        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn test_requested_collects_selected_probe_failures_as_inconclusive() {
        let mut request = ScanRequest::default();
        request.scan.vulns.drown = true;
        request.scan.vulns.poodle = true;
        let scanner = VulnerabilityScanner::with_args(inactive_target(), &request);

        let results = scanner
            .test_requested()
            .await
            .expect("selected scan should succeed");

        assert_eq!(results.len(), 6);
        assert!(results.iter().all(|result| result.inconclusive));
    }

    #[tokio::test]
    async fn test_requested_runs_every_selected_check_on_refused_target() {
        let mut request = ScanRequest::default();
        request.scan.vulns.heartbleed = true;
        request.scan.vulns.ccs = true;
        request.scan.vulns.ticketbleed = true;
        request.scan.vulns.robot = true;
        request.scan.vulns.renegotiation = true;
        request.scan.vulns.crime = true;
        request.scan.vulns.breach = true;
        request.scan.vulns.poodle = true;
        request.scan.vulns.fallback = true;
        request.scan.vulns.starttls_injection = true;
        request.scan.vulns.sweet32 = true;
        request.scan.vulns.beast = true;
        request.scan.vulns.lucky13 = true;
        request.scan.vulns.freak = true;
        request.scan.vulns.logjam = true;
        request.scan.vulns.drown = true;
        request.scan.vulns.early_data = true;
        request.scan.vulns.grease = true;
        request.scan.vulns.winshock = true;
        let scanner = VulnerabilityScanner::with_args(inactive_target(), &request);
        let expected_count = scanner.planned_test_count();

        let results = scanner
            .test_requested()
            .await
            .expect("selected scan should report probe outcomes");

        assert_eq!(results.len(), expected_count);
    }

    #[tokio::test]
    async fn full_and_fast_orchestration_collect_expected_checks_on_refused_target() {
        let target = inactive_target();
        let scanner = VulnerabilityScanner::new(target);

        let fast_results = scanner
            .test_fast()
            .await
            .expect("fast orchestration should report probe outcomes");
        assert_eq!(fast_results.len(), FAST_SCAN_TEST_COUNT);

        let full_results = scanner
            .test_all()
            .await
            .expect("full orchestration should report probe outcomes");
        assert_eq!(full_results.len(), FULL_SCAN_TEST_COUNT);
    }

    #[tokio::test]
    async fn test_requested_dispatches_broad_full_and_fast_scans() {
        let full_scanner = VulnerabilityScanner::new(inactive_target());
        let full_results = full_scanner
            .test_requested()
            .await
            .expect("broad full dispatch should return all planned outcomes");
        assert_eq!(full_results.len(), FULL_SCAN_TEST_COUNT);

        let mut fast_scanner = VulnerabilityScanner::new(inactive_target());
        fast_scanner.fast_mode = true;
        let fast_results = fast_scanner
            .test_requested()
            .await
            .expect("broad fast dispatch should return all planned outcomes");
        assert_eq!(fast_results.len(), FAST_SCAN_TEST_COUNT);
    }

    /// testssl.sh's `-U` runs the STARTTLS injection check whenever
    /// `--starttls` is given; a broad scan of an SMTP, IMAP or POP3
    /// STARTTLS service (or one requesting the check) includes it too.
    #[tokio::test]
    async fn broad_scans_of_a_starttls_service_include_the_injection_check() {
        use crate::starttls::StarttlsProtocol;
        for protocol in [
            StarttlsProtocol::SMTP,
            StarttlsProtocol::IMAP,
            StarttlsProtocol::POP3,
        ] {
            let mut scanner = VulnerabilityScanner::new(inactive_target());
            scanner.starttls = Some(protocol);
            assert_eq!(scanner.planned_test_count(), FULL_SCAN_TEST_COUNT + 1);
            let full = scanner.test_requested().await.unwrap();
            assert_eq!(full.len(), FULL_SCAN_TEST_COUNT + 1, "{protocol:?}");
            let injection = full
                .iter()
                .find(|r| r.vuln_type == VulnerabilityType::StarttlsInjection)
                .expect("injection check");
            assert!(injection.inconclusive, "{injection:?}");
            scanner.fast_mode = true;
            assert_eq!(scanner.planned_test_count(), FAST_SCAN_TEST_COUNT + 1);
            let fast = scanner.test_requested().await.unwrap();
            assert!(
                fast.iter()
                    .any(|r| r.vuln_type == VulnerabilityType::StarttlsInjection)
            );
        }
        // Protocols without an injection probe keep the plain count.
        let mut xmpp = VulnerabilityScanner::new(inactive_target());
        xmpp.starttls = Some(StarttlsProtocol::XMPP);
        assert_eq!(xmpp.planned_test_count(), FULL_SCAN_TEST_COUNT);
        // `-U --starttls-injection` keeps the requested check.
        let mut request = ScanRequest::default();
        request.scan.scope.full = true;
        request.scan.vulns.starttls_injection = true;
        let requested = VulnerabilityScanner::with_args(inactive_target(), &request);
        assert_eq!(requested.planned_test_count(), FULL_SCAN_TEST_COUNT + 1);
    }

    #[tokio::test]
    async fn test_cipher_summary_keeps_failed_tls_protocol_summary() {
        let scanner = VulnerabilityScanner::new(inactive_target());
        let summary = scanner
            .protocol_cipher_summary(Protocol::TLS12)
            .await
            .expect("connection refusal should produce an empty cipher summary");

        assert_eq!(summary.protocol, Protocol::TLS12);
        assert!(summary.supported_ciphers.is_empty());
    }

    #[tokio::test]
    async fn padding_oracle_2016_closed_target_is_inconclusive() {
        let scanner = VulnerabilityScanner::new(inactive_target());

        let result = scanner
            .test_padding_oracle_2016()
            .await
            .expect("closed target should produce an inconclusive finding");
        assert!(result.inconclusive);
        assert!(!result.vulnerable);
        assert!(result.details.contains("did not accept TCP"));
    }

    #[tokio::test]
    async fn test_drown_detection() {
        let scanner = VulnerabilityScanner::new(example_target());
        let result = scanner
            .test_drown()
            .await
            .expect("test assertion should succeed");
        assert_eq!(result.vuln_type, VulnerabilityType::DROWN);
    }

    #[test]
    fn test_summary_formatting() {
        let summary = VulnerabilitySummary {
            total_expected: 10,
            total_tested: 10,
            total_not_executed: 1,
            total_vulnerable: 5,
            total_inconclusive: 1,
            critical: 1,
            high: 1,
            medium: 1,
            low: 1,
            info: 1,
        };

        let rendered = format!("{}", summary);
        assert!(rendered.contains("Planned Checks"));
        assert!(rendered.contains("Critical"));
        assert!(rendered.contains("High"));
        assert!(rendered.contains("Medium"));
        assert!(rendered.contains("Low"));
        assert!(rendered.contains("Info"));
        assert!(rendered.contains("    Critical: 1"));
        assert!(rendered.contains("    High:     1"));
        assert!(rendered.contains("    Medium:   1"));
        assert!(rendered.contains("    Low:      1"));
        assert!(rendered.contains("    Info:     1"));
        assert!(
            rendered
                .contains("Review inconclusive checks before treating the scan as a clean pass.")
        );
        assert!(rendered.contains("Some checks were skipped"));
    }

    #[test]
    fn test_with_args_uses_selective_mode_for_specific_flag() {
        let mut request = ScanRequest::default();
        request.scan.scope.all = true;
        request.scan.vulns.heartbleed = true;
        request.tls.sni_name = Some("scan.example.test".to_string());
        request.tls.ech = true;
        request.starttls.smtp = true;
        request.starttls.xmpp_server = true;
        request.starttls.xmpphost = Some("xmpp.example.test".to_string());

        let scanner = VulnerabilityScanner::with_args(example_target(), &request);
        assert!(!scanner.broad_scan);
        assert!(
            scanner
                .selected_checks
                .is_enabled(&VulnerabilityType::Heartbleed)
        );
        assert_eq!(scanner.planned_test_count(), 1);
        assert_eq!(scanner.sni_hostname.as_deref(), Some("scan.example.test"));
        assert_eq!(
            scanner.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
        assert!(scanner.starttls_server_mode);
        assert_eq!(
            scanner.starttls_hostname.as_deref(),
            Some("xmpp.example.test")
        );
    }

    #[test]
    fn test_summarize_execution_uses_fast_scan_count() {
        let mut scanner = VulnerabilityScanner::new(example_target());
        scanner.fast_mode = true;

        assert_eq!(
            scanner.summarize_execution(&[]).total_expected,
            FAST_SCAN_TEST_COUNT
        );
    }

    #[test]
    fn test_with_args_keeps_broad_mode_for_full_scan() {
        let mut request = ScanRequest::default();
        request.scan.scope.full = true;

        let scanner = VulnerabilityScanner::with_args(example_target(), &request);
        assert!(scanner.broad_scan);
        assert_eq!(scanner.planned_test_count(), 27);
    }
}

#[cfg(test)]
mod production_coverage_tests {
    use super::*;
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};

    /// A protocol scan finding TLS 1.0 alone among the legacy versions.
    fn tls10_only() -> [crate::protocols::ProtocolTestResult; 3] {
        use crate::protocols::test_support::protocol_result;
        [
            protocol_result(Protocol::TLS10, true),
            protocol_result(Protocol::SSLv3, false),
            protocol_result(Protocol::TLS12, true),
        ]
    }

    fn legacy_cipher_cache(
        openssl_name: &str,
        iana_name: &str,
        encryption: &str,
    ) -> std::collections::HashMap<Protocol, ProtocolCipherSummary> {
        let summary = ProtocolCipherSummary {
            protocol: Protocol::TLS10,
            supported_ciphers: vec![CipherSuite {
                hexcode: "002F".to_string(),
                openssl_name: openssl_name.to_string(),
                iana_name: iana_name.to_string(),
                protocol: "TLSv1.0".to_string(),
                key_exchange: "RSA".to_string(),
                authentication: "RSA".to_string(),
                encryption: encryption.to_string(),
                mac: "SHA256".to_string(),
                bits: 128,
                export: false,
            }],
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts {
                total: 1,
                ..CipherCounts::default()
            },
            avg_handshake_time_ms: None,
            failed_probes: 0,
        };
        std::collections::HashMap::from([(Protocol::TLS10, summary)])
    }

    #[tokio::test]
    async fn cached_beast_result_is_inconclusive_without_cipher_evidence() {
        let target = Target::with_ips(
            "localhost".to_string(),
            443,
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        )
        .expect("test target should be valid");
        let mut cache = legacy_cipher_cache("unused", "unused", "unused");
        for summary in cache.values_mut() {
            summary.supported_ciphers.clear();
            summary.counts = CipherCounts::default();
        }
        let result = VulnerabilityScanner::new(target)
            .with_enumerated_ciphers(cache)
            .test_beast_with_protocols(&tls10_only())
            .await
            .expect("an empty enumeration should produce a classification");

        assert!(result.inconclusive);
        assert!(result.details.contains("no successful TLS 1.0/SSL 3.0"));
    }

    #[tokio::test]
    async fn cached_beast_result_is_conclusive_with_legacy_cipher_evidence() {
        let target = Target::with_ips(
            "localhost".to_string(),
            443,
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        )
        .expect("test target should be valid");
        let cache = legacy_cipher_cache(
            "AES128-GCM-SHA256",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "AES-GCM",
        );

        let result = VulnerabilityScanner::new(target)
            .with_enumerated_ciphers(cache)
            .test_beast_with_protocols(&tls10_only())
            .await
            .expect("legacy cipher evidence should produce a classification");

        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
    }

    #[tokio::test]
    async fn cached_beast_result_is_vulnerable_with_legacy_cbc_evidence() {
        let target = Target::with_ips(
            "localhost".to_string(),
            443,
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        )
        .expect("test target should be valid");
        let cache =
            legacy_cipher_cache("AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "AES-128-CBC");

        let result = VulnerabilityScanner::new(target)
            .with_enumerated_ciphers(cache)
            .test_beast_with_protocols(&tls10_only())
            .await
            .expect("CBC evidence should produce a classification");

        assert!(result.vulnerable);
        assert!(!result.inconclusive);
        // The scan also found TLS 1.2: testssl.sh `run_beast` "likely mitigated".
        assert_eq!(result.severity, Severity::Low);
        assert!(
            result
                .details
                .contains("higher protocols TLS 1.2 (likely mitigated)"),
            "{}",
            result.details
        );
    }

    /// testssl.sh `run_beast`: TLS 1.0 CBC beside TLS 1.1/1.2 is LOW
    /// "likely mitigated"; without a higher protocol it stays MEDIUM. The
    /// standalone check probes TLS 1.1/1.2 itself.
    #[tokio::test]
    async fn standalone_beast_severity_follows_higher_protocol_support() {
        use openssl::ssl::SslVersion;
        for (max_version, severity, mitigation) in [
            (
                SslVersion::TLS1_2,
                Severity::Low,
                "higher protocols TLS 1.1, TLS 1.2 (likely mitigated)",
            ),
            (
                SslVersion::TLS1,
                Severity::Medium,
                "no higher protocols as mitigation supported",
            ),
        ] {
            let addr = crate::utils::test_support::spawn_rsa_tls12_server(4096, |acceptor| {
                acceptor.set_cipher_list("AES128-SHA").expect("cipher list");
                acceptor
                    .set_max_proto_version(Some(max_version))
                    .expect("ceiling");
            });
            let target = Target::with_ips(
                "localhost".to_string(),
                addr.port(),
                vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            )
            .expect("test target should be valid");
            let result = VulnerabilityScanner::new(target)
                .test_beast()
                .await
                .expect("BEAST should classify the server");

            assert!(result.vulnerable, "{}", result.details);
            assert_eq!(result.severity, severity, "{}", result.details);
            assert!(result.details.contains(mitigation), "{}", result.details);
        }
    }
}
