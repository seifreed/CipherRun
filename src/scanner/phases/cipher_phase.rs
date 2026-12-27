// Cipher Suite Testing Phase - Tests supported cipher suites per protocol
//
// This phase is responsible for enumerating which cipher suites are supported
// by the target server for each supported protocol. It depends on ProtocolPhase
// completing first to know which protocols to test.
//
// Responsibilities (Single Responsibility Principle):
// - Configure cipher tester with CLI arguments
// - Test ciphers only for supported protocols
// - Store results in scan context
// - Handle rate limiting and retry logic
//
// Dependencies:
// - CipherTester (domain logic for cipher enumeration)
// - ScanRequest (scan configuration for timeouts, concurrency, retries)
// - ProtocolTestResult (determines which protocols to test)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::ciphers::tester::CipherTester;
use crate::protocols::{Protocol, ProtocolTestResult};
use async_trait::async_trait;
use std::collections::HashMap;
use std::future::Future;

/// Cipher suite testing phase
///
/// Tests which cipher suites are supported for each protocol discovered
/// by ProtocolPhase. This is typically the most time-consuming phase
/// as it performs hundreds of individual cipher tests.
///
/// Configuration sources (from ScanRequest):
/// - Connection timeout (--connect-timeout)
/// - Sleep between requests (--sleep)
/// - Max concurrent tests (--max-concurrent-ciphers)
/// - Retry configuration (--max-retries, --retry-backoff)
/// - STARTTLS protocol (--starttls-*)
/// - RDP mode (--rdp)
/// - Multi-IP testing (--test-all-ips)
///
/// Performance optimizations:
/// - Concurrent cipher testing (default: 10 parallel tests)
/// - Configurable rate limiting (--sleep)
/// - Exponential backoff retry for transient failures
/// - Skips QUIC because this phase probes TLS-over-TCP cipher suites
pub struct CipherPhase;

impl CipherPhase {
    /// Create a new cipher testing phase
    pub fn new() -> Self {
        Self
    }

    /// Configure CipherTester with CLI arguments
    ///
    /// This method implements the Builder Pattern to construct a properly
    /// configured CipherTester based on CLI flags. It centralizes all
    /// cipher testing configuration logic in one place.
    ///
    /// Configuration priorities:
    /// 1. Performance: Timeouts and concurrency limits
    /// 2. Reliability: Retry logic for handling network saturation
    /// 3. Protocol-specific: STARTTLS, RDP, multi-IP support
    ///
    /// Design note: Aggressive timeouts and retries are used because
    /// cipher testing generates high network load which can trigger
    /// rate limiting or transient failures (ENETDOWN, EAGAIN).
    fn configure_tester(&self, context: &ScanContext) -> CipherTester {
        let target = context.target();
        let adaptive = context.adaptive.clone();
        let mut tester =
            CipherTester::new(target).test_all(context.args.should_enumerate_all_ciphers());

        // Apply adaptive timeouts
        tester = tester
            .with_connect_timeout(adaptive.connect_timeout())
            .with_read_timeout(adaptive.socket_timeout());

        // Apply sleep duration if specified
        // Adds delay between cipher tests to avoid overwhelming the server
        // or triggering IDS/IPS alerts. Use --sleep 1000 for IDS-friendly scanning.
        if let Some(sleep_ms) = context.args.connection.sleep {
            tester = tester.with_sleep(std::time::Duration::from_millis(sleep_ms));
        }

        // Apply max concurrent cipher tests (adaptive baseline)
        tester = tester
            .with_max_concurrent_tests(adaptive.max_concurrency())
            .with_adaptive(Some(adaptive.clone()));

        // Apply retry configuration for handling network saturation
        // Retries help distinguish transient failures (timeout, reset) from
        // permanent failures (connection refused, no route to host)
        //
        // Retryable errors: ENETDOWN, EAGAIN, ETIMEDOUT, ECONNRESET
        // Non-retryable errors: ECONNREFUSED, EHOSTUNREACH, EINVAL
        if let Some(retry_config) = context.args.retry_config() {
            tester = tester.with_retry_config(Some(retry_config.with_adaptive(adaptive.clone())));
        }

        // Enable STARTTLS if specified
        // Must perform application protocol handshake before TLS
        if let Some(starttls_proto) = context.args.starttls_protocol() {
            tester = tester
                .with_starttls(Some(starttls_proto))
                .with_starttls_server_mode(context.args.starttls_server_mode());
            tester = tester.with_starttls_hostname(context.args.starttls.xmpphost.clone());
        }

        tester
            .with_sni(context.args.tls.sni_name.clone())
            .with_liveness_check(context.liveness_check())
    }

    /// Test ciphers for supported protocols only
    ///
    /// Filters protocol results to only test protocols that:
    /// 1. Are marked as supported (protocol_result.supported == true)
    /// 2. Are not QUIC (this phase probes TLS-over-TCP cipher suites)
    ///
    /// Returns a HashMap mapping Protocol -> ProtocolCipherSummary, plus a
    /// human-facing warning for every protocol whose enumeration is incomplete.
    async fn test_supported_protocols(
        &self,
        tester: &CipherTester,
        protocol_results: &[ProtocolTestResult],
    ) -> Result<CipherPhaseOutcome> {
        Self::test_supported_protocols_using(protocol_results, |protocol| {
            tester.test_supported_protocol_ciphers(protocol)
        })
        .await
    }

    async fn test_supported_protocols_using<F, Fut>(
        protocol_results: &[ProtocolTestResult],
        mut test_protocol: F,
    ) -> Result<CipherPhaseOutcome>
    where
        F: FnMut(Protocol) -> Fut,
        Fut: Future<Output = Result<crate::ciphers::tester::ProtocolCipherSummary>>,
    {
        let mut results = HashMap::new();
        let mut enumerated = HashMap::new();
        let mut warnings = Vec::new();

        for protocol_result in protocol_results {
            // Skip unsupported protocols and QUIC
            if !protocol_result.supported || matches!(protocol_result.protocol, Protocol::QUIC) {
                continue;
            }

            // Isolate per-protocol failures: a transient probe error for one
            // protocol must not discard the cipher results already collected for
            // the others (propagating here would lose the entire phase's data).
            let summary = match test_protocol(protocol_result.protocol).await {
                Ok(summary) => summary,
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "cipher_phase.protocol.failed", protocol = %protocol_result.protocol, error_type = "TlsError", error_code = error.observability_code(), outcome = "skipped", "Cipher probing failed for protocol; skipping it");
                    warnings.push(CipherWarning::Failed(format!(
                        "{} cipher suites not enumerated: {}",
                        protocol_result.protocol, error
                    )));
                    continue;
                }
            };

            if summary.failed_probes > 0 {
                warnings.push(CipherWarning::Incomplete {
                    protocol: summary.protocol,
                    failed_probes: summary.failed_probes,
                    none_succeeded: summary.not_enumerated(),
                });
            }

            // An empty list with no failed probe means the server rejected
            // every suite, which carries no cipher data. An empty list whose
            // probes failed is kept: its `failed_probes` tells report readers
            // the protocol was not enumerated rather than silently missing.
            if !summary.supported_ciphers.is_empty() || summary.not_enumerated() {
                results.insert(protocol_result.protocol, summary.clone());
            }
            enumerated.insert(protocol_result.protocol, summary);
        }

        Ok(CipherPhaseOutcome {
            results,
            enumerated,
            warnings,
        })
    }
}

/// Cipher results of the phase plus the warnings explaining any gaps in them.
struct CipherPhaseOutcome {
    results: HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    /// Every protocol's summary, the refused-everything ones included.
    enumerated: HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
    warnings: Vec<CipherWarning>,
}

/// A gap in the phase's cipher results, worded once the phase knows whether
/// the target stopped answering.
enum CipherWarning {
    /// A protocol whose enumeration failed, with its error.
    Failed(String),
    /// A protocol whose `failed_probes` probes errored (`none_succeeded`:
    /// all of them).
    Incomplete {
        protocol: Protocol,
        failed_probes: usize,
        none_succeeded: bool,
    },
}

impl CipherWarning {
    /// A probe that errored (connect/STARTTLS failure, timeout, rate limiting
    /// such as SMTP "454 too many new TLS sessions") neither accepted nor
    /// rejected its suite, so the list for that protocol may be missing
    /// suites. Once the target stopped answering the failures may be its
    /// going down, which `--sleep` cannot help.
    fn text(self, target_lost: bool) -> String {
        let (protocol, failed_probes, none_succeeded) = match self {
            Self::Failed(text) => return text,
            Self::Incomplete {
                protocol,
                failed_probes,
                none_succeeded,
            } => (protocol, failed_probes, none_succeeded),
        };
        let (gap, failed) = if none_succeeded {
            ("cipher suites not enumerated", "failed and none succeeded")
        } else {
            ("cipher list may be incomplete", "failed")
        };
        if target_lost {
            return format!(
                "{protocol} {gap}: {failed_probes} cipher probe(s) {failed}; the target stopped answering during the scan; rerun once it answers again"
            );
        }
        format!(
            "{protocol} {gap}: {failed_probes} cipher probe(s) {failed} (connection errors or server rate limiting); rerun later or with --sleep"
        )
    }
}

impl Default for CipherPhase {
    fn default() -> Self {
        Self::new()
    }
}

/// The cipher phase's name, as its progress stage and failed phase name it.
pub(crate) const CIPHER_PHASE_NAME: &str = "Testing Cipher Suites";

#[async_trait]
impl ScanPhase for CipherPhase {
    fn name(&self) -> &'static str {
        CIPHER_PHASE_NAME
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        args.should_run_cipher_phase()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Cipher testing requires protocol results from previous phase
        // If no protocols were tested, skip cipher phase
        if context.results.protocols.is_empty() {
            return Ok(());
        }

        // Configure tester with all CLI options
        let tester = self.configure_tester(context);

        // Test ciphers only for supported protocols
        let outcome = self
            .test_supported_protocols(&tester, &context.results.protocols)
            .await?;

        // Store results in context
        context.results.ciphers = outcome.results;
        // The vulnerability checks enumerate every suite; a list of the
        // recommended set only would hide the legacy suites they look for.
        if context.args.should_enumerate_all_ciphers() {
            context.all_suite_ciphers = outcome.enumerated;
        }
        count_protocol_ciphers(&mut context.results.protocols, &context.results.ciphers);
        // The probes already found the target gone; a protocol whose every
        // probe failed may only show a target that went down during the
        // enumeration.
        let answers = match tester.take_lost_target() {
            Some(error) => Err(error),
            None if context
                .results
                .ciphers
                .values()
                .any(crate::ciphers::tester::ProtocolCipherSummary::not_enumerated) =>
            {
                context.ensure_target_still_answers().await
            }
            None => Ok(()),
        };
        for warning in outcome.warnings {
            context
                .results
                .add_human_warning(warning.text(answers.is_err()));
        }
        answers?;
        context.results.dh_group = measure_dh_group(context).await;

        Ok(())
    }
}

/// Copy each protocol's enumerated suite count into its protocol row, which
/// otherwise reports `ciphers_count: 0` next to a populated cipher list.
fn count_protocol_ciphers(
    protocols: &mut [ProtocolTestResult],
    ciphers: &HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary>,
) {
    for protocol in protocols {
        protocol.ciphers_count = ciphers
            .get(&protocol.protocol)
            .map_or(0, |summary| summary.supported_ciphers.len());
    }
}

/// SSL Labs grades the DH group size on every scan (rating guide 2009i,
/// 2009j), not only when the Logjam check runs: when the cipher scan
/// accepted a finite-field DHE suite, read the group the server sends to a
/// DHE-only offer, once (a multi-address target is scanned per address and
/// the worst group kept).
async fn measure_dh_group(
    context: &ScanContext,
) -> Option<crate::protocols::intolerance::DhGroupSize> {
    let accepts_dhe = context
        .results
        .ciphers
        .values()
        .flat_map(|summary| &summary.supported_ciphers)
        .any(crate::ciphers::CipherSuite::is_finite_field_dhe);
    if !accepts_dhe {
        return None;
    }
    let args = &context.args;
    let tester = crate::protocols::intolerance::IntoleranceTester::new(context.target())
        .with_sni(args.tls.sni_name.clone())
        .with_starttls(args.starttls_protocol(), args.starttls.xmpphost.clone())
        .with_starttls_server_mode(args.starttls_server_mode());
    Some(tester.measure_dh_group().await)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::CipherCounts;
    use crate::utils::test_support::example_com_loopback_target;
    use std::sync::Arc;

    fn protocol_result(protocol: Protocol, supported: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    fn cipher_summary(
        protocol: Protocol,
        has_ciphers: bool,
    ) -> crate::ciphers::tester::ProtocolCipherSummary {
        crate::ciphers::tester::ProtocolCipherSummary {
            protocol,
            supported_ciphers: if has_ciphers {
                vec![CipherSuite {
                    hexcode: "1301".to_string(),
                    openssl_name: "TLS_AES_128_GCM_SHA256".to_string(),
                    iana_name: "TLS_AES_128_GCM_SHA256".to_string(),
                    protocol: "TLSv1.3".to_string(),
                    key_exchange: "ECDHE".to_string(),
                    authentication: "RSA".to_string(),
                    encryption: "AESGCM".to_string(),
                    mac: "AEAD".to_string(),
                    bits: 128,
                    export: false,
                }]
            } else {
                Vec::new()
            },
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        }
    }

    #[test]
    fn test_cipher_phase_should_run() {
        let phase = CipherPhase::new();

        // Test with --each-cipher flag
        let mut args = ScanRequest::default();
        args.scan.ciphers.each_cipher = true;
        assert!(phase.should_run(&args));

        // Test with --all flag
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(phase.should_run(&args));

        // Target alone should not imply baseline scanning
        let args = ScanRequest {
            target: Some("example.com".to_string()),
            ..Default::default()
        };
        assert!(!phase.should_run(&args));

        // Test with --no-ciphersuites (should not run)
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        args.scan.ciphers.no_ciphersuites = true;
        assert!(!phase.should_run(&args));

        // Test with no relevant flags
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));
    }

    #[test]
    fn test_cipher_phase_name() {
        let phase = CipherPhase::new();
        assert_eq!(phase.name(), "Testing Cipher Suites");
        let default_phase = <CipherPhase as Default>::default();
        assert_eq!(default_phase.name(), "Testing Cipher Suites");
    }

    #[tokio::test]
    async fn test_cipher_phase_execute_skips_without_protocols() {
        let target = example_com_loopback_target(443);
        let args = Arc::new(ScanRequest::default());
        let mut context = ScanContext::new(target, args, None, None);

        let phase = CipherPhase::new();
        phase.execute(&mut context).await.expect("should succeed");
        assert!(context.results.ciphers.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn enumeration_stops_once_the_target_went_silent() {
        // Regression: every one of the ~370 probes timed out against a target
        // that stopped answering (6 minutes against a local tarpit), and the
        // phase still succeeded with "cipher suites not enumerated" warnings.
        let (addr, accepted, server) = crate::utils::test_support::spawn_tarpit().await;
        let mut context = crate::utils::test_support::tarpit_scan_context(addr);
        // TLS 1.1 is enumerated first and finds the target gone; TLS 1.2
        // then sends no probe at all.
        context.results.protocols = [Protocol::TLS11, Protocol::TLS12]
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
            .collect();

        let error = CipherPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that went silent leaves the phase incomplete");
        server.abort();

        assert!(error.to_string().contains("stopped answering"), "{error}");
        assert!(context.target_lost());
        let summary = |protocol| {
            context
                .results
                .ciphers
                .get(&protocol)
                .expect("the failed probes are still reported")
        };
        let (tls11, tls12) = (summary(Protocol::TLS11), summary(Protocol::TLS12));
        assert!(tls11.not_enumerated());
        assert!(tls12.not_enumerated());
        let connections = accepted.load(std::sync::atomic::Ordering::SeqCst);
        // A batch may hold every TLS 1.1 suite at once, so the saving shows
        // in TLS 1.2, whose probes are never sent.
        let failed_probes = tls11.failed_probes + tls12.failed_probes;
        assert!(
            connections < failed_probes,
            "{connections} connections for {failed_probes} failed probes"
        );
        // Found gone by the probes: no --sleep advice for a lost target.
        let warnings = &context.results.scan_metadata.human_warnings;
        assert!(!warnings.is_empty());
        assert!(
            warnings.iter().all(|warning| !warning.contains("--sleep")
                && warning.contains("the target stopped answering during the scan")),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn execute_skips_unsupported_protocols_and_quic() {
        let target = example_com_loopback_target(443);
        let args = Arc::new(ScanRequest::default());
        let mut context = ScanContext::new(target, args, None, None);
        context.results.protocols = vec![
            ProtocolTestResult {
                protocol: Protocol::TLS12,
                supported: false,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            },
            ProtocolTestResult {
                protocol: Protocol::QUIC,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            },
        ];

        CipherPhase::new()
            .execute(&mut context)
            .await
            .expect("filtered protocols should not perform network probes");
        assert!(context.results.ciphers.is_empty());
    }

    #[tokio::test]
    async fn execute_keeps_empty_cipher_result_and_fails_for_supported_closed_target() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve a local port");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let mut context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);
        context.results.protocols.push(ProtocolTestResult {
            protocol: Protocol::TLS12,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        });

        // The target the protocol phase saw is gone: the phase cannot
        // complete, but keeps what it measured.
        let error = CipherPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a closed target stopped answering");
        assert!(error.to_string().contains("stopped answering"), "{error}");
        // Every probe errored: the protocol keeps an empty entry carrying the
        // failure count, so JSON shows it was not enumerated, and the warning
        // says so instead of presenting it as "no suites".
        let summary = &context.results.ciphers[&Protocol::TLS12];
        assert!(summary.supported_ciphers.is_empty());
        assert!(summary.failed_probes > 0);
        let warnings = &context.results.scan_metadata.human_warnings;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        // The target is gone: --sleep cannot help, and the warning says why.
        assert!(
            warnings[0].starts_with("TLS 1.2 cipher suites not enumerated")
                && warnings[0].ends_with(
                    "failed and none succeeded; the target stopped answering during the scan; rerun once it answers again"
                ),
            "{warnings:?}"
        );
    }

    /// The vulnerability checks get every protocol the phase enumerated with
    /// every suite, the refused-everything ones the report leaves out
    /// included; a recommended-set enumeration is not handed over.
    #[tokio::test]
    async fn every_suite_enumeration_is_kept_for_the_vulnerability_checks() {
        let protocols = vec![
            protocol_result(Protocol::TLS12, true),
            protocol_result(Protocol::TLS10, true),
        ];
        let outcome =
            CipherPhase::test_supported_protocols_using(&protocols, |protocol| async move {
                Ok(cipher_summary(protocol, protocol == Protocol::TLS12))
            })
            .await
            .expect("outcome");
        assert_eq!(
            outcome.results.keys().collect::<Vec<_>>(),
            [&Protocol::TLS12]
        );
        assert_eq!(outcome.enumerated.len(), 2);
        assert!(
            outcome.enumerated[&Protocol::TLS10]
                .supported_ciphers
                .is_empty()
        );
    }

    /// The enumeration reaches the vulnerability checks only from an
    /// every-suite scan (here of a closed port, whose probes all fail: the
    /// checks then enumerate the protocol again themselves).
    #[tokio::test]
    async fn only_an_every_suite_cipher_phase_hands_its_enumeration_over() {
        for all_suites in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("reserve a local port");
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let target = crate::utils::network::Target::with_ips(
                "localhost".to_string(),
                port,
                vec!["127.0.0.1".parse().unwrap()],
            )
            .unwrap();
            let mut args = ScanRequest::default();
            args.scan.scope.full = all_suites;
            let mut context = ScanContext::new(target, Arc::new(args), None, None);
            context.results.protocols = vec![protocol_result(Protocol::TLS12, true)];
            CipherPhase::new()
                .execute(&mut context)
                .await
                .expect_err("a closed target stopped answering");
            assert_eq!(
                context.all_suite_ciphers.contains_key(&Protocol::TLS12),
                all_suites
            );
        }
    }

    fn dhe_summary(iana_name: &str) -> crate::ciphers::tester::ProtocolCipherSummary {
        let mut summary = cipher_summary(Protocol::TLS12, true);
        summary.supported_ciphers[0].iana_name = iana_name.to_string();
        summary
    }

    #[tokio::test]
    async fn the_dh_group_is_measured_only_when_a_dhe_suite_was_accepted() {
        use crate::protocols::intolerance::DhGroupSize;
        let addr = crate::protocols::intolerance::spawn_tls12_server(
            "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0",
            Some(openssl::dh::Dh::get_1024_160().expect("RFC 5114 group")),
            1,
        );
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let mut context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);

        // Nothing accepted, or only ECDHE: no probe.
        assert_eq!(measure_dh_group(&context).await, None);
        context.results.ciphers.insert(
            Protocol::TLS12,
            dhe_summary("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        );
        assert_eq!(measure_dh_group(&context).await, None);

        // A DHE suite: the group is measured.
        context.results.ciphers.insert(
            Protocol::TLS12,
            dhe_summary("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
        );
        assert_eq!(
            measure_dh_group(&context).await,
            Some(DhGroupSize::Measured { bits: 1024 })
        );
    }

    #[test]
    fn test_configure_tester_with_flags() {
        let target = example_com_loopback_target(443);

        let mut args = ScanRequest {
            target: Some("example.com".to_string()),
            ..Default::default()
        };
        args.connection.sleep = Some(5);
        args.connection.max_retries = 2;
        args.starttls.smtp = true;
        args.starttls.rdp = true;

        let context = ScanContext::new(target, Arc::new(args), None, None);
        let phase = CipherPhase::new();
        let tester = phase.configure_tester(&context);

        assert!(std::mem::size_of_val(&tester) > 0);
    }

    #[test]
    fn test_configure_tester_without_retries() {
        let target = example_com_loopback_target(443);
        let mut args = ScanRequest::default();
        args.connection.no_retry = true;

        let context = ScanContext::new(target, Arc::new(args), None, None);
        let tester = CipherPhase::new().configure_tester(&context);

        assert!(std::mem::size_of_val(&tester) > 0);
    }

    #[test]
    fn protocol_rows_carry_the_enumerated_suite_count() {
        // Regression: single-address scans reported `ciphers_count: 0` on
        // every protocol row next to a populated cipher list.
        let mut protocols = vec![
            protocol_result(Protocol::TLS13, true),
            protocol_result(Protocol::TLS12, true),
            protocol_result(Protocol::TLS10, false),
        ];
        let mut tls12 = cipher_summary(Protocol::TLS12, true);
        tls12
            .supported_ciphers
            .push(tls12.supported_ciphers[0].clone());
        let ciphers = HashMap::from([
            (Protocol::TLS13, cipher_summary(Protocol::TLS13, true)),
            (Protocol::TLS12, tls12),
        ]);

        count_protocol_ciphers(&mut protocols, &ciphers);

        let counts: Vec<usize> = protocols.iter().map(|row| row.ciphers_count).collect();
        assert_eq!(counts, [1, 2, 0]);
    }

    #[test]
    fn supported_protocol_results_isolate_errors_and_keep_only_found_ciphers() {
        use std::io::Write;
        use std::sync::Mutex;
        use tracing_subscriber::fmt::MakeWriter;

        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(Buffer(output.clone()))
            .finish();
        let protocols = [
            protocol_result(Protocol::TLS10, false),
            protocol_result(Protocol::QUIC, true),
            protocol_result(Protocol::TLS12, true),
            protocol_result(Protocol::TLS13, true),
            protocol_result(Protocol::TLS11, true),
            protocol_result(Protocol::SSLv3, true),
        ];
        let mut attempted = Vec::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime should build");

        crate::test_tracing::with_subscriber(subscriber, || {
            runtime.block_on(async {
                let outcome = CipherPhase::test_supported_protocols_using(&protocols, |protocol| {
                    attempted.push(protocol);
                    async move {
                        match protocol {
                            Protocol::TLS12 => {
                                Err(crate::TlsError::Other("probe failed".to_string()))
                            }
                            Protocol::TLS13 => {
                                let mut summary = cipher_summary(protocol, true);
                                summary.failed_probes = 2;
                                Ok(summary)
                            }
                            Protocol::TLS11 => {
                                let mut summary = cipher_summary(protocol, false);
                                summary.failed_probes = 5;
                                Ok(summary)
                            }
                            // Every suite rejected, no probe failed: no data,
                            // no entry and no warning.
                            Protocol::SSLv3 => Ok(cipher_summary(protocol, false)),
                            _ => unreachable!("unsupported protocols are filtered before probing"),
                        }
                    }
                })
                .await
                .expect("per-protocol probe failures must not fail the phase");

                assert_eq!(
                    attempted,
                    [
                        Protocol::TLS12,
                        Protocol::TLS13,
                        Protocol::TLS11,
                        Protocol::SSLv3
                    ]
                );
                // TLS 1.1 found no suite because its probes failed: the entry
                // stays, with its failure count.
                assert_eq!(outcome.results.len(), 2);
                assert!(outcome.results.contains_key(&Protocol::TLS13));
                assert_eq!(outcome.results[&Protocol::TLS11].failed_probes, 5);
                // A failed protocol and one whose probes all failed are both
                // explained, even though neither has a cipher list.
                assert_eq!(outcome.warnings.len(), 3);
                let warnings: Vec<String> = outcome
                    .warnings
                    .into_iter()
                    .map(|warning| warning.text(false))
                    .collect();
                assert!(warnings[0].starts_with("TLS 1.2 cipher suites not enumerated"));
                assert_eq!(
                    warnings[1],
                    "TLS 1.3 cipher list may be incomplete: 2 cipher probe(s) failed (connection errors or server rate limiting); rerun later or with --sleep"
                );
                assert!(warnings[2].starts_with(
                    "TLS 1.1 cipher suites not enumerated: 5 cipher probe(s) failed and none succeeded"
                ));
            });
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "captured events: {output:?}");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "cipher_phase.protocol.failed"
        );
        assert_eq!(events[0]["fields"]["protocol"], "TLS 1.2");
        assert_eq!(events[0]["fields"]["error_code"], "other");
        assert_eq!(events[0]["fields"]["outcome"], "skipped");
    }
}
