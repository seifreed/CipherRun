// Scanner Phase System - Modular scan orchestration
//
// This module implements the Strategy Pattern to decompose the Scanner's monolithic
// run() method into discrete, testable phases. Each phase encapsulates a specific
// scanning responsibility (protocols, ciphers, certificates, vulnerabilities).
//
// Benefits:
// - Single Responsibility Principle: Each phase has one clear purpose
// - Open/Closed Principle: New phases can be added without modifying existing code
// - Dependency Inversion: Scanner depends on ScanPhase abstraction, not concrete phases
// - Testability: Phases can be tested in isolation
// - Maintainability: Phases are smaller, focused units (~50-100 lines each)

pub mod alpn_phase;
pub mod certificate_phase;
pub mod cipher_phase;
pub mod client_cas_phase;
pub mod client_sim_phase;
pub mod fingerprint_phase;
pub mod groups_phase;
pub mod http_headers_phase;
pub mod intolerance_phase;
pub mod pqc_readiness_phase;
pub mod protocol_phase;
pub mod signature_phase;
pub mod vulnerability_phase;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod rate_limited_mail_tests;
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod rate_limited_tls_tests;

pub use alpn_phase::AlpnPhase;
pub use certificate_phase::CertificatePhase;
pub use cipher_phase::CipherPhase;
pub use client_cas_phase::ClientCasPhase;
pub use client_sim_phase::ClientSimPhase;
pub use fingerprint_phase::FingerprintPhase;
pub use groups_phase::GroupsPhase;
pub use http_headers_phase::HttpHeadersPhase;
pub use intolerance_phase::IntolerancePhase;
pub use pqc_readiness_phase::PqcReadinessPhase;
pub use protocol_phase::ProtocolPhase;
pub use signature_phase::SignaturePhase;
pub use vulnerability_phase::VulnerabilityPhase;

use crate::Result;
use crate::application::ScanRequest;
use crate::ciphers::tester::ProtocolCipherSummary;
use crate::constants::{DEFAULT_CONNECT_TIMEOUT, DEFAULT_SOCKET_TIMEOUT};
use crate::protocols::Protocol;
use crate::protocols::pre_handshake::PreHandshakeScanResult;
use crate::scanner::ScanResults;
use crate::utils::adaptive::AdaptiveController;
use crate::utils::mtls::MtlsConfig;
use crate::utils::network::{Target, canonical_target};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tracing::Instrument;

/// Why a phase after the target stopped answering was not run.
const NOT_RUN_TARGET_LOST: &str = "Not run: the target stopped answering during the scan";

fn is_fatal_phase_error(error: &crate::TlsError) -> bool {
    matches!(
        error,
        crate::TlsError::InvalidInput { .. }
            | crate::TlsError::ConfigError { .. }
            | crate::TlsError::FileSystemError { .. }
            | crate::TlsError::MtlsError { .. }
    )
}

// =============================================================================
// Progress Reporting Trait
// =============================================================================

/// Trait for reporting scan progress
///
/// This trait decouples progress reporting from domain logic, enabling:
/// - Terminal output for CLI usage
/// - Silent operation for API/headless mode
/// - Custom reporters for integration testing
pub trait ScanProgressReporter: Send + Sync {
    /// Called when a phase starts execution
    fn on_phase_start(&self, phase_name: &str);

    /// Called when a phase completes successfully
    fn on_phase_complete(&self, phase_name: &str);
}

/// Terminal progress reporter with colored output
///
/// Uses colored crate to display phase names in yellow/bold.
/// This is the default reporter for CLI operation.
pub struct TerminalProgressReporter;

impl TerminalProgressReporter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TerminalProgressReporter {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn default() -> Self {
        Self::new()
    }
}

impl ScanProgressReporter for TerminalProgressReporter {
    fn on_phase_start(&self, phase_name: &str) {
        use colored::Colorize;
        println!("\n{}", format!("{}...", phase_name).yellow().bold());
    }

    fn on_phase_complete(&self, _phase_name: &str) {
        // Terminal reporter doesn't print completion message
        // The next phase start or scan completion provides feedback
    }
}

/// Silent progress reporter for headless/API operation
///
/// Produces no output, suitable for:
/// - API server operation
/// - Batch processing
/// - Integration testing
pub struct SilentProgressReporter;

impl SilentProgressReporter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SilentProgressReporter {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn default() -> Self {
        Self::new()
    }
}

impl ScanProgressReporter for SilentProgressReporter {
    fn on_phase_start(&self, _phase_name: &str) {
        // Intentionally empty - silent operation
    }

    fn on_phase_complete(&self, _phase_name: &str) {
        // Intentionally empty - silent operation
    }
}

/// Phase execution trait for the Strategy Pattern
///
/// Each scan phase implements this trait to provide:
/// - name(): Human-readable phase identifier for logging
/// - should_run(): Conditional execution based on CLI arguments
/// - execute(): Core phase logic with access to shared context
///
/// Design: async_trait is required for async methods in traits (Rust limitation)
#[async_trait]
pub trait ScanPhase: Send + Sync {
    /// Phase name for logging and debugging
    fn name(&self) -> &'static str;

    /// Determine if this phase should execute based on CLI arguments
    ///
    /// This method implements the Strategy Pattern's selection logic.
    /// Phases can be conditionally enabled based on flags like:
    /// - --protocols, --all, --vulnerabilities
    /// - Presence of target (default scan)
    fn should_run(&self, args: &ScanRequest) -> bool;

    /// Execute the phase and update the scan context
    ///
    /// This is the core Strategy Pattern method. Each phase:
    /// 1. Reads configuration from context.args
    /// 2. Performs its specific scanning task
    /// 3. Updates context.results with findings
    /// 4. Returns Result for error propagation
    async fn execute(&self, context: &mut ScanContext) -> Result<()>;

    /// Whether this phase failing leaves the scan incomplete, so the run
    /// exits 1 (README exit-code contract). A phase the baseline runs only
    /// opportunistically, on a service that may not offer it, returns
    /// `false` for that case.
    fn failure_leaves_scan_incomplete(&self, _args: &ScanRequest) -> bool {
        true
    }
}

/// Shared scan context for phase orchestration
///
/// This struct implements the Context object in the Strategy Pattern.
/// It provides:
/// - Immutable shared state (target, args, config)
/// - Mutable result accumulation (results)
/// - Clean separation between configuration and results
///
/// Design decisions:
/// - `Arc<ScanRequest>` for zero-copy sharing across phases
/// - Owned Target for phase-specific modifications (e.g., IP override)
/// - Owned ScanResults for incremental accumulation
/// - Optional MtlsConfig for mTLS-enabled connections
pub struct ScanContext {
    /// Target server information (hostname, port, resolved IPs)
    pub target: Target,

    /// Accumulated scan results (modified by each phase)
    pub results: ScanResults,

    /// CLI arguments (immutable, shared across phases)
    pub args: Arc<ScanRequest>,

    /// Optional mTLS configuration for client authentication
    pub mtls_config: Option<MtlsConfig>,

    /// Optional pre-handshake capture used to enrich later phases.
    pub pre_handshake: Option<PreHandshakeScanResult>,

    /// Adaptive controller for timeouts, backoff, and concurrency
    pub adaptive: Arc<AdaptiveController>,

    /// Set once a recheck of the target alone got no answer: the target
    /// stopped answering, so later phases open no connection to it.
    target_lost: Arc<AtomicBool>,

    /// The cipher phase's enumeration of every suite, one summary per
    /// protocol it enumerated (empty lists included), which the
    /// vulnerability checks reuse instead of probing the same suites again.
    /// Empty when the phase did not run or probed only the recommended set.
    all_suite_ciphers: HashMap<Protocol, ProtocolCipherSummary>,
}

impl ScanContext {
    /// Create a new scan context
    ///
    /// # Arguments
    /// * `target` - Target server to scan
    /// * `args` - CLI arguments wrapped in Arc for efficient sharing
    /// * `mtls_config` - Optional reference to mTLS configuration
    #[cfg_attr(coverage_nightly, inline(never))]
    pub fn new(
        target: Target,
        args: Arc<ScanRequest>,
        mtls_config: Option<MtlsConfig>,
        pre_handshake: Option<PreHandshakeScanResult>,
    ) -> Self {
        let target_str = canonical_target(&target.hostname, target.port);
        let base_connect_timeout = std::time::Duration::from_secs(
            args.connection
                .connect_timeout
                .unwrap_or(DEFAULT_CONNECT_TIMEOUT.as_secs()),
        );
        let base_socket_timeout = std::time::Duration::from_secs(
            args.connection
                .socket_timeout
                .unwrap_or(DEFAULT_SOCKET_TIMEOUT.as_secs()),
        );
        let base_backoff = std::time::Duration::from_millis(args.connection.retry_backoff_ms);
        let base_max_backoff = std::time::Duration::from_millis(args.connection.max_backoff_ms);
        let base_max_concurrency = if args.network.max_concurrent_ciphers == 0 {
            10
        } else {
            args.network.max_concurrent_ciphers
        };
        let max_retries = if args.connection.no_retry {
            0
        } else {
            args.connection.max_retries
        };

        let adaptive = Arc::new(AdaptiveController::new(
            base_connect_timeout,
            base_socket_timeout,
            base_backoff,
            base_max_backoff,
            max_retries,
            base_max_concurrency,
        ));

        Self {
            target,
            results: ScanResults {
                target: target_str,
                scan_time_ms: 0,
                ..Default::default()
            },
            args,
            mtls_config,
            pre_handshake,
            adaptive,
            target_lost: Arc::new(AtomicBool::new(false)),
            all_suite_ciphers: HashMap::new(),
        }
    }

    /// Whether a phase found the target no longer answering.
    pub(crate) fn target_lost(&self) -> bool {
        self.target_lost.load(Ordering::SeqCst)
    }

    /// Called by a phase that left verdicts inconclusive: `Err` when the
    /// target no longer answers the reachability gate's handshake (it went
    /// down mid-scan), so the phase could not complete and the orchestrator
    /// records it; `Ok` when it answers, so the inconclusive verdicts are the
    /// server's own answer.
    pub(crate) async fn ensure_target_still_answers(&self) -> Result<()> {
        self.liveness_check()(true).await
    }

    /// [`Self::ensure_target_still_answers`] as a check a tester can run
    /// while its probes are under way.
    pub(crate) fn liveness_check(&self) -> crate::vulnerabilities::tester::LivenessCheck {
        let args = Arc::clone(&self.args);
        let target = self.target.clone();
        let connect_timeout = self.adaptive.connect_timeout();
        let target_lost = Arc::clone(&self.target_lost);
        // The throttling warning tells refusals of a target that went down
        // from throttling.
        let tally = crate::utils::backend_pacer::scan_tally();
        Arc::new(move |alone| {
            let args = Arc::clone(&args);
            let target = target.clone();
            let target_lost = Arc::clone(&target_lost);
            let tally = tally.clone();
            Box::pin(async move {
                use crate::scanner::address_family::{
                    HandshakeProbe, first_address_answers, recheck_first_address,
                };
                let probe = HandshakeProbe::for_request(&args, &target.hostname)?;
                if !alone {
                    return first_address_answers(&target, connect_timeout, &probe).await;
                }
                let result = recheck_first_address(&target, connect_timeout, &probe).await;
                if matches!(result, Err(crate::TlsError::TargetUnreachable { .. })) {
                    target_lost.store(true, Ordering::SeqCst);
                    if let Some(tally) = &tally {
                        tally.target_lost();
                    }
                }
                result
            })
        })
    }

    /// Whether the target serves one connection at a time, as a check a
    /// broad vulnerability scan runs once its round of tests left some
    /// unsettled (see
    /// [`crate::scanner::address_family::serves_one_connection_at_a_time`]).
    pub(crate) fn serial_check(&self) -> crate::vulnerabilities::tester::SerialCheck {
        let args = Arc::clone(&self.args);
        let target = self.target.clone();
        let connect_timeout = self.adaptive.connect_timeout();
        Arc::new(move || {
            let args = Arc::clone(&args);
            let target = target.clone();
            Box::pin(async move {
                use crate::scanner::address_family::{
                    HandshakeProbe, serves_one_connection_at_a_time,
                };
                let probe = HandshakeProbe::for_request(&args, &target.hostname)?;
                serves_one_connection_at_a_time(&target, connect_timeout, &probe).await
            })
        })
    }

    /// Get a clone of the target (for phase-specific usage)
    ///
    /// Design: Clone instead of reference to allow phases to modify
    /// their local target without affecting other phases
    pub fn target(&self) -> Target {
        self.target.clone()
    }
}

/// Phase orchestrator for executing scan phases in sequence
///
/// This struct implements the orchestration layer of the Strategy Pattern.
/// It manages phase lifecycle:
/// 1. Phase registration
/// 2. Conditional execution (should_run checks)
/// 3. Error handling and propagation
/// 4. Progress tracking via injectable reporter
pub struct PhaseOrchestrator {
    phases: Vec<Box<dyn ScanPhase>>,
    reporter: Option<Arc<dyn ScanProgressReporter>>,
}

impl PhaseOrchestrator {
    /// Create a new orchestrator with no phases
    pub fn new() -> Self {
        Self {
            phases: Vec::new(),
            reporter: None,
        }
    }

    /// Create a new orchestrator with a progress reporter
    pub fn with_reporter(reporter: Arc<dyn ScanProgressReporter>) -> Self {
        Self {
            phases: Vec::new(),
            reporter: Some(reporter),
        }
    }

    /// Set the progress reporter
    pub fn set_reporter(mut self, reporter: Arc<dyn ScanProgressReporter>) -> Self {
        self.reporter = Some(reporter);
        self
    }

    /// Register a phase for execution
    ///
    /// Phases execute in registration order, so order matters:
    /// 1. ProtocolPhase (determines supported protocols)
    /// 2. CertificatePhase (analyzes server certificates; runs before the
    ///    hundreds of cipher probes so handshake rate limits cannot lose it)
    /// 3. CipherPhase (tests ciphers for supported protocols)
    /// 4. VulnerabilityPhase (tests known vulnerabilities)
    /// 5. HttpHeadersPhase (analyzes HTTP security headers)
    /// 6. FingerprintPhase (captures TLS fingerprints: JA3, JA3S, JARM)
    pub fn add_phase(mut self, phase: Box<dyn ScanPhase>) -> Self {
        self.phases.push(phase);
        self
    }

    /// How many registered phases would run for `args`.
    pub fn runnable_phase_count(&self, args: &ScanRequest) -> usize {
        self.phases
            .iter()
            .filter(|phase| phase.should_run(args))
            .count()
    }

    /// Execute all registered phases in sequence
    ///
    /// For each phase:
    /// 1. Check if it should run (conditional execution)
    /// 2. Report phase start via reporter (if configured)
    /// 3. Execute phase logic
    /// 4. Report phase completion via reporter (if configured)
    /// 5. On phase failure, record a warning and continue (graceful
    ///    degradation) so a partially-scannable target still produces a report
    ///
    /// Returns the final accumulated scan results
    pub async fn execute(&self, mut context: ScanContext) -> Result<ScanResults> {
        for phase in &self.phases {
            if phase.should_run(context.args.as_ref()) && context.target_lost() {
                // A phase found the target gone: each later phase would only
                // wait out its own timeouts against it (testssl.sh stops the
                // whole run after `MAX_SOCKET_FAIL` failed connections).
                #[rustfmt::skip]
                tracing::debug!(event_name = "scan.phase.skipped", phase = phase.name(), reason = "target_lost", outcome = "skipped", "Scan phase not run: the target stopped answering during the scan");
                record_failed_phase(&mut context, phase.as_ref(), NOT_RUN_TARGET_LOST);
            } else if phase.should_run(context.args.as_ref()) {
                if let Some(ref reporter) = self.reporter {
                    reporter.on_phase_start(phase.name());
                }

                #[rustfmt::skip]
                let phase_span = tracing::info_span!("scan.phase", phase = phase.name(), outcome = tracing::field::Empty, duration_ms = tracing::field::Empty);
                let phase_start = Instant::now();
                let phase_result = async {
                    let result = phase.execute(&mut context).await;
                    if let Err(error) = &result
                        && !is_fatal_phase_error(error)
                    {
                        #[rustfmt::skip]
                        tracing::warn!(event_name = "scan.phase.failed", phase = phase.name(), error_type = "TlsError", error_code = error.observability_code(), outcome = "partial_error", "Scan phase failed");
                    }
                    result
                }
                .instrument(phase_span.clone())
                .await;
                phase_span.record(
                    "duration_ms",
                    u64::try_from(phase_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                );

                // A single data-gathering phase failing must not abort the
                // whole scan. Servers the client cannot fully handshake with
                // (weak-cipher-only, legacy-TLS-only, partial outages) would
                // otherwise yield no report at all — the opposite of what a
                // scanner should do. Record the failure and continue so the
                // remaining phases still produce findings. Unreachable targets
                // are already rejected earlier (DNS resolution / preflight).
                if let Err(error) = phase_result {
                    let fatal = is_fatal_phase_error(&error);
                    phase_span.record(
                        "outcome",
                        if fatal {
                            "fatal_error"
                        } else {
                            "partial_error"
                        },
                    );
                    if fatal {
                        return Err(error);
                    }
                    record_failed_phase(&mut context, phase.as_ref(), &error.to_string());
                } else {
                    phase_span.record("outcome", "success");
                }

                if let Some(ref reporter) = self.reporter {
                    reporter.on_phase_complete(phase.name());
                }
            }
        }

        Ok(context.results)
    }
}

/// Record that `phase` could not complete: a scan warning, and a failed
/// phase when its failure leaves the scan incomplete.
fn record_failed_phase(context: &mut ScanContext, phase: &dyn ScanPhase, error: &str) {
    if phase.failure_leaves_scan_incomplete(context.args.as_ref()) {
        context.results.add_failed_phase(phase.name(), error);
    }
    context
        .results
        .add_human_warning(crate::scanner::results::failed_phase_warning(
            phase.name(),
            error,
        ));
}

impl Default for PhaseOrchestrator {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) fn test_scan_context(args: ScanRequest) -> ScanContext {
    let target = Target::with_ips(
        "example.com".to_string(),
        443,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .expect("test assertion should succeed");
    ScanContext::new(target, Arc::new(args), None, None)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn default_progress_reporters_are_constructible() {
        let _: TerminalProgressReporter = Default::default();
        let _: SilentProgressReporter = Default::default();
    }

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

    struct ErrorPhase {
        error: crate::TlsError,
    }

    #[async_trait]
    impl ScanPhase for ErrorPhase {
        fn name(&self) -> &'static str {
            "Error Phase"
        }

        fn should_run(&self, _args: &ScanRequest) -> bool {
            true
        }

        async fn execute(&self, _context: &mut ScanContext) -> Result<()> {
            Err(match &self.error {
                crate::TlsError::InvalidInput { message } => crate::TlsError::InvalidInput {
                    message: message.clone(),
                },
                crate::TlsError::Other(message) => crate::TlsError::Other(message.clone()),
                _ => crate::TlsError::Other(self.error.to_string()),
            })
        }
    }

    /// A phase that fails without leaving the scan incomplete.
    struct OptionalErrorPhase;

    #[async_trait]
    impl ScanPhase for OptionalErrorPhase {
        fn name(&self) -> &'static str {
            "Optional Phase"
        }

        fn should_run(&self, _args: &ScanRequest) -> bool {
            true
        }

        async fn execute(&self, _context: &mut ScanContext) -> Result<()> {
            Err(crate::TlsError::Other("not offered".to_string()))
        }

        fn failure_leaves_scan_incomplete(&self, _args: &ScanRequest) -> bool {
            false
        }
    }

    /// Test reporter that counts calls
    struct CountingReporter {
        start_count: AtomicUsize,
        complete_count: AtomicUsize,
    }

    impl CountingReporter {
        fn new() -> Self {
            Self {
                start_count: AtomicUsize::new(0),
                complete_count: AtomicUsize::new(0),
            }
        }

        fn start_count(&self) -> usize {
            self.start_count.load(Ordering::SeqCst)
        }

        fn complete_count(&self) -> usize {
            self.complete_count.load(Ordering::SeqCst)
        }
    }

    impl ScanProgressReporter for CountingReporter {
        fn on_phase_start(&self, _phase_name: &str) {
            self.start_count.fetch_add(1, Ordering::SeqCst);
        }

        fn on_phase_complete(&self, _phase_name: &str) {
            self.complete_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_terminal_reporter_creation() {
        let reporter = TerminalProgressReporter::new();
        let _default_reporter = TerminalProgressReporter;
        // Just verify it can be created without panicking
        reporter.on_phase_start("Test Phase");
        reporter.on_phase_complete("Test Phase");
    }

    #[test]
    fn test_silent_reporter_creation() {
        let reporter = SilentProgressReporter::new();
        let _default_reporter = SilentProgressReporter;
        // Just verify it can be created without panicking
        reporter.on_phase_start("Test Phase");
        reporter.on_phase_complete("Test Phase");
    }

    #[test]
    fn test_counting_reporter() {
        let reporter = CountingReporter::new();
        assert_eq!(reporter.start_count(), 0);
        assert_eq!(reporter.complete_count(), 0);

        reporter.on_phase_start("Phase 1");
        assert_eq!(reporter.start_count(), 1);

        reporter.on_phase_complete("Phase 1");
        assert_eq!(reporter.complete_count(), 1);

        reporter.on_phase_start("Phase 2");
        reporter.on_phase_complete("Phase 2");
        assert_eq!(reporter.start_count(), 2);
        assert_eq!(reporter.complete_count(), 2);
    }

    #[test]
    fn test_orchestrator_with_reporter() {
        let reporter = Arc::new(CountingReporter::new());
        let orchestrator = PhaseOrchestrator::with_reporter(reporter.clone());
        assert!(orchestrator.reporter.is_some());
    }

    #[test]
    fn test_orchestrator_set_reporter() {
        let reporter = Arc::new(SilentProgressReporter::new());
        let orchestrator = PhaseOrchestrator::new().set_reporter(reporter);
        assert!(orchestrator.reporter.is_some());
    }

    #[test]
    fn test_scan_phase_order_fetches_certificate_before_cipher_enumeration() {
        let orchestrator = crate::scanner::builders::build_phase_orchestrator(Arc::new(
            SilentProgressReporter::new(),
        ));
        let names: Vec<&str> = orchestrator
            .phases
            .iter()
            .map(|phase| phase.name())
            .collect();
        let position = |name: &str| names.iter().position(|phase| *phase == name).unwrap();
        assert_eq!(names[0], "Testing SSL/TLS Protocols");
        assert_eq!(names[1], "Analyzing Certificate");
        assert!(position("Analyzing Certificate") < position("Testing Cipher Suites"));
    }

    #[test]
    fn test_orchestrator_default_no_reporter() {
        let orchestrator = PhaseOrchestrator::default();
        assert!(orchestrator.reporter.is_none());
    }

    #[test]
    fn test_scan_context_uses_safe_default_cipher_concurrency() {
        let mut request = ScanRequest::default();
        request.network.max_concurrent_ciphers = 0;

        let context = test_scan_context(request);

        assert_eq!(context.adaptive.max_concurrency(), 10);
    }

    #[test]
    fn test_scan_context_initializes_target_string() {
        let context = test_scan_context(ScanRequest::default());
        assert_eq!(context.results.target, "example.com:443");
    }

    #[tokio::test]
    async fn test_orchestrator_propagates_fatal_phase_errors() {
        let orchestrator = PhaseOrchestrator::new().add_phase(Box::new(ErrorPhase {
            error: crate::TlsError::InvalidInput {
                message: "bad config".to_string(),
            },
        }));

        let err = orchestrator
            .execute(test_scan_context(ScanRequest::default()))
            .await
            .expect_err("fatal phase error should fail scan");

        assert!(err.to_string().contains("bad config"));
    }

    #[tokio::test]
    async fn test_orchestrator_keeps_nonfatal_phase_errors_as_warnings() {
        let orchestrator = PhaseOrchestrator::new().add_phase(Box::new(ErrorPhase {
            error: crate::TlsError::Other("probe failed".to_string()),
        }));

        let results = orchestrator
            .execute(test_scan_context(ScanRequest::default()))
            .await
            .expect("nonfatal phase error should not fail scan");

        assert_eq!(results.scan_metadata.human_warnings.len(), 1);
        assert!(
            results.scan_metadata.human_warnings[0].contains("probe failed"),
            "{:?}",
            results.scan_metadata.human_warnings
        );
        // Regression: the failed phase was only a warning, so the run
        // exited 0 although the README contract says a failed phase exits 1.
        assert_eq!(results.scan_metadata.failed_phases.len(), 1);
        assert_eq!(results.scan_metadata.failed_phases[0].phase, "Error Phase");
        assert!(results.is_incomplete());
    }

    /// Counts its runs; `loses_target` marks the target gone, as a phase
    /// whose recheck got no answer does.
    struct CountingPhase {
        name: &'static str,
        runs: Arc<AtomicUsize>,
        loses_target: bool,
        optional: bool,
    }

    #[async_trait]
    impl ScanPhase for CountingPhase {
        fn name(&self) -> &'static str {
            self.name
        }

        fn should_run(&self, _args: &ScanRequest) -> bool {
            true
        }

        async fn execute(&self, context: &mut ScanContext) -> Result<()> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.loses_target {
                context.target_lost.store(true, Ordering::SeqCst);
                return Err(crate::TlsError::Other("stopped answering".to_string()));
            }
            Ok(())
        }

        fn failure_leaves_scan_incomplete(&self, _args: &ScanRequest) -> bool {
            !self.optional
        }
    }

    #[tokio::test]
    async fn phases_after_a_lost_target_are_not_run_and_fail() {
        let runs = Arc::new(AtomicUsize::new(0));
        let phase = |name, loses_target, optional| {
            Box::new(CountingPhase {
                name,
                runs: Arc::clone(&runs),
                loses_target,
                optional,
            })
        };
        let orchestrator = PhaseOrchestrator::new()
            .add_phase(phase("Before", false, false))
            .add_phase(phase("Losing", true, false))
            .add_phase(phase("After", false, false))
            .add_phase(phase("Optional After", false, true));

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let results = orchestrator
            .execute(test_scan_context(ScanRequest::default()))
            .await
            .expect("a lost target is no fatal error");
        drop(guard);

        // Regression: every later phase ran and waited out its own timeouts
        // against the silent target.
        assert_eq!(runs.load(Ordering::SeqCst), 2, "only the first two ran");
        let failed: Vec<_> = results
            .scan_metadata
            .failed_phases
            .iter()
            .map(|failure| (failure.phase.as_str(), failure.error.as_str()))
            .collect();
        assert_eq!(
            failed,
            [
                ("Losing", "stopped answering"),
                ("After", NOT_RUN_TARGET_LOST)
            ]
        );
        assert_eq!(
            results
                .scan_metadata
                .human_warnings
                .last()
                .map(String::as_str),
            Some(
                "Optional After could not complete: Not run: the target stopped answering during the scan"
            )
        );
        let output = String::from_utf8(logs.lock().expect("logs").clone()).expect("utf-8");
        let skipped: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json"))
            .filter(|event| event["fields"]["event_name"] == "scan.phase.skipped")
            .collect();
        assert_eq!(skipped.len(), 2, "{output}");
        assert_eq!(skipped[0]["level"], "DEBUG");
        assert_eq!(skipped[0]["fields"]["phase"], "After");
        assert_eq!(skipped[0]["fields"]["reason"], "target_lost");
    }

    #[tokio::test]
    async fn a_recheck_alone_without_an_answer_marks_the_target_lost() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("addr").port()
        };
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .expect("target");
        let context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);
        let check = context.liveness_check();

        check(false).await.expect_err("nothing listens");
        assert!(!context.target_lost(), "beside other tests: no verdict");
        check(true).await.expect_err("nothing listens");
        assert!(context.target_lost());

        // Inside a scan, the scan's tally learns it too, so its throttling
        // warning does not call a dead target's refusals throttling.
        let tally = Arc::new(crate::utils::backend_pacer::ScanTally::default());
        let check = crate::utils::backend_pacer::SCAN_TALLY
            .scope(Arc::clone(&tally), async { context.liveness_check() })
            .await;
        check(false).await.expect_err("nothing listens");
        assert!(!tally.is_target_lost());
        check(true).await.expect_err("nothing listens");
        assert!(tally.is_target_lost());
    }

    /// The serial check a broad vulnerability scan runs at the end of its
    /// round: a target whose backend measured no handshake is not checked.
    #[tokio::test]
    async fn the_serial_check_needs_a_measured_backend() {
        let target = Target::with_ips(
            "localhost".to_string(),
            9,
            vec!["192.0.2.81".parse().unwrap()],
        )
        .expect("target");
        let context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);
        assert!(!context.serial_check()().await.expect("checked"));
    }

    #[tokio::test]
    async fn an_optional_phase_failure_is_a_warning_only() {
        let orchestrator = PhaseOrchestrator::new().add_phase(Box::new(OptionalErrorPhase));

        let results = orchestrator
            .execute(test_scan_context(ScanRequest::default()))
            .await
            .expect("nonfatal phase error should not fail scan");

        assert_eq!(
            results.scan_metadata.human_warnings,
            ["Optional Phase could not complete: not offered"]
        );
        assert!(results.scan_metadata.failed_phases.is_empty());
        assert!(!results.is_incomplete());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn phase_span_records_outcome_and_duration_without_raw_error() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let _default_subscriber = crate::test_tracing::set_dispatch(&dispatch);
        let parent = crate::test_tracing::with_dispatch(&dispatch, || tracing::info_span!("test"));
        let orchestrator = PhaseOrchestrator::new().add_phase(Box::new(ErrorPhase {
            error: crate::TlsError::Other("probe failed target=private.example".to_string()),
        }));

        let results = orchestrator
            .execute(test_scan_context(ScanRequest::default()))
            .instrument(parent)
            .with_subscriber(dispatch)
            .await
            .expect("nonfatal phase errors should be recoverable");
        assert_eq!(results.scan_metadata.human_warnings.len(), 1);

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("scan.phase"), "{output:?}");
        assert!(output.contains("outcome=\"partial_error\""), "{output:?}");
        assert!(output.contains("duration_ms="), "{output:?}");
        assert!(output.contains("error_code=\"other\""), "{output:?}");
        assert!(!output.contains("private.example"), "{output:?}");
    }
}
