use super::address_family::ReachabilityGate;
use super::{RatingResults, ScanMetadata, ScanResults, SniMethod, builders, phases};
use crate::Result;
use crate::application::ScanRequest;
use crate::protocols::pre_handshake::{PreHandshakeScanResult, PreHandshakeScanner};
use crate::rating::{RatingCalculator, RatingResult, grader::Grade};
use crate::scanner::probe_status::{ErrorType, ProbeStatus};
use crate::utils::mtls::MtlsConfig;
use crate::utils::network::{Target, canonical_target, split_target_host_port};
use crate::utils::network_runtime;
use crate::utils::reverse_ptr::ReversePtrLookup;
use crate::utils::sni_generator::SniGenerator;
use parking_lot::RwLock;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Sentinel IP used as placeholder before async DNS resolution in `initialize()`.
const PLACEHOLDER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));

/// Rating note for a leaf whose revocation was not looked up (no
/// `--phone-out`): the grade cannot reflect a revoked certificate.
pub(crate) const REVOCATION_NOT_CHECKED_WARNING: &str = "Revocation not checked (OCSP/CRL lookups need --phone-out) - a revoked certificate would grade F";

/// Why `--reverse-ptr-sni` produced no SNI (no PTR record, a PTR name that
/// does not resolve back to the address, or no usable resolver).
fn log_reverse_ptr_sni_unavailable(ip: &IpAddr, error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "scanner.sni.reverse_ptr_unavailable", ip = %ip, error = %error, "Reverse PTR SNI not used");
}

/// Main scanner struct
///
/// Now Send + Sync compatible for parallel async execution via tokio::spawn.
/// Uses `Arc<RwLock<Target>>` for interior mutability to allow &self methods.
///
/// The reporter field follows Dependency Inversion: the Scanner (domain layer)
/// depends on the `ScanProgressReporter` abstraction rather than a concrete
/// presentation layer class like `TerminalProgressReporter`.
pub struct Scanner {
    pub request: ScanRequest,
    target: Arc<RwLock<Target>>,
    mtls_config: Option<MtlsConfig>,
    pub(super) reporter: Arc<dyn phases::ScanProgressReporter>,
}

struct PreflightCapture {
    probe_status: ProbeStatus,
    pre_handshake: Option<PreHandshakeScanResult>,
}

/// A target string that cannot be parsed (bad hostname characters, invalid
/// port, unsupported URL form) is the user's own input, so report it as
/// `InvalidInput` and let the CLI explain it.
fn target_input_error(error: crate::error::TlsError) -> crate::error::TlsError {
    match error {
        crate::error::TlsError::Other(message) => crate::error::TlsError::InvalidInput { message },
        crate::error::TlsError::UrlParseError(error) => crate::error::TlsError::InvalidInput {
            message: format!("Invalid target URL: {error}"),
        },
        other => other,
    }
}

const RATING_EVENT: &str = "scanner.rating.calculated";

/// An MD2/MD4/MD5 certificate signature (Critical `WeakSignature`): clients
/// reject it, but it also grades F with trust ignored (rating guide 2009e
/// "MD5 certificate signatures are now considered insecure (F)"), so
/// `--no-check-certificate` keeps it, as SSL Labs' gradeTrustIgnored does.
fn is_insecure_signature(issue: &crate::certificates::validator::ValidationIssue) -> bool {
    issue.issue_type == crate::certificates::validator::IssueType::WeakSignature
        && issue.severity == crate::certificates::validator::IssueSeverity::Critical
}

/// Certificate issues that make clients reject the certificate (expiry,
/// name, untrusted issuer, a signature or key type clients refuse, a leaf
/// not usable for TLS servers, a lifetime browsers reject): `--no-check-certificate` ignores them in the
/// grade. Key strength and chain completeness are not trust issues and keep
/// their caps, as in SSL Labs' "trust ignored" grade.
fn is_trust_issue(issue_type: crate::certificates::validator::IssueType) -> bool {
    use crate::certificates::validator::IssueType;
    match issue_type {
        IssueType::Expired
        | IssueType::NotYetValid
        | IssueType::InvalidDate
        | IssueType::HostnameMismatch
        | IssueType::SelfSigned
        | IssueType::UntrustedCA
        | IssueType::WeakSignature
        | IssueType::UnsupportedKeyAlgorithm
        | IssueType::MissingExtension
        | IssueType::ValidityTooLong => true,
        IssueType::ChainIncomplete
        | IssueType::ShortKeyLength
        | IssueType::InsecureRsaExponent
        | IssueType::ExpiringSoon
        | IssueType::ChainOrder
        | IssueType::MustStapleNotStapled => false,
    }
}

/// Max-age of the HSTS header the HTTP headers phase saw, if any.
pub(in crate::scanner) fn served_hsts_max_age(results: &ScanResults) -> Option<u64> {
    results
        .http_headers()?
        .hsts_analysis
        .as_ref()
        .filter(|hsts| hsts.enabled)?
        .max_age
}

impl Scanner {
    pub(crate) fn effective_port(request: &ScanRequest, embedded_port: Option<u16>) -> u16 {
        request
            .port
            .or(embedded_port)
            .or_else(|| request.starttls_port())
            .unwrap_or(443)
    }

    fn parse_port_override(request: &ScanRequest, embedded_port: Option<u16>) -> Option<u16> {
        request.port.or_else(|| {
            embedded_port
                .is_none()
                .then(|| request.starttls_port())
                .flatten()
        })
    }

    /// Create a new Scanner with the progress reporter implied by the request.
    ///
    /// CLI usage gets the `TerminalProgressReporter`, except in machine-readable
    /// output modes (`--dns`, `--response-only`) where progress would pollute
    /// stdout — those use the `SilentProgressReporter`. For headless/API
    /// operation, use `with_reporter()` with a `SilentProgressReporter`.
    pub fn new(request: ScanRequest) -> Result<Self> {
        let reporter: Arc<dyn phases::ScanProgressReporter> =
            if request.presentation_mode.suppresses_progress() {
                Arc::new(phases::SilentProgressReporter::new())
            } else {
                Arc::new(phases::TerminalProgressReporter::new())
            };
        Self::with_reporter(request, reporter)
    }

    /// Create a new Scanner with a custom progress reporter
    ///
    /// This constructor follows Dependency Inversion by accepting the reporter as a parameter,
    /// allowing the caller to inject different reporters for different contexts:
    /// - `TerminalProgressReporter`: CLI usage with colored terminal output
    /// - `SilentProgressReporter`: API/headless operation with no output
    /// - Custom reporters: Testing, logging, or alternative output formats
    pub fn with_reporter(
        request: ScanRequest,
        reporter: Arc<dyn phases::ScanProgressReporter>,
    ) -> Result<Self> {
        request.validate_for_scan()?;
        let target_str = request
            .target
            .as_ref()
            .expect("validate_for_scan ensures target is present");

        // Use a placeholder target with sentinel IP (0.0.0.0) since DNS resolution requires async.
        // The actual IPs are resolved in initialize() which is called by run() before any scanning.
        let (hostname, embedded_port) =
            split_target_host_port(target_str).map_err(target_input_error)?;
        crate::utils::network::reject_port_conflict(target_str, embedded_port, request.port)?;
        let placeholder_ip = PLACEHOLDER_IP;
        let target = Target::with_ips(
            hostname,
            Self::effective_port(&request, embedded_port),
            vec![placeholder_ip],
        )
        .map_err(target_input_error)?;

        let mtls_config = if let (Some(key_path), Some(cert_path)) =
            (&request.tls.client_key, &request.tls.client_certs)
        {
            Some(MtlsConfig::from_separate_files(
                cert_path,
                key_path,
                request.tls.client_key_password.as_deref(),
            )?)
        } else if let Some(mtls_path) = &request.tls.mtls_cert {
            Some(MtlsConfig::from_pem_file_with_password(
                mtls_path,
                request.tls.client_key_password.as_deref(),
            )?)
        } else {
            None
        };

        Ok(Self {
            request,
            target: Arc::new(RwLock::new(target)),
            mtls_config,
            reporter,
        })
    }

    /// Initialize target with DNS resolution
    pub async fn initialize(&self) -> Result<()> {
        let started = Instant::now();
        let resolution_mode = if self.request.ip.is_some() {
            "ip_override"
        } else if self.request.network.resolvers.is_empty() {
            "system_resolver"
        } else {
            "custom_resolver"
        };
        let initialized: Result<Target> = async {
            let target_str = self.request.target.as_ref().ok_or_else(|| {
                crate::error::TlsError::InvalidInput {
                    message: "No target specified".into(),
                }
            })?;

            if let Some(ip_override) = self.request.ip.as_deref() {
                let ip: IpAddr =
                    ip_override
                        .parse()
                        .map_err(|_| crate::error::TlsError::InvalidInput {
                            message: format!("Invalid IP override: {}", ip_override),
                        })?;
                let (hostname, embedded_port) = split_target_host_port(target_str)?;
                let port = Self::effective_port(&self.request, embedded_port);
                Target::with_ips(hostname, port, vec![ip])
            } else {
                self.resolve_target_with_request_network(target_str).await
            }
        }
        .await;

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match initialized {
            Ok(target) => {
                let resolved_address_count = target.ip_addresses.len();
                *self.target.write() = target;
                #[rustfmt::skip]
                tracing::info!(event_name = "scanner.target.initialized", operation = "resolve_target", resolution_mode, resolved_address_count, duration_ms, outcome = "success", "Scanner target initialized");
                Ok(())
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "scanner.target.initialization_failed", operation = "resolve_target", resolution_mode, duration_ms, error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Scanner target initialization failed");
                Err(error)
            }
        }
    }

    /// Resolve the request target exactly as a scan would (`--ip`,
    /// `--resolvers`, `-4`/`-6`, SSRF policy, unreachable address family
    /// skipped) and return it.
    pub async fn resolve_target(&self) -> Result<Target> {
        self.initialize().await?;
        // Without the gate the probe only drops an unreachable family; it
        // never reports the target unreachable.
        let _dropped = self
            .assess_tcp_reachability(ReachabilityGate::Off, None)
            .await
            .unwrap_or_default();
        Ok(self.get_target_owned())
    }

    /// Get an owned copy of the target
    pub(super) fn get_target_owned(&self) -> Target {
        self.target.read().clone()
    }

    /// Set the target (used by multi-IP scanner to override target for single IP scans)
    pub fn set_target(&self, target: Target) {
        *self.target.write() = target;
    }

    /// Run complete scan using phase-based orchestration
    pub async fn run_with_phases(&self) -> Result<ScanResults> {
        // The scan future is tens of KiB and a multi-IP scan nests one per
        // address inside it; on the heap it stays off the polling thread's
        // stack, which unoptimized builds otherwise overflow.
        let scan = Box::pin(self.run_with_phases_with_starttls());
        // `--ip` pins the address: even a `socks5h://` proxy is asked to
        // connect to it, as `socks5://` and HTTP CONNECT proxies are.
        if self.request.ip.is_some() {
            return network_runtime::scope_proxy(self.request.network.proxy.clone(), scan).await;
        }
        let hostname = self.target.read().hostname.clone();
        network_runtime::scope_proxy_for_target(self.request.network.proxy.clone(), &hostname, scan)
            .await
    }

    /// Every result, multi-IP and probe-only included, records the
    /// plaintext negotiation it was scanned through.
    async fn run_with_phases_with_starttls(&self) -> Result<ScanResults> {
        let mut results = self.run_with_phases_inner().await?;
        results.scan_metadata.starttls_protocol = self.request.starttls_label();
        Ok(results)
    }

    async fn run_with_phases_inner(&self) -> Result<ScanResults> {
        let start_time = Instant::now();

        let placeholder_ip = PLACEHOLDER_IP;
        let needs_init = {
            let target = self.target.read();
            target.ip_addresses.as_slice() == [placeholder_ip]
        };
        if needs_init && let Err(error) = self.initialize().await {
            if self.request.scan.prefs.probe_status {
                return Ok(self.build_probe_only_results(
                    ProbeStatus::failure_string(
                        error.to_string(),
                        ErrorType::from_tls_error(&error),
                    ),
                    u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX),
                    false,
                ));
            }
            return Err(error);
        }

        // Every connection of the scan, in every phase and to every
        // address of the host, shares this pace and session state.
        let (backend_pacer, _) =
            crate::utils::backend_pacer::share(&self.target.read().socket_addrs());
        // What this scan's own probes meet is counted apart from the other
        // scans sharing the pacer; a nested scan (one address of a
        // multi-IP scan) counts into the tally of the scan it belongs to.
        let tally = Arc::new(crate::utils::backend_pacer::ScanTally::default());
        let scan = self.run_gated_scan(start_time);
        let mut results = if needs_init {
            crate::utils::backend_pacer::SCAN_TALLY
                .scope(Arc::clone(&tally), scan)
                .await?
        } else {
            scan.await?
        };
        attach_backend_warning(&mut results, &backend_pacer, needs_init, &tally);
        Ok(results)
    }

    /// The scan of a resolved target: the reachability gate, then every
    /// phase (see [`Self::run_with_phases_inner`]).
    async fn run_gated_scan(&self, start_time: Instant) -> Result<ScanResults> {
        let gate = self.reachability_gate();
        let probe = self.handshake_probe(gate)?;
        let reachability = match self.assess_tcp_reachability(gate, probe.as_ref()).await {
            Ok(reachability) => reachability,
            Err(unreachable) if self.request.scan.prefs.probe_status => {
                return Ok(self.build_probe_only_results(
                    ProbeStatus::failure_string(
                        unreachable.to_error().to_string(),
                        unreachable.error_type(),
                    ),
                    u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX),
                    false,
                ));
            }
            Err(unreachable) => return Err(unreachable.to_error()),
        };
        // Under --probe-status a per-address scan reports a failed gate as
        // a probe status, not an error, so it must still run.
        let unanswered = if self.request.scan.prefs.probe_status {
            Vec::new()
        } else {
            reachability.unanswered
        };
        let mut results = self.run_resolved_scan(start_time, unanswered).await?;
        if !reachability.dropped.is_empty() {
            let addresses = reachability
                .dropped
                .iter()
                .zip(&reachability.dropped_reasons)
                .map(|(ip, reason)| format!("{ip} ({reason})"))
                .collect::<Vec<_>>()
                .join(", ");
            results.add_human_warning(format!(
                "Skipped addresses of an address family that accepted no connection while the other family did: {addresses}"
            ));
        }
        Ok(results)
    }

    /// The scan-start gate: `--first-ip-only` scans only the first resolved
    /// address, so that address itself must accept a connection; every other
    /// scan needs at least one reachable address (multi-IP scans gate each
    /// address again in its own per-address scan). A scan that only sends
    /// the QUIC probe is not gated (see [`Self::sends_only_udp`]).
    fn reachability_gate(&self) -> ReachabilityGate {
        if self.sends_only_udp() {
            ReachabilityGate::Off
        } else if self.request.network.first_ip_only {
            ReachabilityGate::FirstAddress
        } else {
            ReachabilityGate::AnyAddress
        }
    }

    /// `--quic` alone runs only the QUIC version probe, one UDP datagram per
    /// address, so the TCP gate has nothing to protect: a silent UDP port is
    /// what a host without QUIC looks like, and the probe already reports it
    /// as inconclusive within one socket timeout. `--quic` beside anything
    /// that connects over TCP (a TLS protocol, `--ech`, another phase, the
    /// connectivity preflight) is gated like any other scan.
    fn sends_only_udp(&self) -> bool {
        self.request.protocols_to_test().as_deref() == Some(&[crate::protocols::Protocol::QUIC])
            && !self.request.tls.ech
            && !self.request.should_collect_preflight_data()
            && builders::build_phase_orchestrator(self.reporter.clone())
                .runnable_phase_count(&self.request)
                == 1
    }

    /// One TCP connect per resolved address (see [`super::address_family`]):
    /// removes an address family this host cannot reach at all and, unless
    /// `gate` is off, refuses to scan a target whose addresses the scan would
    /// use accept no connection. Behind a proxy (the task-local scope set by
    /// [`Self::run_with_phases`]) the gate connects through the proxy and no
    /// family is dropped.
    async fn assess_tcp_reachability(
        &self,
        gate: ReachabilityGate,
        probe: Option<&super::address_family::HandshakeProbe>,
    ) -> std::result::Result<super::address_family::Reachability, super::address_family::Unreachable>
    {
        let mut target = self.get_target_owned();
        let reachability = super::address_family::probe_reachability(
            &mut target,
            self.preflight_timeout(),
            gate,
            probe,
        )
        .await?;
        if !reachability.dropped.is_empty() {
            self.set_target(target);
        }
        Ok(reachability)
    }

    /// The ClientHello the reachability gate sends (after the STARTTLS
    /// upgrade, when one is configured), waiting up to the socket timeout
    /// (default 10 s) for any reply; `None` when the gate is off.
    fn handshake_probe(
        &self,
        gate: ReachabilityGate,
    ) -> Result<Option<super::address_family::HandshakeProbe>> {
        if gate == ReachabilityGate::Off {
            return Ok(None);
        }
        let hostname = self.target.read().hostname.clone();
        super::address_family::HandshakeProbe::for_request(&self.request, &hostname).map(Some)
    }

    async fn run_resolved_scan(
        &self,
        start_time: Instant,
        unanswered: Vec<(IpAddr, String)>,
    ) -> Result<ScanResults> {
        // Behind `socks5h://` the proxy picks the address, so per-address
        // scans would all reach the same, unknown, address.
        let proxy_picks_address =
            network_runtime::current_proxy().is_some_and(|p| p.sends_target_by_name());
        let (should_run_multi_ip, scanned_address) = {
            let target = self.target.read();
            let multi_ip = target.ip_addresses.len() > 1 && !self.request.network.first_ip_only;
            let single = target.ip_addresses.first().copied();
            (
                multi_ip && !proxy_picks_address,
                single.filter(|_| !multi_ip && !proxy_picks_address),
            )
        };

        if should_run_multi_ip {
            return self.run_multi_ip_scan(unanswered).await;
        }

        let preflight = self.collect_preflight_capture().await?;

        let target = self.get_target_owned();
        let (request, sni_used, sni_generation_method) =
            self.request_with_effective_sni(&target).await?;

        let mut context = builders::build_scan_context(
            target,
            request,
            self.mtls_config.clone(),
            preflight
                .as_ref()
                .and_then(|capture| capture.pre_handshake.clone()),
        );
        context.results.scan_metadata.scanned_ip = scanned_address;
        context.results.scan_metadata.sni_used = sni_used;
        context.results.scan_metadata.sni_generation_method = sni_generation_method;
        if let Some(preflight) = &preflight {
            context.results.scan_metadata.probe_status = preflight.probe_status.clone();
            context.results.scan_metadata.pre_handshake_used = preflight.pre_handshake.is_some();
        }
        let orchestrator = builders::build_phase_orchestrator(self.reporter.clone());

        let results = orchestrator.execute(context).await?;

        Ok(self.finalize_scan_results(results, start_time, &preflight))
    }

    fn finalize_scan_results(
        &self,
        mut results: ScanResults,
        start_time: Instant,
        preflight: &Option<PreflightCapture>,
    ) -> ScanResults {
        if self.request.should_calculate_rating() {
            let rating_result = self.calculate_rating(&results);
            results.rating = Some(RatingResults {
                ssl_rating: Some(rating_result),
            });
        }

        results.attach_pqc_migration_roadmap();
        results.scan_time_ms = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(preflight) = preflight {
            results.scan_metadata.probe_status =
                self.reconcile_probe_status(&preflight.probe_status, &results);
            results.scan_metadata.pre_handshake_used = preflight.pre_handshake.is_some();
        }

        results
    }

    /// Run complete scan and return results
    pub async fn run(&self) -> Result<ScanResults> {
        self.run_with_phases().await
    }

    async fn resolve_target_with_request_network(&self, target_str: &str) -> Result<Target> {
        let (_, embedded_port) = split_target_host_port(target_str)?;
        self.request
            .network
            .resolve_target(
                target_str,
                Self::parse_port_override(&self.request, embedded_port),
            )
            .await
    }

    /// Rating of one scanned endpoint; the A+ HSTS bonus uses the HSTS header
    /// its HTTP headers phase saw (none when that phase did not run).
    pub(in crate::scanner) fn calculate_rating(&self, results: &ScanResults) -> RatingResult {
        self.calculate_rating_with_hsts(results, served_hsts_max_age(results))
    }

    /// Rating with an explicit HSTS max-age for the A+ bonus (`None`: no HSTS
    /// header seen, or HTTP headers not collected, so no "+").
    ///
    /// A server serving several certificate chains (RSA and ECDSA) is graded
    /// with each and gets the best grade (the main chain on a tie), as SSL
    /// Labs does: a chain that grades worse is named in a note and does not
    /// lower the grade.
    pub(in crate::scanner) fn calculate_rating_with_hsts(
        &self,
        results: &ScanResults,
        hsts_max_age: Option<u64>,
    ) -> RatingResult {
        let rank = |rating: &RatingResult| crate::scanner::aggregation::grade_rank(rating.grade);
        let main =
            self.rating_with_chain(results, results.certificate_chain.as_ref(), hsts_max_age);
        let others: Vec<(String, RatingResult)> = results
            .additional_certificate_chains
            .iter()
            .map(|other| {
                let rating = self.rating_with_chain(results, Some(&other.analysis), hsts_max_age);
                (other.label(), rating)
            })
            .collect();
        let best = others
            .iter()
            .enumerate()
            .filter(|(_, (_, rating))| rank(rating) > rank(&main))
            .max_by_key(|(_, (_, rating))| rank(rating))
            .map(|(index, _)| index);
        let mut graded = best.map_or_else(|| main.clone(), |index| others[index].1.clone());
        if let Some(index) = best {
            graded.warnings.push(format!(
                "Graded on the {} the server also serves, its strongest; the main certificate chain grades {}",
                others[index].0, main.grade
            ));
        }
        for (index, (label, rating)) in others.iter().enumerate() {
            if Some(index) != best && rank(rating) < rank(&graded) {
                graded.warnings.push(format!(
                    "The {label} the server also serves grades {}; SSL Labs grades the best chain",
                    rating.grade
                ));
            }
        }
        graded
    }

    /// Rating of `results` with `chain` as the certificate the server serves.
    fn rating_with_chain(
        &self,
        results: &ScanResults,
        chain: Option<&crate::scanner::CertificateAnalysisResult>,
        hsts_max_age: Option<u64>,
    ) -> RatingResult {
        let cert_validation = chain.map(|c| &c.validation);
        // --no-check-certificate grades as if the certificate were trusted
        // (SSL Labs' "trust ignored" grade); the report keeps the real facts.
        // Only trust issues are ignored: a weak key or an incomplete chain
        // still caps the grade, as in SSL Labs' gradeTrustIgnored.
        let trust_ignored = cert_validation
            .filter(|_| self.request.scan.certs.no_check_certificate)
            .map(
                |validation| crate::certificates::validator::ValidationResult {
                    verified_path: None,
                    valid: true,
                    not_expired: true,
                    hostname_match: true,
                    trust_chain_valid: true,
                    signature_valid: true,
                    issues: validation
                        .issues
                        .iter()
                        .filter(|issue| {
                            !is_trust_issue(issue.issue_type) || is_insecure_signature(issue)
                        })
                        .cloned()
                        .collect(),
                    ..validation.clone()
                },
            );

        let key_sizes = crate::rating::KeyExchangeSizes::from_measurements(
            chain.and_then(|analysis| analysis.chain.leaf()),
            results.dh_group.as_ref(),
            results.key_exchange_groups(),
        );
        let mut rating = RatingCalculator::calculate_with_key_sizes(
            &results.protocols,
            &results.ciphers,
            trust_ignored.as_ref().or(cert_validation),
            &results.vulnerabilities,
            &key_sizes,
        );
        RatingCalculator::apply_dh_group_cap(
            &mut rating,
            results.dh_group.as_ref(),
            &results.vulnerabilities,
        );

        // If a certificate phase was requested but produced no certificate, the
        // cert could not be retrieved (e.g. handshake/transport failure), so
        // trust is *unknown*. Grade it Unverified — distinct from T ("retrieved
        // and not trusted") — and zero the score to avoid contradictory output
        // such as "Grade Unverified (84/100)".
        if cert_validation.is_none() && self.request.should_run_certificate_phase() {
            rating.grade = Grade::Unverified;
            rating.score = 0;
            crate::rating::scoring::qualify_grade_warnings(&mut rating.warnings);
        }

        // A certificate confirmed revoked by OCSP/CRL (--phone-out) is rejected
        // by clients regardless of protocol or cipher strength; SSL Labs grades
        // it F. With --hardfail an unknown or failed revocation check fails
        // closed the same way. Grades already at or below F (T, M, Unverified)
        // are kept.
        let revocation_status = chain
            .and_then(|analysis| analysis.revocation.as_ref())
            .map(|revocation| revocation.status);
        if revocation_status == Some(crate::certificates::revocation::RevocationStatus::Revoked) {
            // A revoked certificate authenticates nobody, like an untrusted
            // one, so its certificate score is 0 too.
            rating.certificate_score = 0;
        }
        let warning = match revocation_status {
            Some(crate::certificates::revocation::RevocationStatus::Revoked) => {
                Some("Certificate revoked - grade F")
            }
            Some(status)
                if self.request.tls.hardfail
                    && super::phases::certificate_phase::revocation_fails_hard(status) =>
            {
                Some("Revocation status could not be confirmed under --hardfail - grade F")
            }
            _ => None,
        };
        if let Some(warning) = warning
            && rating.grade > Grade::F
        {
            rating.grade = Grade::F;
            rating.score = 0;
            rating.warnings.push(warning.to_string());
        }
        // If cipher enumeration was requested and a TLS protocol is
        // supported but no cipher suite could be enumerated (e.g. every probe
        // timed out under rate limiting), the cipher posture is unknown. Rating
        // it would credit a perfect cipher score to missing data.
        let tls_supported = results.protocols.iter().any(|protocol| {
            protocol.supported && protocol.protocol != crate::protocols::Protocol::QUIC
        });
        // Definitive verdicts (F, T, M, Unverified certificate) are kept.
        let any_suite_enumerated = results
            .ciphers
            .values()
            .any(|summary| !summary.not_enumerated());
        if !any_suite_enumerated
            && tls_supported
            && self.request.should_run_cipher_phase()
            && rating.grade > Grade::F
        {
            rating.grade = Grade::Unverified;
            rating.score = 0;
            rating.warnings.push(
                "No cipher suites could be enumerated for the supported protocols - rating not assessed"
                    .to_string(),
            );
        }

        // Last, so the "+" sees the final grade and every warning.
        RatingCalculator::apply_hsts_bonus(&mut rating, hsts_max_age);
        // SSL Labs always looks revocation up; without --phone-out the grade
        // says it was not, so it is not read as covering a revoked leaf. The
        // note is about the scan, not the server, so it does not withhold the
        // A+ SSL Labs awards the same server.
        if revocation_status == Some(crate::certificates::revocation::RevocationStatus::NotChecked)
            && rating.grade > Grade::F
        {
            rating
                .warnings
                .push(REVOCATION_NOT_CHECKED_WARNING.to_string());
        }
        tracing::debug!(event_name = RATING_EVENT, operation = "calculate_rating", grade = %rating.grade, hsts_max_age, warnings = rating.warnings.len(), "Rating calculated");

        rating
    }

    fn preflight_timeout(&self) -> Duration {
        Duration::from_secs(
            self.request
                .connection
                .connect_timeout
                .or(self.request.connection.socket_timeout)
                .unwrap_or(10)
                .max(1),
        )
    }

    async fn collect_preflight_capture(&self) -> Result<Option<PreflightCapture>> {
        if !self.request.should_collect_preflight_data() {
            return Ok(None);
        }

        let timeout_duration = self.preflight_timeout();
        let target = self.get_target_owned();

        if self.request.scan.prefs.pre_handshake || self.request.scan.certs.ocsp {
            let scanner = PreHandshakeScanner::new(target)
                .with_timeout(timeout_duration)
                .with_sni(self.request.tls.sni_name.clone());
            let started = Instant::now();
            match scanner.scan_pre_handshake().await {
                Ok(pre_handshake) => {
                    return Ok(Some(PreflightCapture {
                        probe_status: ProbeStatus::success(Duration::from_millis(
                            pre_handshake.handshake_time_ms,
                        )),
                        pre_handshake: Some(pre_handshake),
                    }));
                }
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "scan.preflight.capture.failed", operation = "pre_handshake_capture", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "unavailable", error_type = ?ErrorType::from_tls_error(&error), "Preflight pre-handshake capture failed");
                    if self.request.scan.prefs.probe_status {
                        return Ok(Some(PreflightCapture {
                            probe_status: ProbeStatus::failure_string(
                                error.to_string(),
                                ErrorType::from_tls_error(&error),
                            ),
                            pre_handshake: None,
                        }));
                    }
                }
            }
        }

        if self.request.scan.prefs.probe_status {
            return Ok(Some(PreflightCapture {
                probe_status: self.probe_connectivity(timeout_duration).await,
                pre_handshake: None,
            }));
        }

        Ok(None)
    }

    async fn probe_connectivity(&self, timeout_duration: Duration) -> ProbeStatus {
        let started = Instant::now();
        let target = self.get_target_owned();
        let status = match target.socket_addrs().into_iter().next() {
            Some(socket_addr) => {
                // Proxy-aware: behind `--proxy` the probe opens the tunnel the
                // scan would use instead of connecting to the target directly.
                match crate::utils::network::connect_with_timeout(
                    socket_addr,
                    timeout_duration,
                    None,
                )
                .await
                {
                    Ok(stream) => {
                        drop(stream);
                        ProbeStatus::success(started.elapsed())
                    }
                    Err(error) => ProbeStatus::failure(error),
                }
            }
            None => ProbeStatus::failure_string(
                "No resolved IP address available".to_string(),
                ErrorType::DnsFailure,
            ),
        };

        let outcome = if status.success {
            "connected"
        } else {
            "unreachable"
        };
        #[rustfmt::skip]
        tracing::info!(event_name = "scan.connectivity_probe.completed", operation = "probe_connectivity", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome, error_type = ?status.error_type, attempts = status.attempts, "Connectivity probe completed");
        status
    }

    fn build_probe_only_results(
        &self,
        probe_status: ProbeStatus,
        scan_time_ms: u64,
        pre_handshake_used: bool,
    ) -> ScanResults {
        let target = self.get_target_owned();

        ScanResults {
            target: canonical_target(&target.hostname, target.port),
            scan_time_ms,
            scan_metadata: ScanMetadata {
                probe_status,
                pre_handshake_used,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn request_with_effective_sni(
        &self,
        target: &Target,
    ) -> Result<(ScanRequest, Option<String>, Option<SniMethod>)> {
        let (resolved_sni, method) = self.resolve_effective_sni(target).await?;
        let mut request = self.request.clone();
        request.tls.sni_name = resolved_sni.clone();
        Ok((request, resolved_sni, method))
    }

    async fn resolve_effective_sni(
        &self,
        target: &Target,
    ) -> Result<(Option<String>, Option<SniMethod>)> {
        if let Some(explicit_sni) = self.request.tls.sni_name.clone() {
            return Ok((
                Some(explicit_sni.clone()),
                Some(SniMethod::Custom(explicit_sni)),
            ));
        }

        if target.hostname.parse::<IpAddr>().is_err() {
            return Ok((Some(target.hostname.clone()), Some(SniMethod::Hostname)));
        }

        let ip = target.primary_ip()?;
        if self.request.tls.reverse_ptr_sni {
            match ReversePtrLookup::forward_confirmed_hostname(&ip).await {
                Ok(ptr_hostname) => return Ok((Some(ptr_hostname), Some(SniMethod::ReversePTR))),
                Err(error) => log_reverse_ptr_sni_unavailable(&ip, &error),
            }
        }

        if self.request.tls.random_sni {
            return Ok((
                Some(SniGenerator::generate_random()),
                Some(SniMethod::Random),
            ));
        }

        Ok((None, None))
    }

    fn reconcile_probe_status(
        &self,
        preflight: &ProbeStatus,
        results: &ScanResults,
    ) -> ProbeStatus {
        if preflight.success || !results.has_connection_evidence() {
            return preflight.clone();
        }

        ProbeStatus {
            success: true,
            error: Some(
                "Preflight probe failed but later scan phases completed successfully".to_string(),
            ),
            error_type: Some(ErrorType::Warning),
            connection_time_ms: preflight.connection_time_ms,
            attempts: preflight.attempts.max(1),
        }
    }
}

/// The throttling the target's backend applied during the scan, as a scan
/// warning. Only a top-level scan (one that resolved its own target)
/// reports it: a nested scan (one address of a multi-IP scan) leaves it to
/// the multi-IP scan, which carries every address's warnings. Whether the
/// scan created the backend's pacer does not matter: a concurrent scan of
/// the same backend (another API job, another target of a mass scan) holds
/// the same pacer, and its connections were paced as well.
///
/// Probes of this scan (counted in `tally`) the backend's block turned away
/// leave it incomplete: they are recorded as a failed phase, so the run
/// exits 1, SARIF and JUnit report an error and the API job says
/// `incomplete`. Probes the block turned away for another scan sharing the
/// pacer are that scan's gap, and a block lifted before it turned a probe
/// of this scan away costs nothing.
fn attach_backend_warning(
    results: &mut ScanResults,
    pacer: &crate::utils::backend_pacer::ProbePacer,
    top_level: bool,
    tally: &crate::utils::backend_pacer::ScanTally,
) {
    if !top_level {
        return;
    }
    if let Some(warning) = pacer.warning(tally) {
        results.add_human_warning(warning);
    }
    if let Some(warning) = pacer.service_warning() {
        results.add_human_warning(warning);
    }
    let skipped = tally.turned_away();
    if skipped > 0 {
        let error = format!(
            "the server blocked this client's sessions and turned {skipped} probe(s) away; their results are inconclusive or missing"
        );
        #[rustfmt::skip]
        tracing::warn!(event_name = "scan.incomplete.backend_block", skipped_probes = skipped, outcome = "incomplete", "The target's backend blocked this client during the scan; probes it turned away leave the scan incomplete");
        results.add_human_warning(crate::scanner::results::failed_phase_warning(
            BACKEND_BLOCK_PHASE,
            &error,
        ));
        results.add_failed_phase(BACKEND_BLOCK_PHASE, &error);
    }
}

/// The failed-phase name of the probes a backend's block turned away.
const BACKEND_BLOCK_PHASE: &str = "Probes while the server blocked this client";

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_throttling_is_a_warning_of_the_top_level_scan() {
        use crate::utils::backend_pacer::{SCAN_TALLY, ScanTally};
        let pacer = crate::utils::backend_pacer::ProbePacer::new(Default::default());
        let tally = Arc::new(ScanTally::default());
        let mut results = ScanResults::default();
        attach_backend_warning(&mut results, &pacer, true, &tally);
        assert!(results.scan_metadata.human_warnings.is_empty());
        pacer.slow_down();
        attach_backend_warning(&mut results, &pacer, false, &tally);
        assert!(results.scan_metadata.human_warnings.is_empty());
        attach_backend_warning(&mut results, &pacer, true, &tally);
        assert!(results.scan_metadata.human_warnings[0].contains("throttled this client"));
        // A block that turned no probe of this scan away is not reported
        // and leaves the scan complete.
        pacer.set_sessions_blocked(true);
        let mut results = ScanResults::default();
        attach_backend_warning(&mut results, &pacer, true, &tally);
        assert!(!results.scan_metadata.human_warnings[0].contains("stopped accepting"));
        assert!(!results.is_incomplete());
        SCAN_TALLY.sync_scope(Arc::clone(&tally), || assert!(pacer.refuses_sessions()));
        let mut results = ScanResults::default();
        attach_backend_warning(&mut results, &pacer, true, &tally);
        assert!(results.scan_metadata.human_warnings[0].contains("stopped accepting sessions"));
        assert!(results.is_incomplete());
    }

    /// A server found to serve one connection at a time is a warning of its
    /// own, which leaves the scan complete: it was slow, not throttling.
    #[test]
    fn a_serial_server_is_a_warning_of_the_top_level_scan() {
        let pacer = crate::utils::backend_pacer::ProbePacer::new(Default::default());
        let tally = crate::utils::backend_pacer::ScanTally::default();
        let addr = std::net::SocketAddr::from(([192, 0, 2, 73], 443));
        pacer.handshake_answered(addr, std::time::Duration::from_secs(2), 0);
        pacer.handshake_answered(addr, std::time::Duration::from_secs(9), 0);
        let mut results = ScanResults::default();
        attach_backend_warning(&mut results, &pacer, true, &tally);
        assert_eq!(results.scan_metadata.human_warnings.len(), 1);
        assert!(
            results.scan_metadata.human_warnings[0]
                .contains("served one connection at a time (about 2000 ms per handshake)"),
            "{:?}",
            results.scan_metadata.human_warnings
        );
        assert!(!results.is_incomplete());
    }

    /// Regression (API server, overlapping jobs on one backend): the pacer
    /// is shared by every scan of the backend, and the probes its block
    /// turned away were counted for the pacer, so a scan was reported
    /// incomplete (exit 1, `incomplete: true`, a SARIF failure) and blocked
    /// for probes another scan sent. Each scan counts its own.
    #[test]
    fn probes_a_block_turned_away_leave_only_their_own_scan_incomplete() {
        use crate::utils::backend_pacer::{SCAN_TALLY, ScanTally};
        let pacer = crate::utils::backend_pacer::ProbePacer::new(Default::default());
        let (scan_a, scan_b) = (
            Arc::new(ScanTally::default()),
            Arc::new(ScanTally::default()),
        );
        pacer.set_sessions_blocked(true);
        // Scan A's probes are turned away while scan B is running.
        SCAN_TALLY.sync_scope(Arc::clone(&scan_a), || {
            assert!(!pacer.admit_connection(&mut false));
            assert!(pacer.refuses_sessions());
        });
        // Probes outside any scan count for none.
        assert!(!pacer.admit_connection(&mut false));
        pacer.set_sessions_blocked(false);
        let mut results_b = ScanResults::default();
        attach_backend_warning(&mut results_b, &pacer, true, &scan_b);
        assert!(!results_b.is_incomplete());
        assert!(results_b.scan_metadata.human_warnings.is_empty());

        let mut nested = ScanResults::default();
        attach_backend_warning(&mut nested, &pacer, false, &scan_a);
        assert!(!nested.is_incomplete());
        let mut results = ScanResults::default();
        attach_backend_warning(&mut results, &pacer, true, &scan_a);
        assert!(results.is_incomplete());
        let failed = results.failed_phases();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].phase, BACKEND_BLOCK_PHASE);
        assert!(
            failed[0].error.contains("turned 2 probe(s) away"),
            "{}",
            failed[0].error
        );
        assert!(
            results.scan_metadata.human_warnings[0]
                .contains("blocked sessions from this client for a while (1 time(s)"),
            "{:?}",
            results.scan_metadata.human_warnings
        );
        assert!(
            results
                .scan_metadata
                .human_warnings
                .iter()
                .any(|warning| warning.starts_with(BACKEND_BLOCK_PHASE))
        );
    }
    use crate::application::scan_request::{ScanRequestNetwork, ScanRequestScan};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::scanner::SilentProgressReporter;
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::Mutex;
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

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

    fn initialize_with_captured_logs(scanner: &Scanner) -> (Result<()>, String) {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(
            scanner
                .initialize()
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        );
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        (result, output)
    }

    #[test]
    fn malformed_targets_are_reported_as_user_input() {
        for target in [
            "bad host:443",
            "example.com:99999",
            "ftp://example.com",
            "https://[::1",
        ] {
            let error = match Scanner::new(ScanRequest {
                target: Some(target.to_string()),
                ..Default::default()
            }) {
                Ok(_) => panic!("{target} should be rejected"),
                Err(error) => error,
            };
            assert!(
                matches!(error, crate::error::TlsError::InvalidInput { .. }),
                "{target}: {error:?}"
            );
        }
        assert!(matches!(
            target_input_error(crate::error::TlsError::UrlParseError(
                url::Url::parse("http://").unwrap_err()
            )),
            crate::error::TlsError::InvalidInput { .. }
        ));
        let other = crate::error::TlsError::ConfigError {
            message: "kept".to_string(),
        };
        assert!(matches!(
            target_input_error(other),
            crate::error::TlsError::ConfigError { .. }
        ));
    }

    fn test_scanner() -> Scanner {
        Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: crate::application::scan_request::ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build")
    }

    #[tokio::test]
    async fn reverse_ptr_sni_requires_forward_match_before_random_fallback() {
        use crate::utils::reverse_ptr::{TEST_RESOLVER, tests::local_resolver_for};
        use std::net::{Ipv4Addr, Ipv6Addr};

        let (logs, _guard) = crate::test_tracing::capture_json_logs();
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let ipv6: Ipv6Addr = "2001:db8::1".parse().expect("valid IPv6 fixture address");
        let target = crate::utils::network::Target::with_ips(ip.to_string(), 443, vec![ip.into()])
            .expect("IP target should build");
        let mut scanner = test_scanner();
        scanner.request.tls.reverse_ptr_sni = true;
        scanner.request.tls.random_sni = true;

        let resolver = local_resolver_for(Some("ptr.example.com."), ip, ipv6, true).await;
        let resolved = TEST_RESOLVER
            .scope(Ok(resolver), async {
                scanner.resolve_effective_sni(&target).await
            })
            .await
            .expect("forward-matched PTR hostname should be accepted");
        assert_eq!(resolved.0.as_deref(), Some("ptr.example.com"));
        assert!(matches!(resolved.1, Some(SniMethod::ReversePTR)));

        let resolver = local_resolver_for(Some("ptr.example.com."), ip, ipv6, false).await;
        let fallback = TEST_RESOLVER
            .scope(Ok(resolver), async {
                scanner.resolve_effective_sni(&target).await
            })
            .await
            .expect("failed forward validation should fall back safely");
        assert!(fallback.0.is_some());
        assert!(matches!(fallback.1, Some(SniMethod::Random)));
        let logged = String::from_utf8_lossy(
            &logs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned();
        assert!(
            logged.lines().any(|line| {
                line.contains("scanner.sni.reverse_ptr_unavailable")
                    && line.contains("\"ip\":\"192.0.2.1\"")
            }),
            "the reason reverse PTR SNI was not used must be logged"
        );
    }

    #[test]
    fn scanner_construction_uses_quiet_reporter_for_machine_output_modes() {
        let mut request = test_scanner().request;
        request.presentation_mode = crate::application::OutputPresentationMode::DnsOnly;
        let scanner = Scanner::new(request).expect("machine-readable scanner should build");

        assert_eq!(
            scanner.request.presentation_mode,
            crate::application::OutputPresentationMode::DnsOnly
        );
    }

    #[tokio::test]
    async fn run_with_phases_reports_initialization_failure_or_propagates_it() {
        let mut scanner = test_scanner();
        scanner.request.target = None;

        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-status mode should return a diagnostic result");
        assert!(!result.scan_metadata.probe_status.success);
        assert!(result.scan_metadata.probe_status.error.is_some());

        let mut scanner = test_scanner();
        scanner.request.scan.prefs.probe_status = false;
        scanner.request.target = None;
        let error = scanner
            .run_with_phases()
            .await
            .expect_err("normal scan mode should propagate initialization failure");
        assert!(error.to_string().contains("No target specified"));
    }

    #[tokio::test]
    async fn scan_results_record_the_starttls_protocol() {
        let mut scanner = test_scanner();
        scanner.request.target = None;
        let direct = scanner
            .run_with_phases()
            .await
            .expect("probe-status result");
        assert_eq!(direct.scan_metadata.starttls_protocol, None);

        scanner.request.starttls.protocol = Some("smtp".to_string());
        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-status result");
        assert_eq!(
            result.scan_metadata.starttls_protocol.as_deref(),
            Some("smtp")
        );
    }

    /// A multi-IP scan polls one whole scan per address inside its own, so
    /// the scan future must stay a handle to the heap: inline, it was ~37 KiB
    /// and unoptimized builds overflowed a 2 MiB thread stack.
    #[test]
    fn scan_future_keeps_the_scan_state_on_the_heap() {
        let scanner = test_scanner();
        let scan = scanner.run();
        assert!(
            std::mem::size_of_val(&scan) < 1024,
            "scan future is {} bytes",
            std::mem::size_of_val(&scan)
        );
    }

    #[test]
    fn scanner_construction_propagates_both_mtls_file_configuration_errors() {
        let directory = tempfile::tempdir().expect("mTLS fixture directory should be created");
        let cert_path = directory.path().join("client.crt");
        let key_path = directory.path().join("client.key");
        std::fs::write(&cert_path, b"invalid certificate PEM")
            .expect("certificate fixture should be written");
        std::fs::write(&key_path, b"invalid private key PEM")
            .expect("key fixture should be written");

        let separate_files_error = match Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: crate::application::scan_request::ScanRequestScan {
                scope: crate::application::scan_request::ScanRequestScope {
                    full: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            tls: crate::application::scan_request::ScanRequestTls {
                client_certs: Some(cert_path),
                client_key: Some(key_path),
                ..Default::default()
            },
            ..Default::default()
        }) {
            Ok(_) => panic!("invalid separate mTLS files must be rejected"),
            Err(error) => error,
        };
        assert!(
            separate_files_error
                .to_string()
                .contains("No certificates found in certificate file"),
            "{separate_files_error:?}"
        );

        let bundle_path = directory.path().join("client.pem");
        let bundle_error = match Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: crate::application::scan_request::ScanRequestScan {
                scope: crate::application::scan_request::ScanRequestScope {
                    full: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            tls: crate::application::scan_request::ScanRequestTls {
                mtls_cert: Some(bundle_path),
                ..Default::default()
            },
            ..Default::default()
        }) {
            Ok(_) => panic!("a missing mTLS bundle must be rejected"),
            Err(error) => error,
        };
        assert!(
            bundle_error
                .to_string()
                .contains("Failed to open mTLS PEM file")
        );
    }

    fn dns_response(query: &[u8]) -> Vec<u8> {
        dns_response_with_aaaa(query, None)
    }

    /// Answers A with 8.8.8.8 and, when given, AAAA with `aaaa`.
    fn dns_response_with_aaaa(query: &[u8], aaaa: Option<std::net::Ipv6Addr>) -> Vec<u8> {
        let mut question_end = 12;
        loop {
            let label_length = usize::from(query[question_end]);
            question_end += 1;
            if label_length == 0 {
                break;
            }
            question_end += label_length;
        }
        question_end += 4;
        let has_a_answer = query[question_end - 4..question_end - 2] == 1_u16.to_be_bytes();
        let mut response = query[..question_end].to_vec();
        response[2] |= 0x80;
        response[3] |= 0x80;
        response[6..8].copy_from_slice(&u16::from(has_a_answer).to_be_bytes());
        response[8..12].fill(0);
        if has_a_answer {
            response.extend_from_slice(&[
                0xc0, 0x0c, // name pointer
                0x00, 0x01, // A record
                0x00, 0x01, // IN class
                0x00, 0x00, 0x00, 0x3c, // TTL
                0x00, 0x04, // address length
                8, 8, 8, 8,
            ]);
        }
        let is_aaaa = query[question_end - 4..question_end - 2] == 28_u16.to_be_bytes();
        if let Some(address) = aaaa.filter(|_| is_aaaa) {
            response[6..8].copy_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&[
                0xc0, 0x0c, // name pointer
                0x00, 0x1c, // AAAA record
                0x00, 0x01, // IN class
                0x00, 0x00, 0x00, 0x3c, // TTL
                0x00, 0x10, // address length
            ]);
            response.extend_from_slice(&address.octets());
        }
        response
    }

    /// Local DNS server answering every name with A 8.8.8.8 and AAAA ::1.
    async fn spawn_mixed_family_dns() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("local DNS fixture should bind");
        let address = socket.local_addr().expect("DNS fixture address");
        let server = tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut query).await {
                let response =
                    dns_response_with_aaaa(&query[..length], Some(std::net::Ipv6Addr::LOCALHOST));
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        (address, server)
    }

    fn family_scanner(target: &str, network: ScanRequestNetwork) -> Scanner {
        Scanner::with_reporter(
            ScanRequest {
                target: Some(target.to_string()),
                network,
                scan: ScanRequestScan {
                    prefs: crate::application::scan_request::ScanRequestPrefs {
                        probe_status: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build")
    }

    #[tokio::test]
    async fn ssrf_check_covers_only_the_connected_family_with_custom_resolvers() {
        let (resolver, server) = spawn_mixed_family_dns().await;
        let network = |ipv4_only, ipv6_only| ScanRequestNetwork {
            resolvers: vec![resolver.to_string()],
            ipv4_only,
            ipv6_only,
            ..Default::default()
        };

        let scanner = family_scanner("mixed.example.test", network(true, false));
        scanner
            .initialize()
            .await
            .expect("a private AAAA record must not refuse an IPv4-only scan");
        assert_eq!(
            scanner.get_target_owned().ip_addresses,
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );

        for (ipv4_only, ipv6_only) in [(false, false), (false, true)] {
            let error = family_scanner("mixed.example.test", network(ipv4_only, ipv6_only))
                .initialize()
                .await
                .expect_err("a private address of a used family is still refused");
            assert!(
                error.to_string().contains("private/reserved address ::1"),
                "{error}"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn ssrf_check_covers_only_the_connected_family_with_the_system_resolver() {
        let hostname = format!("mixed-family-scan-{}.example.test", std::process::id());
        crate::utils::dns_cache::global_cache()
            .insert(
                hostname.clone(),
                vec![
                    "8.8.8.8".parse().expect("public IPv4"),
                    "::1".parse().expect("loopback IPv6"),
                ],
            )
            .await;
        let network = |ipv4_only| ScanRequestNetwork {
            ipv4_only,
            ..Default::default()
        };

        let scanner = family_scanner(&hostname, network(true));
        scanner
            .initialize()
            .await
            .expect("a private AAAA record must not refuse an IPv4-only scan");
        assert_eq!(
            scanner.get_target_owned().ip_addresses,
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );

        let error = family_scanner(&hostname, network(false))
            .initialize()
            .await
            .expect_err("dual-stack scans still refuse the private AAAA");
        assert!(
            error.to_string().contains("private/reserved address ::1"),
            "{error}"
        );

        let error = family_scanner("::1", network(false))
            .initialize()
            .await
            .expect_err("a private IP literal is still refused");
        assert!(error.to_string().contains("private/reserved"), "{error}");
    }

    #[tokio::test]
    async fn initialize_resolves_through_a_custom_dns_server() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("local DNS fixture should bind");
        let resolver = socket
            .local_addr()
            .expect("DNS fixture should expose its address");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut query = [0; 512];
                let (length, peer) =
                    tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut query))
                        .await
                        .expect("custom resolver should issue its DNS query")
                        .expect("DNS query should be received");
                socket
                    .send_to(&dns_response(&query[..length]), peer)
                    .await
                    .expect("DNS response should be sent");
            }
        });
        let scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("scanner.example.test".to_string()),
                network: crate::application::scan_request::ScanRequestNetwork {
                    resolvers: vec![resolver.to_string()],
                    ipv4_only: true,
                    ..Default::default()
                },
                scan: ScanRequestScan {
                    prefs: crate::application::scan_request::ScanRequestPrefs {
                        probe_status: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("custom DNS answer should initialize the scanner");
        server.await.expect("DNS fixture should finish");

        let target = scanner.get_target_owned();
        assert_eq!(target.hostname, "scanner.example.test");
        assert_eq!(target.port, 443);
        assert_eq!(
            target.ip_addresses,
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
    }

    fn scanner_with_family(ipv4_only: bool, ipv6_only: bool) -> Scanner {
        Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            network: crate::application::scan_request::ScanRequestNetwork {
                ipv4_only,
                ipv6_only,
                ..Default::default()
            },
            scan: crate::application::scan_request::ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build")
    }

    #[tokio::test]
    async fn socks5h_proxy_scans_a_single_address() {
        let ips = vec![
            "127.0.0.1".parse().expect("valid loopback IP"),
            "127.0.0.2".parse().expect("valid loopback IP"),
        ];
        let scanner = Scanner::new(ScanRequest {
            target: Some("multi-ip.example.test".to_string()),
            network: crate::application::scan_request::ScanRequestNetwork {
                proxy: Some("socks5h://127.0.0.1:9".to_string()),
                ..Default::default()
            },
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        scanner.set_target(
            Target::with_ips("multi-ip.example.test".to_string(), 443, ips)
                .expect("loopback targets should build"),
        );
        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-only scan should produce a report");
        assert!(result.scan_metadata.multi_ip_report.is_none());
        // The proxy picked the address, so none is recorded.
        assert_eq!(result.scan_metadata.scanned_ip, None);
    }

    #[tokio::test]
    async fn multi_ip_orchestration_preserves_probe_only_results() {
        let port = closing_listener("0.0.0.0:0").await;
        let ips = vec![
            "127.0.0.1".parse().expect("valid loopback IP"),
            "127.0.0.2".parse().expect("valid loopback IP"),
        ];
        let scanner = Scanner::new(ScanRequest {
            target: Some("multi-ip.example.test".to_string()),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        scanner.set_target(
            Target::with_ips("multi-ip.example.test".to_string(), port, ips.clone())
                .expect("loopback targets should build"),
        );

        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-only scans should produce a report");

        assert_eq!(result.scan_metadata.scanned_ips.len(), ips.len());
        assert!(result.scan_metadata.multi_ip_report.is_some());
        // The aggregate names no single address; the per-address scan that
        // reached its address does (127.0.0.2 may be unrouted on macOS).
        assert_eq!(result.scan_metadata.scanned_ip, None);
        let reached = result
            .scan_metadata
            .scanned_ips
            .iter()
            .find(|scanned| scanned.ip == ips[0])
            .expect("127.0.0.1 is scanned");
        assert_eq!(reached.results.scan_metadata.scanned_ip, Some(ips[0]));
    }

    #[tokio::test]
    async fn first_ip_only_records_the_address_it_scanned() {
        let port = closing_listener("127.0.0.1:0").await;
        let first: IpAddr = "127.0.0.1".parse().expect("valid loopback IP");
        let scanner = Scanner::new(ScanRequest {
            target: Some(format!("first-ip.example.test:{port}")),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            network: crate::application::scan_request::ScanRequestNetwork {
                allow_private: true,
                first_ip_only: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        scanner.set_target(
            Target::with_ips(
                "first-ip.example.test".to_string(),
                port,
                vec![first, "127.0.0.2".parse().expect("valid loopback IP")],
            )
            .expect("loopback targets should build"),
        );

        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-only scan should produce a report");

        assert!(result.scan_metadata.multi_ip_report.is_none());
        assert!(result.scan_metadata.scanned_ips.is_empty());
        assert_eq!(result.scan_metadata.scanned_ip, Some(first));
    }

    /// A scan that joins the pacer another scan of the same backend holds
    /// (a concurrent API job, another target of a mass scan) is paced by it
    /// and reports the throttling too, not only the scan that created it.
    #[tokio::test]
    async fn a_scan_sharing_another_scans_backend_pacer_reports_the_throttling() {
        let port = closing_listener("127.0.0.1:0").await;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let (other_scan, created) = crate::utils::backend_pacer::share(&[addr]);
        assert!(created);
        other_scan.slow_down();
        let scanner = Scanner::new(ScanRequest {
            target: Some(format!("127.0.0.1:{port}")),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            network: crate::application::scan_request::ScanRequestNetwork {
                allow_private: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-only scan should produce a report");
        assert!(
            result
                .scan_metadata
                .human_warnings
                .iter()
                .any(|warning| warning.contains("The server throttled this client")),
            "{:?}",
            result.scan_metadata.human_warnings
        );
        drop(other_scan);
    }

    #[tokio::test]
    async fn unreachable_address_family_is_skipped_and_reported() {
        let port = closing_listener("127.0.0.1:0").await;
        let request = ScanRequest {
            target: Some("dual-stack.example.test".to_string()),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        // 100::1 is in the RFC 6666 discard-only prefix and never answers.
        let dual_stack = Target::with_ips(
            "dual-stack.example.test".to_string(),
            port,
            vec![
                "100::1".parse().expect("valid IPv6"),
                "127.0.0.1".parse().expect("valid loopback IP"),
            ],
        )
        .expect("dual-stack target should build");

        let scanner = Scanner::new(request.clone()).expect("scanner should build");
        scanner.set_target(dual_stack.clone());
        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-only scan should produce a report");

        assert!(result.scan_metadata.multi_ip_report.is_none());
        assert!(result.scan_metadata.probe_status.success);
        assert!(
            result
                .scan_metadata
                .human_warnings
                .iter()
                .any(|warning| warning.contains(
                    "accepted no connection while the other family did: 100::1 (connection"
                ))
        );

        // Behind a proxy this host's routes do not matter: no family is
        // dropped, and the gate connects through the proxy, which here
        // (nothing listens on port 9) reaches no address.
        let mut proxied = request;
        proxied.network.proxy = Some("127.0.0.1:9".to_string());
        let scanner = Scanner::new(proxied).expect("scanner should build");
        scanner.set_target(dual_stack);
        let (dropped, gated) =
            network_runtime::scope_proxy(Some("127.0.0.1:9".to_string()), async {
                Ok((
                    scanner
                        .assess_tcp_reachability(ReachabilityGate::Off, None)
                        .await,
                    scanner
                        .assess_tcp_reachability(ReachabilityGate::AnyAddress, None)
                        .await,
                ))
            })
            .await
            .expect("proxy should parse");
        assert!(
            dropped
                .expect("the ungated probe never refuses")
                .dropped
                .is_empty()
        );
        assert_eq!(scanner.get_target_owned().ip_addresses.len(), 2);
        let refused = gated.expect_err("an unusable proxy reaches no address");
        assert!(
            refused
                .to_error()
                .to_string()
                .contains("127.0.0.1: the proxy could not connect to it"),
            "{}",
            refused.to_error()
        );
    }

    /// The per-address scan of a multi-IP target does not probe an address
    /// the reachability gate already found silent: it used to wait for the
    /// reply timeout again (TLS, then SSLv2), doubling the time a silent
    /// backend held the whole scan up.
    #[tokio::test]
    async fn multi_ip_scan_does_not_probe_a_silent_address_twice() {
        // ::1 answers the gate by closing; 127.0.0.1 accepts and stays silent.
        let Ok(answering) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return; // no IPv6 loopback on this host
        };
        let port = answering.local_addr().expect("address should exist").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = answering.accept().await {
                drop(stream);
            }
        });
        let Ok(silent) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await else {
            return; // the port is taken on IPv4
        };
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
        });
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let scanner = Scanner::new(ScanRequest {
            target: Some("multi-ip.example.test".to_string()),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                socket_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                proto: crate::application::scan_request::ScanRequestProto {
                    tls13: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        scanner.set_target(
            Target::with_ips("multi-ip.example.test".to_string(), port, ips)
                .expect("loopback targets should build"),
        );

        let result = scanner
            .run_with_phases()
            .await
            .expect("the answering address is scanned");

        let silent = result
            .scan_metadata
            .scanned_ips
            .iter()
            .find(|scanned| scanned.ip.is_ipv4())
            .expect("127.0.0.1 is listed");
        assert_eq!(
            silent.error.as_deref(),
            Some(
                format!(
                    "cannot connect to multi-ip.example.test:{port} (127.0.0.1: connection accepted, but no reply to a TLS ClientHello; not a TLS/SSL service?)"
                )
                .as_str()
            )
        );
        // One TLS and one SSLv2 ClientHello from the gate, nothing more.
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A local port whose connections are accepted and closed at once: a
    /// reply to the reachability gate's handshake probe.
    async fn closing_listener(addr: &str) -> u16 {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("local listener should bind");
        let port = listener.local_addr().expect("address should exist").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        port
    }

    #[test]
    fn handshake_probe_is_built_only_for_the_gate() {
        let mut request = ScanRequest {
            target: Some("tls.example.test:5222".to_string()),
            ..Default::default()
        };
        request.starttls.protocol = Some("xmpp".to_string());
        request.starttls.xmpphost = Some("chat.example.test".to_string());
        let scanner = Scanner::new(request).expect("scanner should build");
        scanner.set_target(
            Target::with_ips(
                "tls.example.test".to_string(),
                5222,
                vec!["192.0.2.1".parse().expect("valid IP")],
            )
            .expect("target should build"),
        );

        assert!(
            scanner
                .handshake_probe(ReachabilityGate::Off)
                .expect("no probe to build")
                .is_none()
        );
        let probe = scanner
            .handshake_probe(ReachabilityGate::AnyAddress)
            .expect("probe should build")
            .expect("the gate sends a probe");
        assert_eq!(probe.reply_timeout, Duration::from_secs(10));
        let upgrade = probe.starttls.expect("STARTTLS upgrade configured");
        assert_eq!(upgrade.hostname, "chat.example.test");
        assert_eq!(upgrade.protocol, crate::starttls::StarttlsProtocol::XMPP);
    }

    #[tokio::test]
    async fn target_accepting_no_tcp_connection_is_not_scanned() {
        let closed_port = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind")
            .local_addr()
            .expect("address should exist")
            .port();
        let request = ScanRequest {
            target: Some(format!("127.0.0.1:{closed_port}")),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(
                    crate::utils::test_support::refusal_timeout(Duration::from_secs(1)).as_secs(),
                ),
                no_retry: true,
                ..Default::default()
            },
            network: crate::application::scan_request::ScanRequestNetwork {
                allow_private: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                proto: crate::application::scan_request::ScanRequestProto {
                    tls12: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let error = Scanner::new(request.clone())
            .expect("scanner should build")
            .run_with_phases()
            .await
            .expect_err("a target refusing every connection must not be scanned");
        assert_eq!(
            error.to_string(),
            format!("cannot connect to 127.0.0.1:{closed_port} (connection refused)")
        );

        // --probe-status keeps returning its probe-only report.
        let mut probe_only = request.clone();
        probe_only.scan.prefs.probe_status = true;
        let result = Scanner::new(probe_only)
            .expect("scanner should build")
            .run_with_phases()
            .await
            .expect("probe-status reports the failure instead of erroring");
        let status = &result.scan_metadata.probe_status;
        assert!(!status.success);
        assert_eq!(status.error_type, Some(ErrorType::ConnectionRefused));
        assert!(
            status
                .error
                .as_deref()
                .unwrap()
                .contains("connection refused")
        );
        assert!(result.protocols.is_empty());

        // QUIC beside a TLS protocol still connects over TCP: gated.
        let mut quic_and_tls = request.clone();
        quic_and_tls.scan.proto.quic = true;
        let scanner = Scanner::new(quic_and_tls).expect("scanner should build");
        assert_eq!(scanner.reachability_gate(), ReachabilityGate::AnyAddress);

        // QUIC alone runs over UDP only: a closed TCP port does not block it.
        let mut quic = request;
        quic.scan.proto.quic = true;
        quic.scan.proto.tls12 = false;
        let scanner = Scanner::new(quic.clone()).expect("scanner should build");
        assert_eq!(scanner.reachability_gate(), ReachabilityGate::Off);
        let results = scanner
            .run_with_phases()
            .await
            .expect("a QUIC-only request is not gated on TCP");
        assert_eq!(results.protocols.len(), 1);
        assert_eq!(
            results.protocols[0].protocol,
            crate::protocols::Protocol::QUIC
        );

        // ...unless something else in the request connects over TCP.
        for tcp in [
            (|r: &mut ScanRequest| r.tls.ech = true) as fn(&mut ScanRequest),
            |r| r.scan.prefs.probe_status = true,
            |r| r.scan.certs.analyze_certificates = true,
        ] {
            let mut request = quic.clone();
            tcp(&mut request);
            let scanner = Scanner::new(request).expect("scanner should build");
            assert_eq!(scanner.reachability_gate(), ReachabilityGate::AnyAddress);
        }
    }

    #[tokio::test]
    async fn first_ip_only_refuses_a_dead_first_address_while_a_later_one_answers() {
        let port = closing_listener("127.0.0.1:0").await;
        // 127.0.0.2 has no listener: refused on Linux, unrouted (timeout) on macOS.
        let dead_first = Target::with_ips(
            "first-ip.example.test".to_string(),
            port,
            vec![
                "127.0.0.2".parse().expect("valid IP"),
                "127.0.0.1".parse().expect("valid IP"),
            ],
        )
        .expect("target should build");
        let request = ScanRequest {
            target: Some(format!("first-ip.example.test:{port}")),
            connection: crate::application::scan_request::ScanRequestConnection {
                connect_timeout: Some(1),
                no_retry: true,
                ..Default::default()
            },
            network: crate::application::scan_request::ScanRequestNetwork {
                allow_private: true,
                first_ip_only: true,
                ..Default::default()
            },
            scan: ScanRequestScan {
                proto: crate::application::scan_request::ScanRequestProto {
                    tls12: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let scanner = Scanner::new(request.clone()).expect("scanner should build");
        scanner.set_target(dead_first.clone());
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let error = scanner
            .run_with_phases()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect_err("--first-ip-only must not scan a first address that accepts nothing");
        assert_eq!(error.observability_code(), "target_unreachable");
        assert!(
            error
                .to_string()
                .starts_with(&format!("cannot connect to 127.0.0.2:{port} ("))
        );
        assert!(
            error
                .to_string()
                .contains("other addresses accept connections: 127.0.0.1")
        );
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan.target.first_address_unreachable")
            .expect("first-address gate event should be emitted");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["outcome"], "unreachable");
        assert_eq!(event["fields"]["reachable_address_count"], 1);
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("127.0.0.2"));

        // --probe-status reports the same failure as its probe-only result.
        let mut probe_only = request;
        probe_only.scan.prefs.probe_status = true;
        let scanner = Scanner::new(probe_only).expect("scanner should build");
        scanner.set_target(dead_first);
        let result = scanner
            .run_with_phases()
            .await
            .expect("probe-status reports the failure instead of erroring");
        let status = &result.scan_metadata.probe_status;
        assert!(!status.success);
        assert!(
            status
                .error
                .as_deref()
                .unwrap()
                .contains("--first-ip-only scans only the first resolved address")
        );
        assert!(result.protocols.is_empty());
    }

    #[tokio::test]
    async fn connectivity_probe_reports_a_connect_timeout() {
        let scanner = test_scanner();
        // 192.0.2.0/24 (TEST-NET-1) is never routed.
        scanner.set_target(
            Target::with_ips(
                "timeout.example.test".to_string(),
                443,
                vec!["192.0.2.1".parse().expect("valid IP")],
            )
            .expect("target should build"),
        );

        let status = scanner.probe_connectivity(Duration::from_millis(100)).await;
        assert!(!status.success);
        assert_eq!(status.error_type, Some(ErrorType::Timeout));
    }

    #[tokio::test]
    async fn resolve_target_does_not_gate_on_reachability() {
        let closed_port = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind")
            .local_addr()
            .expect("address should exist")
            .port();
        let mut request = ScanRequest {
            target: Some(format!("127.0.0.1:{closed_port}")),
            ..Default::default()
        };
        request.network.allow_private = true;
        request.scan.proto.tls12 = true;
        let target = Scanner::new(request)
            .expect("scanner should build")
            .resolve_target()
            .await
            .expect("resolution alone does not require a reachable port");
        assert_eq!(target.port, closed_port);
    }

    #[tokio::test]
    async fn connectivity_probe_reports_missing_resolved_addresses() {
        let scanner = test_scanner();
        scanner.set_target(Target {
            hostname: "unresolved.example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });

        let status = scanner.probe_connectivity(Duration::from_secs(1)).await;
        assert!(!status.success);
        assert_eq!(status.error_type, Some(ErrorType::DnsFailure));
        assert!(status.error.as_deref().unwrap().contains("No resolved IP"));
    }

    #[tokio::test]
    async fn preflight_failure_is_returned_when_probe_status_is_requested() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("address should exist");
        drop(listener);

        let mut scanner = test_scanner();
        scanner.request.scan.prefs.pre_handshake = true;
        scanner.set_target(
            Target::with_ips(
                "preflight.example.test".to_string(),
                address.port(),
                vec![address.ip()],
            )
            .expect("closed loopback target should build"),
        );

        let capture = scanner
            .collect_preflight_capture()
            .await
            .expect("preflight errors should remain recoverable")
            .expect("probe-status mode should return a failure status");
        assert!(!capture.probe_status.success);
        assert!(capture.pre_handshake.is_none());
    }

    #[tokio::test]
    async fn preflight_capture_returns_a_successful_handshake_from_loopback() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let cert = generated.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("test certificate should configure");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener address should exist");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("client should connect");
            let _ = tokio::time::timeout(Duration::from_secs(2), acceptor.accept(stream)).await;
        });

        let mut scanner = test_scanner();
        scanner.request.scan.prefs.pre_handshake = true;
        scanner.set_target(
            Target::with_ips(
                "example.com".to_string(),
                address.port(),
                vec![address.ip()],
            )
            .expect("loopback target should build"),
        );

        let capture = scanner
            .collect_preflight_capture()
            .await
            .expect("successful preflight should be returned")
            .expect("pre-handshake request should collect a capture");
        assert!(capture.probe_status.success);
        assert!(capture.pre_handshake.is_some());
        server.await.expect("TLS server task should finish");
    }

    #[tokio::test]
    async fn preflight_capture_sends_sni_override() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let mut scanner = test_scanner();
        scanner.request.scan.prefs.pre_handshake = true;
        scanner.request.tls.sni_name = Some("vhost.sni.test".to_string());
        scanner.set_target(sni_capture_target(addr));

        let _ = scanner.collect_preflight_capture().await;
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.sni.test")
        );
    }

    #[tokio::test]
    async fn connectivity_probe_logs_safe_terminal_event() {
        use tracing::instrument::WithSubscriber;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should expose address");
        drop(listener);

        let scanner = Scanner::new(ScanRequest {
            target: Some("private.example.test:443".to_string()),
            scan: crate::application::scan_request::ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        *scanner.target.write() = Target::with_ips(
            "private.example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("loopback target should build");

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        // A refused connect, as for an address that is down while another
        // address of the same target answers the reachability gate.
        let status = scanner
            .probe_connectivity(crate::utils::test_support::refusal_timeout(
                Duration::from_secs(1),
            ))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(!status.success);
        assert_eq!(status.error_type, Some(ErrorType::ConnectionRefused));
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "scan.connectivity_probe.completed")
            .expect("connectivity event should be emitted by the scan");
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["operation"], "probe_connectivity");
        assert_eq!(event["fields"]["outcome"], "unreachable");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(event["fields"]["error_type"].is_string());
        assert!(!output.contains(&addr.ip().to_string()));
    }

    #[tokio::test]
    async fn connectivity_probe_logs_connected_outcome() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should expose address");
        let server = tokio::spawn(async move {
            let _ = listener.accept().await.expect("probe should connect");
        });
        let scanner = Scanner::new(ScanRequest {
            target: Some("private.example.test:443".to_string()),
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        *scanner.target.write() = Target::with_ips(
            "private.example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("loopback target should build");
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();

        let status = scanner
            .probe_connectivity(Duration::from_secs(1))
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;
        server.await.expect("probe server should finish");

        assert!(status.success);
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "scan.connectivity_probe.completed"
        );
        assert_eq!(event["fields"]["outcome"], "connected");
    }

    #[tokio::test]
    async fn preflight_capture_failure_logs_duration_and_safe_outcome() {
        use tracing::instrument::WithSubscriber;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should expose address");
        drop(listener);

        let scanner = Scanner::new(ScanRequest {
            target: Some("preflight.example.test:443".to_string()),
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    pre_handshake: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        *scanner.target.write() = Target::with_ips(
            "preflight.example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("loopback target should build");

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let capture = scanner
            .collect_preflight_capture()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("preflight failure should remain recoverable");

        assert!(capture.is_none());
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(
            event["fields"]["event_name"],
            "scan.preflight.capture.failed"
        );
        assert_eq!(event["fields"]["operation"], "pre_handshake_capture");
        assert_eq!(event["fields"]["outcome"], "unavailable");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(event["fields"]["error_type"].is_string());
        assert!(!output.contains("preflight.example.test"));
        assert!(!output.contains(&addr.ip().to_string()));
    }

    fn mixed_family_target() -> Target {
        Target::with_ips(
            "example.com".to_string(),
            443,
            vec![
                "1.2.3.4".parse().expect("v4"),
                "2606:4700::1".parse().expect("v6"),
            ],
        )
        .expect("target")
    }

    #[test]
    fn rating_with_missing_certificate_on_full_scan_zeroes_score() {
        use crate::rating::Grade;

        let scanner = Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: ScanRequestScan {
                scope: crate::application::scan_request::ScanRequestScope {
                    full: true,
                    ..Default::default()
                },
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");

        // Strong protocols give a high base score; no certificate_chain means
        // cert_validation is None, as when the certificate phase fails to connect.
        let make_protocol = |protocol, preferred| ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred,
            ciphers_count: 8,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let results = ScanResults {
            protocols: vec![
                make_protocol(Protocol::TLS12, false),
                make_protocol(Protocol::TLS13, true),
            ],
            ..Default::default()
        };

        let rating = scanner.calculate_rating(&results);
        assert_eq!(
            rating.grade,
            Grade::Unverified,
            "a certificate phase that retrieved no certificate must be Grade Unverified (trust unknown), not T (trust failed)"
        );
        assert_eq!(
            rating.score, 0,
            "Grade Unverified must zero the overall score to avoid contradictory 'Grade Unverified (84/100)' output"
        );

        // Its caps are the grade with certificate issues ignored.
        let results = ScanResults {
            protocols: vec![make_protocol(Protocol::TLS12, true)],
            dh_group: Some(crate::protocols::intolerance::DhGroupSize::Measured { bits: 512 }),
            ..Default::default()
        };
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::Unverified);
        assert!(
            rating.warnings.iter().any(|warning| warning
                == "TLS 1.3 not supported - grade capped at A- if certificate issues are ignored"),
            "{:?}",
            rating.warnings
        );
        assert!(
            rating.warnings.iter().any(|warning| warning
                == "Insecure DH parameters (512 bits) - grade F if certificate issues are ignored"),
            "{:?}",
            rating.warnings
        );
    }

    fn strong_tls12_ciphers()
    -> std::collections::HashMap<Protocol, crate::ciphers::tester::ProtocolCipherSummary> {
        std::collections::HashMap::from([(
            Protocol::TLS12,
            crate::ciphers::tester::ProtocolCipherSummary {
                protocol: Protocol::TLS12,
                supported_ciphers: Vec::new(),
                server_ordered: true,
                cipher_order: crate::ciphers::tester::CipherOrder::Server,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: crate::ciphers::tester::CipherCounts {
                    total: 2,
                    high_strength: 2,
                    forward_secrecy: 2,
                    aead: 2,
                    ..Default::default()
                },
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        )])
    }

    #[test]
    fn missing_cipher_enumeration_leaves_the_rating_unverified() {
        // `-e`: cipher enumeration without the certificate phase, so only the
        // cipher rule can make the rating Unverified.
        let scanner = Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: crate::application::scan_request::ScanRequestScan {
                ciphers: crate::application::scan_request::ScanRequestCiphers {
                    each_cipher: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        assert!(scanner.request.should_run_cipher_phase());
        assert!(!scanner.request.should_run_certificate_phase());
        let protocol = |protocol| ProtocolTestResult {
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
        };
        let mut results = ScanResults {
            protocols: vec![protocol(Protocol::TLS12), protocol(Protocol::TLS13)],
            ..Default::default()
        };

        // Supported protocols but no enumerated cipher: posture unknown.
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::Unverified);
        assert_eq!(rating.score, 0);
        assert!(
            rating
                .warnings
                .iter()
                .any(|warning| warning.contains("No cipher suites could be enumerated"))
        );

        // A protocol whose probes all failed keeps an entry, but no suite was
        // enumerated: still not assessed, and the rating names the protocol.
        results.ciphers.insert(
            Protocol::TLS13,
            crate::ciphers::tester::ProtocolCipherSummary {
                protocol: Protocol::TLS13,
                supported_ciphers: Vec::new(),
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: Default::default(),
                avg_handshake_time_ms: None,
                failed_probes: 5,
            },
        );
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::Unverified);
        assert!(
            rating
                .warnings
                .iter()
                .any(|warning| warning.starts_with("TLS 1.3 cipher suites not enumerated (5"))
        );

        // With cipher data the scan is graded normally.
        results.ciphers = strong_tls12_ciphers();
        let rating = scanner.calculate_rating(&results);
        assert!(
            !rating
                .warnings
                .iter()
                .any(|warning| warning.contains("No cipher suites could be enumerated"))
        );
        // The DH group the cipher phase measured caps the grade (SSL Labs).
        results.dh_group =
            Some(crate::protocols::intolerance::DhGroupSize::Measured { bits: 1024 });
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::B);
        assert!(
            rating
                .warnings
                .iter()
                .any(|i| i == "Weak DH parameters (1024 bits) - grade capped at B")
        );
        results.dh_group = None;

        // Nothing supported (or only QUIC): nothing to enumerate, rule not applied.
        results.ciphers.clear();
        results.protocols = vec![ProtocolTestResult {
            supported: false,
            ..protocol(Protocol::TLS12)
        }];
        let rating = scanner.calculate_rating(&results);
        assert!(
            !rating
                .warnings
                .iter()
                .any(|warning| warning.contains("No cipher suites could be enumerated"))
        );
    }

    /// A server serving a good and a bad chain is graded on the good one, as
    /// SSL Labs grades wiz.world (expired RSA chain beside a valid ECDSA one)
    /// and miregistrocivil.gob.mx (incomplete ECDSA chain beside a complete
    /// RSA one) A; the other chain is named in a note.
    #[test]
    fn the_best_served_chain_sets_the_grade() {
        use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};
        let mut request = ScanRequest {
            target: Some("example.com:443".to_string()),
            ..Default::default()
        };
        request.scan.ciphers.each_cipher = true;
        let scanner = Scanner::new(request).expect("scanner should build");
        let protocol = |protocol| ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 2,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let analysis = |issues: Vec<ValidationIssue>| crate::scanner::CertificateAnalysisResult {
            sct_delivery: None,
            chain: crate::certificates::parser::CertificateChain {
                certificates: Vec::new(),
                chain_length: 0,
                chain_size_bytes: 0,
            },
            validation: crate::certificates::validator::ValidationResult {
                verified_path: None,
                valid: true,
                not_expired: true,
                hostname_match: true,
                trust_chain_valid: true,
                signature_valid: true,
                trusted_ca: None,
                platform_trust: None,
                issues,
            },
            revocation: None,
        };
        let mut results = ScanResults {
            protocols: vec![protocol(Protocol::TLS12), protocol(Protocol::TLS13)],
            ciphers: strong_tls12_ciphers(),
            certificate_chain: Some(analysis(Vec::new())),
            ..Default::default()
        };
        let main_grade = scanner.calculate_rating(&results).grade;
        assert_eq!(main_grade, Grade::A);
        let expired = || {
            let mut expired = analysis(vec![ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::Expired,
                description: "Certificate expired".to_string(),
            }]);
            expired.validation.valid = false;
            expired.validation.not_expired = false;
            expired
        };
        let other = |key_type: &str, analysis| crate::scanner::KeyTypeCertificateChain {
            key_type: key_type.to_string(),
            analysis,
        };

        // A worse other chain leaves the main grade and is named in a note.
        results.additional_certificate_chains = vec![other("RSA", expired())];
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::A, "{rating:?}");
        assert!(
            rating.warnings.iter().any(|warning| warning
                == "The RSA certificate the server also serves grades T; SSL Labs grades the best chain"),
            "{:?}",
            rating.warnings
        );

        // A worse main chain yields to the best other chain; a third chain
        // between them is named too.
        let weak = analysis(vec![ValidationIssue {
            severity: IssueSeverity::High,
            issue_type: IssueType::ShortKeyLength,
            description: "RSA key is 1024 bits".to_string(),
        }]);
        results.certificate_chain = Some(expired());
        results.additional_certificate_chains =
            vec![other("RSA", weak), other("EdDSA", analysis(Vec::new()))];
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::A, "{rating:?}");
        assert_eq!(
            rating
                .warnings
                .iter()
                .filter(|warning| warning.starts_with("Graded on") || warning.starts_with("The "))
                .collect::<Vec<_>>(),
            [
                "Graded on the EdDSA certificate the server also serves, its strongest; the main certificate chain grades T",
                "The RSA certificate the server also serves grades B; SSL Labs grades the best chain",
            ]
        );

        // Chains grading alike leave the main rating and its warnings.
        results.certificate_chain = Some(analysis(Vec::new()));
        results.additional_certificate_chains = vec![other("RSA", analysis(Vec::new()))];
        let rating = scanner.calculate_rating(&results);
        assert_eq!(rating.grade, Grade::A);
        assert!(
            !rating
                .warnings
                .iter()
                .any(|warning| warning.starts_with("Graded on") || warning.starts_with("The "))
        );
    }

    #[test]
    fn no_check_certificate_ignores_trust_only_in_the_grade() {
        let scanner_with = |no_check_certificate| {
            let mut request = ScanRequest {
                target: Some("example.com:443".to_string()),
                ..Default::default()
            };
            request.scan.ciphers.each_cipher = true;
            request.scan.certs.no_check_certificate = no_check_certificate;
            Scanner::new(request).expect("scanner should build")
        };
        let protocol = |protocol| ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 2,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let expired = crate::certificates::validator::ValidationResult {
            verified_path: None,
            valid: false,
            not_expired: false,
            hostname_match: true,
            trust_chain_valid: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
            issues: Vec::new(),
        };
        let results = ScanResults {
            protocols: vec![protocol(Protocol::TLS12), protocol(Protocol::TLS13)],
            ciphers: strong_tls12_ciphers(),
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: crate::certificates::parser::CertificateChain {
                    certificates: Vec::new(),
                    chain_length: 0,
                    chain_size_bytes: 0,
                },
                validation: expired,
                revocation: None,
            }),
            ..Default::default()
        };

        assert_eq!(
            scanner_with(false).calculate_rating(&results).grade,
            Grade::T
        );
        let ignored = scanner_with(true).calculate_rating(&results);
        assert!(ignored.grade > Grade::F, "{:?}", ignored.grade);
        // The stored facts are untouched.
        assert!(
            !results
                .certificate_chain
                .as_ref()
                .expect("certificate analysis")
                .validation
                .not_expired
        );

        // A self-signed certificate with a weak key: trust is ignored, the
        // key caps still apply (1024-bit RSA caps at B, exponent 1 fails).
        use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};
        let issue = |severity, issue_type| ValidationIssue {
            severity,
            issue_type,
            description: String::new(),
        };
        let mut weak_key = results.clone();
        let analysis = weak_key
            .certificate_chain
            .as_mut()
            .expect("certificate analysis");
        analysis.validation.not_expired = true;
        analysis.validation.trust_chain_valid = false;
        analysis.validation.issues = vec![
            issue(IssueSeverity::Critical, IssueType::SelfSigned),
            issue(IssueSeverity::High, IssueType::ShortKeyLength),
        ];
        assert_eq!(
            scanner_with(false).calculate_rating(&weak_key).grade,
            Grade::T
        );
        let ignored = scanner_with(true).calculate_rating(&weak_key);
        assert_eq!(ignored.grade, Grade::B, "{ignored:?}");

        // An MD5 signature is T, and F with trust ignored; SHA-1 is only T.
        for (severity, fails) in [
            (IssueSeverity::Critical, true),
            (IssueSeverity::High, false),
        ] {
            let mut weak_signature = results.clone();
            let analysis = weak_signature
                .certificate_chain
                .as_mut()
                .expect("certificate analysis");
            analysis.validation.not_expired = true;
            analysis.validation.signature_valid = false;
            analysis.validation.issues = vec![issue(severity, IssueType::WeakSignature)];
            assert_eq!(
                scanner_with(false).calculate_rating(&weak_signature).grade,
                Grade::T
            );
            let ignored = scanner_with(true).calculate_rating(&weak_signature);
            assert_eq!(ignored.grade == Grade::F, fails, "{ignored:?}");
        }
        assert!(
            ignored
                .warnings
                .iter()
                .any(|w| w.contains("Weak certificate key")),
            "{ignored:?}"
        );
        weak_key
            .certificate_chain
            .as_mut()
            .expect("certificate analysis")
            .validation
            .issues
            .push(issue(
                IssueSeverity::Critical,
                IssueType::InsecureRsaExponent,
            ));
        assert_eq!(
            scanner_with(true).calculate_rating(&weak_key).grade,
            Grade::F
        );
    }

    #[test]
    fn trust_issues_are_the_ones_clients_reject_the_certificate_for() {
        use crate::certificates::validator::IssueType;
        for trust in [
            IssueType::Expired,
            IssueType::NotYetValid,
            IssueType::InvalidDate,
            IssueType::HostnameMismatch,
            IssueType::SelfSigned,
            IssueType::UntrustedCA,
            IssueType::WeakSignature,
            IssueType::UnsupportedKeyAlgorithm,
            IssueType::MissingExtension,
            IssueType::ValidityTooLong,
        ] {
            assert!(is_trust_issue(trust), "{trust:?}");
        }
        for kept in [
            IssueType::ChainIncomplete,
            IssueType::ShortKeyLength,
            IssueType::InsecureRsaExponent,
            IssueType::ExpiringSoon,
            IssueType::ChainOrder,
            IssueType::MustStapleNotStapled,
        ] {
            assert!(!is_trust_issue(kept), "{kept:?}");
        }
    }

    #[test]
    fn revoked_certificate_caps_the_rating_at_f() {
        use crate::certificates::revocation::{
            RevocationMethod, RevocationResult, RevocationStatus,
        };
        use crate::rating::Grade;

        let scanner = Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: ScanRequestScan {
                scope: crate::application::scan_request::ScanRequestScope {
                    full: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        let protocol = |protocol| ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 4,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let validation = |trusted: bool| crate::certificates::validator::ValidationResult {
            verified_path: None,
            valid: trusted,
            issues: Vec::new(),
            trust_chain_valid: trusted,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        };
        let results_with = |status, trusted| ScanResults {
            protocols: vec![protocol(Protocol::TLS12), protocol(Protocol::TLS13)],
            ciphers: strong_tls12_ciphers(),
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: crate::certificates::parser::CertificateChain {
                    certificates: Vec::new(),
                    chain_length: 0,
                    chain_size_bytes: 0,
                },
                validation: validation(trusted),
                revocation: Some(RevocationResult {
                    status,
                    method: RevocationMethod::CRL,
                    details: String::new(),
                    ocsp_stapling: false,
                    ocsp_stapling_details: None,
                    must_staple: false,
                }),
            }),
            ..Default::default()
        };

        let good = scanner.calculate_rating(&results_with(RevocationStatus::Good, true));
        assert!(good.grade > Grade::F, "{:?}", good.grade);

        assert!(good.certificate_score > 0);

        let revoked = scanner.calculate_rating(&results_with(RevocationStatus::Revoked, true));
        assert_eq!(revoked.grade, Grade::F);
        assert_eq!(revoked.score, 0);
        assert_eq!(revoked.certificate_score, 0);
        assert!(
            revoked
                .warnings
                .contains(&"Certificate revoked - grade F".to_string())
        );

        // A worse certificate grade is not replaced by F.
        let untrusted = scanner.calculate_rating(&results_with(RevocationStatus::Revoked, false));
        assert_eq!(untrusted.grade, Grade::T);

        // Revocation is not a trust issue SSL Labs ignores: its
        // gradeTrustIgnored for a revoked certificate is F too, so
        // --no-check-certificate keeps the F (and lifts the T to F).
        let mut trust_ignored_request = scanner.request.clone();
        trust_ignored_request.scan.certs.no_check_certificate = true;
        let trust_ignored = Scanner::new(trust_ignored_request).expect("scanner should build");
        for trusted in [true, false] {
            let rating =
                trust_ignored.calculate_rating(&results_with(RevocationStatus::Revoked, trusted));
            assert_eq!((rating.grade, rating.score), (Grade::F, 0), "{trusted}");
        }

        // An unconfirmed status only fails the grade under --hardfail.
        let unknown = scanner.calculate_rating(&results_with(RevocationStatus::Unknown, true));
        assert!(unknown.grade > Grade::F, "{:?}", unknown.grade);
        let mut hardfail_request = scanner.request.clone();
        hardfail_request.tls.phone_out = true;
        hardfail_request.tls.hardfail = true;
        let hardfail = Scanner::new(hardfail_request).expect("scanner should build");
        for status in [RevocationStatus::Unknown, RevocationStatus::Error] {
            let rating = hardfail.calculate_rating(&results_with(status, true));
            assert_eq!(rating.grade, Grade::F, "{status:?}");
            assert!(rating.warnings.iter().any(|w| w.contains("--hardfail")));
        }
        let good = hardfail.calculate_rating(&results_with(RevocationStatus::Good, true));
        assert!(good.grade > Grade::F, "{:?}", good.grade);

        // Without --phone-out the grade says revocation was not looked up;
        // a checked status, or a grade already failed, carries no such note.
        let not_checked =
            scanner.calculate_rating(&results_with(RevocationStatus::NotChecked, true));
        assert!(not_checked.grade > Grade::F, "{:?}", not_checked.grade);
        assert!(
            not_checked
                .warnings
                .contains(&REVOCATION_NOT_CHECKED_WARNING.to_string()),
            "{:?}",
            not_checked.warnings
        );
        // The note does not cost the A+ the HSTS header earns (letsencrypt.org
        // is A+ on SSL Labs).
        let not_checked_hsts = scanner.calculate_rating_with_hsts(
            &results_with(RevocationStatus::NotChecked, true),
            Some(31_536_000),
        );
        assert_eq!(not_checked_hsts.grade, Grade::APlus);
        assert!(
            not_checked_hsts
                .warnings
                .contains(&REVOCATION_NOT_CHECKED_WARNING.to_string())
        );
        let untrusted =
            scanner.calculate_rating(&results_with(RevocationStatus::NotChecked, false));
        assert_eq!(untrusted.grade, Grade::T);
        assert!(
            !untrusted
                .warnings
                .contains(&REVOCATION_NOT_CHECKED_WARNING.to_string())
        );
        assert!(
            !good
                .warnings
                .contains(&REVOCATION_NOT_CHECKED_WARNING.to_string())
        );
    }

    #[test]
    fn address_family_filter_ipv4_only_keeps_only_ipv4() {
        let scanner = scanner_with_family(true, false);
        let filtered = scanner
            .request
            .network
            .retain_requested_family(mixed_family_target())
            .expect("ipv4 present");
        assert_eq!(filtered.ip_addresses.len(), 1);
        assert!(filtered.ip_addresses[0].is_ipv4());
    }

    #[test]
    fn address_family_filter_ipv6_only_keeps_only_ipv6() {
        let scanner = scanner_with_family(false, true);
        let filtered = scanner
            .request
            .network
            .retain_requested_family(mixed_family_target())
            .expect("ipv6 present");
        assert_eq!(filtered.ip_addresses.len(), 1);
        assert!(filtered.ip_addresses[0].is_ipv6());
    }

    #[test]
    fn address_family_filter_errors_when_family_absent() {
        let scanner = scanner_with_family(false, true);
        let only_v4 = Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["1.2.3.4".parse().expect("v4")],
        )
        .expect("target");
        let error = scanner
            .request
            .network
            .retain_requested_family(only_v4)
            .expect_err("-6 must reject an IPv4-only target");
        assert!(
            matches!(error, crate::TlsError::InvalidInput { ref message }
                if message.contains("No IPv6 addresses resolved for example.com")
                    && message.contains("-6")),
            "{error:?}"
        );

        let ipv4_only = scanner_with_family(true, false);
        let only_v6 = Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["2001:db8::1".parse().expect("v6")],
        )
        .expect("target");
        let error = ipv4_only
            .request
            .network
            .retain_requested_family(only_v6)
            .expect_err("-4 must reject an IPv6-only target");
        assert!(
            matches!(error, crate::TlsError::InvalidInput { ref message }
                if message.contains("No IPv4 addresses resolved for example.com")
                    && message.contains("-4")),
            "{error:?}"
        );
    }

    #[test]
    fn address_family_filter_noop_without_flags() {
        let scanner = scanner_with_family(false, false);
        let filtered = scanner
            .request
            .network
            .retain_requested_family(mixed_family_target())
            .expect("unfiltered");
        assert_eq!(filtered.ip_addresses.len(), 2);
    }

    #[test]
    fn reconcile_probe_status_keeps_successful_preflight() {
        let scanner = test_scanner();
        let preflight = ProbeStatus::success(Duration::from_millis(15));
        let reconciled = scanner.reconcile_probe_status(&preflight, &ScanResults::default());

        assert!(reconciled.success);
        assert_eq!(reconciled.connection_time_ms, Some(15));
    }

    #[test]
    fn reconcile_probe_status_upgrades_failure_when_later_phases_succeed() {
        let scanner = test_scanner();
        let preflight =
            ProbeStatus::failure_string("Connection refused".to_string(), ErrorType::NetworkError);
        let mut results = ScanResults::default();
        results.protocols.push(ProtocolTestResult {
            protocol: Protocol::TLS12,
            supported: true,
            inconclusive: false,
            preferred: true,
            ciphers_count: 1,
            handshake_time_ms: Some(5),
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        });

        let reconciled = scanner.reconcile_probe_status(&preflight, &results);

        assert!(reconciled.success);
        assert_eq!(reconciled.error_type, Some(ErrorType::Warning));
    }

    #[test]
    fn reconcile_probe_status_preserves_failure_without_network_evidence() {
        let scanner = test_scanner();
        let preflight =
            ProbeStatus::failure_string("Connection refused".to_string(), ErrorType::NetworkError);
        let reconciled = scanner.reconcile_probe_status(&preflight, &ScanResults::default());

        assert!(!reconciled.success);
        assert_eq!(reconciled.error_type, Some(ErrorType::NetworkError));
    }

    #[test]
    fn reconcile_probe_status_upgrades_failure_when_only_vulnerability_results_exist() {
        let scanner = test_scanner();
        let preflight =
            ProbeStatus::failure_string("Connection refused".to_string(), ErrorType::NetworkError);
        let results = ScanResults {
            vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::ROBOT,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "Not vulnerable".to_string(),
                cve: None,
                cwe: None,
                severity: crate::vulnerabilities::Severity::Info,
            }],
            ..Default::default()
        };

        let reconciled = scanner.reconcile_probe_status(&preflight, &results);

        assert!(reconciled.success);
        assert_eq!(reconciled.error_type, Some(ErrorType::Warning));
    }

    #[test]
    fn initialize_logs_safe_outcome_and_address_count() {
        let mut scanner = test_scanner();
        scanner.request.target = Some("private-target.test".to_string());
        scanner.request.ip = Some("8.8.8.8".to_string());

        let (result, output) = initialize_with_captured_logs(&scanner);
        result.expect("IP override initialization should succeed");
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();

        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["event_name"], "scanner.target.initialized");
        assert_eq!(event["fields"]["resolution_mode"], "ip_override");
        assert_eq!(event["fields"]["resolved_address_count"], 1);
        assert_eq!(event["fields"]["outcome"], "success");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("private-target.test"));
        assert!(!output.contains("8.8.8.8"));
    }

    #[test]
    fn initialize_logs_safe_error_without_target_data() {
        let mut scanner = test_scanner();
        scanner.request.target = None;

        let (result, output) = initialize_with_captured_logs(&scanner);
        assert!(result.is_err());
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();

        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "scanner.target.initialization_failed"
        );
        assert_eq!(event["fields"]["error_code"], "invalid_input");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("example.com"));
    }

    #[tokio::test]
    async fn initialize_preserves_explicit_cli_port_override() {
        let request = |target: &str| ScanRequest {
            target: Some(target.to_string()),
            port: Some(8443),
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        // A port written in the target that differs from --port is rejected
        // instead of being silently replaced.
        let conflict = Scanner::with_reporter(
            request("93.184.216.34:443"),
            Arc::new(SilentProgressReporter::new()),
        )
        .err()
        .expect("conflicting ports must be rejected")
        .to_string();
        assert!(
            conflict.contains("the target names port 443 but --port is 8443"),
            "{conflict}"
        );

        let scanner = Scanner::with_reporter(
            request("93.184.216.34"),
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("initialization should succeed");

        let target = scanner.get_target_owned();
        assert_eq!(target.hostname, "93.184.216.34");
        assert_eq!(target.port, 8443);
    }

    #[tokio::test]
    async fn initialize_keeps_ip_literals_when_custom_resolvers_are_configured() {
        let scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("8.8.8.8:8443".to_string()),
                network: crate::application::scan_request::ScanRequestNetwork {
                    resolvers: vec!["127.0.0.1".to_string()],
                    ..Default::default()
                },
                scan: ScanRequestScan {
                    prefs: crate::application::scan_request::ScanRequestPrefs {
                        probe_status: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("an IP literal should bypass custom DNS resolution");

        let target = scanner.get_target_owned();
        assert_eq!(target.hostname, "8.8.8.8");
        assert_eq!(target.port, 8443);
        assert_eq!(
            target.ip_addresses,
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn initialize_uses_ip_override_without_re_resolving_hostname() {
        let scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("example.com:443".to_string()),
                ip: Some("8.8.8.8".to_string()),
                scan: ScanRequestScan {
                    prefs: crate::application::scan_request::ScanRequestPrefs {
                        probe_status: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("initialization should succeed");

        let target = scanner.get_target_owned();
        assert_eq!(target.hostname, "example.com");
        assert_eq!(target.port, 443);
        assert_eq!(
            target.ip_addresses,
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn initialize_uses_starttls_default_port_when_target_has_no_port() {
        let scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("example.com".to_string()),
                ip: Some("8.8.8.8".to_string()),
                starttls: crate::application::scan_request::ScanRequestStarttls {
                    smtp: true,
                    ..Default::default()
                },
                scan: ScanRequestScan {
                    proto: crate::application::scan_request::ScanRequestProto {
                        enabled: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("initialization should succeed");

        assert_eq!(scanner.get_target_owned().port, 25);
    }

    #[tokio::test]
    async fn initialize_resolves_ip_literal_with_starttls_default_port() {
        let scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("93.184.216.34".to_string()),
                starttls: crate::application::scan_request::ScanRequestStarttls {
                    smtp: true,
                    ..Default::default()
                },
                scan: ScanRequestScan {
                    proto: crate::application::scan_request::ScanRequestProto {
                        enabled: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("an IP literal should initialize without DNS");

        let target = scanner.get_target_owned();
        assert_eq!(target.hostname, "93.184.216.34");
        assert_eq!(target.port, 25);
        assert_eq!(
            target.ip_addresses,
            vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn parse_port_override_prefers_explicit_port_and_ignores_embedded_port() {
        let smtp = ScanRequest {
            port: None,
            starttls: crate::application::scan_request::ScanRequestStarttls {
                smtp: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let explicit = ScanRequest {
            port: Some(8443),
            ..smtp.clone()
        };

        assert_eq!(
            Scanner::parse_port_override(&explicit, Some(443)),
            Some(8443)
        );
        assert_eq!(Scanner::parse_port_override(&smtp, Some(443)), None);
        assert_eq!(Scanner::parse_port_override(&smtp, None), Some(25));
        assert_eq!(
            Scanner::parse_port_override(&ScanRequest::default(), None),
            None
        );
    }

    #[tokio::test]
    async fn resolved_sni_uses_hostname_for_ip_override_scans() {
        let scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("example.com:443".to_string()),
                ip: Some("8.8.8.8".to_string()),
                scan: ScanRequestScan {
                    prefs: crate::application::scan_request::ScanRequestPrefs {
                        probe_status: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build");

        scanner
            .initialize()
            .await
            .expect("initialization should succeed");

        let target = scanner.get_target_owned();
        let (_request, sni_used, method) = scanner
            .request_with_effective_sni(&target)
            .await
            .expect("effective SNI should resolve");

        assert_eq!(sni_used.as_deref(), Some("example.com"));
        assert!(matches!(method, Some(SniMethod::Hostname)));
    }

    #[tokio::test]
    async fn resolved_sni_preserves_explicit_name_and_reports_custom_method() {
        let scanner = Scanner::new(ScanRequest {
            target: Some("192.0.2.1:443".to_string()),
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            tls: crate::application::scan_request::ScanRequestTls {
                sni_name: Some("service.example.test".to_string()),
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");

        let (sni, method) = scanner
            .resolve_effective_sni(&scanner.get_target_owned())
            .await
            .expect("explicit SNI should resolve");

        assert_eq!(sni.as_deref(), Some("service.example.test"));
        assert!(matches!(method, Some(SniMethod::Custom(name)) if name == "service.example.test"));
    }

    #[tokio::test]
    async fn resolved_sni_generates_random_name_when_requested_for_ip_target() {
        let scanner = Scanner::new(ScanRequest {
            target: Some("192.0.2.1:443".to_string()),
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            tls: crate::application::scan_request::ScanRequestTls {
                random_sni: true,
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");

        let (sni, method) = scanner
            .resolve_effective_sni(&scanner.get_target_owned())
            .await
            .expect("random SNI should resolve");

        assert!(sni.is_some_and(|name| !name.is_empty()));
        assert!(matches!(method, Some(SniMethod::Random)));
    }

    #[tokio::test]
    async fn resolved_sni_is_absent_for_ip_target_without_generation_options() {
        let scanner = Scanner::new(ScanRequest {
            target: Some("192.0.2.1:443".to_string()),
            scan: ScanRequestScan {
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");

        let (sni, method) = scanner
            .resolve_effective_sni(&scanner.get_target_owned())
            .await
            .expect("SNI resolution should succeed without a generated name");

        assert!(sni.is_none());
        assert!(method.is_none());
    }

    #[test]
    fn initialize_logs_invalid_ip_override_as_a_safe_failure() {
        let mut scanner = Scanner::with_reporter(
            ScanRequest {
                target: Some("example.test:443".to_string()),
                ip: Some("8.8.8.8".to_string()),
                scan: ScanRequestScan {
                    prefs: crate::application::scan_request::ScanRequestPrefs {
                        probe_status: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(SilentProgressReporter::new()),
        )
        .expect("scanner should build with a valid IP override");
        scanner.request.ip = Some("not-an-ip".to_string());

        let (result, output) = initialize_with_captured_logs(&scanner);
        assert!(result.is_err());

        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "scanner.target.initialization_failed"
        );
        assert_eq!(event["fields"]["operation"], "resolve_target");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert_eq!(event["fields"]["error_code"], "invalid_input");
        assert!(!output.contains("not-an-ip"));
    }

    #[test]
    fn finalization_calculates_rating_and_reconciles_preflight_metadata() {
        let scanner = Scanner::new(ScanRequest {
            target: Some("example.com:443".to_string()),
            scan: ScanRequestScan {
                scope: crate::application::scan_request::ScanRequestScope {
                    full: true,
                    ..Default::default()
                },
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    probe_status: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("scanner should build");
        let preflight = Some(PreflightCapture {
            probe_status: ProbeStatus::success(Duration::from_millis(7)),
            pre_handshake: None,
        });

        let results = scanner.finalize_scan_results(
            ScanResults::default(),
            Instant::now() - Duration::from_millis(1),
            &preflight,
        );

        assert!(results.rating.is_some());
        assert!(results.scan_time_ms >= 1);
        assert_eq!(
            results.scan_metadata.probe_status.connection_time_ms,
            Some(7)
        );
        assert!(!results.scan_metadata.pre_handshake_used);
    }

    /// `--probe-status` behind `--proxy` must probe through the proxy: a
    /// direct connect bypasses the user's proxy (revealing the scanning
    /// host's address) and reports targets only the proxy can reach as down.
    #[tokio::test]
    async fn connectivity_probe_goes_through_the_configured_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0_u8; 512];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "client closed before finishing CONNECT");
                request.extend_from_slice(&chunk[..read]);
            }
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let scanner = test_scanner();
        // 192.0.2.0/24 (TEST-NET-1) is never routed: only the proxy reaches it.
        scanner.set_target(
            Target::with_ips(
                "proxied.example.test".to_string(),
                443,
                vec!["192.0.2.1".parse().unwrap()],
            )
            .unwrap(),
        );

        let status = network_runtime::scope_proxy(Some(format!("127.0.0.1:{proxy_port}")), async {
            Ok(scanner.probe_connectivity(Duration::from_secs(2)).await)
        })
        .await
        .unwrap();

        assert!(status.success, "{status:?}");
        assert!(server.await.unwrap().starts_with("CONNECT 192.0.2.1:443 "));
    }
}
