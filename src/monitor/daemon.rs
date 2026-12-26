// Monitoring Daemon - Main orchestration

use crate::Result;
use crate::application::scan_request::ScanRequestNetwork;
use crate::certificates::parser::{CertificateInfo, CertificateParser};
use crate::certificates::validator::parse_cert_date;
use crate::ct_logs::{CtEntrySink, CtLogEntry};
use crate::monitor::alerts::{Alert, AlertDetails, AlertManager};
use crate::monitor::config::MonitorConfig;
use crate::monitor::detector::ChangeDetector;
use crate::monitor::inventory::{AddressCertificate, CertificateInventory, MonitoredDomain};
use crate::monitor::scheduler::SchedulingEngine;
use crate::monitor::validation::{MonitorValidation, ServedCertificate, validate_served_chain};
use crate::security::input_validation::looks_like_dotted_ip_literal;
use crate::security::validate_hostname;
use crate::utils::network::Target;
use chrono::Utc;
use futures::StreamExt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::time::interval;

/// Certificate fetches run at once for the addresses of one monitored domain.
const MAX_CONCURRENT_ADDRESS_FETCHES: usize = 4;

/// TCP connect timeout of the address-family reachability probe.
const ADDRESS_FAMILY_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The scan-failure text for the addresses whose certificate could not be
/// retrieved.
fn fetch_failure_message(failures: &[(IpAddr, crate::TlsError)], address_count: usize) -> String {
    match failures {
        [(_, error)] if address_count == 1 => format!("Failed to retrieve certificate: {error}"),
        _ => format!(
            "Failed to retrieve certificate from {} of {address_count} addresses: {}",
            failures.len(),
            failures
                .iter()
                .map(|(address, error)| format!("{address}: {error}"))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
}

/// The validation-failure reason for the addresses whose certificate clients
/// reject.
fn validation_failure_reason(rejected: &[(IpAddr, &[String])], address_count: usize) -> String {
    match rejected {
        [(_, problems)] if address_count == 1 => problems.join("; "),
        _ => format!(
            "{} of {address_count} addresses serve a certificate clients reject: {}",
            rejected.len(),
            rejected
                .iter()
                .map(|(address, problems)| format!("{address}: {}", problems.join(", ")))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
}

/// The certificate a scanned address is compared against: its own baseline,
/// or, for an address not seen before, nothing when it serves a certificate
/// the domain is already known to serve, else the most recent known one (a
/// host that moved to a new address with a new certificate still alerts).
fn change_baseline(
    state: &MonitoredDomain,
    current: &AddressCertificate,
    detector: &ChangeDetector,
) -> Option<CertificateInfo> {
    if let Some(own) = state.address_certificate(current.address) {
        return Some(own.clone());
    }
    let mut known = state
        .address_certificates
        .iter()
        .map(|entry| &entry.certificate)
        .chain(state.last_certificate.as_ref());
    if known.clone().any(|certificate| {
        detector
            .detect_changes(certificate, &current.certificate)
            .is_empty()
    }) {
        return None;
    }
    known.next().cloned()
}

#[cfg(unix)]
fn map_signal_setup<T>(result: std::io::Result<T>, signal: &str) -> Result<T> {
    result.map_err(|_| crate::TlsError::Other(format!("Failed to set up {signal} handler")))
}

/// Main monitoring daemon
pub struct MonitorDaemon {
    config: MonitorConfig,
    inventory: Arc<Mutex<CertificateInventory>>,
    scheduler: Arc<Mutex<SchedulingEngine>>,
    alert_manager: Arc<AlertManager>,
    detector: Arc<ChangeDetector>,
    running: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    scan_semaphore: Arc<Semaphore>,
    target_network: Arc<ScanRequestNetwork>,
    validation: Arc<MonitorValidation>,
    /// Set once CT discovery has met a full inventory (warned once).
    ct_inventory_full: AtomicBool,
}

#[async_trait::async_trait]
trait MonitoredCertificateClient: Send + Sync {
    async fn parse_target(&self, identifier: &str) -> Result<Target>;
    /// The leaf one address serves and why clients would reject its chain.
    async fn fetch_certificate(&self, target: Target) -> Result<ServedCertificate>;
}

/// Resolves monitored targets with the network settings of a scan: custom
/// `--resolvers`, the `-4`/`-6` family filter, and the private-address
/// opt-ins (`--allow-private` admits every address, `--allow-cidr` addresses
/// inside its ranges, and everything else stays SSRF-checked).
struct DefaultMonitoredCertificateClient<'a> {
    network: &'a ScanRequestNetwork,
    validation: &'a MonitorValidation,
}

#[async_trait::async_trait]
impl MonitoredCertificateClient for DefaultMonitoredCertificateClient<'_> {
    async fn parse_target(&self, identifier: &str) -> Result<Target> {
        let mut target = self.network.resolve_target(identifier, None).await?;
        // Every address is checked; a family this host cannot reach at all
        // would only add a timeout per address and a scan failure per check.
        crate::scanner::address_family::drop_unreachable_address_family(
            &mut target,
            ADDRESS_FAMILY_PROBE_TIMEOUT,
        )
        .await;
        Ok(target)
    }

    async fn fetch_certificate(&self, target: Target) -> Result<ServedCertificate> {
        let validator = self.validation.validator(&target.hostname)?;
        let chain = CertificateParser::new(target)
            .get_certificate_chain()
            .await?;
        let fetcher = crate::certificates::aia::HttpIssuerFetcher {
            timeout: crate::certificates::aia::AIA_FETCH_TIMEOUT,
        };
        validate_served_chain(&validator, chain, &fetcher, self.validation.revocation()).await
    }
}

impl MonitorDaemon {
    fn log_certificate_fetch_failed(error: &crate::TlsError, duration_ms: u64) {
        #[rustfmt::skip]
        tracing::error!(event_name = "monitor.certificate_fetch.failed", error_type = "TlsError", error_code = error.observability_code(), duration_ms, outcome = "failed", "Failed to fetch monitored certificate");
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn log_scan_cycle_failed(error: &crate::TlsError) {
        #[rustfmt::skip]
        tracing::error!(event_name = "monitor.scan_cycle.failed", error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Monitoring scan cycle failed");
    }

    fn log_scan_cycle_result(result: Result<()>) {
        if let Err(error) = result {
            Self::log_scan_cycle_failed(&error);
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn log_domain_scan_failed(error: &crate::TlsError) {
        #[rustfmt::skip]
        tracing::error!(event_name = "monitor.domain_scan.failed", error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Domain scan failed");
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn log_domain_scan_task_failed(error: &tokio::task::JoinError) {
        let error_code = if error.is_cancelled() {
            "cancelled"
        } else {
            // JoinError is either cancelled or panicked.
            "panic"
        };
        #[rustfmt::skip]
        tracing::error!(event_name = "monitor.domain_scan.task_failed", error_type = "JoinError", error_code, outcome = "failed", "Domain scan task failed");
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn log_scan_task_result(result: std::result::Result<Result<()>, tokio::task::JoinError>) {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => Self::log_domain_scan_failed(&error),
            Err(error) => Self::log_domain_scan_task_failed(&error),
        }
    }

    /// Create new monitoring daemon
    pub async fn new(config: MonitorConfig) -> Result<Self> {
        let started = Instant::now();
        if let Err(error) = config.validate() {
            #[rustfmt::skip]
            tracing::warn!(event_name = "monitor.initialization.failed", stage = "configuration_validation", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Monitoring daemon initialization failed");
            return Err(error);
        }
        if config.monitor.database_url.is_some() {
            // Never log the URL itself: it usually carries a password.
            #[rustfmt::skip]
            tracing::warn!(event_name = "monitor.configuration.field_ignored", field = "monitor.database_url", outcome = "ignored", "monitor.database_url is not used: monitoring state is kept in memory only");
        }
        let max_concurrent = config.monitor.max_concurrent_scans;
        let alert_manager = match AlertManager::from_config(&config).await {
            Ok(alert_manager) => Arc::new(alert_manager),
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "monitor.initialization.failed", stage = "alert_manager", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Monitoring daemon initialization failed");
                return Err(error);
            }
        };

        Ok(Self {
            config,
            inventory: Arc::new(Mutex::new(CertificateInventory::new())),
            scheduler: Arc::new(Mutex::new(SchedulingEngine::new())),
            alert_manager,
            detector: Arc::new(ChangeDetector::new()),
            running: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
            scan_semaphore: Arc::new(Semaphore::new(max_concurrent)),
            target_network: Arc::new(ScanRequestNetwork::default()),
            validation: Arc::new(MonitorValidation::default()),
            ct_inventory_full: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    pub(crate) fn target_network(&self) -> &ScanRequestNetwork {
        &self.target_network
    }

    /// Resolve and connect to the monitored targets with these network
    /// settings (`-4`/`-6`, `--resolvers`, `--allow-private`, `--allow-cidr`).
    pub fn with_target_network(mut self, network: ScanRequestNetwork) -> Self {
        self.target_network = Arc::new(network);
        self
    }

    /// Validate the served certificates with these trust settings
    /// (`--add-ca`). An unreadable CA path is an error here, at startup,
    /// rather than a scan failure on every check.
    pub fn with_validation(mut self, validation: MonitorValidation) -> Result<Self> {
        validation.validator("")?;
        self.validation = Arc::new(validation);
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn validation(&self) -> &MonitorValidation {
        &self.validation
    }

    /// Whether `--allow-private` / `--allow-cidr` admit private targets.
    pub fn permits_private_targets(&self) -> bool {
        self.target_network.permits_private_resolution()
    }

    /// Load domains from file
    pub async fn load_domains(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let mut inventory = self.inventory.lock().await;
        inventory.set_allow_private_hostnames(self.permits_private_targets());
        inventory.load_from_file(path, self.config.monitor.default_interval_seconds)?;
        // The file format has no per-domain thresholds, so apply the configured
        // ones; otherwise the [thresholds] config section would be ignored.
        inventory.apply_default_thresholds(&(&self.config.monitor.thresholds).into());
        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.inventory.loaded", domains = inventory.len(), "Monitoring inventory loaded");
        Ok(())
    }

    /// Add a single domain, applying the configured alert thresholds.
    pub async fn add_domain(&self, mut domain: MonitoredDomain) -> Result<()> {
        let started = Instant::now();
        domain.alert_thresholds = (&self.config.monitor.thresholds).into();
        let mut inventory = self.inventory.lock().await;
        inventory.set_allow_private_hostnames(self.permits_private_targets());
        inventory.add_domain(domain)?;
        let inventory_domains = inventory.len();
        drop(inventory);

        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.inventory.domain_added", operation = "add_monitored_domain", inventory_domains, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "added", "Monitored domain added to inventory");
        Ok(())
    }

    /// Add newly observed CT names to the monitored inventory.
    ///
    /// Discovery is opt-in: an empty suffix allowlist accepts no CT names.
    pub async fn ingest_ct_entry(&self, entry: &CtLogEntry) -> Result<usize> {
        let suffixes: Vec<String> = self
            .config
            .monitor
            .ct_discovery_suffixes
            .iter()
            .map(|suffix| suffix.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        if suffixes.is_empty() {
            return Ok(0);
        }

        let started = Instant::now();
        // An allowlist entry that is an IP address admits exactly that
        // address from an iPAddress SAN (or a CN/dNSName spelling one).
        let allowlisted_ips: Vec<std::net::IpAddr> = suffixes
            .iter()
            .filter_map(|suffix| suffix.parse().ok())
            .collect();
        let mut names = std::collections::BTreeSet::new();
        if let Some(common_name) = &entry.certificate.subject_cn {
            names.insert(common_name.clone());
        }
        names.extend(entry.certificate.subject_an.iter().cloned());
        names.extend(entry.certificate.ip_addresses.iter().cloned());

        let mut inventory = self.inventory.lock().await;
        inventory.set_allow_private_hostnames(self.permits_private_targets());
        let mut added = 0;
        let mut private_skipped = 0;
        for raw_name in names {
            let name = raw_name
                .trim()
                .trim_end_matches('.')
                .strip_prefix("*.")
                .unwrap_or(raw_name.trim().trim_end_matches('.'))
                .to_ascii_lowercase();
            let name = match name.parse::<std::net::IpAddr>() {
                Ok(address) if allowlisted_ips.contains(&address) => address.to_string(),
                Ok(_) => continue,
                Err(_)
                    if name.is_empty()
                        || looks_like_dotted_ip_literal(&name)
                        || validate_hostname(&name).is_err()
                        || !suffixes.iter().any(|suffix| {
                            name == *suffix || name.ends_with(&format!(".{suffix}"))
                        }) =>
                {
                    continue;
                }
                Err(_) => name,
            };
            if inventory.get_domain(&name).is_some() {
                continue;
            }
            // A private name is skipped like any other name the monitor
            // cannot check, so the certificate's other names are still added.
            if inventory.rejects_private_hostname(&name) {
                private_skipped += 1;
                continue;
            }
            if inventory.is_full() {
                if !self.ct_inventory_full.swap(true, Ordering::Relaxed) {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "monitor.inventory.ct_discovery_full", domains = inventory.len(), outcome = "not_added", "Monitoring inventory is full; CT-discovered names are no longer added");
                }
                break;
            }
            let mut domain = MonitoredDomain::new(name, 443)
                .with_interval(self.config.monitor.default_interval_seconds);
            domain.alert_thresholds = (&self.config.monitor.thresholds).into();
            inventory.add_domain(domain)?;
            added += 1;
        }

        if private_skipped > 0 {
            #[rustfmt::skip]
            tracing::debug!(event_name = "monitor.inventory.ct_private_skipped", operation = "allowlisted_ct_entry", skipped = private_skipped, outcome = "not_added", "Private CT names skipped without --allow-private/--allow-cidr");
        }
        if added > 0 {
            #[rustfmt::skip]
            tracing::info!(event_name = "monitor.inventory.ct_discovered", operation = "allowlisted_ct_entry", added, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "updated", "Allowlisted CT names added to monitoring inventory");
        }

        Ok(added)
    }

    /// Start the monitoring daemon
    pub async fn start(&self) -> Result<()> {
        self.start_with_signal_setup(Self::setup_signal_handlers)
            .await
    }

    /// Signal registration is a plain function pointer so the shipped
    /// registration and the failure injected by tests share one code path.
    async fn start_with_signal_setup(
        &self,
        setup_signal_handlers: fn(&Self) -> Result<()>,
    ) -> Result<()> {
        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.starting", "Certificate monitoring daemon starting");

        self.running.store(true, Ordering::SeqCst);

        // Setup signal handlers
        let started = Instant::now();
        if let Err(error) = setup_signal_handlers(self) {
            self.running.store(false, Ordering::SeqCst);
            #[rustfmt::skip]
            tracing::error!(event_name = "monitor.start.failed", operation = "register_signal_handlers", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Certificate monitoring daemon failed to start");
            return Err(error);
        }

        // Log configuration
        let inventory = self.inventory.lock().await;
        let enabled_count = inventory.enabled_domains().len();
        drop(inventory);

        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.inventory.ready", domains = enabled_count, "Monitoring inventory ready");
        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.configuration.loaded", alert_channels = ?self.config.enabled_channels(), concurrency = self.config.monitor.max_concurrent_scans, "Monitoring configuration loaded");
        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.started", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "running", "Certificate monitoring daemon started");

        // Main monitoring loop
        let mut tick_interval = interval(crate::constants::MONITOR_POLL_INTERVAL);

        loop {
            tokio::select! {
                _ = tick_interval.tick() => {}
                _ = self.shutdown_notify.notified() => {}
            }

            if !self.running.load(Ordering::SeqCst) {
                break;
            }

            Self::log_scan_cycle_result(self.run_scan_cycle().await);
        }

        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.stopped", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "stopped", "Certificate monitoring daemon stopped");
        Ok(())
    }

    /// Stop the daemon
    pub fn stop(&self) {
        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.shutdown_requested", "Monitoring shutdown requested");
        self.running.store(false, Ordering::SeqCst);
        self.shutdown_notify.notify_one();
    }

    /// Run a single scan cycle
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn run_scan_cycle(&self) -> Result<()> {
        let cycle_started = std::time::Instant::now();
        let inventory = self.inventory.lock().await;
        let enabled_domains = inventory.enabled_domains();

        if enabled_domains.is_empty() {
            return Ok(());
        }

        // Clone domains that need scanning (necessary for async task ownership)
        let domains_to_check: Vec<MonitoredDomain> = enabled_domains.into_iter().cloned().collect();
        drop(inventory);

        // Get domains due for scanning and mark them in-progress atomically
        // to prevent concurrent scan cycles from picking up the same domains
        let mut scheduler = self.scheduler.lock().await;
        let due_domains = scheduler.get_domains_to_scan(&domains_to_check);
        for domain in &due_domains {
            scheduler.mark_scan_in_progress(domain);
        }
        let due_count = due_domains.len();
        drop(scheduler);

        if due_count == 0 {
            return Ok(());
        }

        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.scan_cycle.started", domains = due_count, "Monitoring scan cycle started");

        // Scan domains concurrently (limited by semaphore)
        // Acquire permits BEFORE spawning tasks to truly limit concurrency.
        // This ensures no more than max_concurrent_scans run simultaneously.
        let mut tasks = Vec::new();

        for domain in due_domains {
            let domain_clone = domain.clone();
            let inventory_clone = Arc::clone(&self.inventory);
            let alert_manager_clone = Arc::clone(&self.alert_manager);
            let detector_clone = Arc::clone(&self.detector);
            let semaphore_clone = Arc::clone(&self.scan_semaphore);
            let network_clone = Arc::clone(&self.target_network);
            let validation_clone = Arc::clone(&self.validation);

            let task = crate::utils::task::spawn_with_current_span(async move {
                // Acquire semaphore permit - abort scan if semaphore is closed
                let _permit = match semaphore_clone.acquire().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        #[rustfmt::skip]
                        tracing::warn!(event_name = "monitor.scan.skipped", error_type = "semaphore_closed", outcome = "skipped", "Skipping monitoring scan");
                        return Ok(());
                    }
                };

                Self::scan_domain_with_fetcher(
                    &domain_clone,
                    inventory_clone,
                    alert_manager_clone,
                    detector_clone,
                    &DefaultMonitoredCertificateClient {
                        network: &network_clone,
                        validation: &validation_clone,
                    },
                )
                .await
            });

            tasks.push((domain, task));
        }

        // Wait for all scans to complete
        for (domain, task) in tasks {
            Self::log_scan_task_result(task.await);

            // Always clear in-progress and schedule next scan
            // (on failure, this allows the domain to be retried next cycle)
            let mut scheduler = self.scheduler.lock().await;
            scheduler.mark_scan_completed(domain)?;
        }

        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.scan_cycle.completed", domains = due_count, duration_ms = u64::try_from(cycle_started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "complete", "Monitoring scan cycle completed");

        Ok(())
    }

    /// Scan a single domain (static method for async task)
    async fn scan_domain_with_fetcher(
        domain: &MonitoredDomain,
        inventory: Arc<Mutex<CertificateInventory>>,
        alert_manager: Arc<AlertManager>,
        detector: Arc<ChangeDetector>,
        fetcher: &dyn MonitoredCertificateClient,
    ) -> Result<()> {
        let identifier = domain.identifier();
        let scan_started = std::time::Instant::now();

        #[rustfmt::skip]
        tracing::debug!(event_name = "monitor.domain_scan.started", "Domain scan started");

        // Parse target
        let target = match fetcher.parse_target(&identifier).await {
            Ok(t) => t,
            Err(e) => {
                #[rustfmt::skip]
                tracing::error!(event_name = "monitor.target_validation.failed", error_type = "target_validation", error_code = e.observability_code(), duration_ms = u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "failed", "Monitoring target validation failed");

                let alert = Alert::scan_failure(
                    identifier.clone(),
                    format!("Failed to parse target: {}", e),
                );

                // AlertManager logs per-channel failures; don't duplicate them here.
                let _ = alert_manager.send_alert(&alert).await;

                return Ok(());
            }
        };

        // Fetch the certificate of every resolved address: behind a load
        // balancer or CDN the addresses can serve different certificates, and
        // a single-address check would compare whichever backend DNS listed
        // first against whichever one it listed last time.
        let fetched = Self::fetch_address_certificates(fetcher, &target).await;
        let address_count = fetched.len();
        let mut scanned = Vec::with_capacity(address_count);
        let mut failures = Vec::new();
        let mut rejected = Vec::new();
        // Dedup keys of the conditions this check still raises; the others
        // that were alerted are resolved once every address was checked.
        let mut active = Vec::new();
        for (address, result) in fetched {
            match result {
                Ok(served) => {
                    if !served.validation_problems.is_empty() {
                        rejected.push((address, served.leaf.clone(), served.validation_problems));
                    }
                    scanned.push(AddressCertificate {
                        address,
                        certificate: served.leaf,
                    });
                }
                Err(error) => {
                    Self::log_certificate_fetch_failed(
                        &error,
                        u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                    failures.push((address, error));
                }
            }
        }

        // Send scan failure alert if any monitoring threshold is enabled
        if !failures.is_empty()
            && (domain.alert_thresholds.on_change
                || domain.alert_thresholds.expiry_1d
                || domain.alert_thresholds.expiry_7d
                || domain.alert_thresholds.expiry_14d
                || domain.alert_thresholds.expiry_30d
                || domain.alert_thresholds.on_validation_failure)
        {
            let alert = Alert::scan_failure(
                identifier.clone(),
                fetch_failure_message(&failures, address_count),
            );
            active.push(alert.dedup_key());

            // AlertManager logs per-channel failures; don't duplicate them here.
            let _ = alert_manager.send_alert(&alert).await;
        }

        if !rejected.is_empty() {
            #[rustfmt::skip]
            tracing::info!(event_name = "monitor.certificate_validation.failed", rejected_addresses = rejected.len(), addresses = address_count, outcome = "rejected", "Served certificate fails validation");
        }
        if let Some((_, leaf, _)) = rejected.first()
            && domain.alert_thresholds.on_validation_failure
        {
            let reasons: Vec<(IpAddr, &[String])> = rejected
                .iter()
                .map(|(address, _, problems)| (*address, problems.as_slice()))
                .collect();
            let alert = Alert::validation_failure(
                identifier.clone(),
                validation_failure_reason(&reasons, address_count),
                AlertDetails {
                    certificate_serial: Some(leaf.serial_number.clone()),
                    certificate_issuer: Some(leaf.issuer.clone()),
                    certificate_expiry: Some(leaf.not_after.clone()),
                    previous_serial: None,
                    scan_time: Utc::now(),
                },
            );
            active.push(alert.dedup_key());

            // AlertManager logs per-channel failures; don't duplicate them here.
            let _ = alert_manager.send_alert(&alert).await;
        }

        // Expiry alerts follow the certificate that expires first: a client
        // can land on any of the addresses.
        let Some(earliest_expiry) = scanned
            .iter()
            .min_by_key(|entry| parse_cert_date(&entry.certificate.not_after))
            .map(|entry| entry.certificate.clone())
        else {
            return Ok(());
        };

        // Baselines from inventory (brief lock)
        let state = {
            let inventory_guard = inventory.lock().await;
            inventory_guard.get_domain(&identifier).cloned()
        };

        // Detect changes per address and send alerts WITHOUT holding the
        // lock. If a change alert cannot be delivered, that address keeps its
        // previous baseline so the next scan detects the change again and
        // retries, instead of losing it.
        let mut retained_baseline = false;
        let mut baselines = Vec::with_capacity(scanned.len());
        for entry in scanned {
            let previous = state
                .as_ref()
                .and_then(|state| change_baseline(state, &entry, &detector));
            let delivered = match previous {
                Some(previous) => {
                    Self::report_certificate_change(
                        &identifier,
                        domain,
                        &previous,
                        &entry,
                        &detector,
                        &alert_manager,
                    )
                    .await
                }
                None => true,
            };
            if delivered {
                baselines.push(entry);
            } else {
                retained_baseline = true;
            }
        }

        // Check expiry warnings (don't propagate alert errors to avoid skipping inventory update)
        if let Err(error) = Self::check_expiry_warnings(
            &identifier,
            &earliest_expiry,
            &domain.alert_thresholds,
            &alert_manager,
            &mut active,
        )
        .await
        {
            #[rustfmt::skip]
            tracing::error!(event_name = "monitor.expiry_check.failed", error_type = "expiry_check", error_code = error.observability_code(), "Failed to check certificate expiry");
        }

        // Re-acquire lock to update inventory
        let mut inventory_guard = inventory.lock().await;
        if let Some(domain_mut) = inventory_guard.get_domain_mut(&identifier) {
            let last_certificate = if retained_baseline {
                domain_mut.last_certificate.take()
            } else {
                Some(earliest_expiry)
            };
            domain_mut.update_scan(last_certificate);
            domain_mut.record_address_certificates(baselines);
        }
        drop(inventory_guard);

        // A check that missed an address cannot tell its conditions cleared.
        if failures.is_empty() {
            alert_manager.resolve_cleared(&identifier, &active).await;
        }

        #[rustfmt::skip]
        tracing::debug!(event_name = "monitor.domain_scan.completed", addresses = address_count, failed_addresses = failures.len(), duration_ms = u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "complete", "Domain scan completed");

        Ok(())
    }

    /// Fetch the leaf certificate of every address of `target`, in address
    /// order, with bounded concurrency.
    async fn fetch_address_certificates(
        fetcher: &dyn MonitoredCertificateClient,
        target: &Target,
    ) -> Vec<(IpAddr, Result<ServedCertificate>)> {
        futures::stream::iter(target.ip_addresses.iter().copied())
            .map(|address| async move {
                let single_address = Target {
                    hostname: target.hostname.clone(),
                    port: target.port,
                    ip_addresses: vec![address],
                };
                (address, fetcher.fetch_certificate(single_address).await)
            })
            .buffered(MAX_CONCURRENT_ADDRESS_FETCHES)
            .collect()
            .await
    }

    /// Alert on the changes between an address's baseline and the
    /// certificate it serves now. Returns false when a change alert was due
    /// but could not be delivered.
    async fn report_certificate_change(
        identifier: &str,
        domain: &MonitoredDomain,
        previous: &CertificateInfo,
        current: &AddressCertificate,
        detector: &ChangeDetector,
        alert_manager: &AlertManager,
    ) -> bool {
        let changes = detector.detect_changes(previous, &current.certificate);
        if changes.is_empty() {
            return true;
        }
        #[rustfmt::skip]
        tracing::info!(event_name = "monitor.certificate_changes.detected", changes = changes.len(), address = %current.address, "Certificate changes detected");
        if !domain.alert_thresholds.on_change {
            return true;
        }
        let details = AlertDetails {
            certificate_serial: Some(current.certificate.serial_number.clone()),
            certificate_issuer: Some(current.certificate.issuer.clone()),
            certificate_expiry: Some(current.certificate.not_after.clone()),
            previous_serial: Some(previous.serial_number.clone()),
            scan_time: Utc::now(),
        };
        let alert = Alert::certificate_change(identifier.to_string(), changes, details);

        // AlertManager logs per-channel failures; only note the retry here.
        if alert_manager.send_alert(&alert).await.is_err() {
            #[rustfmt::skip]
            tracing::warn!(event_name = "monitor.certificate_change.baseline_retained", address = %current.address, outcome = "retry_next_scan", "Certificate change alert not delivered; keeping the previous baseline");
            return false;
        }
        true
    }

    /// Check for expiry warnings
    async fn check_expiry_warnings(
        identifier: &str,
        cert: &CertificateInfo,
        thresholds: &crate::monitor::types::AlertThresholds,
        alert_manager: &AlertManager,
        active: &mut Vec<String>,
    ) -> Result<()> {
        let expiry = match parse_cert_date(&cert.not_after) {
            Some(dt) => dt,
            None => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "monitor.certificate_expiry.parse_failed", error_type = "certificate_expiry", "Failed to parse certificate expiry date");
                // Alert on unparseable date if expiry warnings are enabled
                if thresholds.expiry_1d
                    || thresholds.expiry_7d
                    || thresholds.expiry_14d
                    || thresholds.expiry_30d
                {
                    let alert = Alert::scan_failure(
                        identifier.to_string(),
                        format!(
                            "Certificate has unparseable expiry date: {}",
                            cert.not_after
                        ),
                    );
                    active.push(alert.dedup_key());
                    alert_manager.send_alert(&alert).await?;
                }
                return Ok(());
            }
        };

        let now = Utc::now();

        // Already expired certificates — generate critical alert (only if any expiry threshold enabled)
        if now > expiry {
            let any_expiry_threshold = thresholds.expiry_1d
                || thresholds.expiry_7d
                || thresholds.expiry_14d
                || thresholds.expiry_30d;
            if !any_expiry_threshold {
                return Ok(());
            }

            let days_remaining = -(now - expiry).num_days().max(1);

            let details = AlertDetails {
                certificate_serial: Some(cert.serial_number.clone()),
                certificate_issuer: Some(cert.issuer.clone()),
                certificate_expiry: Some(cert.not_after.clone()),
                previous_serial: None,
                scan_time: Utc::now(),
            };

            let alert = Alert::expiry_warning(identifier.to_string(), days_remaining, details);
            active.push(alert.dedup_key());
            alert_manager.send_alert(&alert).await?;
            return Ok(());
        }

        let days_remaining = (expiry - now).num_days();

        // Check thresholds with cumulative matching: each threshold covers its
        // full range so that enabling expiry_30d alerts for ALL certs expiring
        // within 30 days, not just those between 15-30 days.
        let should_alert = (days_remaining <= 1 && thresholds.expiry_1d)
            || (days_remaining <= 7 && thresholds.expiry_7d)
            || (days_remaining <= 14 && thresholds.expiry_14d)
            || (days_remaining <= 30 && thresholds.expiry_30d);

        if should_alert {
            let details = AlertDetails {
                certificate_serial: Some(cert.serial_number.clone()),
                certificate_issuer: Some(cert.issuer.clone()),
                certificate_expiry: Some(cert.not_after.clone()),
                previous_serial: None,
                scan_time: Utc::now(),
            };

            let alert = Alert::expiry_warning(identifier.to_string(), days_remaining, details);
            active.push(alert.dedup_key());
            alert_manager.send_alert(&alert).await?;
        }

        Ok(())
    }

    /// Setup signal handlers for graceful shutdown
    fn setup_signal_handlers(&self) -> Result<()> {
        let running = Arc::clone(&self.running);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);

        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};

            let mut sigterm = map_signal_setup(signal(SignalKind::terminate()), "SIGTERM")?;
            let mut sigint = map_signal_setup(signal(SignalKind::interrupt()), "SIGINT")?;

            crate::utils::task::spawn_with_current_span(async move {
                tokio::select! {
                    _ = sigterm.recv() => {
                        tracing::info!(event_name = "monitor.signal.received", signal = "SIGTERM");
                    }
                    _ = sigint.recv() => {
                        tracing::info!(event_name = "monitor.signal.received", signal = "SIGINT");
                    }
                }

                running.store(false, Ordering::SeqCst);
                shutdown_notify.notify_one();
            });
        }

        #[cfg(not(unix))]
        crate::utils::task::spawn_with_current_span(async move {
            if tokio::signal::ctrl_c().await.is_err() {
                tracing::error!(
                    event_name = "monitor.signal_handler.failed",
                    error_type = "signal_handler",
                    "Failed to set up Ctrl+C handler"
                );
            } else {
                tracing::info!(event_name = "monitor.signal.received", signal = "SIGINT");
            }

            running.store(false, Ordering::SeqCst);
            shutdown_notify.notify_one();
        });

        Ok(())
    }

    /// Get daemon statistics
    pub async fn stats(&self) -> DaemonStats {
        let inventory = self.inventory.lock().await;
        let scheduler = self.scheduler.lock().await;

        DaemonStats {
            total_domains: inventory.len(),
            enabled_domains: inventory.enabled_domains().len(),
            scheduled_scans: scheduler.scheduled_count(),
            alert_channels: self.alert_manager.channel_count(),
            running: self.running.load(Ordering::SeqCst),
        }
    }

    /// Test all alert channels
    pub async fn test_alerts(&self) -> Vec<(String, Result<()>)> {
        self.alert_manager.test_channels().await
    }
}

#[async_trait::async_trait]
impl CtEntrySink for MonitorDaemon {
    async fn handle_entry(&self, entry: &CtLogEntry) -> crate::ct_logs::Result<()> {
        self.ingest_ct_entry(entry).await.map(|_| ())
    }
}

/// Daemon statistics
#[derive(Debug, Clone)]
pub struct DaemonStats {
    pub total_domains: usize,
    pub enabled_domains: usize,
    pub scheduled_scans: usize,
    pub alert_channels: usize,
    pub running: bool,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::alerts::{AlertChannel, AlertType};
    use crate::monitor::detector::ChangeSeverity;
    use async_trait::async_trait;
    use std::io::Write;
    use std::sync::{Arc, Mutex as StdMutex};
    use tempfile::NamedTempFile;
    use tokio::sync::Mutex as TokioMutex;
    use tracing::instrument::WithSubscriber;

    #[derive(Clone)]
    struct CapturedOutput(Arc<StdMutex<Vec<u8>>>);

    struct CapturedOutputWriter(Arc<StdMutex<Vec<u8>>>);

    impl Write for CapturedOutputWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedOutputWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedOutputWriter(self.0.clone())
        }
    }

    #[derive(Clone, Default)]
    struct RecordingChannel {
        alerts: Arc<TokioMutex<Vec<Alert>>>,
    }

    struct FailingChannel;

    #[async_trait]
    impl AlertChannel for RecordingChannel {
        async fn send_alert(&self, alert: &Alert) -> Result<()> {
            self.alerts.lock().await.push(alert.clone());
            Ok(())
        }

        fn channel_name(&self) -> &str {
            "recording"
        }
    }

    #[async_trait]
    impl AlertChannel for FailingChannel {
        async fn send_alert(&self, _alert: &Alert) -> Result<()> {
            Err(crate::TlsError::Other("channel failed".to_string()))
        }

        fn channel_name(&self) -> &str {
            "failing"
        }
    }

    fn test_certificate(not_after: String) -> CertificateInfo {
        CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            serial_number: "123".to_string(),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after,
            ..Default::default()
        }
    }

    struct FixedCertificateClient {
        parse_error: bool,
        certificate: Option<CertificateInfo>,
    }

    #[async_trait]
    impl MonitoredCertificateClient for FixedCertificateClient {
        async fn parse_target(&self, identifier: &str) -> Result<Target> {
            if self.parse_error {
                return Err(crate::TlsError::Other("invalid test target".to_string()));
            }
            let (hostname, port) = identifier
                .rsplit_once(':')
                .and_then(|(hostname, port)| port.parse::<u16>().ok().map(|port| (hostname, port)))
                .ok_or_else(|| crate::TlsError::Other("invalid test target".to_string()))?;
            Ok(Target {
                hostname: hostname.to_string(),
                port,
                ip_addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            })
        }

        async fn fetch_certificate(&self, _target: Target) -> Result<ServedCertificate> {
            self.certificate
                .clone()
                .map(ServedCertificate::accepted)
                .ok_or_else(|| crate::TlsError::Other("certificate fetch failed".to_string()))
        }
    }

    fn ct_entry(subject_cn: Option<&str>, subject_an: &[&str]) -> CtLogEntry {
        CtLogEntry {
            log_source: "test-log".to_string(),
            index: 7,
            timestamp: Utc::now(),
            cert_type: crate::ct_logs::CertType::X509Certificate,
            certificate: crate::ct_logs::parser::Certificate {
                der: Vec::new(),
                subject_cn: subject_cn.map(str::to_string),
                subject_an: subject_an.iter().map(|name| (*name).to_string()).collect(),
                ip_addresses: Vec::new(),
                issuer_cn: Some("Test CA".to_string()),
                not_before: Utc::now(),
                not_after: Utc::now(),
                serial: "1".to_string(),
            },
        }
    }

    #[tokio::test]
    async fn test_daemon_creation() {
        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config).await;
        assert!(daemon.is_ok());
    }

    #[tokio::test]
    async fn empty_inventory_scan_cycle_returns_without_scheduling_work() {
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("default monitor configuration should initialize");

        daemon
            .run_scan_cycle()
            .await
            .expect("empty inventory should be a successful no-op");
    }

    #[tokio::test]
    async fn signal_setup_failure_resets_running_and_logs_diagnostic() {
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("default monitor configuration should initialize");
        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        let error = daemon
            .start_with_signal_setup(|_| {
                Err(crate::TlsError::Other(
                    "simulated signal setup error".into(),
                ))
            })
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect_err("signal registration failure should abort startup");

        assert!(error.to_string().contains("simulated signal setup error"));
        assert!(!daemon.running.load(Ordering::SeqCst));
        let output = String::from_utf8(output.lock().unwrap().clone())
            .expect("captured event should be UTF-8");
        let event: serde_json::Value = serde_json::from_str(output.lines().last().unwrap())
            .expect("startup failure event should be valid JSON");
        assert_eq!(event["level"], "ERROR");
        assert_eq!(event["fields"]["event_name"], "monitor.start.failed");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(event["fields"]["error_code"].is_string());
    }

    #[test]
    #[cfg(unix)]
    fn signal_registration_errors_keep_the_signal_name_in_diagnostics() {
        for signal in ["SIGTERM", "SIGINT"] {
            let error = map_signal_setup::<()>(
                Err(std::io::Error::other("simulated registration failure")),
                signal,
            )
            .expect_err("failed signal registration should be reported");

            assert_eq!(
                error.to_string(),
                format!("Failed to set up {signal} handler")
            );
        }
    }

    #[test]
    fn scan_cycle_failure_logs_safe_structured_diagnostic() {
        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            MonitorDaemon::log_scan_cycle_result(Err(crate::TlsError::Other(
                "private diagnostic detail".to_string(),
            )));
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "ERROR");
        assert_eq!(event["fields"]["event_name"], "monitor.scan_cycle.failed");
        assert_eq!(event["fields"]["error_type"], "TlsError");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(!output.contains("private diagnostic detail"));
    }

    #[tokio::test]
    async fn domain_scan_and_task_failures_log_safe_outcomes() {
        let cancelled = tokio::spawn(std::future::pending::<()>());
        cancelled.abort();
        let cancelled = cancelled
            .await
            .expect_err("aborted scan task should produce a join error");
        let panicked = tokio::spawn(async { panic!("private task detail") })
            .await
            .expect_err("panicked scan task should produce a join error");

        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            MonitorDaemon::log_scan_task_result(Ok(Ok(())));
            MonitorDaemon::log_scan_task_result(Ok(Err(crate::TlsError::Other(
                "private scan detail".to_string(),
            ))));
            MonitorDaemon::log_scan_task_result(Err(cancelled));
            MonitorDaemon::log_scan_task_result(Err(panicked));
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 3, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "monitor.domain_scan.failed"
        );
        assert_eq!(events[0]["fields"]["error_type"], "TlsError");
        assert_eq!(events[0]["fields"]["outcome"], "failed");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "monitor.domain_scan.task_failed"
        );
        assert_eq!(events[1]["fields"]["error_code"], "cancelled");
        assert_eq!(events[2]["fields"]["error_code"], "panic");
        assert!(!output.contains("private scan detail"));
        assert!(!output.contains("private task detail"));
    }

    #[tokio::test]
    async fn default_certificate_client_reports_local_handshake_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener should have an address");
        let peer = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("default certificate client should connect");
            drop(stream);
        });

        let network = ScanRequestNetwork::default();
        let client = DefaultMonitoredCertificateClient {
            network: &network,
            validation: &MonitorValidation::default(),
        };
        let target = Target {
            hostname: "127.0.0.1".to_string(),
            port: address.port(),
            ip_addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        };
        let error = client
            .fetch_certificate(target)
            .await
            .expect_err("closed TLS handshake should fail certificate retrieval");
        peer.await.expect("loopback peer should finish");
        assert!(!error.to_string().is_empty());
    }

    #[tokio::test]
    async fn monitored_scan_with_injected_certificate_updates_inventory() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let fetcher = FixedCertificateClient {
            parse_error: false,
            certificate: Some(test_certificate(
                (Utc::now() + chrono::Duration::days(90)).to_rfc3339(),
            )),
        };

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(AlertManager::new(1).expect("valid dedup window")),
            Arc::new(ChangeDetector::new()),
            &fetcher,
        )
        .await
        .expect("successful monitored scan should complete");

        let inventory = inventory.lock().await;
        let updated = inventory
            .get_domain("example.com:443")
            .expect("domain should remain in inventory");
        assert!(updated.last_scan.is_some());
        assert_eq!(
            updated
                .last_certificate
                .as_ref()
                .map(|cert| cert.serial_number.as_str()),
            Some("123")
        );
    }

    #[tokio::test]
    async fn monitored_scan_fetch_failure_sends_failure_alert_when_enabled() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds.on_change = true;
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));
        let fetcher = FixedCertificateClient {
            parse_error: false,
            certificate: None,
        };

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &fetcher,
        )
        .await
        .expect("certificate retrieval failure should be handled as a scan outcome");

        let alerts = recorded_alerts.lock().await;
        assert_eq!(alerts.len(), 1);
        assert!(matches!(
            alerts[0].alert_type,
            AlertType::ScanFailure { .. }
        ));
        assert!(
            inventory
                .lock()
                .await
                .get_domain("example.com:443")
                .is_some_and(|entry| entry.last_certificate.is_none())
        );
    }

    #[tokio::test]
    async fn monitored_scan_fetch_failure_skips_alert_when_all_thresholds_are_disabled() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds = crate::monitor::types::AlertThresholds {
            expiry_30d: false,
            expiry_14d: false,
            expiry_7d: false,
            expiry_1d: false,
            on_change: false,
            on_validation_failure: false,
        };
        let inventory = Arc::new(Mutex::new(CertificateInventory::new()));
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            inventory,
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: None,
            },
        )
        .await
        .expect("certificate retrieval failure should remain a handled outcome");

        assert!(recorded_alerts.lock().await.is_empty());
    }

    #[tokio::test]
    async fn monitored_scan_target_parse_failure_sends_safe_failure_alert() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: true,
                certificate: None,
            },
        )
        .await
        .expect("target parse failures should become scan outcomes");

        let alerts = recorded_alerts.lock().await;
        assert_eq!(alerts.len(), 1);
        assert!(matches!(
            alerts[0].alert_type,
            AlertType::ScanFailure { .. }
        ));
        assert!(
            inventory
                .lock()
                .await
                .get_domain("example.com:443")
                .is_some_and(|entry| entry.last_scan.is_none())
        );
    }

    #[tokio::test]
    async fn monitored_scan_detects_certificate_changes_when_enabled() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds.on_change = true;
        let mut previous = test_certificate((Utc::now() + chrono::Duration::days(90)).to_rfc3339());
        previous.serial_number = "old-serial".to_string();
        domain.last_certificate = Some(previous);
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: Some(test_certificate(
                    (Utc::now() + chrono::Duration::days(90)).to_rfc3339(),
                )),
            },
        )
        .await
        .expect("certificate change scan should complete");

        let alerts = recorded_alerts.lock().await;
        assert_eq!(alerts.len(), 1);
        assert!(matches!(
            alerts[0].alert_type,
            AlertType::CertificateChange { .. }
        ));
        assert_eq!(
            inventory
                .lock()
                .await
                .get_domain("example.com:443")
                .and_then(|entry| entry.last_certificate.as_ref())
                .map(|certificate| certificate.serial_number.as_str()),
            Some("123")
        );
    }

    #[tokio::test]
    async fn undelivered_change_alert_keeps_the_previous_baseline_for_a_retry() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds.on_change = true;
        let mut previous = test_certificate((Utc::now() + chrono::Duration::days(90)).to_rfc3339());
        previous.serial_number = "old-serial".to_string();
        domain.last_certificate = Some(previous);
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(FailingChannel));
        let output = CapturedOutput(Arc::new(StdMutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: Some(test_certificate(
                    (Utc::now() + chrono::Duration::days(90)).to_rfc3339(),
                )),
            },
        )
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await
        .expect("an undelivered alert should not fail the scan");

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(output.lines().any(|line| {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            event["fields"]["event_name"] == "monitor.certificate_change.baseline_retained"
                && event["level"] == "WARN"
        }));

        let inventory = inventory.lock().await;
        let entry = inventory
            .get_domain("example.com:443")
            .expect("domain stays monitored");
        assert!(entry.last_scan.is_some());
        assert_eq!(
            entry
                .last_certificate
                .as_ref()
                .map(|certificate| certificate.serial_number.as_str()),
            Some("old-serial")
        );
    }

    #[tokio::test]
    async fn monitored_scan_suppresses_change_alert_when_disabled() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds.on_change = false;
        let mut previous = test_certificate((Utc::now() + chrono::Duration::days(90)).to_rfc3339());
        previous.serial_number = "old-serial".to_string();
        domain.last_certificate = Some(previous);
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: Some(test_certificate(
                    (Utc::now() + chrono::Duration::days(90)).to_rfc3339(),
                )),
            },
        )
        .await
        .expect("a disabled change alert should not fail the scan");

        assert!(recorded_alerts.lock().await.is_empty());
        assert_eq!(
            inventory
                .lock()
                .await
                .get_domain("example.com:443")
                .and_then(|entry| entry.last_certificate.as_ref())
                .map(|certificate| certificate.serial_number.as_str()),
            Some("123")
        );
    }

    #[tokio::test]
    async fn monitored_scan_suppresses_change_alert_when_certificate_is_unchanged() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds.on_change = true;
        let certificate = test_certificate((Utc::now() + chrono::Duration::days(90)).to_rfc3339());
        domain.last_certificate = Some(certificate.clone());
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::new(Mutex::new(inventory)),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: Some(certificate),
            },
        )
        .await
        .expect("an unchanged certificate should complete without an alert");

        assert!(recorded_alerts.lock().await.is_empty());
    }

    #[tokio::test]
    async fn monitored_scan_does_not_restore_domain_removed_from_inventory() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::new(Mutex::new(CertificateInventory::new())),
            Arc::new(AlertManager::new(1).expect("valid dedup window")),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: Some(test_certificate(
                    (Utc::now() + chrono::Duration::days(90)).to_rfc3339(),
                )),
            },
        )
        .await
        .expect("a scan racing with removal should finish safely");
    }

    #[tokio::test]
    async fn monitored_scan_keeps_inventory_current_when_expiry_alert_fails() {
        let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
        domain.alert_thresholds.expiry_30d = true;
        let mut inventory = CertificateInventory::new();
        inventory
            .add_domain(domain.clone())
            .expect("test domain should be accepted");
        let inventory = Arc::new(Mutex::new(inventory));
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(FailingChannel));

        MonitorDaemon::scan_domain_with_fetcher(
            &domain,
            Arc::clone(&inventory),
            Arc::new(alert_manager),
            Arc::new(ChangeDetector::new()),
            &FixedCertificateClient {
                parse_error: false,
                certificate: Some(test_certificate("not-a-date".to_string())),
            },
        )
        .await
        .expect("expiry alert failure should not fail the scan");

        assert_eq!(
            inventory
                .lock()
                .await
                .get_domain("example.com:443")
                .and_then(|entry| entry.last_certificate.as_ref())
                .map(|certificate| certificate.serial_number.as_str()),
            Some("123")
        );
    }

    #[tokio::test]
    async fn test_alerts_reports_each_channel_result() {
        let mut daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("daemon should initialize");
        let alerts = Arc::get_mut(&mut daemon.alert_manager).expect("manager should be unique");
        alerts.add_channel(Box::new(RecordingChannel::default()));
        alerts.add_channel(Box::new(FailingChannel));

        let results = daemon.test_alerts().await;

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "recording");
        assert!(results[0].1.is_ok());
        assert_eq!(results[1].0, "failing");
        assert!(results[1].1.is_err());
    }

    #[tokio::test]
    async fn test_daemon_rejects_invalid_direct_config() {
        let mut config = MonitorConfig::default();
        config.monitor.max_concurrent_scans = 0;
        let output = CapturedOutput(Arc::new(StdMutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();

        let err = match MonitorDaemon::new(config)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
        {
            Ok(_) => panic!("invalid direct config should fail"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("max_concurrent_scans"));
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "monitor.initialization.failed"
        );
        assert_eq!(event["fields"]["stage"], "configuration_validation");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(event["fields"]["error_code"].is_string());
        assert!(event["fields"]["duration_ms"].is_number());
    }

    #[tokio::test]
    async fn test_alert_manager_initialization_failure_is_logged_safely() {
        let output = CapturedOutput(Arc::new(StdMutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();
        let mut config = MonitorConfig::default();
        config.monitor.deduplication.window_hours = u64::MAX;

        let result = MonitorDaemon::new(config)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;

        assert!(result.is_err());
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "monitor.initialization.failed"
        );
        assert_eq!(event["fields"]["stage"], "alert_manager");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(event["fields"]["error_code"].is_string());
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("18446744073709551615"));
    }

    #[tokio::test]
    async fn unused_database_url_is_reported_without_its_credentials() {
        let output = CapturedOutput(Arc::new(StdMutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();
        let mut config = MonitorConfig::default();
        config.monitor.database_url = Some("postgres://monitor:s3cret@db.example/monitor".into());

        MonitorDaemon::new(config)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("an ignored database_url must not stop the daemon");

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "monitor.configuration.field_ignored"
        );
        assert_eq!(event["fields"]["field"], "monitor.database_url");
        assert!(!output.contains("s3cret"));
    }

    #[tokio::test]
    async fn test_daemon_stats() {
        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");

        let stats = daemon.stats().await;
        assert_eq!(stats.total_domains, 0);
        assert_eq!(stats.enabled_domains, 0);
        assert!(!stats.running);
    }

    #[tokio::test]
    async fn test_start_logs_ready_before_started_and_stopped() {
        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>, Arc<Notify>);
        struct BufferWriter(Arc<std::sync::Mutex<Vec<u8>>>, Arc<Notify>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                self.1.notify_one();
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone(), self.1.clone())
            }
        }

        let daemon = Arc::new(
            MonitorDaemon::new(MonitorConfig::default())
                .await
                .expect("daemon should initialize"),
        );
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log_changed = Arc::new(Notify::new());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(Buffer(output.clone(), log_changed.clone()))
            .finish();
        let start_daemon = Arc::clone(&daemon);
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let start_task =
            tokio::spawn(async move { start_daemon.start().with_subscriber(dispatch).await });

        loop {
            let notified = log_changed.notified();
            if String::from_utf8(output.lock().unwrap().clone())
                .expect("valid JSON logs")
                .contains("monitor.started")
            {
                break;
            }
            tokio::time::timeout(std::time::Duration::from_secs(1), notified)
                .await
                .expect("daemon should reach its started event");
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        daemon.stop();
        tokio::time::timeout(std::time::Duration::from_secs(1), start_task)
            .await
            .expect("daemon should stop promptly")
            .expect("daemon task should join")
            .expect("daemon should stop successfully");
        assert!(!daemon.stats().await.running);

        let output = String::from_utf8(output.lock().unwrap().clone()).expect("valid JSON logs");
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("structured event"))
            .collect::<Vec<_>>();
        let event_names = events
            .iter()
            .map(|event| event["fields"]["event_name"].as_str().unwrap())
            .collect::<Vec<_>>();
        let ready_index = event_names
            .iter()
            .position(|name| *name == "monitor.inventory.ready")
            .expect("inventory should be ready");
        let started_index = event_names
            .iter()
            .position(|name| *name == "monitor.started")
            .expect("daemon should report started");
        let stopped_index = event_names
            .iter()
            .position(|name| *name == "monitor.stopped")
            .expect("daemon should report stopped");
        assert!(ready_index < started_index);
        assert!(started_index < stopped_index);
        assert_eq!(events[started_index]["fields"]["outcome"], "running");
        assert!(events[started_index]["fields"]["duration_ms"].is_number());
        assert_eq!(events[stopped_index]["fields"]["outcome"], "stopped");
        assert!(events[stopped_index]["fields"]["duration_ms"].is_number());
    }

    #[tokio::test]
    async fn test_add_domain() {
        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(Buffer(output.clone()))
            .finish();
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        daemon
            .add_domain(domain)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("test assertion should succeed");

        let stats = daemon.stats().await;
        assert_eq!(stats.total_domains, 1);

        let output = String::from_utf8(output.lock().unwrap().clone()).expect("valid JSON logs");
        let event: serde_json::Value =
            serde_json::from_str(output.trim()).expect("structured event");
        assert_eq!(event["level"], "INFO");
        assert_eq!(
            event["fields"]["event_name"],
            "monitor.inventory.domain_added"
        );
        assert_eq!(event["fields"]["operation"], "add_monitored_domain");
        assert_eq!(event["fields"]["inventory_domains"], 1);
        assert_eq!(event["fields"]["outcome"], "added");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("example.com"));
    }

    #[tokio::test]
    async fn test_ingest_ct_entry_is_allowlisted_and_deduplicated() {
        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes = vec!["example.com".to_string()];
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");
        let entry = ct_entry(Some("*.example.com"), &["api.example.com", "outside.test"]);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(Buffer(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);

        assert_eq!(
            daemon
                .ingest_ct_entry(&entry)
                .with_subscriber(dispatch.clone())
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            daemon
                .ingest_ct_entry(&entry)
                .with_subscriber(dispatch)
                .await
                .unwrap(),
            0
        );
        assert_eq!(daemon.stats().await.total_domains, 2);

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "monitor.inventory.ct_discovered"
        );
        assert_eq!(events[0]["fields"]["operation"], "allowlisted_ct_entry");
        assert_eq!(events[0]["fields"]["added"], 2);
        assert_eq!(events[0]["fields"]["outcome"], "updated");
        assert!(events[0]["fields"]["duration_ms"].is_number());
        assert!(!output.contains("example.com"));
        assert!(!output.contains("outside.test"));
    }

    #[tokio::test]
    async fn ct_discovery_follows_the_private_target_opt_in() {
        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes =
            vec!["internal".to_string(), "example.com".to_string()];
        let entry = ct_entry(Some("a.corp.internal"), &["z.example.com"]);

        // Without --allow-private a private name is skipped, and the other
        // names of the certificate are still added.
        let daemon = MonitorDaemon::new(config.clone()).await.unwrap();
        let added = daemon
            .ingest_ct_entry(&entry)
            .await
            .expect("a private CT name is skipped, not a sink failure");
        assert_eq!(added, 1);
        let inventory = daemon.inventory.lock().await;
        assert!(inventory.get_domain("z.example.com").is_some());
        assert!(inventory.get_domain("a.corp.internal").is_none());
        drop(inventory);

        // --allow-private admits it, as it does for --monitor-domain.
        let daemon = MonitorDaemon::new(config)
            .await
            .unwrap()
            .with_target_network(ScanRequestNetwork {
                allow_private: true,
                ..ScanRequestNetwork::default()
            });
        assert_eq!(daemon.ingest_ct_entry(&entry).await.unwrap(), 2);
        assert!(
            daemon
                .inventory
                .lock()
                .await
                .get_domain("a.corp.internal")
                .is_some()
        );
    }

    #[tokio::test]
    async fn ct_discovery_stops_at_a_full_inventory_and_warns_once() {
        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes = vec!["example.com".to_string()];
        let daemon = MonitorDaemon::new(config).await.unwrap();
        {
            let mut inventory = daemon.inventory.lock().await;
            let mut index = 0;
            while !inventory.is_full() {
                inventory
                    .add_domain(MonitoredDomain::new(
                        format!("host{index}.example.org"),
                        443,
                    ))
                    .unwrap();
                index += 1;
            }
        }
        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        for name in ["a.example.com", "b.example.com"] {
            let added = daemon
                .ingest_ct_entry(&ct_entry(Some(name), &[]))
                .with_subscriber(dispatch.clone())
                .await
                .expect("a full inventory is not a sink failure");
            assert_eq!(added, 0);
        }
        assert!(
            daemon
                .inventory
                .lock()
                .await
                .get_domain("a.example.com")
                .is_none()
        );

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "monitor.inventory.ct_discovery_full"
        );
        assert_eq!(events[0]["fields"]["outcome"], "not_added");
        assert!(!output.contains("example.com"));
    }

    #[tokio::test]
    async fn ct_discovery_is_disabled_without_suffix_allowlist() {
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("daemon should initialize");
        let entry = ct_entry(Some("example.com"), &[]);

        crate::ct_logs::CtEntrySink::handle_entry(&daemon, &entry)
            .await
            .expect("disabled CT discovery should be a successful no-op");

        assert_eq!(daemon.stats().await.total_domains, 0);
    }

    #[tokio::test]
    async fn ct_discovery_uses_allowlisted_sans_without_common_name() {
        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes = vec!["Example.COM.".to_string()];
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("daemon should initialize");
        let entry = ct_entry(None, &["API.Example.com.", "192.0.2.1", "outside.test"]);

        assert_eq!(
            daemon
                .ingest_ct_entry(&entry)
                .await
                .expect("allowlisted SAN should be ingested"),
            1
        );
        assert_eq!(daemon.stats().await.total_domains, 1);
    }

    #[tokio::test]
    async fn ct_discovery_matches_ip_address_sans_against_allowlisted_addresses() {
        // An IP-address certificate (no CN, iPAddress SANs only) is admitted
        // by an allowlisted address, compared as an address, not as text.
        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes = vec![
            "example.com".to_string(),
            "198.51.100.7".to_string(),
            "2001:DB8:0:0::1".to_string(),
        ];
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("daemon should initialize");
        let mut entry = ct_entry(None, &[]);
        entry.certificate.ip_addresses = vec![
            "198.51.100.7".to_string(),
            "2001:db8::1".to_string(),
            "203.0.113.9".to_string(),
        ];

        assert_eq!(
            daemon
                .ingest_ct_entry(&entry)
                .await
                .expect("allowlisted IP SANs should be ingested"),
            2
        );
        let inventory = daemon.inventory.lock().await;
        assert!(inventory.get_domain("198.51.100.7").is_some());
        assert!(inventory.get_domain("[2001:db8::1]:443").is_some());
        assert!(inventory.get_domain("203.0.113.9").is_none());
        drop(inventory);
        assert_eq!(daemon.stats().await.total_domains, 2);
    }

    #[tokio::test]
    async fn ct_ip_address_san_matches_an_existing_ip_inventory_target() {
        let mut config = MonitorConfig::default();
        config.monitor.ct_discovery_suffixes = vec!["2001:db8::1".to_string()];
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("daemon should initialize");
        daemon
            .add_domain(MonitoredDomain::new("2001:db8:0::1".to_string(), 443))
            .await
            .expect("IP target should be accepted");
        let mut entry = ct_entry(None, &[]);
        entry.certificate.ip_addresses = vec!["2001:db8::1".to_string()];

        assert_eq!(
            daemon
                .ingest_ct_entry(&entry)
                .await
                .expect("known IP target should be a no-op"),
            0
        );
        assert_eq!(daemon.stats().await.total_domains, 1);
    }

    #[tokio::test]
    async fn test_load_domains_updates_stats() -> Result<()> {
        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");

        let mut temp_file = NamedTempFile::new()?;
        writeln!(temp_file, "# Domains\nexample.com\nexample.org:8443 5m")?;

        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        daemon
            .load_domains(temp_file.path())
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await?;

        let output = String::from_utf8(output.lock().unwrap().clone())?;
        let event: serde_json::Value = serde_json::from_str(output.lines().next().unwrap())?;
        assert_eq!(event["fields"]["event_name"], "monitor.inventory.loaded");
        assert_eq!(event["fields"]["domains"], 2);

        let stats = daemon.stats().await;
        assert_eq!(stats.total_domains, 2);
        assert_eq!(stats.enabled_domains, 2);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_load_domains_does_not_pre_reject_non_utf8_path() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join(OsString::from_vec(vec![
            b'd', b'o', b'm', b'a', b'i', b'n', b's', 0xff, b'.', b't', b'x', b't',
        ]));

        let err = daemon
            .load_domains(&path)
            .await
            .expect_err("missing non-UTF-8 path should produce a filesystem error");

        assert!(!err.to_string().contains("Invalid domains file path"));
    }

    #[tokio::test]
    async fn test_daemon_stop_flag() {
        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");

        daemon.stop();
        let stats = daemon.stats().await;
        assert!(!stats.running);
    }

    #[tokio::test]
    async fn test_run_scan_cycle_no_domains() {
        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");

        daemon.run_scan_cycle().await.expect("scan cycle ok");
    }

    #[tokio::test]
    async fn closed_scan_semaphore_logs_skip_and_completes_cycle() {
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("daemon should initialize");
        daemon
            .add_domain(MonitoredDomain::new("example.com".to_string(), 443))
            .await
            .expect("inventory should accept the configured domain");
        daemon.scan_semaphore.close();

        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        daemon
            .run_scan_cycle()
            .with_subscriber(dispatch.clone())
            .await
            .expect("a closed scan semaphore should skip work without failing the cycle");
        daemon
            .run_scan_cycle()
            .with_subscriber(dispatch)
            .await
            .expect("a domain that is not due should be skipped without failing the cycle");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "monitor.scan.skipped"
                && event["fields"]["error_type"] == "semaphore_closed"
                && event["fields"]["outcome"] == "skipped"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "monitor.scan_cycle.completed"
                && event["fields"]["outcome"] == "complete"
        }));
        assert_eq!(
            events
                .iter()
                .filter(|event| event["fields"]["event_name"] == "monitor.scan_cycle.started")
                .count(),
            1
        );
        assert_eq!(daemon.stats().await.scheduled_scans, 1);
    }

    #[tokio::test]
    async fn test_scan_cycle_releases_invalid_domain_for_a_future_scan() {
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("daemon should initialize");
        daemon
            .add_domain(MonitoredDomain::new("127.0.0.1".to_string(), 1))
            .await
            .expect("inventory should accept the configured domain");

        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        daemon
            .run_scan_cycle()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("a domain validation failure should not abort the scan cycle");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(
            events.iter().any(|event| {
                event["fields"]["event_name"] == "monitor.target_validation.failed"
                    && event["fields"]["error_type"] == "target_validation"
                    && event["fields"]["outcome"] == "failed"
                    && event["fields"]["duration_ms"].is_number()
            }),
            "{output}"
        );
        assert!(!output.contains("127.0.0.1"));

        let stats = daemon.stats().await;
        assert_eq!(stats.total_domains, 1);
        assert_eq!(stats.scheduled_scans, 1);
        assert!(!stats.running);
    }

    #[test]
    fn monitor_failure_events_log_safe_codes_duration_and_redact_details() {
        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let domain = MonitoredDomain::new("bad:host:secret".to_string(), 443);
        let inventory = Arc::new(Mutex::new(CertificateInventory::new()));
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(FailingChannel));
        let alert_manager = Arc::new(alert_manager);
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(Buffer(output.clone()))
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime should build");

        crate::test_tracing::with_subscriber(subscriber, || {
            runtime
                .block_on(MonitorDaemon::scan_domain_with_fetcher(
                    &domain,
                    inventory,
                    alert_manager,
                    Arc::new(ChangeDetector::new()),
                    &DefaultMonitoredCertificateClient {
                        network: &ScanRequestNetwork::default(),
                        validation: &MonitorValidation::default(),
                    },
                ))
                .expect("invalid targets are reported without failing the daemon");
            MonitorDaemon::log_certificate_fetch_failed(
                &crate::TlsError::Other("private-certificate-error".to_string()),
                17,
            );
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "monitor.target_validation.failed"
                && event["fields"]["error_type"] == "target_validation"
                && event["fields"]["error_code"].is_string()
                && event["fields"]["duration_ms"].is_number()
                && event["fields"]["outcome"] == "failed"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "monitor.certificate_fetch.failed"
                && event["fields"]["error_type"] == "TlsError"
                && event["fields"]["error_code"] == "other"
                && event["fields"]["duration_ms"] == 17
                && event["fields"]["outcome"] == "failed"
        }));
        assert!(!output.contains("bad:host:secret"));
        assert!(!output.contains("private-certificate-error"));
        assert!(!output.contains("channel failed"));
    }

    #[tokio::test]
    async fn test_expiry_warning_treats_recently_expired_certificate_as_expired() {
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));
        let thresholds = crate::monitor::types::AlertThresholds {
            expiry_30d: false,
            expiry_14d: false,
            expiry_7d: false,
            expiry_1d: true,
            on_change: false,
            on_validation_failure: false,
        };
        let cert = test_certificate((Utc::now() - chrono::Duration::minutes(5)).to_rfc3339());

        MonitorDaemon::check_expiry_warnings(
            "example.com:443",
            &cert,
            &thresholds,
            &alert_manager,
            &mut Vec::new(),
        )
        .await
        .expect("expiry warning check should succeed");

        let alerts = recorded_alerts.lock().await;
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.severity, ChangeSeverity::Critical);
        assert!(
            alert.message.contains("expired"),
            "unexpected alert message: {}",
            alert.message
        );
        match alert.alert_type {
            AlertType::ExpiryWarning { days_remaining } => assert!(
                days_remaining < 0,
                "expected negative days_remaining for expired cert, got {days_remaining}"
            ),
            _ => panic!("expected expiry warning alert, got {:?}", alert.alert_type),
        }
    }

    #[tokio::test]
    async fn test_unparseable_expiry_propagates_alert_failure() {
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(FailingChannel));
        let thresholds = crate::monitor::types::AlertThresholds {
            expiry_30d: true,
            expiry_14d: false,
            expiry_7d: false,
            expiry_1d: false,
            on_change: false,
            on_validation_failure: false,
        };
        let cert = test_certificate("not-a-date".to_string());

        let err = MonitorDaemon::check_expiry_warnings(
            "example.com:443",
            &cert,
            &thresholds,
            &alert_manager,
            &mut Vec::new(),
        )
        .await
        .expect_err("failed alert delivery should be reported");

        assert!(err.to_string().contains("1 of 1 alert channels failed"));
    }

    #[tokio::test]
    async fn test_expiry_warning_obeys_disabled_and_cumulative_thresholds() {
        let channel = RecordingChannel::default();
        let recorded_alerts = Arc::clone(&channel.alerts);
        let mut alert_manager = AlertManager::new(1).expect("valid dedup window");
        alert_manager.add_channel(Box::new(channel));
        let no_thresholds = crate::monitor::types::AlertThresholds {
            expiry_30d: false,
            expiry_14d: false,
            expiry_7d: false,
            expiry_1d: false,
            on_change: false,
            on_validation_failure: false,
        };
        let date_threshold = crate::monitor::types::AlertThresholds {
            expiry_30d: true,
            ..no_thresholds.clone()
        };

        MonitorDaemon::check_expiry_warnings(
            "disabled.example:443",
            &test_certificate("not-a-date".to_string()),
            &no_thresholds,
            &alert_manager,
            &mut Vec::new(),
        )
        .await
        .expect("disabled expiry alerts should tolerate an invalid date");
        MonitorDaemon::check_expiry_warnings(
            "expired-disabled.example:443",
            &test_certificate((Utc::now() - chrono::Duration::minutes(5)).to_rfc3339()),
            &no_thresholds,
            &alert_manager,
            &mut Vec::new(),
        )
        .await
        .expect("disabled expiry alerts should not alert for expired certificates");
        MonitorDaemon::check_expiry_warnings(
            "outside.example:443",
            &test_certificate((Utc::now() + chrono::Duration::days(45)).to_rfc3339()),
            &date_threshold,
            &alert_manager,
            &mut Vec::new(),
        )
        .await
        .expect("a certificate beyond the configured window should not alert");
        assert!(recorded_alerts.lock().await.is_empty());

        MonitorDaemon::check_expiry_warnings(
            "inside.example:443",
            &test_certificate((Utc::now() + chrono::Duration::days(10)).to_rfc3339()),
            &date_threshold,
            &alert_manager,
            &mut Vec::new(),
        )
        .await
        .expect("the cumulative 30-day threshold should alert within its window");
        let alerts = recorded_alerts.lock().await;
        assert_eq!(alerts.len(), 1);
        assert!(matches!(
            alerts[0].alert_type,
            AlertType::ExpiryWarning { .. }
        ));
    }

    #[tokio::test]
    async fn test_load_domains_empty_file() -> Result<()> {
        let config = MonitorConfig::default();
        let daemon = MonitorDaemon::new(config)
            .await
            .expect("test assertion should succeed");

        let temp_file = NamedTempFile::new()?;
        daemon.load_domains(temp_file.path()).await?;

        let stats = daemon.stats().await;
        assert_eq!(stats.total_domains, 0);
        assert_eq!(stats.enabled_domains, 0);
        Ok(())
    }

    #[tokio::test]
    async fn monitored_targets_honour_private_address_opt_ins() {
        let blocked = ScanRequestNetwork::default();
        DefaultMonitoredCertificateClient {
            network: &blocked,
            validation: &MonitorValidation::default(),
        }
        .parse_target("127.0.0.1:443")
        .await
        .expect_err("private targets stay blocked without an opt-in");

        let allow_private = ScanRequestNetwork {
            allow_private: true,
            ..ScanRequestNetwork::default()
        };
        let target = DefaultMonitoredCertificateClient {
            network: &allow_private,
            validation: &MonitorValidation::default(),
        }
        .parse_target("127.0.0.1:443")
        .await
        .expect("--allow-private admits a private target");
        assert_eq!(target.port, 443);

        let loopback_only = ScanRequestNetwork {
            allow_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            ..ScanRequestNetwork::default()
        };
        let client = DefaultMonitoredCertificateClient {
            network: &loopback_only,
            validation: &MonitorValidation::default(),
        };
        client
            .parse_target("127.0.0.1:443")
            .await
            .expect("--allow-cidr admits an address inside its range");
        client
            .parse_target("10.0.0.1:443")
            .await
            .expect_err("addresses outside --allow-cidr stay blocked");
        client
            .parse_target("bad host:443")
            .await
            .expect_err("malformed targets are still rejected");
    }

    #[tokio::test]
    async fn daemon_applies_private_target_opt_ins() {
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .expect("default daemon should build");
        assert!(!daemon.target_network().permits_private_resolution());
        let daemon = daemon.with_target_network(ScanRequestNetwork {
            allow_private: true,
            ipv6_only: true,
            ..ScanRequestNetwork::default()
        });
        assert!(daemon.target_network().allow_private);
        assert!(daemon.target_network().ipv6_only);
    }

    /// Two backends behind one name: DNS answers list the backend addresses in
    /// a rotating order (round-robin), and each address maps to a local
    /// listener, like a hosts file mapping `example.com` to both.
    struct RoundRobinClient {
        backends: Vec<(IpAddr, std::net::SocketAddr)>,
        queries: StdMutex<usize>,
    }

    impl RoundRobinClient {
        fn new(backends: Vec<(IpAddr, std::net::SocketAddr)>) -> Self {
            Self {
                backends,
                queries: StdMutex::new(0),
            }
        }
    }

    #[async_trait]
    impl MonitoredCertificateClient for RoundRobinClient {
        async fn parse_target(&self, _identifier: &str) -> Result<Target> {
            let mut queries = self.queries.lock().unwrap();
            let mut ip_addresses: Vec<IpAddr> = self.backends.iter().map(|(ip, _)| *ip).collect();
            let rotation = *queries % ip_addresses.len();
            ip_addresses.rotate_left(rotation);
            *queries += 1;
            Ok(Target {
                hostname: "example.com".to_string(),
                port: 443,
                ip_addresses,
            })
        }

        async fn fetch_certificate(&self, target: Target) -> Result<ServedCertificate> {
            // Like the certificate parser, connect to the first address.
            let (_, local) = self
                .backends
                .iter()
                .find(|(ip, _)| target.ip_addresses.first() == Some(ip))
                .expect("address of this host");
            let network = ScanRequestNetwork::default();
            DefaultMonitoredCertificateClient {
                network: &network,
                validation: &MonitorValidation::default(),
            }
            .fetch_certificate(Target {
                hostname: target.hostname,
                port: local.port(),
                ip_addresses: vec![local.ip()],
            })
            .await
        }
    }

    /// A TLS listener serving its own self-signed certificate.
    async fn tls_backend() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        serve_tls(listener);
        address
    }

    /// Serves TLS on `listener`; the counter is its accepted connections.
    fn serve_tls(listener: tokio::net::TcpListener) -> Arc<std::sync::atomic::AtomicUsize> {
        // Fails only when another test already installed the provider.
        let _ = crate::utils::rustls_provider::install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move { drop(acceptor.accept(stream).await) });
            }
        });
        accepted
    }

    /// TLS listeners on 127.0.0.1 and ::1 sharing one port, like a dual-stack
    /// service; returns the port and the accepted-connection counters (v4, v6).
    async fn dual_stack_tls_backends() -> (
        u16,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        loop {
            let v6 = tokio::net::TcpListener::bind("[::1]:0")
                .await
                .expect("IPv6 loopback should be available");
            let port = v6.local_addr().unwrap().port();
            // The same port may already be taken on 127.0.0.1; pick another.
            if let Ok(v4) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                return (port, serve_tls(v4), serve_tls(v6));
            }
        }
    }

    /// A DNS server answering every A query with 127.0.0.1 and every AAAA
    /// query with ::1.
    async fn dual_stack_loopback_dns() -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut query).await {
                let query = &query[..length];
                let mut question_end = 12;
                while query[question_end] != 0 {
                    question_end += usize::from(query[question_end]) + 1;
                }
                question_end += 5;
                let rdata: Vec<u8> = match query[question_end - 4..question_end - 2] {
                    [0, 1] => std::net::Ipv4Addr::LOCALHOST.octets().to_vec(),
                    _ => std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                };
                let mut response = query[..question_end].to_vec();
                response[2] |= 0x80;
                response[3] |= 0x80;
                response[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&query[question_end - 4..question_end]);
                response.extend_from_slice(&[0, 0, 0, 60, 0, rdata.len() as u8]);
                response.extend_from_slice(&rdata);
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        address
    }

    #[tokio::test]
    async fn monitored_targets_honour_address_family_and_custom_resolvers() {
        let (port, v4_accepted, v6_accepted) = dual_stack_tls_backends().await;
        let resolver = dual_stack_loopback_dns().await;
        let mut domain = MonitoredDomain::new("dual-stack.monitor.test".to_string(), port);
        // The backends are self-signed; only the addresses matter here.
        domain.alert_thresholds.on_validation_failure = false;
        let network = |ipv4_only, ipv6_only| ScanRequestNetwork {
            ipv4_only,
            ipv6_only,
            resolvers: vec![resolver.to_string()],
            allow_private: true,
            ..ScanRequestNetwork::default()
        };

        for (ipv4_only, ipv6_only, kept) in [
            (false, true, std::net::Ipv6Addr::LOCALHOST.into()),
            (true, false, IpAddr::from(std::net::Ipv4Addr::LOCALHOST)),
        ] {
            let mut inventory = CertificateInventory::new();
            inventory.add_domain(domain.clone()).unwrap();
            let inventory = Arc::new(Mutex::new(inventory));
            let (manager, recorded) = recording_manager();
            MonitorDaemon::scan_domain_with_fetcher(
                &domain,
                Arc::clone(&inventory),
                Arc::new(manager),
                Arc::new(ChangeDetector::new()),
                &DefaultMonitoredCertificateClient {
                    network: &network(ipv4_only, ipv6_only),
                    validation: &MonitorValidation::default(),
                },
            )
            .await
            .unwrap();

            assert!(recorded.lock().await.is_empty(), "{kept}");
            let inventory = inventory.lock().await;
            let state = inventory.get_domain(&domain.identifier()).unwrap();
            let checked: Vec<IpAddr> = state
                .address_certificates
                .iter()
                .map(|entry| entry.address)
                .collect();
            assert_eq!(checked, vec![kept]);
        }

        // -6 never contacted 127.0.0.1 and -4 never ::1: one fetch each.
        assert_eq!(v6_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(v4_accepted.load(Ordering::SeqCst), 1);
    }

    fn recording_manager() -> (AlertManager, Arc<TokioMutex<Vec<Alert>>>) {
        let channel = RecordingChannel::default();
        let recorded = Arc::clone(&channel.alerts);
        let mut manager = AlertManager::new(24).expect("valid dedup window");
        manager.add_channel(Box::new(channel));
        (manager, recorded)
    }

    #[tokio::test]
    async fn backends_with_different_certificates_do_not_flap_change_alerts() {
        let first = tls_backend().await;
        let second = tls_backend().await;
        let client = RoundRobinClient::new(vec![
            ("192.0.2.10".parse().unwrap(), first),
            ("192.0.2.20".parse().unwrap(), second),
        ]);
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        let mut inventory = CertificateInventory::new();
        inventory.add_domain(domain.clone()).unwrap();
        let inventory = Arc::new(Mutex::new(inventory));
        let (manager, recorded) = recording_manager();
        let manager = Arc::new(manager);

        for _ in 0..4 {
            MonitorDaemon::scan_domain_with_fetcher(
                &domain,
                Arc::clone(&inventory),
                Arc::clone(&manager),
                Arc::new(ChangeDetector::new()),
                &client,
            )
            .await
            .unwrap();
        }

        let alerts = recorded.lock().await;
        // The self-signed backends are rejected once (deduplicated over the
        // four checks); no certificate changed.
        let [alert] = alerts.as_slice() else {
            panic!("expected one validation alert, got {alerts:?}");
        };
        let AlertType::ValidationFailure { reason } = &alert.alert_type else {
            panic!("no certificate changed, yet alerts were sent: {alerts:?}");
        };
        assert!(
            reason.starts_with("2 of 2 addresses serve a certificate clients reject: 192.0.2.10: Certificate is self-signed"),
            "{reason}"
        );
        assert!(reason.contains("; 192.0.2.20: "), "{reason}");
        assert_eq!(alert.severity, ChangeSeverity::High);
        let inventory = inventory.lock().await;
        let state = inventory.get_domain("example.com:443").unwrap();
        let serial = |ip: &str| {
            state
                .address_certificate(ip.parse().unwrap())
                .map(|cert| cert.serial_number.clone())
                .expect("every address has a baseline")
        };
        assert_ne!(serial("192.0.2.10"), serial("192.0.2.20"));
    }

    fn address_client(
        certificates: &[(&str, Option<CertificateInfo>)],
    ) -> AddressCertificateClient {
        AddressCertificateClient {
            certificates: certificates
                .iter()
                .map(|(ip, certificate)| (ip.parse().unwrap(), certificate.clone()))
                .collect(),
        }
    }

    /// Serves a fixed certificate (or a fetch failure) per address.
    struct AddressCertificateClient {
        certificates: Vec<(IpAddr, Option<CertificateInfo>)>,
    }

    #[async_trait]
    impl MonitoredCertificateClient for AddressCertificateClient {
        async fn parse_target(&self, _identifier: &str) -> Result<Target> {
            Ok(Target {
                hostname: "example.com".to_string(),
                port: 443,
                ip_addresses: self.certificates.iter().map(|(ip, _)| *ip).collect(),
            })
        }

        async fn fetch_certificate(&self, target: Target) -> Result<ServedCertificate> {
            self.certificates
                .iter()
                .find(|(ip, _)| target.ip_addresses.first() == Some(ip))
                .and_then(|(_, certificate)| certificate.clone())
                .map(ServedCertificate::accepted)
                .ok_or_else(|| crate::TlsError::Other("handshake failed".to_string()))
        }
    }

    fn certificate(serial: &str, days_left: i64) -> CertificateInfo {
        // Whole days, so equal arguments give equal certificates.
        let not_after = (Utc::now().date_naive() + chrono::Duration::days(days_left))
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc();
        CertificateInfo {
            serial_number: serial.to_string(),
            ..test_certificate(not_after.to_rfc3339())
        }
    }

    async fn scan_with(
        domain: &MonitoredDomain,
        inventory: &Arc<Mutex<CertificateInventory>>,
        client: &AddressCertificateClient,
    ) -> Vec<Alert> {
        let (manager, recorded) = recording_manager();
        MonitorDaemon::scan_domain_with_fetcher(
            domain,
            Arc::clone(inventory),
            Arc::new(manager),
            Arc::new(ChangeDetector::new()),
            client,
        )
        .await
        .unwrap();
        recorded.lock().await.clone()
    }

    fn inventory_with(domain: &MonitoredDomain) -> Arc<Mutex<CertificateInventory>> {
        let mut inventory = CertificateInventory::new();
        inventory.add_domain(domain.clone()).unwrap();
        Arc::new(Mutex::new(inventory))
    }

    #[tokio::test]
    async fn expiry_alert_follows_the_earliest_expiring_address() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        let inventory = inventory_with(&domain);
        // The address listed first serves a fresh certificate; the second
        // one, which clients also reach, expires in five days.
        let client = address_client(&[
            ("192.0.2.10", Some(certificate("fresh", 90))),
            ("192.0.2.20", Some(certificate("stale", 5))),
        ]);

        let alerts = scan_with(&domain, &inventory, &client).await;

        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert!(matches!(
            alerts[0].alert_type,
            AlertType::ExpiryWarning {
                days_remaining: 4..=5
            }
        ));
        assert_eq!(
            alerts[0].details.certificate_serial.as_deref(),
            Some("stale")
        );
        let inventory = inventory.lock().await;
        let state = inventory.get_domain("example.com:443").unwrap();
        assert_eq!(
            state
                .last_certificate
                .as_ref()
                .map(|c| c.serial_number.as_str()),
            Some("stale")
        );
    }

    #[tokio::test]
    async fn one_failing_address_is_reported_and_the_others_are_still_checked() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        let inventory = inventory_with(&domain);
        let client = address_client(&[
            ("192.0.2.10", Some(certificate("a", 90))),
            ("192.0.2.20", None),
        ]);

        let alerts = scan_with(&domain, &inventory, &client).await;

        assert_eq!(alerts.len(), 1, "{alerts:?}");
        let AlertType::ScanFailure { error } = &alerts[0].alert_type else {
            panic!("expected a scan failure, got {:?}", alerts[0].alert_type);
        };
        assert_eq!(
            error,
            "Failed to retrieve certificate from 1 of 2 addresses: 192.0.2.20: handshake failed"
        );
        let inventory = inventory.lock().await;
        let state = inventory.get_domain("example.com:443").unwrap();
        assert!(state.last_scan.is_some());
        assert!(
            state
                .address_certificate("192.0.2.10".parse().unwrap())
                .is_some()
        );
        assert!(
            state
                .address_certificate("192.0.2.20".parse().unwrap())
                .is_none()
        );
    }

    #[tokio::test]
    async fn real_changes_still_alert_per_address_and_for_a_moved_host() {
        let domain = MonitoredDomain::new("example.com".to_string(), 443);
        let inventory = inventory_with(&domain);
        let baseline = address_client(&[
            ("192.0.2.10", Some(certificate("a", 90))),
            ("192.0.2.20", Some(certificate("b", 90))),
        ]);
        assert!(scan_with(&domain, &inventory, &baseline).await.is_empty());

        // One backend is renewed: one change alert, against that backend.
        let renewed = address_client(&[
            ("192.0.2.10", Some(certificate("a", 90))),
            ("192.0.2.20", Some(certificate("b2", 90))),
        ]);
        let alerts = scan_with(&domain, &inventory, &renewed).await;
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].details.previous_serial.as_deref(), Some("b"));
        assert_eq!(alerts[0].details.certificate_serial.as_deref(), Some("b2"));

        // A new address serving a certificate the host already serves is
        // not a change; one serving an unknown certificate (the host moved)
        // is, against the most recently seen baseline.
        let moved = address_client(&[
            ("192.0.2.30", Some(certificate("a", 90))),
            ("192.0.2.40", Some(certificate("c", 90))),
        ]);
        let alerts = scan_with(&domain, &inventory, &moved).await;
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(alerts[0].details.previous_serial.as_deref(), Some("a"));
        assert_eq!(alerts[0].details.certificate_serial.as_deref(), Some("c"));
    }

    /// Serves one certificate whose chain clients reject.
    struct RejectedCertificateClient(Vec<String>);

    #[async_trait]
    impl MonitoredCertificateClient for RejectedCertificateClient {
        async fn parse_target(&self, _identifier: &str) -> Result<Target> {
            Ok(Target {
                hostname: "example.com".to_string(),
                port: 443,
                ip_addresses: vec!["192.0.2.1".parse().unwrap()],
            })
        }

        async fn fetch_certificate(&self, _target: Target) -> Result<ServedCertificate> {
            Ok(ServedCertificate {
                leaf: certificate("01", 90),
                validation_problems: self.0.clone(),
            })
        }
    }

    #[tokio::test]
    async fn a_rejected_certificate_raises_a_validation_alert_unless_disabled() {
        for enabled in [true, false] {
            let mut domain = MonitoredDomain::new("example.com".to_string(), 443);
            domain.alert_thresholds.on_validation_failure = enabled;
            let mut inventory = CertificateInventory::new();
            inventory.add_domain(domain.clone()).unwrap();
            let (manager, recorded) = recording_manager();
            MonitorDaemon::scan_domain_with_fetcher(
                &domain,
                Arc::new(Mutex::new(inventory)),
                Arc::new(manager),
                Arc::new(ChangeDetector::new()),
                &RejectedCertificateClient(vec![
                    "Hostname mismatch".to_string(),
                    "Untrusted CA".to_string(),
                ]),
            )
            .await
            .unwrap();

            let alerts = recorded.lock().await;
            if !enabled {
                assert!(alerts.is_empty(), "{alerts:?}");
                continue;
            }
            let [alert] = alerts.as_slice() else {
                panic!("expected one validation alert, got {alerts:?}");
            };
            assert!(
                matches!(&alert.alert_type, AlertType::ValidationFailure { reason } if reason == "Hostname mismatch; Untrusted CA"),
                "{alert:?}"
            );
            assert_eq!(alert.details.certificate_serial.as_deref(), Some("01"));
            assert_eq!(alert.dedup_key(), "example.com:443:validation-failure");
        }
    }

    #[tokio::test]
    async fn validation_trust_settings_are_checked_at_startup() {
        let missing = MonitorValidation {
            additional_ca: Some(std::path::PathBuf::from(
                "/nonexistent/cipherrun-monitor-ca.pem",
            )),
            phone_out: false,
        };
        let Err(error) = MonitorDaemon::new(MonitorConfig::default())
            .await
            .unwrap()
            .with_validation(missing)
        else {
            panic!("an unreadable --add-ca must be rejected at startup");
        };
        assert!(error.to_string().contains("Invalid additional CA path"));

        let certs = crate::certificates::aia::tests::hierarchy(0);
        let root = NamedTempFile::new().unwrap();
        std::fs::write(root.path(), &certs[0].der_bytes).unwrap();
        let daemon = MonitorDaemon::new(MonitorConfig::default())
            .await
            .unwrap()
            .with_validation(MonitorValidation {
                additional_ca: Some(root.path().to_path_buf()),
                phone_out: false,
            })
            .expect("a readable CA file is accepted");
        assert_eq!(
            daemon.validation.additional_ca.as_deref(),
            Some(root.path())
        );
    }

    /// Records every alert and asks for resolved notifications.
    #[derive(Clone, Default)]
    struct ResolvingRecorder {
        alerts: Arc<TokioMutex<Vec<Alert>>>,
    }

    #[async_trait]
    impl AlertChannel for ResolvingRecorder {
        async fn send_alert(&self, alert: &Alert) -> Result<()> {
            self.alerts.lock().await.push(alert.clone());
            Ok(())
        }

        fn channel_name(&self) -> &str {
            "resolving-recorder"
        }

        fn sends_resolved(&self) -> bool {
            true
        }
    }

    /// One manager and inventory kept across checks, as the daemon does.
    struct Checks {
        domain: MonitoredDomain,
        inventory: Arc<Mutex<CertificateInventory>>,
        manager: Arc<AlertManager>,
        alerts: Arc<TokioMutex<Vec<Alert>>>,
    }

    impl Checks {
        fn new() -> Self {
            let domain = MonitoredDomain::new("example.com".to_string(), 443);
            let mut inventory = CertificateInventory::new();
            inventory.add_domain(domain.clone()).unwrap();
            let channel = ResolvingRecorder::default();
            let alerts = Arc::clone(&channel.alerts);
            let mut manager = AlertManager::new(24).expect("valid dedup window");
            manager.add_channel(Box::new(channel));
            Self {
                domain,
                inventory: Arc::new(Mutex::new(inventory)),
                manager: Arc::new(manager),
                alerts,
            }
        }

        /// Run one check; returns (type, resolved) of the alerts it sent.
        async fn check(&self, client: &dyn MonitoredCertificateClient) -> Vec<(String, bool)> {
            let before = self.alerts.lock().await.len();
            MonitorDaemon::scan_domain_with_fetcher(
                &self.domain,
                Arc::clone(&self.inventory),
                Arc::clone(&self.manager),
                Arc::new(ChangeDetector::new()),
                client,
            )
            .await
            .unwrap();
            self.alerts.lock().await[before..]
                .iter()
                .map(|alert| (alert.alert_type.kind().to_string(), alert.is_resolved()))
                .collect()
        }
    }

    fn addresses(certificates: &[Option<CertificateInfo>]) -> AddressCertificateClient {
        AddressCertificateClient {
            certificates: certificates
                .iter()
                .enumerate()
                .map(|(index, certificate)| {
                    (
                        IpAddr::from([192, 0, 2, u8::try_from(index + 1).unwrap()]),
                        certificate.clone(),
                    )
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn a_recovered_address_resolves_the_scan_failure_only_when_all_are_checked() {
        let checks = Checks::new();
        let healthy = certificate("a", 90);
        let failed = |kind: &str| vec![(kind.to_string(), false)];
        let resolved = |kind: &str| vec![(kind.to_string(), true)];

        assert_eq!(
            checks
                .check(&addresses(&[Some(healthy.clone()), None]))
                .await,
            failed("scan_failure")
        );
        // Another partial check proves nothing cleared.
        assert!(
            checks
                .check(&addresses(&[Some(healthy.clone()), None]))
                .await
                .is_empty()
        );
        assert_eq!(
            checks
                .check(&addresses(&[Some(healthy.clone()), Some(healthy.clone())]))
                .await,
            resolved("scan_failure")
        );
        assert!(
            checks
                .check(&addresses(&[Some(healthy.clone()), Some(healthy)]))
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn fixed_validation_and_a_renewal_resolve_their_alerts() {
        let checks = Checks::new();
        let rejected = RejectedCertificateClient(vec!["Untrusted CA".to_string()]);
        assert_eq!(
            checks.check(&rejected).await,
            vec![("validation_failure".to_string(), false)]
        );
        // The same certificate, now trusted (01 expires in 90 days).
        let fixed = RejectedCertificateClient(Vec::new());
        assert_eq!(
            checks.check(&fixed).await,
            vec![("validation_failure".to_string(), true)]
        );

        let expiring = addresses(&[Some(certificate("02", 5))]);
        let sent = checks.check(&expiring).await;
        assert!(
            sent.contains(&("expiry_warning".to_string(), false)),
            "{sent:?}"
        );
        let renewed = addresses(&[Some(certificate("03", 90))]);
        let sent = checks.check(&renewed).await;
        assert!(
            sent.contains(&("expiry_warning".to_string(), true)),
            "{sent:?}"
        );
        assert!(!sent.contains(&("expiry_warning".to_string(), false)));
    }
}
