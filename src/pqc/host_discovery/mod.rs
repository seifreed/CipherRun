// Sibling-host discovery with a lightweight post-quantum check per host.
//
// After the main scan, `--discover-hosts` collects other DNS names of the same
// registrable domain from Certificate Transparency (crt.sh and Cert Spotter,
// queried together and merged), the scanned
// certificate's SANs and the domain's MX hosts, resolves them, drops names
// that do not resolve or only resolve to private/reserved addresses (unless
// the scan allows them), caps the list, and checks each remaining host on
// port 443 for a post-quantum hybrid key exchange group. Full scans of the
// siblings are deliberately not run.

pub mod certspotter;
pub mod crtsh;
pub mod names;
pub mod probe;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::application::ScanRequest;
use crate::scanner::ScanResults;
use names::CandidateSet;

/// Default number of sibling hosts checked by `--discover-hosts`.
pub const DEFAULT_DISCOVER_LIMIT: usize = 25;
/// Largest accepted `--discover-limit`.
pub const MAX_DISCOVER_LIMIT: usize = 500;
/// Default per-host budget for the post-quantum check.
pub const DEFAULT_HOST_TIMEOUT: Duration = Duration::from_secs(15);
/// Sibling hosts probed at the same time.
const PROBE_CONCURRENCY: usize = 5;
/// DNS lookups in flight at the same time.
const RESOLVE_CONCURRENCY: usize = 10;
/// At most this many candidates are resolved per host slot, so a domain with
/// thousands of CT names does not trigger thousands of lookups.
const RESOLVE_BUDGET_FACTOR: usize = 4;
const SIBLING_PORT: u16 = 443;

const EVENT_STARTED: &str = "pqc.host_discovery.started";
const EVENT_SOURCE_FAILED: &str = "pqc.host_discovery.source_failed";
const EVENT_FINISHED: &str = "pqc.host_discovery.finished";
const EVENT_SKIPPED: &str = "pqc.host_discovery.skipped";
const EVENT_CT_PROVIDER_FAILED: &str = "pqc.host_discovery.ct.provider_failed";

/// Where a sibling name was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    CertificateTransparency,
    Mx,
    CertificateSan,
}

impl DiscoverySource {
    pub fn label(self) -> &'static str {
        match self {
            Self::CertificateTransparency => "ct",
            Self::Mx => "mx",
            Self::CertificateSan => "san",
        }
    }
}

/// Certificate Transparency search service behind the `ct` source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtProvider {
    #[serde(rename = "crtsh")]
    CrtSh,
    #[serde(rename = "certspotter")]
    CertSpotter,
}

impl CtProvider {
    pub fn label(self) -> &'static str {
        match self {
            Self::CrtSh => "ct_crtsh",
            Self::CertSpotter => "ct_certspotter",
        }
    }
}

/// Whether one CT search service answered, and the in-scope names it gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtProviderReport {
    pub provider: CtProvider,
    pub outcome: SourceOutcome,
    pub names_found: usize,
    pub error_code: Option<String>,
}

/// Whether a discovery source could be queried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceOutcome {
    Ok,
    Unavailable,
}

/// Per-source summary: how many in-scope names it contributed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverySourceReport {
    pub source: DiscoverySource,
    pub outcome: SourceOutcome,
    pub names_found: usize,
    pub error_code: Option<String>,
}

/// Post-quantum result of the quick check on one sibling host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingPqcStatus {
    /// A post-quantum hybrid group (e.g. X25519MLKEM768) was negotiated.
    Hybrid,
    /// TLS answered but no post-quantum hybrid group was accepted.
    Classical,
    /// No TLS handshake on port 443 completed or was refused within the budget.
    Unreachable,
    /// The local TLS library cannot offer the hybrid groups, so the host's
    /// support could not be measured.
    Unknown,
    /// The host could not be probed at all because its name or address is not
    /// a valid scan target (the cause is in `SiblingHost::error` and logged as
    /// `pqc.host_discovery.probe_target_invalid`); this says nothing about the
    /// host's reachability.
    Error,
}

impl SiblingPqcStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hybrid => "yes",
            Self::Classical => "no",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
            Self::Error => "error",
        }
    }
}

/// Outcome of the quick post-quantum check of one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingProbeResult {
    pub status: SiblingPqcStatus,
    pub negotiated_group: Option<String>,
    /// Why the host could not be probed when `status` is `error`.
    pub error: Option<String>,
}

/// One discovered sibling host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiblingHost {
    pub hostname: String,
    pub ip: IpAddr,
    pub sources: Vec<DiscoverySource>,
    pub pqc: SiblingPqcStatus,
    /// Group accepted by the server: a hybrid group when `pqc` is `hybrid`,
    /// otherwise the classical group that completed the handshake, if any.
    pub negotiated_group: Option<String>,
    /// Why the host could not be probed when `pqc` is `error` (escaped text,
    /// never credentials); null otherwise.
    #[serde(default)]
    pub error: Option<String>,
}

/// Result of `--discover-hosts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDiscoveryReport {
    /// Registrable domain the siblings were scoped to.
    pub domain: String,
    pub limit: usize,
    pub port: u16,
    /// Distinct in-scope names collected from every source.
    pub candidates: usize,
    /// Names dropped because they did not resolve.
    pub unresolved: usize,
    /// Names dropped because they only resolved to private/reserved addresses.
    pub blocked_private: usize,
    /// More candidates existed than were checked because of the limit.
    pub truncated: bool,
    pub sources: Vec<DiscoverySourceReport>,
    /// Per-service status of the `certificate_transparency` source: it is
    /// `ok` when at least one of these answered.
    pub ct_providers: Vec<CtProviderReport>,
    pub hosts: Vec<SiblingHost>,
}

/// A source of candidate DNS names for a registrable domain.
#[async_trait]
pub trait NameSource: Send + Sync {
    async fn names(&self, domain: &str) -> Result<Vec<String>>;
}

/// Resolves a candidate name to addresses.
#[async_trait]
pub trait HostResolver: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>>;
}

/// Quick post-quantum check of one host/address.
#[async_trait]
pub trait SiblingProber: Send + Sync {
    async fn probe(&self, host: &str, ip: IpAddr, port: u16) -> SiblingProbeResult;
}

/// Injected network collaborators, so the pipeline is testable offline.
pub struct DiscoveryServices<'a> {
    pub crtsh: &'a dyn NameSource,
    pub certspotter: &'a dyn NameSource,
    pub mx: &'a dyn NameSource,
    pub resolver: &'a dyn HostResolver,
    pub prober: &'a dyn SiblingProber,
}

/// Address policy and limits taken from the scan request.
#[derive(Debug, Clone)]
pub struct DiscoverySettings {
    pub limit: usize,
    pub host_timeout: Duration,
    pub network: crate::application::scan_request::ScanRequestNetwork,
}

impl DiscoverySettings {
    pub fn from_request(request: &ScanRequest) -> Option<Self> {
        let scope = &request.scan.scope;
        scope.discover_hosts.then(|| Self {
            limit: effective_limit(scope.discover_limit),
            host_timeout: DEFAULT_HOST_TIMEOUT,
            network: request.network.clone(),
        })
    }

    /// First address the scan policy allows, IPv4 preferred.
    fn pick_address(&self, ips: &[IpAddr]) -> Option<IpAddr> {
        let mut allowed: Vec<IpAddr> = ips
            .iter()
            .copied()
            .filter(|ip| self.in_family(*ip))
            .filter(|ip| self.network.validate_resolved_ips(&[*ip]).is_ok())
            .collect();
        allowed.sort_by_key(|ip| ip.is_ipv6());
        allowed.first().copied()
    }

    /// Whether `ip` belongs to the address family `-4`/`-6` selects.
    fn in_family(&self, ip: IpAddr) -> bool {
        !(self.network.ipv4_only && ip.is_ipv6()) && !(self.network.ipv6_only && ip.is_ipv4())
    }

    /// A name with no address in the selected family is unresolved for this
    /// scan; only one whose addresses are all refused by the address policy
    /// counts as private/reserved.
    fn resolution(&self, ips: &[IpAddr]) -> Resolution {
        if !ips.iter().any(|ip| self.in_family(*ip)) {
            return Resolution::Unresolved;
        }
        self.pick_address(ips)
            .map_or(Resolution::Blocked, Resolution::Usable)
    }
}

/// `0` (unset) means the default limit; larger values are capped.
pub fn effective_limit(limit: usize) -> usize {
    match limit {
        0 => DEFAULT_DISCOVER_LIMIT,
        limit => limit.min(MAX_DISCOVER_LIMIT),
    }
}

enum Resolution {
    Usable(IpAddr),
    Unresolved,
    Blocked,
}

/// Collect, resolve and check the siblings of `target_host`.
///
/// Returns `None` when the target has no registrable DNS domain (IP literal or
/// single-label name), because there is nothing to scope the siblings to.
pub async fn discover(
    target_host: &str,
    san_names: &[String],
    settings: &DiscoverySettings,
    services: &DiscoveryServices<'_>,
) -> Option<HostDiscoveryReport> {
    let domain = names::registrable_domain(target_host)?;
    let exclude = names::normalize_name(target_host).unwrap_or_default();
    let mut candidates = CandidateSet::default();
    let mut sources = Vec::with_capacity(3);

    let (ct, ct_providers) = query_ct(services, &domain, &exclude).await;
    sources.push(source_report(
        DiscoverySource::CertificateTransparency,
        ct,
        &mut candidates,
        &domain,
        &exclude,
    ));
    let san_found = candidates.add(
        DiscoverySource::CertificateSan,
        san_names,
        &domain,
        &exclude,
    );
    sources.push(DiscoverySourceReport {
        source: DiscoverySource::CertificateSan,
        outcome: SourceOutcome::Ok,
        names_found: san_found,
        error_code: None,
    });
    let mx = services.mx.names(&domain).await;
    sources.push(source_report(
        DiscoverySource::Mx,
        mx.map_err(|error| error.observability_code()),
        &mut candidates,
        &domain,
        &exclude,
    ));

    let candidate_count = candidates.len();
    let budget = settings.limit.saturating_mul(RESOLVE_BUDGET_FACTOR);
    let prioritized = candidates.into_prioritized();
    let examined = prioritized.len().min(budget);
    let resolutions: Vec<_> = stream::iter(prioritized.into_iter().take(budget))
        .map(|(name, found_in)| async move {
            let resolution = match services.resolver.resolve(&name).await {
                Ok(ips) => settings.resolution(&ips),
                Err(_) => Resolution::Unresolved,
            };
            (name, found_in, resolution)
        })
        .buffered(RESOLVE_CONCURRENCY)
        .collect()
        .await;

    let mut unresolved = 0;
    let mut blocked_private = 0;
    let mut usable = Vec::new();
    for (name, found_in, resolution) in resolutions {
        match resolution {
            Resolution::Usable(ip) => usable.push((name, found_in, ip)),
            Resolution::Unresolved => unresolved += 1,
            Resolution::Blocked => blocked_private += 1,
        }
    }
    let truncated = usable.len() > settings.limit || examined < candidate_count;
    usable.truncate(settings.limit);

    let mut hosts: Vec<SiblingHost> = stream::iter(usable)
        .map(|(hostname, found_in, ip)| async move {
            let result = tokio::time::timeout(
                settings.host_timeout,
                services.prober.probe(&hostname, ip, SIBLING_PORT),
            )
            .await
            .unwrap_or(SiblingProbeResult {
                status: SiblingPqcStatus::Unreachable,
                negotiated_group: None,
                error: None,
            });
            SiblingHost {
                hostname,
                ip,
                sources: found_in,
                pqc: result.status,
                negotiated_group: result.negotiated_group,
                error: result.error,
            }
        })
        .buffer_unordered(PROBE_CONCURRENCY)
        .collect()
        .await;
    hosts.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    Some(HostDiscoveryReport {
        domain,
        limit: settings.limit,
        port: SIBLING_PORT,
        candidates: candidate_count,
        unresolved,
        blocked_private,
        truncated,
        sources,
        ct_providers,
        hosts,
    })
}

/// Query crt.sh and Cert Spotter at the same time and merge their names. The
/// merged CT source fails only when both services fail; the error code is the
/// first service's.
async fn query_ct(
    services: &DiscoveryServices<'_>,
    domain: &str,
    exclude: &str,
) -> (
    std::result::Result<Vec<String>, &'static str>,
    Vec<CtProviderReport>,
) {
    let (crtsh, certspotter) = tokio::join!(
        services.crtsh.names(domain),
        services.certspotter.names(domain)
    );
    let mut merged = Vec::new();
    let mut first_error = None;
    let mut reports = Vec::with_capacity(2);
    for (provider, result) in [
        (CtProvider::CrtSh, crtsh),
        (CtProvider::CertSpotter, certspotter),
    ] {
        reports.push(match result {
            Ok(names) => {
                let names_found = names::in_scope_names(&names, domain, exclude).len();
                merged.extend(names);
                CtProviderReport {
                    provider,
                    outcome: SourceOutcome::Ok,
                    names_found,
                    error_code: None,
                }
            }
            Err(error) => {
                let error_code = error.observability_code();
                #[rustfmt::skip]
                tracing::warn!(event_name = EVENT_CT_PROVIDER_FAILED, provider = provider.label(), error_code, outcome = "degraded", "Certificate Transparency service unavailable");
                first_error.get_or_insert(error_code);
                CtProviderReport {
                    provider,
                    outcome: SourceOutcome::Unavailable,
                    names_found: 0,
                    error_code: Some(error_code.to_string()),
                }
            }
        });
    }
    let merged = match first_error {
        Some(error_code)
            if reports
                .iter()
                .all(|r| r.outcome == SourceOutcome::Unavailable) =>
        {
            Err(error_code)
        }
        _ => Ok(merged),
    };
    (merged, reports)
}

fn source_report(
    source: DiscoverySource,
    names: std::result::Result<Vec<String>, &'static str>,
    candidates: &mut CandidateSet,
    domain: &str,
    exclude: &str,
) -> DiscoverySourceReport {
    match names {
        Ok(names) => DiscoverySourceReport {
            source,
            outcome: SourceOutcome::Ok,
            names_found: candidates.add(source, &names, domain, exclude),
            error_code: None,
        },
        Err(error_code) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = EVENT_SOURCE_FAILED, source = source.label(), error_code, outcome = "degraded", "Sibling host discovery source unavailable");
            DiscoverySourceReport {
                source,
                outcome: SourceOutcome::Unavailable,
                names_found: 0,
                error_code: Some(error_code.to_string()),
            }
        }
    }
}

/// Run discovery for a finished scan and store the report in `results`.
pub async fn attach(
    settings: Option<DiscoverySettings>,
    request_target: Option<&str>,
    mut results: ScanResults,
    services: &DiscoveryServices<'_>,
) -> ScanResults {
    let Some(settings) = settings else {
        return results;
    };
    let host = request_target
        .and_then(|target| crate::utils::network::split_target_host_port(target).ok())
        .map(|(host, _)| host)
        .unwrap_or_default();
    let san_names = results
        .certificate_chain
        .as_ref()
        .and_then(|analysis| analysis.chain.certificates.first())
        .map(|leaf| leaf.san.clone())
        .unwrap_or_default();

    let started = Instant::now();
    #[rustfmt::skip]
    tracing::info!(event_name = EVENT_STARTED, limit = settings.limit, "Sibling host discovery started");
    match discover(&host, &san_names, &settings, services).await {
        Some(report) => {
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let hybrid = report
                .hosts
                .iter()
                .filter(|h| h.pqc == SiblingPqcStatus::Hybrid)
                .count();
            #[rustfmt::skip]
            tracing::info!(event_name = EVENT_FINISHED, candidates = report.candidates, checked = report.hosts.len(), hybrid, duration_ms, outcome = "success", "Sibling host discovery finished");
            results.host_discovery = Some(report);
        }
        None => {
            #[rustfmt::skip]
            tracing::warn!(event_name = EVENT_SKIPPED, reason_code = "no_registrable_domain", outcome = "skipped", "Sibling host discovery skipped");
            results.add_human_warning("Sibling host discovery skipped: the target is not a DNS name under a registrable domain".to_string());
        }
    }
    results
}

/// Production wiring: crt.sh, Cert Spotter, MX lookup, the scan's resolvers and an
/// OpenSSL group probe.
pub async fn attach_default(
    settings: Option<DiscoverySettings>,
    request_target: Option<&str>,
    results: ScanResults,
) -> ScanResults {
    let resolvers = settings
        .as_ref()
        .map(|s| s.network.resolvers.clone())
        .unwrap_or_default();
    let crtsh = crtsh::CrtShSource::default();
    let certspotter = certspotter::CertSpotterSource::default();
    let mx = probe::MxNameSource::new(resolvers.clone());
    let resolver = probe::DnsHostResolver::new(resolvers);
    let prober = probe::OpenSslSiblingProber;
    let services = DiscoveryServices {
        crtsh: &crtsh,
        certspotter: &certspotter,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    attach(settings, request_target, results, &services).await
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests;
