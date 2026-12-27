use crate::Result;
use crate::certificates::{
    parser::CertificateChain, revocation::RevocationResult, validator::ValidationResult,
};
use crate::ciphers::tester::ProtocolCipherSummary;
use crate::client_sim::simulator::ClientSimulationResult;
use crate::http::tester::HeaderAnalysisResult;
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::rating::RatingResult;
use crate::vulnerabilities::VulnerabilityResult;
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::Hash;

pub const OUTPUT_SCHEMA_VERSION: &str = "1.1";
pub const SUPPORTED_OUTPUT_SCHEMA_VERSIONS: &[&str] = &["1.0", OUTPUT_SCHEMA_VERSION];

fn default_schema_version() -> String {
    OUTPUT_SCHEMA_VERSION.to_string()
}

fn default_package_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

pub(crate) fn serialize_sorted_map<S, K, V>(
    map: &HashMap<K, V>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
    K: Ord + Serialize + Eq + Hash,
    V: Serialize,
{
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_by_key(|(left_key, _)| *left_key);

    let mut map_serializer = serializer.serialize_map(Some(entries.len()))?;
    for (key, value) in entries {
        map_serializer.serialize_entry(key, value)?;
    }
    map_serializer.end()
}

/// Certificate analysis result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateAnalysisResult {
    pub chain: CertificateChain,
    pub validation: ValidationResult,
    pub revocation: Option<RevocationResult>,
    /// Per-channel SCT delivery of the leaf (certificate, TLS extension,
    /// stapled OCSP); `None` when not measured (e.g. stored results)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sct_delivery: Option<crate::certificates::ct::SctDeliveryReport>,
}

impl CertificateAnalysisResult {
    /// The leaf and the certificates above it a client verifies on the path
    /// the validator judged (with the scan's trust store and `--add-ca`
    /// roots), which compliance and `--policy` judge like the grade; a stored
    /// result, which does not keep it, rebuilds it from the chain.
    pub fn verified_path(&self) -> Vec<crate::certificates::parser::CertificateInfo> {
        match &self.validation.verified_path {
            Some(path) => path.clone(),
            None => {
                crate::certificates::validator::CertificateValidator::verified_path_certificates(
                    &self.chain,
                )
            }
        }
    }
}

/// A certificate chain the server serves to clients of another key type
/// than `ScanResults::certificate_chain`'s leaf, such as an RSA chain beside
/// an ECDSA one (SSL Labs API v3 `certChains`, one per key type), analysed
/// like the main chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTypeCertificateChain {
    /// Key type of the leaf: `RSA`, `ECDSA` or `EdDSA`
    pub key_type: String,
    #[serde(flatten)]
    pub analysis: CertificateAnalysisResult,
}

impl KeyTypeCertificateChain {
    /// How findings and violations of this chain are prefixed:
    /// `RSA certificate`.
    pub fn label(&self) -> String {
        format!("{} certificate", self.key_type)
    }
}

/// Fingerprint results - TLS fingerprinting data (JA3, JA3S, JARM)
///
/// Groups all fingerprinting-related fields together for Interface Segregation.
/// Consumers that only need fingerprint data can work with this struct directly.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FingerprintResults {
    pub ja3_fingerprint: Option<crate::fingerprint::Ja3Fingerprint>,
    pub ja3_match: Option<crate::fingerprint::Ja3Signature>,
    pub ja3s_fingerprint: Option<crate::fingerprint::Ja3sFingerprint>,
    pub ja3s_match: Option<crate::fingerprint::Ja3sSignature>,
    pub jarm_fingerprint: Option<crate::fingerprint::JarmFingerprint>,
    pub client_hello_raw: Option<Vec<u8>>,
    pub server_hello_raw: Option<Vec<u8>>,
}

/// HTTP results - HTTP header analysis data
///
/// Groups HTTP-related fields for Interface Segregation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpResults {
    pub http_headers: Option<HeaderAnalysisResult>,
}

/// Rating results - SSL Labs rating data
///
/// Groups rating-related fields for Interface Segregation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RatingResults {
    pub ssl_rating: Option<RatingResult>,
}

/// Advanced results - Optional advanced analysis data
///
/// Groups optional/advanced fields for Interface Segregation.
/// These are typically only populated when specific flags are used.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdvancedResults {
    pub intolerance: Option<crate::protocols::intolerance::IntoleranceTestResult>,
    pub alpn_result: Option<crate::protocols::alpn::AlpnReport>,
    pub signature_algorithms: Option<crate::protocols::signatures::SignatureEnumerationResult>,
    pub key_exchange_groups: Option<crate::protocols::groups::GroupEnumerationResult>,
    pub client_simulations: Option<Vec<ClientSimulationResult>>,
    pub client_cas: Option<crate::protocols::client_cas::ClientCAsResult>,
    pub cdn_detection: Option<crate::fingerprint::CdnDetection>,
    pub load_balancer_info: Option<crate::fingerprint::LoadBalancerInfo>,
    pub pqc_readiness: Option<crate::pqc::PqcReadinessAssessment>,
}

/// Scan metadata - Multi-IP scan information and connection metadata
///
/// Groups multi-IP scan metadata, SNI info, and probe status for ISP compliance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanMetadata {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default = "default_package_version")]
    pub scanner_version: String,
    #[serde(default = "default_package_version")]
    pub ruleset_version: String,
    #[serde(default = "default_package_version")]
    pub data_version: String,
    pub pre_handshake_used: bool,
    pub scanned_ips: Vec<crate::utils::anycast::IpScanResult>,
    /// The one address a single-address scan connected to (`--ip`,
    /// `--first-ip-only`, or a host resolving to one address). Absent for a
    /// multi-IP scan (see `scanned_ips`) and when a `socks5h://` proxy picked
    /// the address (no `--ip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_ip: Option<std::net::IpAddr>,
    pub sni_used: Option<String>,
    /// The plaintext negotiation the scan performed before TLS, by its `-t`
    /// name (`smtp`, `imap`, `xmpp-server`, `postgres`, `rdp`, ...). Absent
    /// when the scan spoke TLS directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls_protocol: Option<String>,
    pub sni_generation_method: Option<SniMethod>,
    pub probe_status: crate::scanner::probe_status::ProbeStatus,
    pub inconsistencies: Option<Vec<crate::scanner::inconsistency::Inconsistency>>,
    /// Scan-level warnings: a phase that could not complete (with its
    /// error), a cipher list left incomplete by failed probes, skipped
    /// addresses. Serialized as `scan_warnings`, omitted when empty.
    #[serde(
        default,
        rename = "scan_warnings",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub human_warnings: Vec<String>,

    /// Full multi-IP scan report (only populated for multi-IP scans)
    /// This is used by the command layer for JSON export of per-IP results.
    #[serde(skip)]
    pub multi_ip_report: Option<crate::scanner::multi_ip::MultiIpScanReport>,

    /// The results of each successfully scanned MX host of a `--mx` domain
    /// aggregate, by host name in MX preference order: the aggregate is
    /// worst-case, so certificate findings judge every host's chain (and
    /// those of its addresses) and stored history keeps every host's own
    /// protocols, suites and grade. Not serialized: each host's own results
    /// are exported under `mx_records`.
    #[serde(skip)]
    pub mx_hosts: Vec<(String, ScanResults)>,

    /// The endpoints of a `--mx` domain aggregate that could not be scanned,
    /// with their errors: an MX host (`mx.example.net`) or one address of a
    /// scanned host (`mx.example.net (192.0.2.1)`). The run exits 1 for
    /// them, as for a multi-IP scan's failed address. Not serialized: the
    /// `mx_records` collection carries each host's own error.
    #[serde(skip)]
    pub failed_mx_endpoints: Vec<(String, String)>,

    /// The scan phases that could not complete and leave the scan
    /// incomplete (see `ScanPhase::failure_leaves_scan_incomplete`): the run
    /// exits 1 for them. Serialized as `failed_phases`, omitted when empty;
    /// `scan_warnings` also carries each one ([`failed_phase_warning`]). The
    /// phases that failed on one address of a multi-IP scan or on one MX
    /// host are in that address's or host's own results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_phases: Vec<PhaseFailure>,
}

impl Default for ScanMetadata {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            scanner_version: default_package_version(),
            ruleset_version: default_package_version(),
            data_version: default_package_version(),
            pre_handshake_used: false,
            scanned_ips: Vec::new(),
            scanned_ip: None,
            sni_used: None,
            starttls_protocol: None,
            sni_generation_method: None,
            probe_status: Default::default(),
            inconsistencies: None,
            human_warnings: Vec::new(),
            multi_ip_report: None,
            mx_hosts: Vec::new(),
            failed_mx_endpoints: Vec::new(),
            failed_phases: Vec::new(),
        }
    }
}

/// Scan results - Main struct with ISP-compliant composition
///
/// Uses composition of sub-structs for Interface Segregation Principle compliance.
/// Consumers can access only the data they need through the appropriate sub-struct.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResults {
    // Core results (always present)
    pub target: String,
    pub scan_time_ms: u64,

    // Protocol & Cipher results
    pub protocols: Vec<ProtocolTestResult>,
    #[serde(serialize_with = "serialize_sorted_map")]
    pub ciphers: HashMap<Protocol, ProtocolCipherSummary>,

    // Certificate results (optional group)
    pub certificate_chain: Option<CertificateAnalysisResult>,

    /// Chains the server serves for the other key types it holds (an RSA
    /// chain beside an ECDSA `certificate_chain`), each validated and
    /// judged like it; omitted when the server serves one key type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_certificate_chains: Vec<KeyTypeCertificateChain>,

    /// Key types (`RSA`, `ECDSA`, `EdDSA`) whose certificate probe failed
    /// (reset, silence, no connection) or got a chain that does not parse:
    /// the server may serve a chain for
    /// them that the scan did not see, so scan comparisons do not read its
    /// absence as a chain added or no longer served. Omitted when every
    /// probe ran; a multi-IP aggregate leaves it to each address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprobed_certificate_key_types: Vec<String>,

    // Fingerprint results (optional group)
    pub fingerprints: Option<FingerprintResults>,

    // HTTP results (optional group)
    pub http: Option<HttpResults>,

    // Vulnerability results
    pub vulnerabilities: Vec<VulnerabilityResult>,

    /// Size of the server's finite-field DH group, measured when the cipher
    /// scan accepted a DHE suite (worst address); `None` when no DHE suite
    /// was accepted or ciphers were not enumerated. Feeds the SSL Labs DH
    /// grade caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dh_group: Option<crate::protocols::intolerance::DhGroupSize>,

    // Rating
    pub rating: Option<RatingResults>,

    // Advanced/Optional results
    pub advanced: Option<AdvancedResults>,

    /// Sibling hosts of the same domain with a quick PQC check (`--discover-hosts`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_discovery: Option<crate::pqc::host_discovery::HostDiscoveryReport>,

    /// Encrypted ClientHello verdict of an `--ech` scan
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<crate::protocols::ech::EchReport>,

    /// RFC 9345 delegated-credential verdict of the certificate phase
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_credential:
        Option<crate::certificates::delegated_credentials::DelegatedCredentialReport>,

    /// MTA-STS, TLS-RPT and per-MX DANE of an `--mx` domain (aggregated
    /// MX results only)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_security: Option<crate::mail_security::MailSecurityReport>,

    // Scan metadata (multi-IP, SNI, probe status)
    #[serde(flatten)]
    pub scan_metadata: ScanMetadata,
}

impl ScanResults {
    /// Get HTTP headers (convenience accessor)
    pub fn http_headers(&self) -> Option<&HeaderAnalysisResult> {
        self.http.as_ref().and_then(|h| h.http_headers.as_ref())
    }

    /// Get SSL rating (convenience accessor)
    pub fn ssl_rating(&self) -> Option<&RatingResult> {
        self.rating.as_ref().and_then(|r| r.ssl_rating.as_ref())
    }

    /// Get JA3 fingerprint (convenience accessor)
    pub fn ja3_fingerprint(&self) -> Option<&crate::fingerprint::Ja3Fingerprint> {
        self.fingerprints
            .as_ref()
            .and_then(|f| f.ja3_fingerprint.as_ref())
    }

    /// Get JA3 match (convenience accessor)
    pub fn ja3_match(&self) -> Option<&crate::fingerprint::Ja3Signature> {
        self.fingerprints
            .as_ref()
            .and_then(|f| f.ja3_match.as_ref())
    }

    /// Get JA3S fingerprint (convenience accessor)
    pub fn ja3s_fingerprint(&self) -> Option<&crate::fingerprint::Ja3sFingerprint> {
        self.fingerprints
            .as_ref()
            .and_then(|f| f.ja3s_fingerprint.as_ref())
    }

    /// Get JA3S match (convenience accessor)
    pub fn ja3s_match(&self) -> Option<&crate::fingerprint::Ja3sSignature> {
        self.fingerprints
            .as_ref()
            .and_then(|f| f.ja3s_match.as_ref())
    }

    /// Get JARM fingerprint (convenience accessor)
    pub fn jarm_fingerprint(&self) -> Option<&crate::fingerprint::JarmFingerprint> {
        self.fingerprints
            .as_ref()
            .and_then(|f| f.jarm_fingerprint.as_ref())
    }

    /// Get client simulations (convenience accessor)
    pub fn client_simulations(&self) -> Option<&Vec<ClientSimulationResult>> {
        self.advanced
            .as_ref()
            .and_then(|a| a.client_simulations.as_ref())
    }

    /// Get intolerance results (convenience accessor)
    pub fn intolerance(&self) -> Option<&crate::protocols::intolerance::IntoleranceTestResult> {
        self.advanced.as_ref().and_then(|a| a.intolerance.as_ref())
    }

    /// Get ALPN result (convenience accessor)
    pub fn alpn_result(&self) -> Option<&crate::protocols::alpn::AlpnReport> {
        self.advanced.as_ref().and_then(|a| a.alpn_result.as_ref())
    }

    /// Get signature algorithms (convenience accessor)
    pub fn signature_algorithms(
        &self,
    ) -> Option<&crate::protocols::signatures::SignatureEnumerationResult> {
        self.advanced
            .as_ref()
            .and_then(|a| a.signature_algorithms.as_ref())
    }

    /// Get key exchange groups (convenience accessor)
    pub fn key_exchange_groups(&self) -> Option<&crate::protocols::groups::GroupEnumerationResult> {
        self.advanced
            .as_ref()
            .and_then(|a| a.key_exchange_groups.as_ref())
    }

    /// Get client CAs (convenience accessor)
    pub fn client_cas(&self) -> Option<&crate::protocols::client_cas::ClientCAsResult> {
        self.advanced.as_ref().and_then(|a| a.client_cas.as_ref())
    }

    /// Get CDN detection (convenience accessor)
    pub fn cdn_detection(&self) -> Option<&crate::fingerprint::CdnDetection> {
        self.advanced
            .as_ref()
            .and_then(|a| a.cdn_detection.as_ref())
    }

    /// Get load balancer info (convenience accessor)
    pub fn load_balancer_info(&self) -> Option<&crate::fingerprint::LoadBalancerInfo> {
        self.advanced
            .as_ref()
            .and_then(|a| a.load_balancer_info.as_ref())
    }

    /// Returns true when later phases clearly established a working network path.
    pub fn has_connection_evidence(&self) -> bool {
        self.protocols.iter().any(|result| result.supported)
            || self.ciphers
                .values()
                .any(|summary| !summary.supported_ciphers.is_empty())
            || self.certificate_chain.is_some()
            || self.http_headers().is_some()
            // A completed vulnerability batch implies the scanner got far enough
            // to exercise network-dependent checks, even when findings are negative.
            || !self.vulnerabilities.is_empty()
            || self.ja3_fingerprint().is_some()
            || self.ja3s_fingerprint().is_some()
            || self.jarm_fingerprint().is_some()
            || self
                .client_simulations()
                .is_some_and(|simulations| simulations.iter().any(|simulation| simulation.success))
            || self.signature_algorithms().is_some_and(|result| {
                result.algorithms.iter().any(|algorithm| algorithm.supported)
            })
            || self.key_exchange_groups().is_some_and(|result| {
                result.measured || result.groups.iter().any(|group| group.supported)
            })
            || self.client_cas().is_some_and(|result| {
                result.requires_client_auth || !result.cas.is_empty()
            })
            || self.intolerance().is_some_and(|result| {
                result.extension_intolerance
                    || result.version_intolerance
                    || result.long_handshake_intolerance
                    || result.incorrect_sni_alerts
                    || result.uses_common_dh_primes
            })
            || self
                .alpn_result()
                .is_some_and(|report| report.alpn_enabled)
            || self.cdn_detection().is_some()
            || self.load_balancer_info().is_some()
    }

    /// Ensure fingerprints sub-struct exists and return mutable reference
    pub fn fingerprints_mut(&mut self) -> &mut FingerprintResults {
        self.fingerprints
            .get_or_insert_with(FingerprintResults::default)
    }

    /// Ensure http sub-struct exists and return mutable reference
    pub fn http_mut(&mut self) -> &mut HttpResults {
        self.http.get_or_insert_with(HttpResults::default)
    }

    /// Ensure rating sub-struct exists and return mutable reference
    pub fn rating_mut(&mut self) -> &mut RatingResults {
        self.rating.get_or_insert_with(RatingResults::default)
    }

    /// Ensure advanced sub-struct exists and return mutable reference
    pub fn advanced_mut(&mut self) -> &mut AdvancedResults {
        self.advanced.get_or_insert_with(AdvancedResults::default)
    }

    /// Attach the PQC migration roadmap, derived from these results, to the
    /// PQC readiness assessment; nothing when readiness was not assessed.
    /// Called on the final (aggregate) result, so the roadmap judges every
    /// backend's protocols and the weakest backend's groups.
    pub fn attach_pqc_migration_roadmap(&mut self) {
        let roadmap = self
            .pqc_readiness()
            .map(|_| crate::pqc::RoadmapGenerator::from_scan(self));
        if let Some(pqc) = self
            .advanced
            .as_mut()
            .and_then(|a| a.pqc_readiness.as_mut())
        {
            pqc.migration_roadmap = roadmap;
        }
    }

    /// Get PQC readiness assessment (convenience accessor)
    pub fn pqc_readiness(&self) -> Option<&crate::pqc::PqcReadinessAssessment> {
        self.advanced
            .as_ref()
            .and_then(|a| a.pqc_readiness.as_ref())
    }

    /// True when a multi-IP scan could not scan one of the target's addresses
    /// (refused, timed out, failed handshake): the results cover the others only.
    pub fn has_failed_address(&self) -> bool {
        self.scan_metadata
            .multi_ip_report
            .as_ref()
            .is_some_and(|report| report.failed_scans > 0)
            || !self.scan_metadata.failed_mx_endpoints.is_empty()
    }

    /// True when a scan phase could not complete, on this scan, on one
    /// address of a multi-IP scan or on one host of a `--mx` aggregate.
    pub fn has_failed_phase(&self) -> bool {
        !self.failed_phases().is_empty()
    }

    /// The phases that could not complete and leave the scan incomplete, on
    /// this scan, then on each address of a multi-IP scan (by address) and
    /// each `--mx` host, each with the scan warning it shows in these
    /// results (an address's or host's own warnings carry its prefix).
    pub fn failed_phases(&self) -> Vec<FailedPhase<'_>> {
        let metadata = &self.scan_metadata;
        let mut failed: Vec<FailedPhase<'_>> = metadata
            .failed_phases
            .iter()
            .map(|failure| FailedPhase {
                location: Vec::new(),
                phase: &failure.phase,
                error: &failure.error,
            })
            .collect();
        let mut addresses: Vec<_> = metadata
            .multi_ip_report
            .iter()
            .flat_map(|report| report.per_ip_results.values())
            .collect();
        addresses.sort_by_key(|result| result.ip);
        let nested = addresses
            .into_iter()
            .map(|result| (result.ip.to_string(), &result.scan_result))
            .chain(
                metadata
                    .mx_hosts
                    .iter()
                    .map(|(host, scan)| (host.clone(), scan)),
            );
        for (location, scan) in nested {
            failed.extend(scan.failed_phases().into_iter().map(|mut phase| {
                phase.location.insert(0, location.clone());
                phase
            }));
        }
        failed
    }

    /// True when the results do not cover the whole scan: an address that
    /// could not be scanned or a phase that could not complete. The run
    /// exits 1 (exit-code precedence).
    pub fn is_incomplete(&self) -> bool {
        self.has_failed_address() || self.has_failed_phase()
    }

    /// Why this scan's own vulnerability phase could not complete (it was
    /// not run once the target stopped answering, or it failed), if it did
    /// not.
    pub(crate) fn vulnerability_phase_failure(&self) -> Option<&str> {
        self.scan_metadata
            .failed_phases
            .iter()
            .find(|failure| {
                failure.phase
                    == crate::scanner::phases::vulnerability_phase::VULNERABILITY_PHASE_NAME
            })
            .map(|failure| failure.error.as_str())
    }

    /// True when this scan's cipher phase could not complete because the
    /// target stopped answering during it: its failed probes show the target
    /// going down, not rate limiting.
    pub(crate) fn cipher_phase_lost_target(&self) -> bool {
        self.scan_metadata.failed_phases.iter().any(|failure| {
            failure.phase == crate::scanner::phases::cipher_phase::CIPHER_PHASE_NAME
                && failure.error.contains("the target stopped answering")
        })
    }

    /// Record a scan phase that could not complete with its error (see
    /// [`ScanMetadata::failed_phases`]).
    pub fn add_failed_phase(&mut self, phase: &str, error: &str) {
        self.scan_metadata.failed_phases.push(PhaseFailure {
            phase: phase.to_string(),
            error: error.to_string(),
        });
    }

    /// The addresses a multi-IP scan could not scan, with their errors,
    /// ordered by address.
    pub fn failed_addresses(&self) -> Vec<(std::net::IpAddr, &str)> {
        let mut failed: Vec<_> = self
            .scan_metadata
            .multi_ip_report
            .iter()
            .flat_map(|report| report.per_ip_results.values())
            .filter_map(|result| result.error.as_deref().map(|error| (result.ip, error)))
            .collect();
        failed.sort_by_key(|(ip, _)| *ip);
        failed
    }

    /// Record a human-facing warning for terminal presentation.
    pub fn add_human_warning(&mut self, warning: impl Into<String>) {
        self.scan_metadata.human_warnings.push(warning.into());
    }
}

/// A phase that could not complete on the scan whose results record it
/// (see [`ScanMetadata::failed_phases`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseFailure {
    /// The phase, as its progress stage names it.
    pub phase: String,
    /// Why it could not complete.
    pub error: String,
}

/// A scan phase that could not complete (see [`ScanResults::failed_phases`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedPhase<'a> {
    /// The multi-IP address and/or `--mx` host it failed on, outermost
    /// first; empty for the scanned target itself.
    pub location: Vec<String>,
    pub phase: &'a str,
    pub error: &'a str,
}

impl FailedPhase<'_> {
    /// The scan warning that reports it, as these results show it.
    pub fn warning(&self) -> String {
        let mut warning: String = self
            .location
            .iter()
            .map(|location| format!("{location}: "))
            .collect();
        warning.push_str(&failed_phase_warning(self.phase, self.error));
        warning
    }
}

/// The scan warning for a phase that could not complete.
pub fn failed_phase_warning(phase: &str, error: &str) -> String {
    format!("{phase} could not complete: {error}")
}

/// The scan warning for an address a multi-IP scan could not scan: the
/// results and grade cover the other addresses only.
pub fn failed_address_warning(ip: std::net::IpAddr, error: &str) -> String {
    format!("{ip}: scan failed ({error}); results cover the other addresses only")
}

/// The scan warning for an endpoint of a `--mx` domain that could not be
/// scanned (see [`ScanMetadata::failed_mx_endpoints`]).
pub fn failed_mx_endpoint_warning(endpoint: &str, error: &str) -> String {
    format!("{endpoint}: scan failed ({error}); results cover the other MX hosts only")
}

/// SNI generation method
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SniMethod {
    Hostname,
    ReversePTR,
    Random,
    Custom(String),
}

impl ScanResults {
    /// Export to JSON
    pub fn to_json(&self, pretty: bool) -> Result<String> {
        if pretty {
            Ok(serde_json::to_string_pretty(self)?)
        } else {
            Ok(serde_json::to_string(self)?)
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    /// The validator records the path it judged, which compliance and
    /// `--policy` read; a stored result does not keep it and rebuilds the
    /// path from the chain.
    /// The cipher terminal line blames a lost target only when the cipher
    /// phase itself found it gone.
    #[test]
    fn cipher_phase_lost_target_needs_the_cipher_phase_lost_failure() {
        let mut results = ScanResults::default();
        assert!(!results.cipher_phase_lost_target());
        results.add_failed_phase("Testing Cipher Suites", "TLS 1.2: timed out");
        results.add_failed_phase(
            "Testing Vulnerabilities",
            "Not run: the target stopped answering during the scan",
        );
        assert!(!results.cipher_phase_lost_target());
        results.add_failed_phase(
            "Testing Cipher Suites",
            "cannot connect to 127.0.0.1:443 (the target stopped answering during the scan: timed out)",
        );
        assert!(results.cipher_phase_lost_target());
    }

    #[test]
    fn verified_path_is_the_validator_path_or_rebuilt_from_a_stored_chain() {
        let leaf = crate::certificates::parser::CertificateInfo {
            subject: "CN=leaf".to_string(),
            issuer: "CN=Unknown CA".to_string(),
            der_bytes: vec![1],
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 1,
        };
        let validation =
            crate::certificates::validator::CertificateValidator::new("leaf".to_string())
                .validate_chain(&chain)
                .expect("validation");
        let mut analysis = CertificateAnalysisResult {
            chain,
            validation,
            revocation: None,
            sct_delivery: None,
        };
        let mut judged = leaf.clone();
        judged.der_bytes = vec![2];
        analysis.validation.verified_path = Some(vec![judged]);
        assert_eq!(analysis.verified_path()[0].der_bytes, [2]);

        let stored: CertificateAnalysisResult =
            serde_json::from_value(serde_json::to_value(&analysis).unwrap()).unwrap();
        assert!(stored.validation.verified_path.is_none());
        assert_eq!(stored.verified_path()[0].der_bytes, [1]);
    }

    fn with_failed_phase() -> ScanResults {
        let mut results = ScanResults::default();
        results.add_failed_phase("Analyzing Certificate", "handshake failed");
        results
    }

    /// A phase that could not complete, on the scan itself, on one address
    /// of a multi-IP scan or on one MX host, leaves the results incomplete.
    #[test]
    fn a_failed_phase_anywhere_makes_the_results_incomplete() {
        assert!(!ScanResults::default().is_incomplete());
        let direct = with_failed_phase();
        assert_eq!(
            direct.scan_metadata.failed_phases,
            [PhaseFailure {
                phase: "Analyzing Certificate".to_string(),
                error: "handshake failed".to_string()
            }]
        );
        // Serialized for machine consumers beside its scan warning, and read
        // back from stored results.
        let json = serde_json::to_value(&direct).unwrap();
        assert_eq!(
            json["failed_phases"],
            serde_json::json!([{"phase": "Analyzing Certificate", "error": "handshake failed"}])
        );
        let stored: ScanResults = serde_json::from_value(json).unwrap();
        assert!(stored.is_incomplete());
        assert!(
            serde_json::to_value(ScanResults::default())
                .unwrap()
                .get("failed_phases")
                .is_none()
        );
        assert!(direct.has_failed_phase() && direct.is_incomplete());

        let mut multi_ip = crate::scanner::test_support::multi_ip_scan_with_failures(0);
        assert!(!multi_ip.is_incomplete());
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        multi_ip
            .scan_metadata
            .multi_ip_report
            .as_mut()
            .unwrap()
            .per_ip_results
            .insert(
                ip,
                crate::scanner::inconsistency::SingleIpScanResult {
                    ip,
                    scan_result: with_failed_phase(),
                    scan_duration_ms: 0,
                    error: None,
                },
            );
        assert!(!multi_ip.has_failed_address());
        assert!(multi_ip.is_incomplete());

        let mut mx = ScanResults::default();
        mx.scan_metadata
            .mx_hosts
            .push(("mx.example.com".to_string(), ScanResults::default()));
        assert!(!mx.is_incomplete());
        mx.scan_metadata
            .mx_hosts
            .push(("mx2.example.com".to_string(), with_failed_phase()));
        assert!(mx.is_incomplete());

        // Each failed phase names where it failed, as the aggregate's scan
        // warnings prefix it: an address, an MX host, or an address of one.
        let warnings = |results: &ScanResults| {
            results
                .failed_phases()
                .iter()
                .map(FailedPhase::warning)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            warnings(&direct),
            ["Analyzing Certificate could not complete: handshake failed"]
        );
        assert_eq!(
            warnings(&multi_ip),
            ["192.0.2.1: Analyzing Certificate could not complete: handshake failed"]
        );
        mx.scan_metadata
            .mx_hosts
            .push(("mx3.example.com".to_string(), multi_ip));
        assert_eq!(
            warnings(&mx),
            [
                "mx2.example.com: Analyzing Certificate could not complete: handshake failed",
                "mx3.example.com: 192.0.2.1: Analyzing Certificate could not complete: handshake failed"
            ]
        );
    }

    fn readiness_only() -> crate::pqc::PqcReadinessAssessment {
        serde_json::from_value(serde_json::json!({
            "score": 0, "level": "None", "pq_safe_groups": [],
            "quantum_vulnerable_only": true, "hndl_risk": true, "recommendations": [],
        }))
        .expect("assessment JSON must deserialize")
    }

    fn protocol(protocol: Protocol, supported: bool) -> ProtocolTestResult {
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

    #[test]
    fn migration_roadmap_is_attached_only_with_pqc_readiness() {
        let mut results = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![
                protocol(Protocol::TLS10, true),
                protocol(Protocol::TLS13, true),
            ],
            ..Default::default()
        };
        results.attach_pqc_migration_roadmap();
        assert!(results.advanced.is_none());
        assert!(
            !results
                .to_json(false)
                .unwrap()
                .contains("migration_roadmap")
        );

        results.advanced_mut().pqc_readiness = Some(readiness_only());
        results.attach_pqc_migration_roadmap();
        let roadmap = results
            .pqc_readiness()
            .and_then(|pqc| pqc.migration_roadmap.as_ref())
            .expect("roadmap attached next to the readiness assessment");
        assert_eq!(roadmap.target, "example.com:443");
        let titles: Vec<&str> = roadmap.steps.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "Disable TLS 1.0 / TLS 1.1",
                "Measure key exchange group support",
                "Plan hybrid PQC certificate migration",
                "Full PQC certificate deployment",
            ]
        );
        let json: serde_json::Value =
            serde_json::from_str(&results.to_json(false).unwrap()).unwrap();
        let step = &json["advanced"]["pqc_readiness"]["migration_roadmap"]["steps"][0];
        assert_eq!(step["severity"], "High");
        assert_eq!(step["phase"], 1);
    }

    #[test]
    fn sorted_map_and_pretty_scan_json_are_serialized() {
        #[derive(Serialize)]
        struct SortedMap {
            #[serde(serialize_with = "serialize_sorted_map")]
            values: HashMap<String, u8>,
        }

        let sorted = SortedMap {
            values: HashMap::from([("z".to_string(), 2), ("a".to_string(), 1)]),
        };
        assert_eq!(
            serde_json::to_string(&sorted).unwrap(),
            r#"{"values":{"a":1,"z":2}}"#
        );

        let results = ScanResults::default();
        assert!(results.to_json(true).unwrap().contains('\n'));
    }

    #[test]
    fn empty_cipher_summary_does_not_count_as_connection_evidence() {
        let mut results = ScanResults::default();
        results.ciphers.insert(
            Protocol::TLS12,
            ProtocolCipherSummary {
                protocol: Protocol::TLS12,
                supported_ciphers: Vec::new(),
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: crate::ciphers::tester::CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );

        assert!(!results.has_connection_evidence());
    }

    #[test]
    fn scan_metadata_serializes_flat() {
        let results = ScanResults::default();
        let json = serde_json::to_value(&results).unwrap();
        // Fields from ScanMetadata should appear at the root level (not nested)
        assert!(json.get("pre_handshake_used").is_some());
        assert!(json.get("probe_status").is_some());
        assert!(json.get("scanned_ips").is_some());
        assert_eq!(json["schema_version"], OUTPUT_SCHEMA_VERSION);
        assert_eq!(json["scanner_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(json["ruleset_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(json["data_version"], env!("CARGO_PKG_VERSION"));
        // There should be no "scan_metadata" wrapper key
        assert!(json.get("scan_metadata").is_none());
    }
}
