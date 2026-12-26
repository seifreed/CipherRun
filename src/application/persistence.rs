use crate::application::ScanResults;
use crate::certificates::revocation::RevocationResult;
use crate::certificates::validator::parse_cert_date;
use crate::scanner::CertificateAnalysisResult;
use crate::utils::network::{normalize_dns_hostname, split_target_host_port};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};

fn parse_persisted_cert_date(raw: &str, field: &str) -> crate::Result<DateTime<Utc>> {
    parse_cert_date(raw).ok_or_else(|| crate::TlsError::ParseError {
        message: format!(
            "Invalid certificate {} date for persistence: {}",
            field, raw
        ),
    })
}

fn usize_to_i32(value: usize, field: &str) -> crate::Result<i32> {
    i32::try_from(value).map_err(|_| crate::TlsError::ParseError {
        message: format!("{field} value exceeds persistence range: {value}"),
    })
}

#[derive(Debug, Clone)]
pub struct PersistedScan {
    pub target_hostname: String,
    pub target_port: u16,
    pub principal_id: Option<String>,
    pub tenant_id: Option<String>,
    pub created_by_key_id: Option<String>,
    pub overall_grade: Option<String>,
    pub overall_score: Option<u8>,
    pub scan_duration_ms: u64,
    pub revocation: Option<RevocationResult>,
    pub protocols: Vec<PersistedProtocol>,
    pub ciphers: Vec<PersistedCipher>,
    pub vulnerabilities: Vec<PersistedVulnerability>,
    /// Vulnerability types the scan settled: a check that confirmed the
    /// vulnerability, or ended not vulnerable / not applicable. Empty when
    /// the scan ran no vulnerability check.
    pub conclusive_vulnerability_checks: BTreeSet<String>,
    /// Chains of another key type the scan could not ask for (the key
    /// type's probe failed), labelled as `PersistedCertificate::endpoint`
    /// labels them (`RSA`, `<address> RSA`, `<host> RSA`, `<host>
    /// (<address>) RSA`); comparisons do not read them as no longer served.
    pub unprobed_certificate_chains: Vec<String>,
    pub ratings: Vec<PersistedRating>,
    pub certificates: Vec<PersistedCertificate>,
}

#[derive(Debug, Clone)]
pub struct PersistedProtocol {
    pub protocol_name: String,
    pub enabled: bool,
    pub preferred: bool,
    /// The protocol test ended inconclusive (support not established).
    pub inconclusive: bool,
    /// Failed probes may have left the protocol's cipher list incomplete.
    pub cipher_list_incomplete: bool,
    /// The protocol's cipher suites were enumerated (it has a cipher
    /// summary), even if none was accepted.
    pub ciphers_enumerated: bool,
    /// The address of a multi-IP scan this row describes; `None` for the
    /// scan's worst-case aggregate.
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersistedCipher {
    pub protocol_name: String,
    pub cipher_name: String,
    pub key_exchange: Option<String>,
    pub authentication: Option<String>,
    pub encryption: Option<String>,
    pub mac: Option<String>,
    pub bits: Option<i32>,
    pub forward_secrecy: bool,
    pub strength: String,
    /// The address of a multi-IP scan this row describes; `None` for the
    /// scan's worst-case aggregate.
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersistedVulnerability {
    pub vulnerability_type: String,
    pub severity: String,
    pub description: Option<String>,
    pub cve_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersistedRating {
    pub category: String,
    pub score: i32,
    pub grade: Option<String>,
    pub rationale: Option<String>,
    /// The address of a multi-IP scan this row rates (category
    /// `ENDPOINT_RATING_CATEGORY`); `None` for the scan's category scores.
    pub endpoint: Option<String>,
}

/// The rating category of an address's own overall grade and score.
pub(crate) const ENDPOINT_RATING_CATEGORY: &str = "overall";

#[derive(Debug, Clone)]
pub struct PersistedCertificate {
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub serial_number: Option<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub signature_algorithm: Option<String>,
    pub public_key_algorithm: Option<String>,
    pub public_key_size: Option<i32>,
    pub san_domains: Vec<String>,
    pub is_ca: bool,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub der_bytes: Option<Vec<u8>>,
    pub chain_position: i32,
    /// The endpoint that served this chain: an address of a multi-IP scan,
    /// or an MX host (`host`, or `host (address)` for one of its addresses)
    /// of a `--mx` scan. `None` for the scan's representative chain.
    pub endpoint: Option<String>,
}

/// The chain every scanned endpoint served, besides the representative one:
/// each other key type's chain, by key type (`RSA`, `ECDSA`, `EdDSA`; on a
/// multi-IP scan by address and key type, `<address> RSA`, since backends
/// can serve different chains of one key type), then each address of a
/// multi-IP scan, lowest first, then each MX host of a `--mx` aggregate (and
/// its other key types' chains, `<host> RSA` or `<host> (<address>) RSA`, and
/// its addresses), in MX preference order.
fn endpoint_chains(results: &ScanResults) -> Vec<(String, &CertificateAnalysisResult)> {
    let key_types: Vec<_> = match crate::scanner::findings::backend_key_type_chains(results) {
        Some(addresses) => addresses
            .into_iter()
            .map(|(ip, chain)| (format!("{ip} {}", chain.key_type), &chain.analysis))
            .collect(),
        None => results
            .additional_certificate_chains
            .iter()
            .map(|chain| (chain.key_type.clone(), &chain.analysis))
            .collect(),
    };
    let addresses = crate::scanner::findings::backend_address_chains(results)
        .into_iter()
        .map(|(ip, analysis)| (ip.to_string(), analysis));
    let mx_hosts = crate::scanner::findings::mx_endpoint_certificate_chains(results, |chain| {
        chain.key_type.clone()
    });
    key_types
        .into_iter()
        .chain(addresses)
        .chain(mx_hosts)
        .collect()
}

/// The chains of another key type the scan could not ask for, labelled as
/// [`endpoint_chains`] labels the chains it got: the target's (`RSA`, or
/// `<address> RSA` on a multi-IP scan), then each MX host's (`<host> RSA`,
/// `<host> (<address>) RSA`), in MX preference order.
fn unprobed_chains(results: &ScanResults) -> Vec<String> {
    let mut labels = unprobed_key_type_labels(results, None);
    for (host, scan) in &results.scan_metadata.mx_hosts {
        labels.extend(unprobed_key_type_labels(scan, Some(host)));
    }
    labels
}

fn unprobed_key_type_labels(scan: &ScanResults, host: Option<&str>) -> Vec<String> {
    match crate::scanner::findings::backend_unprobed_key_types(scan) {
        Some(addresses) => addresses
            .into_iter()
            .map(|(ip, key_type)| match host {
                Some(host) => format!("{host} ({ip}) {key_type}"),
                None => format!("{ip} {key_type}"),
            })
            .collect(),
        None => scan
            .unprobed_certificate_key_types
            .iter()
            .map(|key_type| match host {
                Some(host) => format!("{host} {key_type}"),
                None => key_type.clone(),
            })
            .collect(),
    }
}

/// The results of every endpoint a scan stands for besides its aggregate,
/// labelled as their certificate chains are ([`endpoint_chains`]): each
/// reached address of a multi-IP scan, then each MX host of a `--mx`
/// aggregate (`<host>`) and each reached address of a multi-IP MX host
/// (`<host> (<address>)`), in MX preference order.
fn scanned_endpoints(results: &ScanResults) -> Vec<(String, &ScanResults)> {
    let mut endpoints: Vec<_> = crate::scanner::diff::reached_endpoints(results)
        .into_iter()
        .collect();
    for (host, scan) in &results.scan_metadata.mx_hosts {
        endpoints.push((host.clone(), scan));
        endpoints.extend(
            crate::scanner::diff::reached_endpoints(scan)
                .into_iter()
                .map(|(ip, address)| (format!("{host} ({ip})"), address)),
        );
    }
    endpoints
}

fn persisted_chain(
    analysis: &CertificateAnalysisResult,
    endpoint: Option<String>,
) -> crate::Result<Vec<PersistedCertificate>> {
    analysis
        .chain
        .certificates
        .iter()
        .enumerate()
        .map(|(position, cert)| {
            Ok(PersistedCertificate {
                fingerprint_sha256: cert.fingerprint_sha256.clone().ok_or_else(|| {
                    crate::TlsError::ParseError {
                        message: format!(
                            "Missing certificate fingerprint for chain position {}",
                            position
                        ),
                    }
                })?,
                subject: cert.subject.clone(),
                issuer: cert.issuer.clone(),
                serial_number: Some(cert.serial_number.clone()),
                not_before: parse_persisted_cert_date(&cert.not_before, "not_before")?,
                not_after: parse_persisted_cert_date(&cert.not_after, "not_after")?,
                signature_algorithm: Some(cert.signature_algorithm.clone()),
                public_key_algorithm: Some(cert.public_key_algorithm.clone()),
                public_key_size: cert
                    .public_key_size
                    .map(|s| usize_to_i32(s, "certificate public_key_size"))
                    .transpose()?,
                san_domains: cert.san.clone(),
                is_ca: cert.is_ca,
                key_usage: cert.key_usage.clone(),
                extended_key_usage: cert.extended_key_usage.clone(),
                der_bytes: Some(cert.der_bytes.clone()),
                chain_position: usize_to_i32(position, "certificate chain_position")?,
                endpoint: endpoint.clone(),
            })
        })
        .collect()
}

fn persisted_protocols(results: &ScanResults, endpoint: Option<&str>) -> Vec<PersistedProtocol> {
    results
        .protocols
        .iter()
        .map(|protocol| PersistedProtocol {
            protocol_name: protocol.protocol.name().to_string(),
            enabled: protocol.supported,
            preferred: protocol.preferred,
            inconclusive: protocol.inconclusive,
            cipher_list_incomplete: results
                .ciphers
                .get(&protocol.protocol)
                .is_some_and(|summary| summary.failed_probes > 0),
            ciphers_enumerated: results.ciphers.contains_key(&protocol.protocol),
            endpoint: endpoint.map(str::to_string),
        })
        .collect()
}

fn persisted_ciphers(results: &ScanResults, endpoint: Option<&str>) -> Vec<PersistedCipher> {
    results
        .ciphers
        .iter()
        .flat_map(|(protocol, summary)| {
            summary
                .supported_ciphers
                .iter()
                .map(move |cipher| PersistedCipher {
                    protocol_name: protocol.name().to_string(),
                    cipher_name: cipher.iana_name.clone(),
                    key_exchange: Some(cipher.key_exchange.clone()),
                    authentication: Some(cipher.authentication.clone()),
                    encryption: Some(cipher.encryption.clone()),
                    mac: Some(cipher.mac.clone()),
                    bits: Some(cipher.bits as i32),
                    forward_secrecy: cipher.has_forward_secrecy(),
                    strength: match cipher.strength() {
                        crate::ciphers::CipherStrength::NULL => "null".to_string(),
                        crate::ciphers::CipherStrength::Export => "export".to_string(),
                        crate::ciphers::CipherStrength::Low => "low".to_string(),
                        crate::ciphers::CipherStrength::Medium => "medium".to_string(),
                        crate::ciphers::CipherStrength::High => "high".to_string(),
                    },
                    endpoint: endpoint.map(str::to_string),
                })
        })
        .collect()
}

impl PersistedScan {
    pub fn from_scan_results(results: &ScanResults) -> crate::Result<Self> {
        Self::try_from_scan_results(results)
    }

    pub fn with_owner(
        mut self,
        principal_id: impl Into<String>,
        tenant_id: Option<String>,
        created_by_key_id: impl Into<String>,
    ) -> Self {
        self.principal_id = Some(principal_id.into());
        self.tenant_id = tenant_id;
        self.created_by_key_id = Some(created_by_key_id.into());
        self
    }

    pub fn try_from_scan_results(results: &ScanResults) -> crate::Result<Self> {
        let (target_hostname, target_port) = match split_target_host_port(&results.target) {
            Ok((hostname, Some(port))) => (hostname, port),
            Ok((hostname, None)) => (hostname, 443),
            Err(error) => {
                return Err(crate::TlsError::ParseError {
                    message: format!(
                        "Invalid scan target for persistence '{}': {}",
                        results.target, error
                    ),
                });
            }
        };
        let target_hostname = normalize_dns_hostname(target_hostname);

        let overall_grade = results.ssl_rating().map(|rating| rating.grade.to_string());
        let overall_score = results.ssl_rating().map(|rating| rating.score);
        let revocation = results
            .certificate_chain
            .as_ref()
            .and_then(|cert| cert.revocation.clone());

        let mut protocols = persisted_protocols(results, None);
        let mut ciphers = persisted_ciphers(results, None);
        let vulnerabilities = results
            .vulnerabilities
            .iter()
            .filter(|v| v.status() == crate::vulnerabilities::FindingStatus::ConfirmedVulnerable)
            .map(|v| PersistedVulnerability {
                vulnerability_type: format!("{:?}", v.vuln_type),
                severity: match v.severity {
                    crate::vulnerabilities::Severity::Critical => "critical".to_string(),
                    crate::vulnerabilities::Severity::High => "high".to_string(),
                    crate::vulnerabilities::Severity::Medium => "medium".to_string(),
                    crate::vulnerabilities::Severity::Low => "low".to_string(),
                    crate::vulnerabilities::Severity::Info => "info".to_string(),
                },
                description: Some(v.details.clone()),
                cve_id: v.cve.clone(),
            })
            .collect();

        // A type with any confirmed result is settled as vulnerable; otherwise
        // every result must have ended not vulnerable (or not applicable).
        let mut settled: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for finding in &results.vulnerabilities {
            use crate::vulnerabilities::FindingStatus;
            let status = finding.status();
            let (confirmed, all_clean) = settled
                .entry(format!("{:?}", finding.vuln_type))
                .or_insert((false, true));
            *confirmed |= status == FindingStatus::ConfirmedVulnerable;
            *all_clean &= matches!(
                status,
                FindingStatus::NotVulnerable | FindingStatus::NotApplicable
            );
        }
        let conclusive_vulnerability_checks = settled
            .into_iter()
            .filter_map(|(vuln_type, (confirmed, all_clean))| {
                (confirmed || all_clean).then_some(vuln_type)
            })
            .collect();

        let mut ratings = results
            .ssl_rating()
            .map(|rating| {
                vec![
                    PersistedRating {
                        category: "certificate".to_string(),
                        score: i32::from(rating.certificate_score),
                        grade: None,
                        rationale: None,
                        endpoint: None,
                    },
                    PersistedRating {
                        category: "protocol".to_string(),
                        score: i32::from(rating.protocol_score),
                        grade: None,
                        rationale: None,
                        endpoint: None,
                    },
                    PersistedRating {
                        category: "key_exchange".to_string(),
                        score: i32::from(rating.key_exchange_score),
                        grade: None,
                        rationale: None,
                        endpoint: None,
                    },
                    PersistedRating {
                        category: "cipher".to_string(),
                        score: i32::from(rating.cipher_strength_score),
                        grade: None,
                        rationale: None,
                        endpoint: None,
                    },
                ]
            })
            .unwrap_or_default();

        let mut certificates = results
            .certificate_chain
            .as_ref()
            .map(|analysis| persisted_chain(analysis, None))
            .transpose()?
            .unwrap_or_default();
        for (endpoint, analysis) in endpoint_chains(results) {
            certificates.extend(persisted_chain(analysis, Some(endpoint))?);
        }
        // Each reached address of a multi-IP scan, and each MX host of a
        // `--mx` domain (and its addresses), also keeps its own protocols,
        // suites and grade: the aggregate is worst-case.
        for (endpoint, address) in scanned_endpoints(results) {
            protocols.extend(persisted_protocols(address, Some(&endpoint)));
            ciphers.extend(persisted_ciphers(address, Some(&endpoint)));
            ratings.extend(address.ssl_rating().map(|rating| PersistedRating {
                category: ENDPOINT_RATING_CATEGORY.to_string(),
                score: i32::from(rating.score),
                grade: Some(rating.grade.to_string()),
                rationale: None,
                endpoint: Some(endpoint.clone()),
            }));
        }

        Ok(Self {
            target_hostname,
            target_port,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade,
            overall_score,
            scan_duration_ms: results.scan_time_ms,
            revocation,
            protocols,
            ciphers,
            vulnerabilities,
            conclusive_vulnerability_checks,
            unprobed_certificate_chains: unprobed_chains(results),
            ratings,
            certificates,
        })
    }
}

/// Stored `--mx` scans for the history tests of the database layer, which
/// must not build scanner results itself.
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod test_support {
    use super::PersistedScan;
    use crate::ciphers::tester::{CipherOrder, ProtocolCipherSummary};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::rating::grader::Grade;
    use crate::scanner::{RatingResults, ScanResults};
    use crate::utils::mx::{MxRecord, MxTester};

    /// An MX host: its name, whether it supports TLS 1.3 besides TLS 1.2,
    /// its TLS 1.2 suites, and its grade and score.
    pub(crate) type MxHostFixture = (&'static str, bool, &'static [&'static str], Grade, u8);

    fn mx_host(&(_, tls13, suites, grade, score): &MxHostFixture) -> ScanResults {
        let supported_ciphers = suites
            .iter()
            .map(|suite| crate::ciphers::CipherSuite {
                hexcode: "0xc02f".to_string(),
                openssl_name: suite.to_string(),
                iana_name: suite.to_string(),
                protocol: "TLSv1.2".to_string(),
                key_exchange: "ECDH".to_string(),
                authentication: "RSA".to_string(),
                encryption: "AESGCM(128)".to_string(),
                mac: "AEAD".to_string(),
                bits: 128,
                export: false,
            })
            .collect();
        ScanResults {
            protocols: [(Protocol::TLS12, true), (Protocol::TLS13, tls13)]
                .into_iter()
                .map(|(protocol, supported)| ProtocolTestResult {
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
                })
                .collect(),
            ciphers: std::collections::HashMap::from([(
                Protocol::TLS12,
                ProtocolCipherSummary {
                    protocol: Protocol::TLS12,
                    supported_ciphers,
                    server_ordered: false,
                    cipher_order: CipherOrder::Client,
                    server_preference: Vec::new(),
                    preferred_cipher: None,
                    counts: Default::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 0,
                },
            )]),
            rating: Some(RatingResults {
                ssl_rating: Some(crate::rating::RatingResult {
                    grade,
                    score,
                    certificate_score: score,
                    protocol_score: score,
                    key_exchange_score: score,
                    cipher_strength_score: score,
                    warnings: Vec::new(),
                }),
            }),
            ..Default::default()
        }
    }

    /// The `--mx` aggregate of `hosts`, in MX preference order, as `--store`
    /// persists it.
    pub(crate) fn persisted_mx_scan(hosts: &[MxHostFixture]) -> PersistedScan {
        let results: Vec<_> = hosts
            .iter()
            .zip(1u16..)
            .map(|(host, priority)| {
                let mx = MxRecord {
                    priority: priority * 10,
                    hostname: host.0.to_string(),
                };
                (mx, Ok(mx_host(host)))
            })
            .collect();
        let aggregate = MxTester::aggregate_scan_results_for_domain("mail.example", 25, &results)
            .expect("MX hosts aggregate");
        PersistedScan::from_scan_results(&aggregate).expect("aggregate persists")
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::revocation::RevocationResult;
    use crate::certificates::validator::{ValidationResult, parse_cert_date};
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::scanner::CertificateAnalysisResult;
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
    use std::collections::HashMap;

    #[test]
    fn persistence_helpers_reject_invalid_values() {
        assert!(parse_persisted_cert_date("not-a-date", "not_before").is_err());
        assert!(usize_to_i32(usize::MAX, "position").is_err());
    }

    fn valid_validation() -> ValidationResult {
        ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        }
    }

    fn certificate_analysis(
        cert: CertificateInfo,
        revocation: Option<RevocationResult>,
    ) -> CertificateAnalysisResult {
        CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![cert],
                chain_length: 1,
                chain_size_bytes: 1000,
            },
            validation: valid_validation(),
            revocation,
        }
    }

    fn cert(not_before: &str, fingerprint_sha256: Option<&str>) -> CertificateInfo {
        CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            serial_number: "123456".to_string(),
            fingerprint_sha256: fingerprint_sha256.map(str::to_string),
            not_before: not_before.to_string(),
            not_after: "Jan 01 00:00:00 2030 GMT".to_string(),
            ..Default::default()
        }
    }

    fn scan_with_cert(cert: CertificateInfo) -> ScanResults {
        ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(certificate_analysis(cert, None)),
            ..Default::default()
        }
    }

    #[test]
    fn maps_minimal_scan_results() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 123,
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");
        assert_eq!(persisted.target_hostname, "example.com");
        assert_eq!(persisted.target_port, 443);
        assert_eq!(persisted.scan_duration_ms, 123);
        assert!(persisted.revocation.is_none());
    }

    #[test]
    fn maps_protocol_ciphers_and_confirmed_vulnerability_severities() {
        let protocol = Protocol::TLS13;
        let strengths = [
            ("NULL", 256, false, "null"),
            ("AES", 256, true, "export"),
            ("AES", 112, false, "low"),
            ("AES", 128, false, "medium"),
            ("AES", 256, false, "high"),
        ];
        let supported_ciphers = strengths
            .iter()
            .enumerate()
            .map(|(index, (encryption, bits, export, _))| CipherSuite {
                hexcode: format!("0x{index:04x}"),
                openssl_name: format!("cipher-{index}"),
                iana_name: format!("TLS_CIPHER_{index}"),
                protocol: "TLSv1.3".to_string(),
                key_exchange: "ECDHE".to_string(),
                authentication: "RSA".to_string(),
                encryption: (*encryption).to_string(),
                mac: "AEAD".to_string(),
                bits: *bits,
                export: *export,
            })
            .collect();
        let severities = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ];
        let results = ScanResults {
            target: "example.com".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol,
                supported: true,
                inconclusive: false,
                preferred: true,
                ciphers_count: strengths.len(),
                handshake_time_ms: Some(12),
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ciphers: HashMap::from([(
                protocol,
                ProtocolCipherSummary {
                    protocol,
                    supported_ciphers,
                    server_ordered: false,
                    cipher_order: crate::ciphers::tester::CipherOrder::Client,
                    server_preference: Vec::new(),
                    preferred_cipher: None,
                    counts: CipherCounts::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 0,
                },
            )]),
            vulnerabilities: severities
                .iter()
                .map(|severity| VulnerabilityResult {
                    vuln_type: VulnerabilityType::BREACH,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "confirmed finding".to_string(),
                    cve: None,
                    cwe: None,
                    severity: *severity,
                })
                .collect(),
            ..Default::default()
        };

        let persisted = PersistedScan::try_from_scan_results(&results).unwrap();

        assert_eq!(persisted.target_port, 443);
        assert_eq!(persisted.protocols.len(), 1);
        assert_eq!(persisted.protocols[0].protocol_name, "TLS 1.3");
        assert!(persisted.protocols[0].enabled && persisted.protocols[0].preferred);
        assert_eq!(persisted.ciphers.len(), strengths.len());
        assert_eq!(
            persisted
                .ciphers
                .iter()
                .map(|cipher| cipher.strength.as_str())
                .collect::<Vec<_>>(),
            strengths.map(|(_, _, _, strength)| strength)
        );
        assert!(
            persisted
                .ciphers
                .iter()
                .all(|cipher| cipher.forward_secrecy)
        );
        assert_eq!(
            persisted
                .vulnerabilities
                .iter()
                .map(|finding| finding.severity.as_str())
                .collect::<Vec<_>>(),
            ["critical", "high", "medium", "low", "info"]
        );
    }

    #[test]
    fn records_inconclusive_protocols_and_cipher_lists_with_failed_probes() {
        let protocol = |protocol, supported, inconclusive| ProtocolTestResult {
            protocol,
            supported,
            inconclusive,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let summary = |protocol, failed_probes| ProtocolCipherSummary {
            protocol,
            supported_ciphers: Vec::new(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes,
        };
        let results = ScanResults {
            target: "example.com".to_string(),
            protocols: vec![
                protocol(Protocol::TLS13, false, true),
                protocol(Protocol::TLS12, true, false),
                protocol(Protocol::TLS11, true, false),
                protocol(Protocol::TLS10, false, false),
            ],
            ciphers: HashMap::from([
                (Protocol::TLS12, summary(Protocol::TLS12, 2)),
                (Protocol::TLS11, summary(Protocol::TLS11, 0)),
            ]),
            ..Default::default()
        };

        let persisted = PersistedScan::from_scan_results(&results).unwrap();
        let flags: Vec<_> = persisted
            .protocols
            .iter()
            .map(|p| {
                (
                    p.protocol_name.as_str(),
                    p.inconclusive,
                    p.cipher_list_incomplete,
                    p.ciphers_enumerated,
                )
            })
            .collect();
        // TLS 1.1 was enumerated without failed probes; TLS 1.3 and 1.0
        // have no cipher summary.
        assert_eq!(
            flags,
            [
                ("TLS 1.3", true, false, false),
                ("TLS 1.2", false, true, true),
                ("TLS 1.1", false, false, true),
                ("TLS 1.0", false, false, false),
            ]
        );
    }

    #[test]
    fn records_the_vulnerability_checks_the_scan_settled() {
        let finding = |vuln_type, vulnerable, inconclusive| VulnerabilityResult {
            vuln_type,
            vulnerable,
            not_executed: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: Severity::High,
        };
        let results = ScanResults {
            target: "example.com".to_string(),
            vulnerabilities: vec![
                finding(VulnerabilityType::Heartbleed, false, true),
                finding(VulnerabilityType::Heartbleed, true, false),
                finding(VulnerabilityType::ROBOT, false, true),
                finding(VulnerabilityType::BEAST, false, false),
                finding(VulnerabilityType::BREACH, true, true),
                finding(VulnerabilityType::GREASE, false, false),
            ],
            ..Default::default()
        };

        let persisted = PersistedScan::from_scan_results(&results).unwrap();
        assert_eq!(
            persisted
                .conclusive_vulnerability_checks
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["BEAST", "GREASE", "Heartbleed"]
        );
        let unscanned = ScanResults {
            target: "example.com".to_string(),
            ..Default::default()
        };
        assert!(
            PersistedScan::from_scan_results(&unscanned)
                .unwrap()
                .conclusive_vulnerability_checks
                .is_empty()
        );
    }

    #[test]
    fn legacy_persistence_does_not_promote_potential_exposure() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::BREACH,
                vulnerable: true,
                not_executed: false,
                inconclusive: true,
                details: "BREACH prerequisites observed".to_string(),
                cve: Some("CVE-2013-3587".to_string()),
                cwe: Some("CWE-200".to_string()),
                severity: crate::vulnerabilities::Severity::Medium,
            }],
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");
        assert!(persisted.vulnerabilities.is_empty());
    }

    #[test]
    fn normalizes_rooted_scan_target_hostname() {
        let results = ScanResults {
            target: "example.com.:8443".to_string(),
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");
        assert_eq!(persisted.target_hostname, "example.com");
        assert_eq!(persisted.target_port, 8443);
    }

    #[test]
    fn rejects_invalid_scan_target() {
        let results = ScanResults {
            target: "example.com:443:extra".to_string(),
            ..Default::default()
        };

        let err = PersistedScan::try_from_scan_results(&results)
            .expect_err("invalid target should fail persistence conversion");

        assert!(
            err.to_string()
                .contains("Invalid scan target for persistence")
        );
    }

    #[test]
    fn maps_certificate_dates_without_replacing_non_rfc3339_formats_with_now() {
        let cert = CertificateInfo {
            signature_algorithm: "SHA256-RSA".to_string(),
            public_key_algorithm: "RSA".to_string(),
            public_key_size: Some(2048),
            san: vec!["example.com".to_string()],
            ..cert("2024-01-01 00:00:00 UTC", Some("abc123"))
        };
        let expected_not_before = parse_cert_date(&cert.not_before).expect("date should parse");
        let expected_not_after = parse_cert_date(&cert.not_after).expect("date should parse");

        let results = ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(certificate_analysis(
                cert,
                Some(crate::certificates::revocation::RevocationResult {
                    status: crate::certificates::revocation::RevocationStatus::Good,
                    method: crate::certificates::revocation::RevocationMethod::OCSP,
                    details: "OCSP".to_string(),
                    ocsp_stapling: true,
                    ocsp_stapling_details: None,
                    must_staple: false,
                }),
            )),
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");

        assert_eq!(persisted.certificates.len(), 1);
        assert_eq!(persisted.certificates[0].not_before, expected_not_before);
        assert_eq!(persisted.certificates[0].not_after, expected_not_after);
        assert!(persisted.revocation.is_some());
    }

    #[test]
    fn maps_certificates_without_a_public_key_size() {
        let results = scan_with_cert(cert("2024-01-01 00:00:00 UTC", Some("abc123")));

        let persisted = PersistedScan::try_from_scan_results(&results).unwrap();

        assert_eq!(persisted.certificates.len(), 1);
        assert_eq!(persisted.certificates[0].public_key_size, None);
    }

    #[test]
    fn rejects_certificate_public_key_sizes_outside_persistence_range() {
        let mut certificate = cert("2024-01-01 00:00:00 UTC", Some("abc123"));
        certificate.public_key_size = Some(usize::MAX);
        let results = scan_with_cert(certificate);

        let error = PersistedScan::try_from_scan_results(&results)
            .expect_err("oversized public key sizes cannot be persisted");

        assert!(error.to_string().contains("certificate public_key_size"));
    }

    #[test]
    fn rejects_unparseable_certificate_dates() {
        let results = scan_with_cert(cert("not-a-date", Some("abc123")));

        let err = PersistedScan::try_from_scan_results(&results)
            .expect_err("invalid certificate dates should fail persistence conversion");
        assert!(
            err.to_string()
                .contains("Invalid certificate not_before date for persistence")
        );
    }

    #[test]
    fn rejects_missing_certificate_fingerprint() {
        let results = scan_with_cert(cert("2024-01-01 00:00:00 UTC", None));

        let err = PersistedScan::try_from_scan_results(&results)
            .expect_err("missing certificate fingerprint should fail persistence conversion");
        assert!(
            err.to_string()
                .contains("Missing certificate fingerprint for chain position 0")
        );
    }

    #[test]
    fn stores_the_chain_of_every_multi_ip_address_and_mx_host() {
        use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};
        use std::net::IpAddr;

        let with_cert = |fingerprint: &str| ScanResults {
            certificate_chain: Some(certificate_analysis(
                cert("Jan 01 00:00:00 2025 GMT", Some(fingerprint)),
                None,
            )),
            ..Default::default()
        };
        let rsa = |fingerprint: &str| crate::scanner::KeyTypeCertificateChain {
            key_type: "RSA".to_string(),
            analysis: certificate_analysis(
                cert("Jan 01 00:00:00 2025 GMT", Some(fingerprint)),
                None,
            ),
        };
        let address = |ip: &str, fingerprint: &str, rsa_fingerprint: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            let mut scan = with_cert(fingerprint);
            scan.additional_certificate_chains = vec![rsa(rsa_fingerprint)];
            (ip, successful_ip_scan(ip, scan, 0))
        };
        let per_ip_results = HashMap::from([
            address("::1", "weak", "rsa-old"),
            address("127.0.0.1", "good", "rsa"),
            (
                "127.0.0.2".parse().unwrap(),
                successful_ip_scan("127.0.0.2".parse().unwrap(), ScanResults::default(), 0),
            ),
        ]);
        let mut results = with_cert("good");
        results.target = "example.com:443".to_string();
        results.scan_metadata.multi_ip_report = Some(crate::scanner::multi_ip::MultiIpScanReport {
            target: crate::utils::network::Target::with_ips(
                "example.com".to_string(),
                443,
                vec!["127.0.0.1".parse().unwrap()],
            )
            .unwrap(),
            total_ips: 3,
            per_ip_results,
            successful_scans: 3,
            failed_scans: 0,
            total_duration_ms: 0,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        });
        // The aggregate's other chains are the union of its addresses'.
        results.additional_certificate_chains = vec![rsa("rsa"), rsa("rsa-old")];
        let mut mx1 = scan_with_cert(cert("Jan 01 00:00:00 2025 GMT", Some("mx")));
        mx1.additional_certificate_chains = vec![rsa("mx-rsa")];
        // A multi-IP MX host names its other chains by address, as the
        // top-level scan does.
        let mx2 = results.clone();
        results.scan_metadata.mx_hosts = vec![
            ("mx1.example.com".to_string(), mx1),
            ("mx2.example.com".to_string(), mx2),
        ];

        let persisted = PersistedScan::from_scan_results(&results).expect("scan persists");
        let stored: Vec<_> = persisted
            .certificates
            .iter()
            .map(|cert| (cert.endpoint.as_deref(), cert.fingerprint_sha256.as_str()))
            .collect();
        // The representative chain first, then every other key type's chain
        // by address and key type (two backends serve different RSA chains,
        // which one `RSA` endpoint would collapse), every address (an address
        // without a certificate adds nothing) and every MX endpoint.
        assert_eq!(
            stored,
            [
                (None, "good"),
                (Some("127.0.0.1 RSA"), "rsa"),
                (Some("::1 RSA"), "rsa-old"),
                (Some("127.0.0.1"), "good"),
                (Some("::1"), "weak"),
                (Some("mx1.example.com"), "mx"),
                (Some("mx1.example.com RSA"), "mx-rsa"),
                (Some("mx2.example.com"), "good"),
                (Some("mx2.example.com (127.0.0.1) RSA"), "rsa"),
                (Some("mx2.example.com (::1) RSA"), "rsa-old"),
                (Some("mx2.example.com (127.0.0.1)"), "good"),
                (Some("mx2.example.com (::1)"), "weak"),
            ]
        );

        // A single-address scan names its other chains by key type alone.
        let mut single = with_cert("good");
        single.target = "example.com:443".to_string();
        single.additional_certificate_chains = vec![rsa("rsa")];
        let persisted = PersistedScan::from_scan_results(&single).expect("scan persists");
        let stored: Vec<_> = persisted
            .certificates
            .iter()
            .map(|cert| (cert.endpoint.as_deref(), cert.fingerprint_sha256.as_str()))
            .collect();
        assert_eq!(stored, [(None, "good"), (Some("RSA"), "rsa")]);
    }

    #[test]
    fn stores_the_chains_a_failed_key_type_probe_left_unseen_by_endpoint() {
        use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};
        use std::net::IpAddr;

        let unprobed = |key_types: &[&str]| ScanResults {
            unprobed_certificate_key_types: key_types.iter().map(|k| k.to_string()).collect(),
            ..Default::default()
        };
        let single = unprobed(&["RSA", "EdDSA"]);
        assert_eq!(
            PersistedScan::from_scan_results(&ScanResults {
                target: "example.com:443".to_string(),
                ..single.clone()
            })
            .expect("scan persists")
            .unprobed_certificate_chains,
            ["RSA", "EdDSA"]
        );

        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut multi_ip = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        multi_ip.scan_metadata.multi_ip_report =
            Some(crate::scanner::multi_ip::MultiIpScanReport {
                target: crate::utils::network::Target::with_ips(
                    "example.com".to_string(),
                    443,
                    vec![ip],
                )
                .unwrap(),
                total_ips: 1,
                per_ip_results: HashMap::from([(
                    ip,
                    successful_ip_scan(ip, unprobed(&["RSA"]), 0),
                )]),
                successful_scans: 1,
                failed_scans: 0,
                total_duration_ms: 0,
                inconsistencies: Vec::new(),
                aggregated: empty_aggregated_result(),
            });
        let mut mx = multi_ip.clone();
        mx.scan_metadata.multi_ip_report = None;
        mx.scan_metadata.mx_hosts = vec![
            ("mx1.example.com".to_string(), single),
            ("mx2.example.com".to_string(), multi_ip.clone()),
        ];
        assert_eq!(
            PersistedScan::from_scan_results(&multi_ip)
                .expect("scan persists")
                .unprobed_certificate_chains,
            ["127.0.0.1 RSA"]
        );
        assert_eq!(
            PersistedScan::from_scan_results(&mx)
                .expect("scan persists")
                .unprobed_certificate_chains,
            [
                "mx1.example.com RSA",
                "mx1.example.com EdDSA",
                "mx2.example.com (127.0.0.1) RSA"
            ]
        );
    }

    /// A scan of one TLS 1.2 endpoint accepting one suite, graded `grade`.
    fn endpoint_scan(
        supported: bool,
        grade: crate::rating::grader::Grade,
        score: u8,
    ) -> ScanResults {
        use crate::scanner::RatingResults;
        ScanResults {
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS12,
                supported,
                inconclusive: false,
                preferred: supported,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ciphers: HashMap::from([(
                Protocol::TLS12,
                ProtocolCipherSummary {
                    protocol: Protocol::TLS12,
                    supported_ciphers: vec![CipherSuite {
                        hexcode: "0x002f".to_string(),
                        openssl_name: "AES128-SHA".to_string(),
                        iana_name: "TLS_RSA_WITH_AES_128_CBC_SHA".to_string(),
                        protocol: "TLSv1.2".to_string(),
                        key_exchange: "RSA".to_string(),
                        authentication: "RSA".to_string(),
                        encryption: "AES".to_string(),
                        mac: "SHA1".to_string(),
                        bits: 128,
                        export: false,
                    }],
                    server_ordered: false,
                    cipher_order: crate::ciphers::tester::CipherOrder::Client,
                    server_preference: Vec::new(),
                    preferred_cipher: None,
                    counts: CipherCounts::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 1,
                },
            )]),
            rating: Some(RatingResults {
                ssl_rating: Some(crate::rating::RatingResult {
                    grade,
                    score,
                    certificate_score: score,
                    protocol_score: score,
                    key_exchange_score: score,
                    cipher_strength_score: score,
                    warnings: Vec::new(),
                }),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn stores_the_protocols_suites_and_grade_of_every_reached_address() {
        use crate::rating::grader::Grade;
        use crate::utils::anycast::IpScanResult;

        let address = endpoint_scan;
        let mut results = address(true, Grade::B, 70);
        results.target = "example.com:443".to_string();
        results.scan_metadata.scanned_ips = vec![
            IpScanResult {
                ip: "192.0.2.1".parse().unwrap(),
                results: address(true, Grade::A, 90),
                error: None,
            },
            // An address the scan could not reach stores nothing.
            IpScanResult {
                ip: "192.0.2.2".parse().unwrap(),
                results: address(false, Grade::F, 0),
                error: Some("timed out".to_string()),
            },
        ];

        let persisted = PersistedScan::from_scan_results(&results).expect("scan persists");
        let protocols: Vec<_> = persisted
            .protocols
            .iter()
            .map(|p| (p.endpoint.as_deref(), p.enabled, p.cipher_list_incomplete))
            .collect();
        assert_eq!(
            protocols,
            [(None, true, true), (Some("192.0.2.1"), true, true)]
        );
        let ciphers: Vec<_> = persisted
            .ciphers
            .iter()
            .map(|c| (c.endpoint.as_deref(), c.cipher_name.as_str()))
            .collect();
        assert_eq!(
            ciphers,
            [
                (None, "TLS_RSA_WITH_AES_128_CBC_SHA"),
                (Some("192.0.2.1"), "TLS_RSA_WITH_AES_128_CBC_SHA"),
            ]
        );
        let ratings: Vec<_> = persisted
            .ratings
            .iter()
            .map(|r| {
                (
                    r.endpoint.as_deref(),
                    r.category.as_str(),
                    r.score,
                    r.grade.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            ratings,
            [
                (None, "certificate", 70, None),
                (None, "protocol", 70, None),
                (None, "key_exchange", 70, None),
                (None, "cipher", 70, None),
                (Some("192.0.2.1"), "overall", 90, Some("A")),
            ]
        );
    }

    #[test]
    fn stores_the_protocols_suites_and_grade_of_every_mx_host() {
        use crate::rating::grader::Grade;
        use crate::utils::anycast::IpScanResult;

        // The domain aggregate is worst-case; each MX host, and each address
        // of a multi-IP MX host, keeps its own rows, labelled as the
        // certificate endpoints are.
        let mut multi_ip_host = endpoint_scan(true, Grade::A, 90);
        multi_ip_host.scan_metadata.scanned_ips = vec![IpScanResult {
            ip: "2001:db8::1".parse().unwrap(),
            results: endpoint_scan(true, Grade::C, 50),
            error: None,
        }];
        let mut results = endpoint_scan(true, Grade::C, 50);
        results.target = "example.com:25".to_string();
        results.scan_metadata.mx_hosts = vec![
            ("mx1.example.com".to_string(), multi_ip_host),
            (
                "mx2.example.com".to_string(),
                endpoint_scan(false, Grade::B, 70),
            ),
        ];

        let persisted = PersistedScan::from_scan_results(&results).expect("scan persists");
        let protocols: Vec<_> = persisted
            .protocols
            .iter()
            .map(|p| (p.endpoint.as_deref(), p.enabled))
            .collect();
        assert_eq!(
            protocols,
            [
                (None, true),
                (Some("mx1.example.com"), true),
                (Some("mx1.example.com (2001:db8::1)"), true),
                (Some("mx2.example.com"), false),
            ]
        );
        let ciphers: Vec<_> = persisted
            .ciphers
            .iter()
            .filter_map(|c| c.endpoint.as_deref())
            .collect();
        assert_eq!(
            ciphers,
            [
                "mx1.example.com",
                "mx1.example.com (2001:db8::1)",
                "mx2.example.com"
            ]
        );
        let grades: Vec<_> = persisted
            .ratings
            .iter()
            .filter_map(|r| Some((r.endpoint.as_deref()?, r.grade.as_deref()?)))
            .collect();
        assert_eq!(
            grades,
            [
                ("mx1.example.com", "A"),
                ("mx1.example.com (2001:db8::1)", "C"),
                ("mx2.example.com", "B"),
            ]
        );
    }
}
