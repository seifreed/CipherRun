use crate::ciphers::tester::ProtocolCipherSummary;
use crate::protocols::groups::GroupEnumerationResult;
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::rating::RatingResult;
use crate::scanner::inconsistency::InconsistencyDetails;
use crate::scanner::{CertificateAnalysisResult, ScanResults};
use crate::vulnerabilities::VulnerabilityResult;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Stable application-facing view for policy and compliance evaluation.
#[derive(Debug, Clone, Default)]
pub struct ScanAssessment {
    pub target: String,
    pub protocols: Vec<ProtocolTestResult>,
    pub any_supported_protocols: Vec<Protocol>,
    pub ciphers: HashMap<Protocol, ProtocolCipherSummary>,
    pub certificate_chain: Option<CertificateAnalysisResult>,
    /// Certificate chains other backends of a multi-IP target served, by
    /// address, when they differ from `certificate_chain` (the chain most
    /// backends serve) in content or validity. Certificate rules judge them
    /// too, so a weak or expired certificate left on one backend cannot pass.
    pub backend_certificate_chains: Vec<(IpAddr, CertificateAnalysisResult)>,
    /// Protocol rows of each successfully scanned backend of a multi-IP
    /// target, lowest address first; empty for a single-address scan. The
    /// aggregate `protocols` marks TLS 1.2/1.3 supported only when every
    /// backend accepts them, so rules that need "some allowed protocol" on
    /// every backend judge each backend's own rows.
    pub backend_protocols: Vec<(IpAddr, Vec<ProtocolTestResult>)>,
    /// Cipher summaries of each successfully scanned backend of a multi-IP
    /// target, lowest address first; empty for a single-address scan. The
    /// aggregate `ciphers` holds every suite any backend offers, so cipher
    /// findings name the backends that offer the offending suites.
    pub backend_ciphers: Vec<(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)>,
    pub vulnerabilities: Vec<VulnerabilityResult>,
    /// Key exchange group enumeration (multi-IP: the weakest backend's).
    pub key_exchange_groups: Option<GroupEnumerationResult>,
    /// Key exchange group enumeration of each successfully scanned backend
    /// of a multi-IP target (`None` where it was not enumerated), lowest
    /// address first. The aggregate is the weakest-PQC backend's, chosen by
    /// PQC score, so rules requiring a group judge each backend's own.
    pub backend_key_exchange_groups: Vec<(IpAddr, Option<GroupEnumerationResult>)>,
    pub rating: Option<RatingResult>,
}

impl ScanAssessment {
    pub fn from_scan_results(results: &ScanResults) -> Self {
        let mut any_supported_protocols: HashSet<Protocol> = results
            .protocols
            .iter()
            .filter(|protocol| protocol.supported)
            .map(|protocol| protocol.protocol)
            .collect();

        for inconsistency in results.scan_metadata.inconsistencies.iter().flatten() {
            if let InconsistencyDetails::Protocols { protocol, .. } = inconsistency.details {
                any_supported_protocols.insert(protocol);
            }
        }

        let mut any_supported_protocols: Vec<_> = any_supported_protocols.into_iter().collect();
        any_supported_protocols.sort();

        Self {
            target: results.target.clone(),
            protocols: results.protocols.clone(),
            any_supported_protocols,
            ciphers: results.ciphers.clone(),
            certificate_chain: results.certificate_chain.clone(),
            backend_certificate_chains: backend_certificate_chains(results),
            backend_protocols: backend_protocols(results),
            backend_ciphers: backend_ciphers(results),
            vulnerabilities: results.vulnerabilities.clone(),
            key_exchange_groups: results.key_exchange_groups().cloned(),
            backend_key_exchange_groups: backend_key_exchange_groups(results),
            rating: results.ssl_rating().cloned(),
        }
    }

    pub fn ssl_rating(&self) -> Option<&RatingResult> {
        self.rating.as_ref()
    }
}

/// Each successfully scanned backend's protocol rows, lowest address first.
fn backend_protocols(results: &ScanResults) -> Vec<(IpAddr, Vec<ProtocolTestResult>)> {
    let Some(report) = results.scan_metadata.multi_ip_report.as_ref() else {
        return Vec::new();
    };
    let mut backends: Vec<_> = report
        .per_ip_results
        .values()
        .filter(|result| result.is_successful())
        .map(|result| (result.ip, result.scan_result.protocols.clone()))
        .collect();
    backends.sort_by_key(|(ip, _)| *ip);
    backends
}

/// Each successfully scanned backend's group enumeration, lowest address first.
fn backend_key_exchange_groups(
    results: &ScanResults,
) -> Vec<(IpAddr, Option<GroupEnumerationResult>)> {
    let Some(report) = results.scan_metadata.multi_ip_report.as_ref() else {
        return Vec::new();
    };
    let mut backends: Vec<_> = report
        .per_ip_results
        .values()
        .filter(|result| result.is_successful())
        .map(|result| (result.ip, result.scan_result.key_exchange_groups().cloned()))
        .collect();
    backends.sort_by_key(|(ip, _)| *ip);
    backends
}

/// Each successfully scanned backend's cipher summaries, lowest address first.
fn backend_ciphers(
    results: &ScanResults,
) -> Vec<(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)> {
    let Some(report) = results.scan_metadata.multi_ip_report.as_ref() else {
        return Vec::new();
    };
    let mut backends: Vec<_> = report
        .per_ip_results
        .values()
        .filter(|result| result.is_successful())
        .map(|result| (result.ip, result.scan_result.ciphers.clone()))
        .collect();
    backends.sort_by_key(|(ip, _)| *ip);
    backends
}

/// " on backend <ip>, ..." naming the backends of a multi-IP target whose
/// `protocol` summary `matches`, when only some of them do; empty for a
/// single-address scan or when every (or no) backend matches.
pub fn cipher_backend_note(
    backends: &[(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)],
    protocol: Protocol,
    matches: &dyn Fn(&ProtocolCipherSummary) -> bool,
) -> String {
    let matching: Vec<String> = backends
        .iter()
        .filter(|(_, ciphers)| ciphers.get(&protocol).is_some_and(matches))
        .map(|(ip, _)| ip.to_string())
        .collect();
    if matching.is_empty() || matching.len() == backends.len() {
        String::new()
    } else {
        format!(" on backend {}", matching.join(", "))
    }
}

/// [`cipher_backend_note`] for the backends offering the suite `iana_name`.
pub fn suite_backend_note(
    backends: &[(IpAddr, HashMap<Protocol, ProtocolCipherSummary>)],
    protocol: Protocol,
    iana_name: &str,
) -> String {
    cipher_backend_note(backends, protocol, &|summary| {
        summary
            .supported_ciphers
            .iter()
            .any(|cipher| cipher.iana_name == iana_name)
    })
}

/// Every distinct chain a backend served beyond the displayed one, lowest
/// address first. Chains are told apart by their certificates and their
/// validity, as the multi-IP rating does.
fn backend_certificate_chains(results: &ScanResults) -> Vec<(IpAddr, CertificateAnalysisResult)> {
    let Some(report) = results.scan_metadata.multi_ip_report.as_ref() else {
        return Vec::new();
    };
    let identity = |analysis: &CertificateAnalysisResult| {
        (
            crate::scanner::aggregation::certificate_chain_signature(&analysis.chain),
            analysis.validation.valid,
        )
    };
    let mut seen: Vec<_> = results.certificate_chain.iter().map(identity).collect();
    let mut backends: Vec<_> = report
        .per_ip_results
        .values()
        .filter(|result| result.is_successful())
        .collect();
    backends.sort_by_key(|result| result.ip);
    let mut chains = Vec::new();
    for backend in backends {
        if let Some(analysis) = backend.scan_result.certificate_chain.as_ref()
            && !seen.contains(&identity(analysis))
        {
            seen.push(identity(analysis));
            chains.push((backend.ip, analysis.clone()));
        }
    }
    chains
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::Protocol;
    use crate::scanner::inconsistency::{Inconsistency, InconsistencyDetails, InconsistencyType};
    use crate::vulnerabilities::Severity;

    #[test]
    fn maps_target_from_scan_results() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };

        let assessment = ScanAssessment::from_scan_results(&results);
        assert_eq!(assessment.target, "example.com:443");
        assert!(assessment.backend_protocols.is_empty());
        assert!(assessment.backend_ciphers.is_empty());
    }

    #[test]
    fn maps_only_supported_protocol_results() {
        let results = ScanResults {
            protocols: vec![
                ProtocolTestResult {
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
                },
                ProtocolTestResult {
                    protocol: Protocol::TLS13,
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
            ],
            ..Default::default()
        };

        let assessment = ScanAssessment::from_scan_results(&results);

        assert_eq!(assessment.any_supported_protocols, vec![Protocol::TLS12]);
    }

    #[test]
    fn maps_protocols_supported_on_any_backend_from_inconsistencies() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_metadata: crate::scanner::ScanMetadata {
                inconsistencies: Some(vec![
                    Inconsistency {
                        inconsistency_type: InconsistencyType::ProtocolSupport,
                        severity: Severity::Low,
                        description: "TLS 1.0 inconsistent".to_string(),
                        ips_affected: Vec::new(),
                        details: InconsistencyDetails::Protocols {
                            protocol: Protocol::TLS10,
                            ips_with_support: Vec::new(),
                            ips_without_support: Vec::new(),
                        },
                    },
                    Inconsistency {
                        inconsistency_type: InconsistencyType::SecurityGrade,
                        severity: Severity::Low,
                        description: "grade differs by backend".to_string(),
                        ips_affected: Vec::new(),
                        details: InconsistencyDetails::Grades {
                            grades: HashMap::new(),
                        },
                    },
                ]),
                ..Default::default()
            },
            ..Default::default()
        };

        let assessment = ScanAssessment::from_scan_results(&results);
        assert!(
            assessment
                .any_supported_protocols
                .contains(&Protocol::TLS10)
        );
    }

    fn chain(fingerprint: &str, valid: bool) -> CertificateAnalysisResult {
        CertificateAnalysisResult {
            sct_delivery: None,
            chain: crate::certificates::parser::CertificateChain {
                certificates: vec![crate::certificates::parser::CertificateInfo {
                    fingerprint_sha256: Some(fingerprint.to_string()),
                    ..Default::default()
                }],
                chain_length: 1,
                chain_size_bytes: 0,
            },
            validation: crate::certificates::validator::ValidationResult {
                valid,
                issues: Vec::new(),
                trust_chain_valid: valid,
                hostname_match: true,
                not_expired: true,
                signature_valid: true,
                trusted_ca: None,
                platform_trust: None,
            },
            revocation: None,
        }
    }

    #[test]
    fn keeps_each_distinct_chain_other_backends_served() {
        use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};

        let backend = |ip: &str, chain: Option<CertificateAnalysisResult>| {
            let ip: IpAddr = ip.parse().unwrap();
            let scan_result = ScanResults {
                certificate_chain: chain,
                ..Default::default()
            };
            (ip, successful_ip_scan(ip, scan_result, 0))
        };
        let mut failed = backend("192.0.2.1", Some(chain("failed", true)));
        failed.1.error = Some("connection refused".to_string());
        let per_ip_results = HashMap::from([
            backend("192.0.2.9", Some(chain("other", true))),
            backend("192.0.2.2", Some(chain("shown", true))),
            backend("192.0.2.3", Some(chain("shown", false))),
            backend("192.0.2.4", Some(chain("other", true))),
            backend("192.0.2.5", None),
            failed,
        ]);
        let results = ScanResults {
            certificate_chain: Some(chain("shown", true)),
            scan_metadata: crate::scanner::ScanMetadata {
                multi_ip_report: Some(crate::scanner::multi_ip::MultiIpScanReport {
                    target: crate::utils::network::Target::with_ips(
                        "example.com".to_string(),
                        443,
                        vec!["192.0.2.2".parse().unwrap()],
                    )
                    .unwrap(),
                    total_ips: per_ip_results.len(),
                    per_ip_results,
                    successful_scans: 5,
                    failed_scans: 1,
                    total_duration_ms: 0,
                    inconsistencies: Vec::new(),
                    aggregated: empty_aggregated_result(),
                }),
                ..Default::default()
            },
            ..Default::default()
        };

        let chains = ScanAssessment::from_scan_results(&results).backend_certificate_chains;
        let summary: Vec<_> = chains
            .iter()
            .map(|(ip, analysis)| {
                (
                    ip.to_string(),
                    analysis.chain.certificates[0].fingerprint_sha256.clone(),
                    analysis.validation.valid,
                )
            })
            .collect();
        // Same certificates with another validity count as a different
        // chain; a repeat, a failed backend and a backend without a
        // certificate add nothing.
        assert_eq!(
            summary,
            [
                ("192.0.2.3".to_string(), Some("shown".to_string()), false),
                ("192.0.2.4".to_string(), Some("other".to_string()), true),
            ]
        );

        // Each successful backend's own protocol rows and cipher
        // summaries, by address.
        let assessment = ScanAssessment::from_scan_results(&results);
        let cipher_backends: Vec<_> = assessment
            .backend_ciphers
            .iter()
            .map(|(ip, _)| ip.to_string())
            .collect();
        let backends: Vec<_> = assessment
            .backend_protocols
            .into_iter()
            .map(|(ip, _)| ip.to_string())
            .collect();
        assert_eq!(cipher_backends, backends);
        let group_backends: Vec<_> = assessment
            .backend_key_exchange_groups
            .iter()
            .map(|(ip, groups)| (ip.to_string(), groups.is_some()))
            .collect();
        assert_eq!(
            group_backends,
            backends
                .iter()
                .map(|ip| (ip.clone(), false))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            backends,
            [
                "192.0.2.2",
                "192.0.2.3",
                "192.0.2.4",
                "192.0.2.5",
                "192.0.2.9"
            ]
        );
        assert!(
            ScanAssessment::from_scan_results(&ScanResults::default())
                .backend_certificate_chains
                .is_empty()
        );
    }
}
