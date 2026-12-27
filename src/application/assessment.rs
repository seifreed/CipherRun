use crate::ciphers::tester::ProtocolCipherSummary;
use crate::protocols::groups::GroupEnumerationResult;
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::rating::RatingResult;
use crate::scanner::inconsistency::InconsistencyDetails;
use crate::scanner::{CertificateAnalysisResult, ScanResults};
use crate::vulnerabilities::VulnerabilityResult;
use std::collections::{HashMap, HashSet};

/// Stable application-facing view for policy and compliance evaluation.
///
/// The `backend_*` fields describe each endpoint a client can land on when
/// the target has several: the addresses of a multi-IP target, or the MX
/// hosts (and their addresses) of a `--mx` domain. Each endpoint is named by
/// a label (its address, its MX host name, or `host (address)`), used in
/// `"Backend <label>: "` findings.
#[derive(Debug, Clone, Default)]
pub struct ScanAssessment {
    pub target: String,
    pub protocols: Vec<ProtocolTestResult>,
    pub any_supported_protocols: Vec<Protocol>,
    pub ciphers: HashMap<Protocol, ProtocolCipherSummary>,
    pub certificate_chain: Option<CertificateAnalysisResult>,
    /// Certificate chains other backends served, by backend, when they
    /// differ from `certificate_chain` (the chain most backends serve) in
    /// content or validity. Certificate rules judge them too, so a weak or
    /// expired certificate left on one backend cannot pass.
    pub backend_certificate_chains: Vec<(String, CertificateAnalysisResult)>,
    /// Chains the server serves for its other key types (an RSA chain
    /// beside an ECDSA one); certificate rules judge them too, labelled
    /// `RSA certificate`.
    pub key_type_certificate_chains: Vec<crate::scanner::KeyTypeCertificateChain>,
    /// Protocol rows of each successfully scanned backend, lowest address
    /// (or MX preference) first; empty for a single-address scan. The
    /// aggregate `protocols` marks TLS 1.2/1.3 supported only when every
    /// backend accepts them, so rules that need "some allowed protocol" on
    /// every backend judge each backend's own rows.
    pub backend_protocols: Vec<(String, Vec<ProtocolTestResult>)>,
    /// Cipher summaries of each successfully scanned backend; empty for a
    /// single-address scan. The aggregate `ciphers` holds every suite any
    /// backend offers, so cipher findings name the backends that offer the
    /// offending suites.
    pub backend_ciphers: Vec<(String, HashMap<Protocol, ProtocolCipherSummary>)>,
    pub vulnerabilities: Vec<VulnerabilityResult>,
    /// Key exchange group enumeration (several backends: the weakest one's).
    pub key_exchange_groups: Option<GroupEnumerationResult>,
    /// Key exchange group enumeration of each successfully scanned backend
    /// (`None` where it was not enumerated). The aggregate is the
    /// weakest-PQC backend's, chosen by PQC score, so rules requiring a
    /// group judge each backend's own.
    pub backend_key_exchange_groups: Vec<(String, Option<GroupEnumerationResult>)>,
    pub rating: Option<RatingResult>,
    /// Finite-field DH group the server sends with its DHE suites (several
    /// backends: the smallest), `None` when no DHE suite was accepted.
    pub dh_group: Option<crate::protocols::intolerance::DhGroupSize>,
    /// The inputs the scan was asked to collect; a rule whose input the
    /// scan never collected is reported as not evaluated instead of being
    /// judged on absent data.
    pub collected: CollectedPhases,
}

/// Which evaluation inputs a scan request collects. The default (every
/// input collected) fits results whose request is unknown; a missing input
/// then reads as a scan gap, as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectedPhases {
    pub protocols: bool,
    pub ciphers: bool,
    pub certificates: bool,
    pub vulnerabilities: bool,
}

impl Default for CollectedPhases {
    fn default() -> Self {
        Self {
            protocols: true,
            ciphers: true,
            certificates: true,
            vulnerabilities: true,
        }
    }
}

impl CollectedPhases {
    /// The inputs `request`'s scan phases produce.
    pub fn of(request: &crate::application::ScanRequest) -> Self {
        Self {
            protocols: request.should_run_protocol_phase(),
            ciphers: request.should_run_cipher_phase(),
            certificates: request.should_run_certificate_phase(),
            vulnerabilities: request.should_run_vulnerability_phase(),
        }
    }
}

impl ScanAssessment {
    /// The same assessment, knowing which inputs its scan collected.
    pub fn with_collected(mut self, collected: CollectedPhases) -> Self {
        // Vulnerability checks requested but never run (see
        // `from_backend_results`) stay uncollected.
        self.collected = CollectedPhases {
            vulnerabilities: collected.vulnerabilities && self.collected.vulnerabilities,
            ..collected
        };
        self
    }

    /// The chains certificate rules judge besides `certificate_chain`, each
    /// with the prefix of its findings: every other key type's chain
    /// (`RSA certificate`), then every other backend's (`Backend <label>`).
    pub fn other_certificate_chains(&self) -> Vec<(String, &CertificateAnalysisResult)> {
        let key_types = self
            .key_type_certificate_chains
            .iter()
            .map(|chain| (chain.label(), &chain.analysis));
        let backends = self
            .backend_certificate_chains
            .iter()
            .map(|(label, analysis)| (format!("Backend {label}"), analysis));
        key_types.chain(backends).collect()
    }

    /// Assessment of a scan; a multi-IP scan's backends are its addresses.
    pub fn from_scan_results(results: &ScanResults) -> Self {
        Self::from_backend_results(results, &address_backends(results, None))
    }

    /// Assessment of a `--mx` domain aggregate: every successfully scanned
    /// MX host is a backend, in the order given (MX preference); a host with
    /// several addresses contributes each of them as `host (address)`.
    pub fn from_mx_results(aggregate: &ScanResults, hosts: &[(&str, &ScanResults)]) -> Self {
        let backends: Vec<(String, &ScanResults)> = hosts
            .iter()
            .flat_map(|(host, results)| {
                let addresses = address_backends(results, Some(host));
                if addresses.is_empty() {
                    vec![((*host).to_string(), *results)]
                } else {
                    addresses
                }
            })
            .collect();
        Self::from_backend_results(aggregate, &backends)
    }

    fn from_backend_results(results: &ScanResults, backends: &[(String, &ScanResults)]) -> Self {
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
            backend_certificate_chains: backend_certificate_chains(results, backends),
            key_type_certificate_chains: results.additional_certificate_chains.clone(),
            backend_protocols: backends
                .iter()
                .map(|(label, backend)| (label.clone(), backend.protocols.clone()))
                .collect(),
            backend_ciphers: backends
                .iter()
                .map(|(label, backend)| (label.clone(), backend.ciphers.clone()))
                .collect(),
            vulnerabilities: results.vulnerabilities.clone(),
            key_exchange_groups: results.key_exchange_groups().cloned(),
            backend_key_exchange_groups: backends
                .iter()
                .map(|(label, backend)| (label.clone(), backend.key_exchange_groups().cloned()))
                .collect(),
            rating: results.ssl_rating().cloned(),
            dh_group: results.dh_group.clone(),
            // A vulnerability phase that could not complete before it ran
            // any check (the target stopped answering in an earlier phase)
            // collected no input: rules judging it are not evaluated.
            collected: CollectedPhases {
                vulnerabilities: !results.vulnerabilities.is_empty()
                    || std::iter::once(results)
                        .chain(backends.iter().map(|(_, backend)| *backend))
                        .all(|scan| scan.vulnerability_phase_failure().is_none()),
                ..CollectedPhases::default()
            },
        }
    }

    pub fn ssl_rating(&self) -> Option<&RatingResult> {
        self.rating.as_ref()
    }
}

/// Each successfully scanned address of a multi-IP scan, lowest address
/// first, labelled by its address (`host (address)` with a `host`); empty
/// for a single-address scan.
fn address_backends<'a>(
    results: &'a ScanResults,
    host: Option<&str>,
) -> Vec<(String, &'a ScanResults)> {
    let Some(report) = results.scan_metadata.multi_ip_report.as_ref() else {
        return Vec::new();
    };
    let mut backends: Vec<_> = report
        .per_ip_results
        .values()
        .filter(|result| result.is_successful())
        .collect();
    backends.sort_by_key(|result| result.ip);
    backends
        .into_iter()
        .map(|result| {
            let label = match host {
                Some(host) => format!("{host} ({})", result.ip),
                None => result.ip.to_string(),
            };
            (label, &result.scan_result)
        })
        .collect()
}

/// `" on backend <ip>, ..."` naming the backends of a multi-IP target whose
/// `protocol` summary `matches`, when only some of them do; empty for a
/// single-address scan or when every (or no) backend matches.
pub fn cipher_backend_note(
    backends: &[(String, HashMap<Protocol, ProtocolCipherSummary>)],
    protocol: Protocol,
    matches: &dyn Fn(&ProtocolCipherSummary) -> bool,
) -> String {
    let matching: Vec<String> = backends
        .iter()
        .filter(|(_, ciphers)| ciphers.get(&protocol).is_some_and(matches))
        .map(|(label, _)| label.clone())
        .collect();
    if matching.is_empty() || matching.len() == backends.len() {
        String::new()
    } else {
        format!(" on backend {}", matching.join(", "))
    }
}

/// [`cipher_backend_note`] for the backends offering the suite `iana_name`.
pub fn suite_backend_note(
    backends: &[(String, HashMap<Protocol, ProtocolCipherSummary>)],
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

/// Every distinct chain a backend served beyond the displayed one and the
/// other key types' chains, in backend order, each backend's main chain
/// before those of its other key types (`<backend> RSA certificate`). Chains are told apart by their certificates and their
/// validity, as the multi-IP rating does.
fn backend_certificate_chains(
    results: &ScanResults,
    backends: &[(String, &ScanResults)],
) -> Vec<(String, CertificateAnalysisResult)> {
    let identity = |analysis: &CertificateAnalysisResult| {
        (
            crate::scanner::aggregation::certificate_chain_signature(&analysis.chain),
            analysis.validation.valid,
        )
    };
    let mut seen: Vec<_> = results
        .certificate_chain
        .iter()
        .chain(
            results
                .additional_certificate_chains
                .iter()
                .map(|chain| &chain.analysis),
        )
        .map(identity)
        .collect();
    let mut chains = Vec::new();
    for (label, backend) in backends {
        let served = backend
            .certificate_chain
            .iter()
            .map(|analysis| (label.clone(), analysis))
            .chain(
                backend
                    .additional_certificate_chains
                    .iter()
                    .map(|chain| (format!("{label} {}", chain.label()), &chain.analysis)),
            );
        for (label, analysis) in served {
            if !seen.contains(&identity(analysis)) {
                seen.push(identity(analysis));
                chains.push((label, analysis.clone()));
            }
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
    use std::net::IpAddr;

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

    /// A vulnerability phase that ran no check (the target stopped
    /// answering before it) collected nothing, even when the request asked
    /// for it; one that reported checks before it failed did.
    #[test]
    fn a_vulnerability_phase_that_ran_no_check_collected_nothing() {
        let mut full = crate::application::ScanRequest::default();
        full.scan.scope.full = true;
        let mut unrun = ScanResults::default();
        unrun.add_failed_phase(
            "Testing Vulnerabilities",
            "Not run: the target stopped answering during the scan",
        );
        let assessment =
            ScanAssessment::from_scan_results(&unrun).with_collected(CollectedPhases::of(&full));
        assert!(!assessment.collected.vulnerabilities);
        assert!(assessment.collected.ciphers);

        unrun
            .vulnerabilities
            .push(crate::vulnerabilities::VulnerabilityResult::not_executed(
                crate::vulnerabilities::VulnerabilityType::ROBOT,
                "Not run: the target stopped answering during the scan",
            ));
        let assessment =
            ScanAssessment::from_scan_results(&unrun).with_collected(CollectedPhases::of(&full));
        assert!(assessment.collected.vulnerabilities);

        let assessment = ScanAssessment::from_scan_results(&ScanResults::default())
            .with_collected(CollectedPhases::of(&full));
        assert!(assessment.collected.vulnerabilities);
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
                verified_path: None,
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
    fn every_mx_host_and_its_addresses_are_backends() {
        use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};

        let with_chain = |chain| ScanResults {
            certificate_chain: Some(chain),
            ..Default::default()
        };
        let address = |ip: &str, fingerprint: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            (
                ip,
                successful_ip_scan(ip, with_chain(chain(fingerprint, true)), 0),
            )
        };
        let per_ip_results =
            HashMap::from([address("192.0.2.9", "mx2-b"), address("192.0.2.3", "shown")]);
        let multi_ip_host = ScanResults {
            certificate_chain: Some(chain("shown", true)),
            scan_metadata: crate::scanner::ScanMetadata {
                multi_ip_report: Some(crate::scanner::multi_ip::MultiIpScanReport {
                    target: crate::utils::network::Target::with_ips(
                        "mx2.example.com".to_string(),
                        25,
                        vec!["192.0.2.3".parse().unwrap()],
                    )
                    .unwrap(),
                    total_ips: 2,
                    per_ip_results,
                    successful_scans: 2,
                    failed_scans: 0,
                    total_duration_ms: 0,
                    inconsistencies: Vec::new(),
                    aggregated: empty_aggregated_result(),
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let expired_host = with_chain(chain("mx1", false));
        let aggregate = with_chain(chain("shown", true));

        let assessment = ScanAssessment::from_mx_results(
            &aggregate,
            &[
                ("mx1.example.com", &expired_host),
                ("mx2.example.com", &multi_ip_host),
            ],
        );

        let labels: Vec<_> = assessment
            .backend_protocols
            .iter()
            .map(|(label, _)| label.as_str())
            .collect();
        assert_eq!(
            labels,
            [
                "mx1.example.com",
                "mx2.example.com (192.0.2.3)",
                "mx2.example.com (192.0.2.9)"
            ]
        );
        assert_eq!(assessment.backend_ciphers.len(), 3);
        assert_eq!(assessment.backend_key_exchange_groups.len(), 3);
        // The chains the displayed one does not cover, by the backend that
        // served them.
        let chains: Vec<_> = assessment
            .backend_certificate_chains
            .iter()
            .map(|(label, analysis)| {
                (
                    label.as_str(),
                    analysis.chain.certificates[0].fingerprint_sha256.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            chains,
            [
                ("mx1.example.com", Some("mx1")),
                ("mx2.example.com (192.0.2.9)", Some("mx2-b"))
            ]
        );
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
        // 192.0.2.4 also serves an EdDSA chain; the RSA one the aggregate
        // already lists is not repeated.
        let mut dual = backend("192.0.2.4", Some(chain("other", true)));
        dual.1.scan_result.additional_certificate_chains = vec![
            crate::scanner::KeyTypeCertificateChain {
                key_type: "RSA".to_string(),
                analysis: chain("rsa", true),
            },
            crate::scanner::KeyTypeCertificateChain {
                key_type: "EdDSA".to_string(),
                analysis: chain("eddsa", true),
            },
        ];
        let per_ip_results = HashMap::from([
            backend("192.0.2.9", Some(chain("other", true))),
            backend("192.0.2.2", Some(chain("shown", true))),
            backend("192.0.2.3", Some(chain("shown", false))),
            dual,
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

        let mut results = results;
        results.additional_certificate_chains = vec![crate::scanner::KeyTypeCertificateChain {
            key_type: "RSA".to_string(),
            analysis: chain("rsa", true),
        }];
        let assessment = ScanAssessment::from_scan_results(&results);
        // Other key types' chains come first, then each backend's.
        let prefixes: Vec<_> = assessment
            .other_certificate_chains()
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect();
        assert_eq!(
            prefixes,
            [
                "RSA certificate",
                "Backend 192.0.2.3",
                "Backend 192.0.2.4",
                "Backend 192.0.2.4 EdDSA certificate"
            ]
        );
        let chains = assessment.backend_certificate_chains;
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
                (
                    "192.0.2.4 EdDSA certificate".to_string(),
                    Some("eddsa".to_string()),
                    true
                ),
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
