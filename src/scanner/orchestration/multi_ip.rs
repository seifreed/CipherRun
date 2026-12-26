use super::super::{AdvancedResults, RatingResults, ScanMetadata, ScanResults, Scanner};
use super::collect_scanned_ips;
use crate::Result;
use crate::utils::network::canonical_target;

impl Scanner {
    /// Run multi-IP scan (scan all IPs in parallel)
    /// `unanswered` are addresses that already failed the reachability gate
    /// with the error their own scan would report; they are not probed again.
    pub(in super::super) async fn run_multi_ip_scan(
        &self,
        unanswered: Vec<(std::net::IpAddr, String)>,
    ) -> Result<ScanResults> {
        use crate::scanner::multi_ip::MultiIpScanner;

        // Create multi-IP scanner (requires owned values)
        let scanner = MultiIpScanner::new(self.get_target_owned(), self.request.clone())
            .with_unanswered(unanswered);

        // Execute parallel scans
        let report = scanner.scan_all_ips().await?;

        // Use conservative aggregation for multi-IP scans
        let per_ip_results = collect_scanned_ips(&report);

        let mut aggregated = self.build_conservative_multi_ip_result(&report)?;
        aggregated.scan_metadata.scanned_ips = per_ip_results;
        // Store the full report for command layer JSON export
        aggregated.scan_metadata.multi_ip_report = Some(report);
        Ok(aggregated)
    }

    pub(in super::super) fn build_conservative_multi_ip_result(
        &self,
        report: &crate::scanner::multi_ip::MultiIpScanReport,
    ) -> Result<ScanResults> {
        let successful: Vec<_> = report
            .per_ip_results
            .values()
            .filter(|result| result.is_successful())
            .collect();
        if successful.is_empty() {
            return Err(crate::TlsError::Other(format!(
                "All {} IP address scans failed",
                report.total_ips
            )));
        }

        let certificate_chain = Scanner::select_common_certificate_chain(
            &report.per_ip_results,
            report.aggregated.certificate_info.as_ref(),
        );

        let mut aggregated = ScanResults {
            target: canonical_target(&report.target.hostname, report.target.port),
            scan_time_ms: report.total_duration_ms,
            protocols: report.aggregated.protocols.clone(),
            ciphers: report.aggregated.ciphers.clone(),
            additional_certificate_chains: served_key_type_chains(
                &successful,
                certificate_chain.as_ref(),
            ),
            certificate_chain,
            vulnerabilities: Scanner::aggregate_vulnerabilities(&report.per_ip_results),
            fingerprints: common_section(&successful, |r| r.fingerprints.as_ref()),
            http: super::multi_ip_merge::worst_http(&successful)
                .or_else(|| common_section(&successful, |r| r.http.as_ref())),
            advanced: Scanner::conservative_advanced_results(&successful),
            // The weakest backend's DH group is what an attacker can pick.
            dh_group: successful
                .iter()
                .filter_map(|result| result.scan_result.dh_group.clone())
                .reduce(crate::protocols::intolerance::DhGroupSize::worst),
            ech: weakest_ech(&successful),
            delegated_credential: worst_delegated_credential(&successful),
            scan_metadata: ScanMetadata {
                pre_handshake_used: Scanner::aggregate_pre_handshake_used(&report.per_ip_results),
                probe_status: Scanner::aggregate_probe_status(report),
                inconsistencies: Some(report.inconsistencies.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        aggregated.scan_metadata.human_warnings = per_ip_human_warnings(&report.per_ip_results);
        (
            aggregated.scan_metadata.sni_used,
            aggregated.scan_metadata.sni_generation_method,
        ) = common_sni(&successful).unwrap_or((None, None));

        if self.request.should_calculate_rating() {
            // Reuse the single-IP rating path so the "missing certificate on a
            // full scan -> Grade T" override is applied identically; computing
            // the rating inline here previously skipped that override, letting a
            // multi-IP full scan with no certificate report a normal letter grade.
            // The A+ HSTS bonus needs the HSTS policy every backend serves:
            // take the shortest max-age, and none if any backend sent no HSTS
            // (or its headers were not collected). The merged HTTP section
            // reports the same shortest policy.
            let hsts_max_age = successful
                .iter()
                .map(|result| super::super::service::served_hsts_max_age(&result.scan_result))
                .collect::<Option<Vec<_>>>()
                .and_then(|ages| ages.into_iter().min());
            let ssl_rating =
                self.rating_over_served_chains(&mut aggregated, &successful, hsts_max_age);
            let ssl_rating = self.weakest_backend_rating(ssl_rating, &successful);
            aggregated.rating = Some(RatingResults {
                ssl_rating: Some(ssl_rating),
            });
        }

        aggregated.attach_pqc_migration_roadmap();
        Ok(aggregated)
    }

    /// Rating of `aggregated` graded with each distinct certificate chain a
    /// backend served; the worst grade wins (lower score on a tie, then the
    /// displayed chain, then the lowest address). The displayed chain is the
    /// one most backends serve, so grading only it hid an expired or
    /// untrusted certificate left on one backend of a load balancer. The
    /// displayed chain is restored afterwards.
    fn rating_over_served_chains(
        &self,
        aggregated: &mut ScanResults,
        successful: &[&IpResult],
        hsts_max_age: Option<u64>,
    ) -> crate::rating::RatingResult {
        let displayed = aggregated.certificate_chain.take();
        let mut by_ip = successful.to_vec();
        by_ip.sort_by_key(|result| result.ip);
        let mut candidates = vec![displayed.clone()];
        for chain in by_ip
            .iter()
            .filter_map(|result| result.scan_result.certificate_chain.as_ref())
        {
            let signature = crate::scanner::aggregation::certificate_chain_signature(&chain.chain);
            let already_graded = candidates.iter().flatten().any(|candidate| {
                crate::scanner::aggregation::certificate_chain_signature(&candidate.chain)
                    == signature
                    && candidate.validation.valid == chain.validation.valid
            });
            if !already_graded {
                candidates.push(Some(chain.clone()));
            }
        }
        let mut worst: Option<crate::rating::RatingResult> = None;
        for candidate in candidates {
            aggregated.certificate_chain = candidate;
            let rating = self.calculate_rating_with_hsts(aggregated, hsts_max_age);
            let rank = |r: &crate::rating::RatingResult| {
                (crate::scanner::aggregation::grade_rank(r.grade), r.score)
            };
            if worst
                .as_ref()
                .is_none_or(|current| rank(&rating) < rank(current))
            {
                worst = Some(rating);
            }
        }
        aggregated.certificate_chain = displayed;
        worst.expect("the displayed chain is always graded")
    }

    /// The aggregate's rating, or a backend's own rating when that backend
    /// grades worse (lower grade, then lower score; lowest address on ties).
    /// The aggregate unites every backend's suites, so a backend without
    /// forward secrecy or AEAD, one preferring 3DES or one offering only RC4
    /// was hidden by the others; SSL Labs grades every address on its own. A
    /// backend that could not be assessed (Unverified) is no weakness of the
    /// target and is skipped: the aggregate already grades what it served.
    fn weakest_backend_rating(
        &self,
        aggregate: crate::rating::RatingResult,
        successful: &[&IpResult],
    ) -> crate::rating::RatingResult {
        let rank = |rating: &crate::rating::RatingResult| {
            (
                crate::scanner::aggregation::grade_rank(rating.grade),
                rating.score,
            )
        };
        let mut by_ip = successful.to_vec();
        by_ip.sort_by_key(|result| result.ip);
        by_ip
            .into_iter()
            .map(|result| self.calculate_rating(&result.scan_result))
            .filter(|rating| rating.grade != crate::rating::Grade::Unverified)
            .fold(aggregate, |weakest, backend| {
                if rank(&backend) < rank(&weakest) {
                    backend
                } else {
                    weakest
                }
            })
    }

    /// Advanced sections of several successful backends (IPs or MX hosts):
    /// client simulations, intolerance, ALPN, signature schemes, client CAs,
    /// CDN and load balancer detection merged worst-case; plus key exchange groups
    /// and PQC readiness from the backend with the weakest PQC readiness, so
    /// a mixed fleet is never reported as more PQC-ready than its weakest
    /// member; ties go to the lowest IP. `None` when nothing survives.
    pub(crate) fn conservative_advanced_results(
        successful: &[&IpResult],
    ) -> Option<AdvancedResults> {
        let weakest_pqc = successful
            .iter()
            .min_by_key(|result| (pqc_score(result), result.ip))?;
        Some(common_advanced(successful, weakest_pqc))
            .filter(|advanced| !advanced_is_empty(advanced))
    }
}

/// The chains backends serve for their other key types, lowest address
/// first, each distinct one (by key type, certificates and validity) once:
/// a client can land on any backend and be served any of them. A chain that
/// is the aggregate's own `representative` chain (one backend's other key
/// type is another backend's main chain) is already shown as it.
fn served_key_type_chains(
    successful: &[&IpResult],
    representative: Option<&crate::scanner::CertificateAnalysisResult>,
) -> Vec<crate::scanner::KeyTypeCertificateChain> {
    let shown = representative.map(|analysis| {
        (
            crate::scanner::aggregation::certificate_chain_signature(&analysis.chain),
            analysis.validation.valid,
        )
    });
    let identity = |chain: &crate::scanner::KeyTypeCertificateChain| {
        (
            chain.key_type.clone(),
            crate::scanner::aggregation::certificate_chain_signature(&chain.analysis.chain),
            chain.analysis.validation.valid,
        )
    };
    let mut by_ip: Vec<&&IpResult> = successful.iter().collect();
    by_ip.sort_by_key(|result| result.ip);
    let mut chains: Vec<crate::scanner::KeyTypeCertificateChain> = Vec::new();
    for chain in by_ip
        .into_iter()
        .flat_map(|result| &result.scan_result.additional_certificate_chains)
    {
        let (_, signature, valid) = identity(chain);
        if shown.as_ref() != Some(&(signature, valid))
            && !chains
                .iter()
                .any(|known| identity(known) == identity(chain))
        {
            chains.push(chain.clone());
        }
    }
    chains
}

/// ECH verdict of the weakest backend (lowest IP on ties), so one backend
/// that rejects ECH is not hidden by others that accept it.
fn weakest_ech(successful: &[&IpResult]) -> Option<crate::protocols::ech::EchReport> {
    let mut by_ip: Vec<&&IpResult> = successful.iter().collect();
    by_ip.sort_by_key(|result| result.ip);
    by_ip
        .into_iter()
        .filter_map(|result| result.scan_result.ech.clone())
        .reduce(crate::protocols::ech::EchReport::worst)
}

/// Delegated-credential verdict of the most noteworthy backend (lowest IP on
/// ties), so one backend serving an invalid credential is not hidden.
fn worst_delegated_credential(
    successful: &[&IpResult],
) -> Option<crate::certificates::delegated_credentials::DelegatedCredentialReport> {
    let mut by_ip: Vec<&&IpResult> = successful.iter().collect();
    by_ip.sort_by_key(|result| result.ip);
    by_ip
        .into_iter()
        .filter_map(|result| result.scan_result.delegated_credential.clone())
        .reduce(crate::certificates::delegated_credentials::DelegatedCredentialReport::worst)
}

/// PQC readiness score of one backend; a backend without an assessment sorts last.
fn pqc_score(result: &IpResult) -> u8 {
    readiness(&result).map_or(u8::MAX, |pqc| pqc.score)
}

fn readiness<'a>(result: &&'a IpResult) -> Option<&'a crate::pqc::PqcReadinessAssessment> {
    result
        .scan_result
        .advanced
        .as_ref()
        .and_then(|advanced| advanced.pqc_readiness.as_ref())
}

type IpResult = crate::scanner::inconsistency::SingleIpScanResult;

/// The SNI every backend was scanned with, and how it was chosen; `None`
/// when they differ. Without it a multi-IP aggregate reported no SNI, and
/// the JSON finding evidence fell back to the hostname even when
/// `--sni-name` sent another name.
fn common_sni(
    successful: &[&IpResult],
) -> Option<(Option<String>, Option<super::super::SniMethod>)> {
    let first = &successful.first()?.scan_result.scan_metadata;
    successful
        .iter()
        .all(|result| {
            let metadata = &result.scan_result.scan_metadata;
            metadata.sni_used == first.sni_used
                && metadata.sni_generation_method == first.sni_generation_method
        })
        .then(|| (first.sni_used.clone(), first.sni_generation_method.clone()))
}

/// Every address's scan warnings (a phase that could not complete, an
/// incomplete cipher list), prefixed with the address and ordered by it. The
/// aggregate is what gets displayed, so dropping them here hid why, e.g., the
/// certificate of a rate-limiting MX host was missing. An address whose scan
/// failed is named too: the aggregate and its grade cover only the others,
/// and nothing else in the terminal report said one was left out.
fn per_ip_human_warnings(
    per_ip_results: &std::collections::HashMap<std::net::IpAddr, IpResult>,
) -> Vec<String> {
    let mut results: Vec<_> = per_ip_results.values().collect();
    results.sort_by_key(|result| result.ip);
    results
        .into_iter()
        .flat_map(|result| {
            let ip = result.ip;
            let failure = result
                .error
                .as_ref()
                .map(|error| crate::scanner::results::failed_address_warning(ip, error));
            failure.into_iter().chain(
                result
                    .scan_result
                    .scan_metadata
                    .human_warnings
                    .iter()
                    .map(move |warning| format!("{ip}: {warning}")),
            )
        })
        .collect()
}

/// A section reported by every backend identically; `None` when any backend
/// lacks it or reports something different, so no single address's data is
/// presented as the whole fleet's.
fn common_section<T: serde::Serialize + Clone>(
    results: &[&IpResult],
    section: impl Fn(&ScanResults) -> Option<&T>,
) -> Option<T> {
    let first = section(&results.first()?.scan_result)?;
    let first_value = comparable(first)?;
    results
        .iter()
        .all(|result| {
            section(&result.scan_result)
                .and_then(comparable)
                .is_some_and(|value| value == first_value)
        })
        .then(|| first.clone())
}

/// A section's JSON without per-connection noise: timings (`*_ms`), the raw
/// HTTP header map (request IDs such as `cf-ray` differ on every response),
/// the server clock check and cookie expiry dates (both follow the `Date` of
/// each response).
/// The analysis derived from the headers (score, issues, HSTS...) is still compared.
fn comparable<T: serde::Serialize>(section: &T) -> Option<serde_json::Value> {
    fn strip(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                map.retain(|key, _| {
                    !key.ends_with("_ms")
                        && !matches!(key.as_str(), "headers" | "datetime_check" | "expires")
                });
                map.values_mut().for_each(strip);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(section).ok()?;
    strip(&mut value);
    Some(value)
}

fn common_advanced(results: &[&IpResult], weakest_pqc: &IpResult) -> AdvancedResults {
    let weakest = weakest_pqc.scan_result.advanced.as_ref();
    AdvancedResults {
        intolerance: super::multi_ip_merge::worst_intolerance(results),
        alpn_result: super::multi_ip_merge::worst_alpn(results),
        signature_algorithms: super::multi_ip_merge::union_signature_algorithms(results),
        key_exchange_groups: weakest.and_then(|a| a.key_exchange_groups.clone()),
        client_simulations: super::multi_ip_merge::worst_client_simulations(results),
        client_cas: super::multi_ip_merge::union_client_cas(results),
        cdn_detection: super::multi_ip_merge::merged_cdn_detection(results),
        load_balancer_info: super::multi_ip_merge::merged_load_balancer(results),
        pqc_readiness: weakest
            .and_then(|a| a.pqc_readiness.clone())
            .map(|pqc| with_merged_client_hello_tolerance(pqc, results)),
    }
}

/// `pqc` with the large-ClientHello tolerance and the negotiated group of
/// every backend merged conservatively (each per-address scan probed only its
/// own address), so one intolerant or classical address is reflected in the
/// whole fleet's result and is named.
fn with_merged_client_hello_tolerance(
    mut pqc: crate::pqc::PqcReadinessAssessment,
    results: &[&IpResult],
) -> crate::pqc::PqcReadinessAssessment {
    let merged = crate::protocols::pq_client_hello::PqClientHelloToleranceResult::merge(
        results
            .iter()
            .filter_map(readiness)
            .filter_map(|pqc| pqc.client_hello_tolerance.as_ref()),
    );
    if let Some(merged) = merged {
        pqc.apply_client_hello_tolerance(merged);
    }
    // Likewise the group each backend negotiates with the client profile:
    // per address, and classical overall if any address is classical.
    let negotiated = crate::pqc::group_negotiation::GroupNegotiationResult::merge(
        results
            .iter()
            .filter_map(readiness)
            .filter_map(|pqc| pqc.negotiated_group.as_ref()),
    );
    if let Some(negotiated) = negotiated {
        pqc.apply_group_negotiation(negotiated);
    }
    // And whether each backend insists on the hybrid group for a client that
    // lists x25519 first: one that follows the client decides the fleet.
    let preference = crate::pqc::server_group_preference::ServerGroupPreference::merge(
        results
            .iter()
            .filter_map(readiness)
            .filter_map(|pqc| pqc.server_group_preference.as_ref()),
    );
    if let Some(preference) = preference {
        pqc.record_server_group_preference(preference);
    }
    pqc
}

fn advanced_is_empty(advanced: &AdvancedResults) -> bool {
    serde_json::to_value(advanced)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .is_none_or(|fields| fields.values().all(serde_json::Value::is_null))
}

#[cfg(test)]
mod tests {
    use super::{comparable, per_ip_human_warnings, weakest_ech, worst_delegated_credential};
    use crate::protocols::ech::{EchReport, EchStatus};
    use serde_json::json;

    fn backend(ip: &str, ech: Option<EchStatus>) -> super::IpResult {
        super::IpResult {
            ip: ip.parse().unwrap(),
            scan_result: crate::scanner::ScanResults {
                ech: ech.map(|status| EchReport::new(status, Vec::new())),
                ..Default::default()
            },
            scan_duration_ms: 0,
            error: None,
        }
    }

    #[test]
    fn one_backend_rejecting_ech_is_the_aggregated_verdict() {
        let accepted = backend("192.0.2.1", Some(EchStatus::Accepted));
        let rejected = backend("192.0.2.2", Some(EchStatus::Rejected));
        let unprobed = backend("192.0.2.3", None);
        let verdict = weakest_ech(&[&unprobed, &accepted, &rejected]);
        assert_eq!(
            verdict.map(|report| report.status),
            Some(EchStatus::Rejected)
        );
        assert_eq!(weakest_ech(&[&unprobed]), None);
    }

    #[test]
    fn every_backends_other_key_type_chains_are_kept_once() {
        let rsa = |fingerprint: &str| crate::scanner::KeyTypeCertificateChain {
            key_type: "RSA".to_string(),
            analysis: crate::scanner::CertificateAnalysisResult {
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
                    valid: true,
                    not_expired: true,
                    hostname_match: true,
                    trust_chain_valid: true,
                    signature_valid: true,
                    trusted_ca: None,
                    platform_trust: None,
                    issues: Vec::new(),
                },
                revocation: None,
                sct_delivery: None,
            },
        };
        let with_chains = |ip: &str, chains: Vec<crate::scanner::KeyTypeCertificateChain>| {
            let mut result = backend(ip, None);
            result.scan_result.additional_certificate_chains = chains;
            result
        };
        let first = with_chains("192.0.2.2", vec![rsa("a")]);
        let second = with_chains("192.0.2.1", vec![rsa("a"), rsa("b")]);
        let fingerprints: Vec<_> = super::served_key_type_chains(&[&first, &second], None)
            .into_iter()
            .map(|chain| {
                chain.analysis.chain.certificates[0]
                    .fingerprint_sha256
                    .clone()
            })
            .collect();
        assert_eq!(fingerprints, [Some("a".to_string()), Some("b".to_string())]);

        // A backend whose other key type's chain is the aggregate's main
        // chain (an RSA-only backend beside an ECDSA+RSA one) does not list
        // it twice.
        let representative = rsa("a").analysis;
        let fingerprints: Vec<_> =
            super::served_key_type_chains(&[&first, &second], Some(&representative))
                .into_iter()
                .map(|chain| {
                    chain.analysis.chain.certificates[0]
                        .fingerprint_sha256
                        .clone()
                })
                .collect();
        assert_eq!(fingerprints, [Some("b".to_string())]);
    }

    #[test]
    fn one_backend_with_an_invalid_credential_is_the_aggregated_verdict() {
        use crate::certificates::delegated_credentials::{
            DelegatedCredentialReport, DelegatedCredentialStatus,
        };
        let with_status = |ip: &str, status: Option<DelegatedCredentialStatus>| {
            let mut result = backend(ip, None);
            result.scan_result.delegated_credential =
                status.map(|status| DelegatedCredentialReport {
                    status,
                    ..DelegatedCredentialReport::inconclusive("unused")
                });
            result
        };
        let valid = with_status("192.0.2.1", Some(DelegatedCredentialStatus::Verified));
        let invalid = with_status("192.0.2.2", Some(DelegatedCredentialStatus::Invalid));
        let unprobed = with_status("192.0.2.3", None);
        let verdict = worst_delegated_credential(&[&unprobed, &invalid, &valid]);
        assert_eq!(
            verdict.map(|report| report.status),
            Some(DelegatedCredentialStatus::Invalid)
        );
        assert_eq!(worst_delegated_credential(&[&unprobed]), None);
    }

    #[test]
    fn per_ip_warnings_survive_aggregation_prefixed_and_ordered_by_address() {
        let mut per_ip = std::collections::HashMap::new();
        for (ip, warning) in [
            ("192.0.2.2", "Analyzing Certificate could not complete: 454"),
            ("192.0.2.1", "TLS 1.2 cipher list may be incomplete"),
        ] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            let mut scan_result = crate::scanner::ScanResults::default();
            scan_result.add_human_warning(warning);
            per_ip.insert(
                ip,
                super::IpResult {
                    ip,
                    scan_result,
                    scan_duration_ms: 0,
                    error: None,
                },
            );
        }

        let failed: std::net::IpAddr = "192.0.2.3".parse().unwrap();
        per_ip.insert(
            failed,
            super::IpResult {
                ip: failed,
                scan_result: crate::scanner::ScanResults::default(),
                scan_duration_ms: 0,
                error: Some("connection refused".to_string()),
            },
        );

        assert_eq!(
            per_ip_human_warnings(&per_ip),
            vec![
                "192.0.2.1: TLS 1.2 cipher list may be incomplete".to_string(),
                "192.0.2.2: Analyzing Certificate could not complete: 454".to_string(),
                "192.0.2.3: scan failed (connection refused); results cover the other addresses only"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn no_successful_backend_has_no_advanced_results() {
        assert!(crate::scanner::Scanner::conservative_advanced_results(&[]).is_none());
    }

    #[test]
    fn comparison_ignores_timings_and_raw_headers_but_not_the_analysis() {
        let a = json!({"http_headers": {"headers": {"cf-ray": "1"}, "score": 90},
                       "sims": [{"handshake_time_ms": 5, "ok": true}]});
        let b = json!({"http_headers": {"headers": {"cf-ray": "2"}, "score": 90},
                       "sims": [{"handshake_time_ms": 9, "ok": true}]});
        let c = json!({"http_headers": {"headers": {"cf-ray": "1"}, "score": 50},
                       "sims": [{"handshake_time_ms": 5, "ok": true}]});
        assert_eq!(comparable(&a), comparable(&b));
        assert_ne!(comparable(&a), comparable(&c));

        // Responses fetched seconds apart differ in Date-derived fields only.
        let at = |second: u8| {
            json!({"http_headers": {"score": 90,
                "datetime_check": {"server_date": format!("Tue, 22 Dec 2026 07:16:{second} GMT")},
                "cookie_analysis": {"cookies": [{"name": "AEC", "secure": true,
                    "expires": format!("Sun, 20-Jun-2027 07:16:{second} GMT")}]}}})
        };
        assert_eq!(comparable(&at(48)), comparable(&at(50)));
    }
}
