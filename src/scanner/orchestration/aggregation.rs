use super::super::{CertificateAnalysisResult, Scanner};
use crate::scanner::probe_status::ProbeStatus;
use crate::vulnerabilities::{
    VulnerabilityResult, merge_vulnerability_result, merge_vulnerability_result_with_error,
};
use std::time::Duration;

impl Scanner {
    pub(super) fn aggregate_pre_handshake_used(
        results: &std::collections::HashMap<
            std::net::IpAddr,
            crate::scanner::inconsistency::SingleIpScanResult,
        >,
    ) -> bool {
        results
            .values()
            .filter(|result| result.is_successful())
            .any(|result| result.scan_result.scan_metadata.pre_handshake_used)
    }

    pub(super) fn aggregate_probe_status(
        report: &crate::scanner::multi_ip::MultiIpScanReport,
    ) -> ProbeStatus {
        let mut successful_results: Vec<_> = report
            .per_ip_results
            .iter()
            .filter(|(_, result)| result.is_successful())
            .collect();

        successful_results.sort_by_key(|(ip, _)| **ip);

        let attempted_statuses: Vec<_> = successful_results
            .iter()
            .map(|(ip, result)| (*ip, &result.scan_result.scan_metadata.probe_status))
            .filter(|(_, status)| status.attempts > 0)
            .collect();

        // No address ran the preflight (it only runs for --probe-status,
        // --pre-handshake or --ocsp): report it as not attempted, like a
        // single-address scan, rather than as a failed preflight.
        if attempted_statuses.is_empty() {
            return ProbeStatus::default();
        }

        let has_connection_evidence = successful_results
            .iter()
            .any(|(_, result)| result.scan_result.has_connection_evidence());

        let total_attempts: u32 = attempted_statuses
            .iter()
            .map(|(_, status)| status.attempts)
            .fold(0u32, u32::saturating_add);
        let successful_statuses: Vec<_> = attempted_statuses
            .iter()
            .copied()
            .filter(|(_, status)| status.success)
            .collect();

        if let Some((_, best_success)) = successful_statuses
            .iter()
            .copied()
            .min_by_key(|(ip, status)| (status.connection_time_ms.unwrap_or(u64::MAX), *ip))
        {
            let had_partial_failures = successful_statuses.len() < attempted_statuses.len();
            let had_failed_ip_scans = report.failed_scans > 0;
            let probe_error_count = attempted_statuses.len() - successful_statuses.len();
            let degraded_count = report.failed_scans + probe_error_count;
            let mut aggregated = if had_partial_failures || had_failed_ip_scans {
                let mut status = ProbeStatus::partial_success(
                    Duration::from_millis(best_success.connection_time_ms.unwrap_or_default()),
                    format!(
                        "Connectivity succeeded for {} successful IP scans; {} IP scans failed or had probe errors",
                        report.successful_scans, degraded_count
                    ),
                );
                status.connection_time_ms = best_success.connection_time_ms;
                status
            } else {
                (*best_success).clone()
            };
            aggregated.attempts = total_attempts;
            return aggregated;
        }

        if has_connection_evidence {
            let best_observed_time_ms = attempted_statuses
                .iter()
                .filter_map(|(_, status)| status.connection_time_ms)
                .min();
            let mut aggregated = ProbeStatus::partial_success(
                Duration::from_millis(best_observed_time_ms.unwrap_or_default()),
                "Probe/connectivity preflight failed, but later scan phases established a working connection".to_string(),
            );
            aggregated.connection_time_ms = best_observed_time_ms;
            aggregated.attempts = total_attempts;
            return aggregated;
        }

        let (_, status) = attempted_statuses
            .first()
            .expect("attempted probe statuses are nonempty after the early return");
        let mut aggregated = (*status).clone();
        aggregated.attempts = total_attempts;
        aggregated
    }

    pub(in super::super) fn aggregate_vulnerabilities(
        results: &std::collections::HashMap<
            std::net::IpAddr,
            crate::scanner::inconsistency::SingleIpScanResult,
        >,
    ) -> Vec<VulnerabilityResult> {
        let mut aggregated: Vec<VulnerabilityResult> = Vec::new();
        let mut incomplete_backend_coverage = false;

        let mut results: Vec<_> = results.iter().collect();
        results.sort_by_key(|(ip, _)| **ip);
        // An address whose vulnerability phase could not complete has the
        // checks it never ran as not executed.
        let backend_vulnerabilities = crate::vulnerabilities::aggregation::with_unrun_checks(
            &results
                .iter()
                .map(|(_, result)| {
                    (
                        result.scan_result.vulnerabilities.as_slice(),
                        result.scan_result.vulnerability_phase_failure(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        // Backends that disagree about a check name themselves in its
        // details, so a mixed verdict says which address gave which.
        let differing = crate::vulnerabilities::aggregation::types_with_differing_details(
            backend_vulnerabilities.iter().map(Vec::as_slice),
        );

        for ((ip, result), vulnerabilities) in results.into_iter().zip(&backend_vulnerabilities) {
            let has_error = result.error.is_some();
            incomplete_backend_coverage |= has_error;
            if has_error && vulnerabilities.is_empty() {
                continue;
            }

            for vuln in vulnerabilities {
                let vuln = &crate::vulnerabilities::aggregation::labeled_by_backend(
                    vuln,
                    &ip.to_string(),
                    &differing,
                );
                let existing = aggregated
                    .iter_mut()
                    .find(|item| item.vuln_type == vuln.vuln_type);

                match existing {
                    None => {
                        let mut vuln = vuln.clone();
                        if has_error {
                            vuln.inconclusive = true;
                            vuln.details = add_partial_scan_context(&vuln.details);
                        }
                        aggregated.push(vuln);
                    }
                    Some(item) => {
                        if has_error {
                            merge_vulnerability_result_with_error(item, vuln, "partial scan");
                        } else {
                            merge_vulnerability_result(item, vuln);
                        }
                    }
                }
            }
        }

        if incomplete_backend_coverage {
            for vulnerability in &mut aggregated {
                // A failed address may be vulnerable, so a negative verdict is
                // no longer conclusive; one confirmed on a scanned address
                // stays confirmed (as for a failed MX host).
                vulnerability.inconclusive |= !vulnerability.vulnerable;
                if !vulnerability
                    .details
                    .contains("incomplete backend coverage")
                {
                    vulnerability.details = format!(
                        "{}; incomplete backend coverage - at least one IP backend failed during scanning",
                        vulnerability.details
                    );
                }
            }
        }

        // Sort by vulnerability type for deterministic output
        aggregated.sort_by_key(|v| v.vuln_type.sort_key());

        aggregated
    }

    pub(in super::super) fn select_common_certificate_chain(
        results: &std::collections::HashMap<
            std::net::IpAddr,
            crate::scanner::inconsistency::SingleIpScanResult,
        >,
        certificate_info: Option<&crate::certificates::parser::CertificateInfo>,
    ) -> Option<CertificateAnalysisResult> {
        // Collect all successful certificate chains for analysis
        let mut successful_chains: Vec<_> = results
            .iter()
            .filter(|(_, result)| result.error.is_none())
            .filter_map(|(ip, result)| {
                result.scan_result.certificate_chain.clone().map(|chain| {
                    let signature =
                        crate::scanner::aggregation::certificate_chain_signature(&chain.chain);
                    (*ip, chain, signature)
                })
            })
            .collect();

        successful_chains.sort_by_key(|(ip, _, _)| *ip);

        if successful_chains.is_empty() {
            return None;
        }

        let has_inconsistencies = successful_chains
            .iter()
            .map(|(_, _, signature)| signature.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            > 1;

        if has_inconsistencies {
            #[rustfmt::skip]
            tracing::warn!(event_name = "certificate.chain.inconsistent_across_addresses", outcome = "representative_chain_selected", "Different certificate chains were served across target addresses");
        }

        let target_leaf_fingerprint =
            certificate_info.and_then(|cert| cert.fingerprint_sha256.as_deref());

        let candidate_chains: Vec<_> =
            if let Some(target_leaf_fingerprint) = target_leaf_fingerprint {
                let matching: Vec<_> = successful_chains
                    .iter()
                    .filter(|(_, chain, _)| {
                        chain
                            .chain
                            .leaf()
                            .and_then(|cert| cert.fingerprint_sha256.as_deref())
                            == Some(target_leaf_fingerprint)
                    })
                    .cloned()
                    .collect();

                if matching.is_empty() {
                    successful_chains.clone()
                } else {
                    matching
                }
            } else {
                successful_chains.clone()
            };

        Scanner::select_most_common_certificate_chain(&candidate_chains)
    }
}

fn add_partial_scan_context(details: &str) -> String {
    if details.contains("partial scan") {
        details.to_string()
    } else {
        format!(
            "{} (from partial scan - some checks may be incomplete)",
            details
        )
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::validator::ValidationResult;
    use crate::scanner::inconsistency::SingleIpScanResult;
    use crate::scanner::multi_ip::MultiIpScanReport;
    use crate::scanner::probe_status::ErrorType;
    use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};
    use crate::scanner::{ScanMetadata, ScanResults};
    use crate::utils::network::Target;
    use crate::vulnerabilities::{Severity, VulnerabilityType};
    use std::collections::HashMap;

    fn test_report(
        per_ip_results: HashMap<std::net::IpAddr, SingleIpScanResult>,
        successful_scans: usize,
        failed_scans: usize,
    ) -> MultiIpScanReport {
        MultiIpScanReport {
            target: Target::with_ips(
                "example.com".to_string(),
                443,
                vec!["127.0.0.1".parse().unwrap()],
            )
            .expect("test target should be valid"),
            total_ips: successful_scans + failed_scans,
            per_ip_results,
            successful_scans,
            failed_scans,
            total_duration_ms: 0,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        }
    }

    fn test_vulnerability(details: &str) -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type: VulnerabilityType::RC4,
            vulnerable: false,
            not_executed: false,
            inconclusive: false,
            details: details.to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        }
    }

    fn test_certificate(fingerprint: &str) -> crate::scanner::CertificateAnalysisResult {
        crate::scanner::CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![CertificateInfo {
                    fingerprint_sha256: Some(fingerprint.to_string()),
                    ..Default::default()
                }],
                chain_length: 1,
                chain_size_bytes: 0,
            },
            validation: ValidationResult {
                verified_path: None,
                valid: true,
                issues: Vec::new(),
                trust_chain_valid: true,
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
    fn empty_probe_results_keep_the_not_attempted_status() {
        let status = Scanner::aggregate_probe_status(&test_report(HashMap::new(), 0, 0));

        assert!(!status.success);
        assert_eq!(status.attempts, 0);
        assert_eq!(status.error_type, Some(ErrorType::NotAttempted));
    }

    #[test]
    fn failed_preflight_with_later_evidence_keeps_observed_duration() {
        let ip = "127.0.0.1".parse().unwrap();
        let mut probe_status =
            ProbeStatus::failure_string("preflight failed".to_string(), ErrorType::Timeout);
        probe_status.connection_time_ms = Some(18);
        let scan = ScanResults {
            vulnerabilities: vec![test_vulnerability("completed check")],
            scan_metadata: ScanMetadata {
                probe_status,
                ..Default::default()
            },
            ..Default::default()
        };
        let report = test_report(
            HashMap::from([(ip, successful_ip_scan(ip, scan, 18))]),
            1,
            0,
        );

        let status = Scanner::aggregate_probe_status(&report);

        assert!(status.success);
        assert_eq!(status.connection_time_ms, Some(18));
        assert_eq!(status.attempts, 1);
        assert_eq!(status.error_type, Some(ErrorType::Warning));
    }

    #[test]
    fn partial_scan_findings_are_retained_and_marked_inconclusive() {
        let ip = "127.0.0.1".parse().unwrap();
        let result = SingleIpScanResult {
            ip,
            scan_result: ScanResults {
                vulnerabilities: vec![test_vulnerability("RC4 check completed")],
                ..Default::default()
            },
            scan_duration_ms: 10,
            error: Some("scan stopped after partial results".to_string()),
        };

        let aggregated = Scanner::aggregate_vulnerabilities(&HashMap::from([(ip, result)]));

        assert_eq!(aggregated.len(), 1);
        assert!(aggregated[0].inconclusive);
        assert!(aggregated[0].details.contains("partial scan"));
        assert!(
            aggregated[0]
                .details
                .contains("incomplete backend coverage")
        );
    }

    /// An address whose vulnerability phase did not run (its target
    /// stopped answering in an earlier phase) or failed before reporting a
    /// check leaves the other address's negative verdicts unsettled.
    #[test]
    fn an_address_that_ran_no_check_leaves_the_others_negatives_unsettled() {
        let ip1 = "127.0.0.1".parse().unwrap();
        let ip2 = "127.0.0.2".parse().unwrap();
        let ip3 = "127.0.0.3".parse().unwrap();
        let checked = successful_ip_scan(
            ip1,
            ScanResults {
                vulnerabilities: vec![test_vulnerability("Not vulnerable")],
                ..Default::default()
            },
            10,
        );
        let mut skipped = ScanResults::default();
        skipped.add_failed_phase(
            "Testing Vulnerabilities",
            "Not run: the target stopped answering during the scan",
        );
        let mut failed = ScanResults::default();
        failed.add_failed_phase("Testing Vulnerabilities", "cannot connect");

        let aggregated = Scanner::aggregate_vulnerabilities(&HashMap::from([
            (ip1, checked.clone()),
            (ip2, successful_ip_scan(ip2, skipped, 10)),
        ]));
        assert_eq!(aggregated.len(), 1);
        assert_eq!(
            aggregated[0].status(),
            crate::vulnerabilities::FindingStatus::Inconclusive
        );
        assert_eq!(
            aggregated[0].details,
            "127.0.0.1: Not vulnerable; 127.0.0.2: Not run: the target stopped answering during the scan"
        );

        let aggregated = Scanner::aggregate_vulnerabilities(&HashMap::from([
            (ip1, checked),
            (ip3, successful_ip_scan(ip3, failed, 10)),
        ]));
        assert!(aggregated[0].inconclusive);
        assert!(
            aggregated[0]
                .details
                .ends_with("127.0.0.3: Not run: cannot connect"),
            "{}",
            aggregated[0].details
        );
    }

    #[test]
    fn failed_backend_merge_does_not_duplicate_existing_coverage_warning() {
        let ip1 = "127.0.0.1".parse().unwrap();
        let ip2 = "127.0.0.2".parse().unwrap();
        let mut confirmed = test_vulnerability("confirmed on one backend");
        confirmed
            .details
            .push_str("; incomplete backend coverage - prior warning");
        let good = successful_ip_scan(
            ip1,
            ScanResults {
                vulnerabilities: vec![confirmed],
                ..Default::default()
            },
            10,
        );
        let failed = SingleIpScanResult {
            ip: ip2,
            scan_result: ScanResults {
                vulnerabilities: vec![test_vulnerability("partial observation")],
                ..Default::default()
            },
            scan_duration_ms: 11,
            error: Some("backend failed".to_string()),
        };

        let aggregated =
            Scanner::aggregate_vulnerabilities(&HashMap::from([(ip1, good), (ip2, failed)]));

        assert_eq!(aggregated.len(), 1);
        assert!(aggregated[0].inconclusive);
        assert_eq!(
            aggregated[0]
                .details
                .matches("incomplete backend coverage")
                .count(),
            1
        );
    }

    #[test]
    fn aggregated_vulnerabilities_are_ordered_by_report_sort_key() {
        let ip = "127.0.0.1".parse().unwrap();
        let mut heartbleed = test_vulnerability("heartbeat probe");
        heartbleed.vuln_type = VulnerabilityType::Heartbleed;
        let result = successful_ip_scan(
            ip,
            ScanResults {
                vulnerabilities: vec![test_vulnerability("RC4 probe"), heartbleed],
                ..Default::default()
            },
            10,
        );

        let aggregated = Scanner::aggregate_vulnerabilities(&HashMap::from([(ip, result)]));

        let order: Vec<_> = aggregated.iter().map(|v| v.vuln_type).collect();
        assert_eq!(
            order,
            vec![VulnerabilityType::Heartbleed, VulnerabilityType::RC4]
        );
    }

    #[test]
    fn partial_vulnerability_details_are_not_annotated_twice() {
        let ip = "127.0.0.1".parse().unwrap();
        let result = SingleIpScanResult {
            ip,
            scan_result: ScanResults {
                vulnerabilities: vec![test_vulnerability("partial scan result already noted")],
                ..Default::default()
            },
            scan_duration_ms: 10,
            error: Some("scan stopped after partial results".to_string()),
        };

        let aggregated = Scanner::aggregate_vulnerabilities(&HashMap::from([(ip, result)]));

        assert_eq!(aggregated.len(), 1);
        assert_eq!(aggregated[0].details.matches("partial scan").count(), 1);
        assert!(
            aggregated[0]
                .details
                .contains("incomplete backend coverage")
        );
    }

    #[test]
    fn certificate_selection_falls_back_when_target_fingerprint_does_not_match() {
        let ip = "127.0.0.1".parse().unwrap();
        let observed = test_certificate("observed-fingerprint");
        let result = successful_ip_scan(
            ip,
            ScanResults {
                certificate_chain: Some(observed.clone()),
                ..Default::default()
            },
            10,
        );
        let certificate_info = CertificateInfo {
            fingerprint_sha256: Some("requested-fingerprint".to_string()),
            ..Default::default()
        };

        let selected = Scanner::select_common_certificate_chain(
            &HashMap::from([(ip, result)]),
            Some(&certificate_info),
        )
        .expect("the observed chain should be used when no fingerprint matches");

        assert_eq!(
            selected.chain.certificates[0].fingerprint_sha256,
            Some("observed-fingerprint".to_string())
        );
    }
}
