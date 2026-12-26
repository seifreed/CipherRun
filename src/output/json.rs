// JSON Output Module

use crate::Result;
use crate::scanner::ScanResults;
use crate::scanner::multi_ip::MultiIpScanReport;

fn serialize_json<T: serde::Serialize + ?Sized>(value: &T, pretty: bool) -> Result<String> {
    if pretty {
        Ok(serde_json::to_string_pretty(value)?)
    } else {
        Ok(serde_json::to_string(value)?)
    }
}

/// Generate JSON output from scan results
pub fn generate_json(results: &ScanResults, pretty: bool) -> Result<String> {
    serialize_json(&scan_result_value(results)?, pretty)
}

/// `results` as the JSON scan result every output shares (`--json`, the
/// `--mx` and mass-scan collections, the API): findings carry the endpoint
/// they were observed on (see [`attach_finding_endpoints`]).
pub fn scan_result_value(results: &ScanResults) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(results)?;
    attach_finding_endpoints(&mut value, results);
    Ok(value)
}

/// Fill each finding's `evidence` in `value`, the serialized `results`,
/// with the port, SNI and (when unambiguous) address of the scan; the
/// per-address results of a multi-IP scan (`scanned_ips[].results`) get
/// their own address.
pub fn attach_finding_endpoints(value: &mut serde_json::Value, results: &ScanResults) {
    let (ip, port, sni) = endpoint_context(results);
    enrich_finding_endpoints(value, ip, port, &sni);
    attach_per_address_endpoints(
        value.get_mut("scanned_ips"),
        &results.scan_metadata.scanned_ips,
    );
}

/// Fill the findings of each element of a serialized list of per-address
/// results (`scanned_ips`, or the `--scan-all-ips` `ip_results`) with that
/// element's address and its scan's port and SNI.
pub fn attach_per_address_endpoints(
    value: Option<&mut serde_json::Value>,
    scans: &[crate::utils::anycast::IpScanResult],
) {
    let Some(entries) = value.and_then(serde_json::Value::as_array_mut) else {
        return;
    };
    for (entry, scan) in entries.iter_mut().zip(scans) {
        if let Some(nested) = entry.get_mut("results") {
            let (_, port, sni) = endpoint_context(&scan.results);
            enrich_finding_endpoints(nested, Some(scan.ip), port, &sni);
        }
    }
}

/// The endpoint every finding of `results` was observed on: the port and SNI
/// always, the address only when it is unambiguous (the address of a
/// single-address scan, one scanned address, or an IP-literal target). Findings aggregated across several addresses keep
/// `affected_ip` null; `--json-multi-ip` attributes them per address.
pub(crate) fn endpoint_context(results: &ScanResults) -> (Option<std::net::IpAddr>, u16, String) {
    let (host, embedded_port) = crate::utils::network::split_target_host_port(&results.target)
        .ok()
        .unwrap_or_else(|| (results.target.clone(), None));
    let ip = match results.scan_metadata.scanned_ips.as_slice() {
        [] => results
            .scan_metadata
            .scanned_ip
            .or_else(|| host.parse().ok()),
        [only] => Some(only.ip),
        _ => None,
    };
    let port = embedded_port.unwrap_or(443);
    let sni = results.scan_metadata.sni_used.clone().unwrap_or(host);
    (ip, port, sni)
}

/// Generate JSON output from multi-IP scan report
pub fn generate_multi_ip_json(report: &MultiIpScanReport, pretty: bool) -> Result<String> {
    let mut value = serde_json::to_value(report)?;
    enrich_multi_ip_results(&mut value, report);
    serialize_json(&value, pretty)
}

fn enrich_multi_ip_results(value: &mut serde_json::Value, report: &MultiIpScanReport) {
    if let Some(per_ip_results) = value
        .get_mut("per_ip_results")
        .and_then(serde_json::Value::as_object_mut)
    {
        for (ip, result) in &report.per_ip_results {
            let Some(scan_result) = per_ip_results
                .get_mut(&ip.to_string())
                .and_then(|result| result.get_mut("scan_result"))
            else {
                continue;
            };
            let sni = result
                .scan_result
                .scan_metadata
                .sni_used
                .as_deref()
                .unwrap_or(&report.target.hostname);
            enrich_finding_endpoints(scan_result, Some(*ip), report.target.port, sni);
        }
    }
}

fn enrich_finding_endpoints(
    scan_result: &mut serde_json::Value,
    ip: Option<std::net::IpAddr>,
    port: u16,
    sni: &str,
) {
    let Some(findings) = scan_result
        .get_mut("vulnerabilities")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for finding in findings {
        let Some(evidence) = finding
            .get_mut("evidence")
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        if let Some(ip) = ip {
            evidence.insert("affected_ip".to_string(), ip.to_string().into());
        }
        evidence.insert("port".to_string(), port.into());
        evidence.insert("sni".to_string(), sni.into());
    }
}

/// Write JSON to file
pub fn write_json_file(results: &ScanResults, path: &str, pretty: bool) -> Result<()> {
    let json = generate_json(results, pretty)?;
    std::fs::write(path, json)?;
    Ok(())
}

/// Write multi-IP report JSON to file
pub fn write_multi_ip_json_file(
    report: &MultiIpScanReport,
    path: &str,
    pretty: bool,
) -> Result<()> {
    let json = generate_multi_ip_json(report, pretty)?;
    std::fs::write(path, json)?;
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::inconsistency::{Inconsistency, InconsistencyDetails, InconsistencyType};
    use crate::scanner::multi_ip::MultiIpScanReport;
    use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};
    use crate::utils::network::Target;
    use crate::utils::test_support::example_com_loopback_target;
    use crate::vulnerabilities::Severity;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct FailingSerialize;

    impl serde::Serialize for FailingSerialize {
        fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom(
                "intentional serialization failure",
            ))
        }
    }

    #[test]
    fn scan_warnings_are_serialized_and_read_back() {
        let results = crate::output::tls_detail_tables::tests::warned_results();
        let value = serde_json::to_value(&results).unwrap();
        assert_eq!(
            value["scan_warnings"][1], "Cipher list incomplete",
            "{value}"
        );
        let read: crate::scanner::ScanResults = serde_json::from_value(value).unwrap();
        assert_eq!(
            read.scan_metadata.human_warnings,
            results.scan_metadata.human_warnings
        );

        let clean = serde_json::to_value(crate::scanner::ScanResults::default()).unwrap();
        assert!(clean.get("scan_warnings").is_none());
        let read: crate::scanner::ScanResults = serde_json::from_value(clean).unwrap();
        assert!(read.scan_metadata.human_warnings.is_empty());
    }

    #[test]
    fn serialize_json_propagates_compact_and_pretty_errors() {
        for pretty in [false, true] {
            let error = serialize_json(&FailingSerialize, pretty)
                .expect_err("serializer errors should be propagated");
            assert!(
                error
                    .to_string()
                    .contains("intentional serialization failure")
            );
        }
    }

    fn single_ip_target() -> Target {
        example_com_loopback_target(443)
    }

    fn two_ip_target() -> Target {
        Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()],
        )
        .expect("test assertion should succeed")
    }

    fn failed_multi_ip_report() -> MultiIpScanReport {
        MultiIpScanReport {
            target: single_ip_target(),
            per_ip_results: HashMap::new(),
            total_ips: 1,
            successful_scans: 0,
            failed_scans: 1,
            total_duration_ms: 1,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        }
    }

    #[test]
    fn multi_ip_json_enrichment_ignores_malformed_serialized_shapes() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let report = MultiIpScanReport {
            target: single_ip_target(),
            per_ip_results: HashMap::from([(
                ip,
                successful_ip_scan(ip, ScanResults::default(), 10),
            )]),
            total_ips: 1,
            successful_scans: 1,
            failed_scans: 0,
            total_duration_ms: 10,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        };

        let mut missing_map = serde_json::json!({"per_ip_results": null});
        enrich_multi_ip_results(&mut missing_map, &report);
        assert_eq!(missing_map["per_ip_results"], serde_json::Value::Null);

        let mut missing_result = serde_json::json!({"per_ip_results": {}});
        enrich_multi_ip_results(&mut missing_result, &report);
        assert_eq!(missing_result["per_ip_results"], serde_json::json!({}));
    }

    #[test]
    fn test_json_generation() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1000,
            ..Default::default()
        };

        let json = generate_json(&results, false).expect("test assertion should succeed");
        assert!(json.contains("example.com"));
        assert!(!json.contains('\n'));

        let pretty_json = generate_json(&results, true).expect("test assertion should succeed");
        assert!(pretty_json.contains("example.com"));
        assert!(pretty_json.contains("\n")); // Check for pretty printing
    }

    #[test]
    fn test_generate_json_compact_not_empty() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 42,
            ..Default::default()
        };
        let json = generate_json(&results, false).expect("test assertion should succeed");
        assert!(!json.is_empty());
    }

    static FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_file_path(suffix: &str) -> PathBuf {
        let counter = FILE_COUNTER.fetch_add(1, Ordering::SeqCst);
        #[cfg(unix)]
        let path = PathBuf::from(format!("/tmp/cipherrun-json-test-{}{}", counter, suffix));
        #[cfg(not(unix))]
        let path = std::env::temp_dir().join(format!("cipherrun-json-test-{}{}", counter, suffix));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn test_write_json_file() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 500,
            ..Default::default()
        };
        let path = temp_file_path(".json");
        write_json_file(&results, path.to_str().unwrap(), false)
            .expect("test assertion should succeed");
        let contents = std::fs::read_to_string(path).expect("test assertion should succeed");
        assert!(contents.contains("example.com"));
    }

    #[test]
    fn test_write_json_file_pretty_contains_newlines() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 500,
            ..Default::default()
        };
        let path = temp_file_path(".pretty.json");
        write_json_file(&results, path.to_str().unwrap(), true)
            .expect("test assertion should succeed");
        let contents = std::fs::read_to_string(path).expect("test assertion should succeed");
        assert!(contents.contains('\n'));
    }

    #[test]
    fn json_file_writers_propagate_destination_errors() {
        let path = temp_file_path(".directory");
        std::fs::create_dir(&path).expect("test directory should be created");
        let results = ScanResults::default();
        let report = MultiIpScanReport {
            target: single_ip_target(),
            per_ip_results: HashMap::new(),
            total_ips: 0,
            successful_scans: 0,
            failed_scans: 0,
            total_duration_ms: 0,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        };

        assert!(write_json_file(&results, path.to_str().unwrap(), false).is_err());
        assert!(write_multi_ip_json_file(&report, path.to_str().unwrap(), false).is_err());

        std::fs::remove_dir(path).expect("test directory should be removed");
    }

    #[test]
    fn test_multi_ip_json_generation_and_write() {
        let target = single_ip_target();

        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut per_ip_results = HashMap::new();
        per_ip_results.insert(ip, successful_ip_scan(ip, ScanResults::default(), 10));

        let report = MultiIpScanReport {
            target,
            per_ip_results,
            total_ips: 1,
            successful_scans: 1,
            failed_scans: 0,
            total_duration_ms: 10,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        };

        let json = generate_multi_ip_json(&report, true).expect("test assertion should succeed");
        assert!(json.contains("example.com"));

        let path = temp_file_path(".multi.json");
        write_multi_ip_json_file(&report, path.to_str().unwrap(), true)
            .expect("test assertion should succeed");
        let contents = std::fs::read_to_string(path).expect("test assertion should succeed");
        assert!(contents.contains("example.com"));
    }

    #[test]
    fn multi_ip_json_contextualizes_finding_evidence() {
        let target = single_ip_target();
        let ip = target.ip_addresses[0];
        let mut scan = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        scan.vulnerabilities
            .push(crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Critical,
            });
        let report = MultiIpScanReport {
            target,
            per_ip_results: HashMap::from([(ip, successful_ip_scan(ip, scan, 10))]),
            total_ips: 1,
            successful_scans: 1,
            failed_scans: 0,
            total_duration_ms: 10,
            inconsistencies: Vec::new(),
            aggregated: empty_aggregated_result(),
        };

        let value: serde_json::Value =
            serde_json::from_str(&generate_multi_ip_json(&report, false).unwrap()).unwrap();
        let evidence = &value["per_ip_results"][ip.to_string()]["scan_result"]["vulnerabilities"]
            [0]["evidence"];
        assert_eq!(evidence["affected_ip"], ip.to_string());
        assert_eq!(evidence["port"], 443);
        assert_eq!(evidence["sni"], "example.com");
    }

    #[test]
    fn single_ip_json_contextualizes_finding_evidence() {
        let mut results = ScanResults {
            target: "127.0.0.1:8443".to_string(),
            ..Default::default()
        };
        results
            .vulnerabilities
            .push(crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Critical,
            });

        let value: serde_json::Value =
            serde_json::from_str(&generate_json(&results, false).unwrap()).unwrap();
        let evidence = &value["vulnerabilities"][0]["evidence"];
        assert_eq!(evidence["affected_ip"], "127.0.0.1");
        assert_eq!(evidence["port"], 8443);
        assert_eq!(evidence["sni"], "127.0.0.1");
    }

    #[test]
    fn single_ip_context_uses_default_port_and_explicit_sni() {
        let mut results = ScanResults {
            target: "127.0.0.1".to_string(),
            ..Default::default()
        };
        results.scan_metadata.sni_used = Some("service.example.com".to_string());

        assert_eq!(
            endpoint_context(&results),
            (
                Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                443,
                "service.example.com".to_string()
            )
        );
    }

    #[test]
    fn single_ip_context_prefers_scanned_ip_and_handles_invalid_target() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let mut results = ScanResults {
            target: "example.com:8443".to_string(),
            ..Default::default()
        };
        results
            .scan_metadata
            .scanned_ips
            .push(crate::utils::anycast::IpScanResult {
                ip,
                results: ScanResults::default(),
                error: None,
            });

        assert_eq!(
            endpoint_context(&results),
            (Some(ip), 8443, "example.com".to_string())
        );

        // Aggregated over several addresses: no single affected IP.
        results
            .scan_metadata
            .scanned_ips
            .push(crate::utils::anycast::IpScanResult {
                ip: IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)),
                results: ScanResults::default(),
                error: None,
            });
        assert_eq!(
            endpoint_context(&results),
            (None, 8443, "example.com".to_string())
        );

        let invalid_target = ScanResults {
            target: "not a valid target:port".to_string(),
            ..Default::default()
        };
        assert_eq!(
            endpoint_context(&invalid_target),
            (None, 443, "not a valid target:port".to_string())
        );
    }

    #[test]
    fn hostname_json_fills_port_and_sni_but_not_an_unknown_address() {
        let mut results = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        results
            .vulnerabilities
            .push(crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::SWEET32,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "3DES".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Medium,
            });

        let value: serde_json::Value =
            serde_json::from_str(&generate_json(&results, false).unwrap()).unwrap();
        let evidence = &value["vulnerabilities"][0]["evidence"];
        assert_eq!(evidence["affected_ip"], serde_json::Value::Null);
        assert_eq!(evidence["port"], 443);
        assert_eq!(evidence["sni"], "example.com");
        assert!(value.get("scanned_ip").is_none());

        // A single-address scan of the hostname records the address it used.
        results.scan_metadata.scanned_ip = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)));
        let value: serde_json::Value =
            serde_json::from_str(&generate_json(&results, false).unwrap()).unwrap();
        assert_eq!(value["scanned_ip"], "192.0.2.7");
        assert_eq!(
            value["vulnerabilities"][0]["evidence"]["affected_ip"],
            "192.0.2.7"
        );
    }

    #[test]
    fn json_names_the_starttls_protocol_and_omits_it_for_direct_tls() {
        let mut results = ScanResults::default();
        let value: serde_json::Value =
            serde_json::from_str(&generate_json(&results, false).unwrap()).unwrap();
        assert!(value.get("starttls_protocol").is_none());
        results.scan_metadata.starttls_protocol = Some("smtp".to_string());
        let value: serde_json::Value =
            serde_json::from_str(&generate_json(&results, false).unwrap()).unwrap();
        assert_eq!(value["starttls_protocol"], "smtp");
        let schema = crate::output::schema::CipherRunSchema::get_schema();
        assert_eq!(schema["properties"]["starttls_protocol"]["enum"][0], "smtp");
    }

    #[test]
    fn multi_ip_json_names_each_address_on_its_own_findings() {
        let finding = crate::vulnerabilities::VulnerabilityResult {
            vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
            vulnerable: false,
            not_executed: false,
            inconclusive: false,
            details: "no memory leak".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        };
        let per_address = |last: u8| crate::utils::anycast::IpScanResult {
            ip: IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last)),
            results: ScanResults {
                target: "example.com:8443".to_string(),
                vulnerabilities: vec![finding.clone()],
                ..Default::default()
            },
            error: None,
        };
        let mut results = ScanResults {
            target: "example.com:8443".to_string(),
            vulnerabilities: vec![finding.clone()],
            ..Default::default()
        };
        results.scan_metadata.scanned_ips = vec![per_address(1), per_address(2)];

        let value: serde_json::Value =
            serde_json::from_str(&generate_json(&results, false).unwrap()).unwrap();

        // The aggregate has no single address; each per-address result does.
        assert!(value["vulnerabilities"][0]["evidence"]["affected_ip"].is_null());
        for (index, address) in ["192.0.2.1", "192.0.2.2"].into_iter().enumerate() {
            let evidence =
                &value["scanned_ips"][index]["results"]["vulnerabilities"][0]["evidence"];
            assert_eq!(evidence["affected_ip"], address);
            assert_eq!(evidence["port"], 8443);
            assert_eq!(evidence["sni"], "example.com");
        }

        // Nothing to fill without a per-address list.
        let mut empty = serde_json::json!({});
        attach_per_address_endpoints(None, &[]);
        attach_per_address_endpoints(empty.get_mut("scanned_ips"), &[]);
        assert_eq!(empty, serde_json::json!({}));
        // An entry without nested results is left alone; the next one, still
        // paired with its own address, is filled.
        let mut entries = serde_json::json!([
            { "ip": "192.0.2.1" },
            { "ip": "192.0.2.2", "results": { "vulnerabilities": [{ "evidence": {} }] } },
        ]);
        attach_per_address_endpoints(Some(&mut entries), &results.scan_metadata.scanned_ips);
        assert_eq!(entries[0], serde_json::json!({ "ip": "192.0.2.1" }));
        assert_eq!(
            entries[1]["results"]["vulnerabilities"][0]["evidence"]["affected_ip"],
            "192.0.2.2"
        );
    }

    #[test]
    fn finding_context_enrichment_skips_unexpected_json_shapes() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for mut value in [
            serde_json::json!({}),
            serde_json::json!({ "vulnerabilities": {} }),
            serde_json::json!({ "vulnerabilities": [{ "evidence": [] }] }),
        ] {
            let original = value.clone();
            enrich_finding_endpoints(&mut value, Some(ip), 443, "example.com");
            assert_eq!(value, original);
        }
    }

    #[test]
    fn test_multi_ip_json_is_stable_for_map_insertion_order() {
        let report_a = {
            let target = two_ip_target();

            let ip1: IpAddr = "192.0.2.1".parse().unwrap();
            let ip2: IpAddr = "192.0.2.2".parse().unwrap();
            let mut per_ip_results = HashMap::new();
            per_ip_results.insert(ip1, successful_ip_scan(ip1, ScanResults::default(), 10));
            per_ip_results.insert(ip2, successful_ip_scan(ip2, ScanResults::default(), 20));

            let mut fingerprints = HashMap::new();
            fingerprints.insert(ip1, "aaa111".to_string());
            fingerprints.insert(ip2, "bbb222".to_string());

            MultiIpScanReport {
                target,
                per_ip_results,
                total_ips: 2,
                successful_scans: 2,
                failed_scans: 0,
                total_duration_ms: 30,
                inconsistencies: vec![Inconsistency {
                    inconsistency_type: InconsistencyType::Certificates,
                    severity: Severity::High,
                    description: "certs differ".to_string(),
                    ips_affected: vec![ip1, ip2],
                    details: InconsistencyDetails::Certificates { fingerprints },
                }],
                aggregated: empty_aggregated_result(),
            }
        };

        let report_b = {
            let target = two_ip_target();

            let ip1: IpAddr = "192.0.2.1".parse().unwrap();
            let ip2: IpAddr = "192.0.2.2".parse().unwrap();
            let mut per_ip_results = HashMap::new();
            per_ip_results.insert(ip2, successful_ip_scan(ip2, ScanResults::default(), 20));
            per_ip_results.insert(ip1, successful_ip_scan(ip1, ScanResults::default(), 10));

            let mut fingerprints = HashMap::new();
            fingerprints.insert(ip2, "bbb222".to_string());
            fingerprints.insert(ip1, "aaa111".to_string());

            MultiIpScanReport {
                target,
                per_ip_results,
                total_ips: 2,
                successful_scans: 2,
                failed_scans: 0,
                total_duration_ms: 30,
                inconsistencies: vec![Inconsistency {
                    inconsistency_type: InconsistencyType::Certificates,
                    severity: Severity::High,
                    description: "certs differ".to_string(),
                    ips_affected: vec![ip1, ip2],
                    details: InconsistencyDetails::Certificates { fingerprints },
                }],
                aggregated: empty_aggregated_result(),
            }
        };

        assert_eq!(
            generate_multi_ip_json(&report_a, true).expect("test assertion should succeed"),
            generate_multi_ip_json(&report_b, true).expect("test assertion should succeed")
        );
    }

    #[test]
    fn test_multi_ip_json_is_stable_for_displayed_inconsistencies() {
        let build_report = |reverse: bool| {
            let target = two_ip_target();

            let ip1: IpAddr = "192.0.2.1".parse().unwrap();
            let ip2: IpAddr = "192.0.2.2".parse().unwrap();
            let mut per_ip_results = HashMap::new();
            if reverse {
                per_ip_results.insert(ip2, successful_ip_scan(ip2, ScanResults::default(), 20));
                per_ip_results.insert(ip1, successful_ip_scan(ip1, ScanResults::default(), 10));
            } else {
                per_ip_results.insert(ip1, successful_ip_scan(ip1, ScanResults::default(), 10));
                per_ip_results.insert(ip2, successful_ip_scan(ip2, ScanResults::default(), 20));
            }

            let mut fingerprints = HashMap::new();
            if reverse {
                fingerprints.insert(ip2, "bbb222".to_string());
                fingerprints.insert(ip1, "aaa111".to_string());
            } else {
                fingerprints.insert(ip1, "aaa111".to_string());
                fingerprints.insert(ip2, "bbb222".to_string());
            }

            MultiIpScanReport {
                target,
                per_ip_results,
                total_ips: 2,
                successful_scans: 2,
                failed_scans: 0,
                total_duration_ms: 30,
                inconsistencies: vec![Inconsistency {
                    inconsistency_type: InconsistencyType::Certificates,
                    severity: Severity::High,
                    description: "certs differ".to_string(),
                    ips_affected: vec![ip1, ip2],
                    details: InconsistencyDetails::Certificates { fingerprints },
                }],
                aggregated: empty_aggregated_result(),
            }
        };

        let json_a = generate_multi_ip_json(&build_report(false), true).unwrap();
        let json_b = generate_multi_ip_json(&build_report(true), true).unwrap();
        assert_eq!(json_a, json_b);
    }

    #[test]
    fn test_multi_ip_json_compact_has_no_newlines() {
        let report = failed_multi_ip_report();

        let json = generate_multi_ip_json(&report, false).expect("test assertion should succeed");
        assert!(!json.contains('\n'));
    }

    #[test]
    fn test_write_multi_ip_json_compact_file_has_no_newlines() {
        let report = failed_multi_ip_report();

        let path = temp_file_path(".multi.compact.json");
        write_multi_ip_json_file(&report, path.to_str().unwrap(), false)
            .expect("test assertion should succeed");
        let contents = std::fs::read_to_string(path).expect("test assertion should succeed");
        assert!(!contents.contains('\n'));
    }

    #[test]
    fn test_json_output_contains_target_field() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 42,
            ..Default::default()
        };

        let json = generate_json(&results, false).expect("test assertion should succeed");
        let value: serde_json::Value = serde_json::from_str(&json).expect("json should parse");
        assert_eq!(
            value.get("target").and_then(|v| v.as_str()),
            Some("example.com:443")
        );
    }
}
