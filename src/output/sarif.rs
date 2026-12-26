use crate::Result;
use crate::scanner::ScanResults;
use crate::scanner::findings::configuration_findings;
use crate::scanner::results::FailedPhase;
use crate::vulnerabilities::{FindingStatus, Severity};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn generate_sarif_report(results: &ScanResults) -> Result<String> {
    let mut rules = BTreeMap::new();
    // Each finding's evidence names the endpoint it was observed on, as in
    // the JSON report (`--json`), so the two outputs carry the same evidence.
    let (affected_ip, port, sni) = super::json::endpoint_context(results);
    let mut findings = results
        .vulnerabilities
        .iter()
        .filter(|finding| {
            matches!(
                finding.status(),
                FindingStatus::ConfirmedVulnerable
                    | FindingStatus::PotentialExposure
                    | FindingStatus::Inconclusive
                    | FindingStatus::NotExecuted
            )
        })
        .map(|finding| {
            rules.entry(finding.finding_id()).or_insert_with(|| {
                json!({
                    "id": finding.finding_id(),
                    "name": format!("{:?}", finding.vuln_type),
                    "shortDescription": { "text": format!("{:?} TLS finding", finding.vuln_type) },
                    "properties": rule_properties(finding.severity)
                })
            });

            let mut evidence = finding.evidence();
            evidence.affected_ip = affected_ip;
            evidence.port = Some(port);
            evidence.sni = Some(sni.clone());
            json!({
                "ruleId": finding.finding_id(),
                "level": sarif_level(finding.status(), finding.severity),
                "message": { "text": finding.details },
                "locations": [{
                    "logicalLocations": [{ "fullyQualifiedName": results.target }]
                }],
                "properties": {
                    "status": finding.status().as_str(),
                    "confidence": finding.confidence(),
                    "detectionMethod": finding.detection_method(),
                    "evidence": evidence
                }
            })
        })
        .collect::<Vec<_>>();
    findings.extend(configuration_results(results, &mut rules));

    // SARIF 2.1.0 §3.20.21: problems the tool met while running (a phase that
    // could not complete, an incomplete cipher list, skipped addresses) are
    // toolExecutionNotifications, so a partial scan does not read as clean.
    // An address a multi-IP scan could not scan, or a phase whose failure
    // leaves the scan incomplete, makes the run exit 1 (an operational
    // failure): its notification is an error and the invocation is not
    // successful (§3.20.14), so the report agrees with the exit code. A
    // phase failure that leaves the scan complete stays a warning.
    let incomplete: Vec<String> = results
        .failed_addresses()
        .into_iter()
        .map(|(ip, error)| crate::scanner::results::failed_address_warning(ip, error))
        .chain(
            results
                .scan_metadata
                .failed_mx_endpoints
                .iter()
                .map(|(endpoint, error)| {
                    crate::scanner::results::failed_mx_endpoint_warning(endpoint, error)
                }),
        )
        .chain(results.failed_phases().iter().map(FailedPhase::warning))
        .collect();
    let notifications = results
        .scan_metadata
        .human_warnings
        .iter()
        .map(|warning| {
            let level = if incomplete.contains(warning) {
                "error"
            } else {
                "warning"
            };
            json!({ "level": level, "message": { "text": warning } })
        })
        .collect::<Vec<_>>();

    // SARIF 2.1.0 §3.8 property bag: the plaintext negotiation the target
    // was scanned through, so a finding on port 25 names its protocol.
    let mut run_properties = serde_json::Map::new();
    if let Some(starttls) = &results.scan_metadata.starttls_protocol {
        run_properties.insert("starttls_protocol".to_string(), json!(starttls));
    }

    let report = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "CipherRun",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_HOMEPAGE"),
                "rules": rules.into_values().collect::<Vec<Value>>()
            }},
            "invocations": [{
                "executionSuccessful": !results.is_incomplete(),
                "toolExecutionNotifications": notifications
            }],
            "results": findings,
            "properties": run_properties
        }]
    });
    Ok(serde_json::to_string_pretty(&report)?)
}

/// Certificate issues, deprecated protocols and weak cipher suites
/// (`scanner::findings`) as SARIF results: each is an observed fact, so its
/// level follows its severity like a confirmed vulnerability's.
fn configuration_results(results: &ScanResults, rules: &mut BTreeMap<&str, Value>) -> Vec<Value> {
    configuration_findings(results)
        .into_iter()
        .map(|finding| {
            rules.entry(finding.rule_id).or_insert_with(|| {
                json!({
                    "id": finding.rule_id,
                    "name": finding.name,
                    "shortDescription": { "text": format!("{} TLS {} finding", finding.name, finding.category) },
                    "properties": rule_properties(finding.severity)
                })
            });
            json!({
                "ruleId": finding.rule_id,
                "level": sarif_level(FindingStatus::ConfirmedVulnerable, finding.severity),
                "message": { "text": finding.message },
                "locations": [{
                    "logicalLocations": [{ "fullyQualifiedName": results.target }]
                }],
                "properties": {
                    "status": FindingStatus::ConfirmedVulnerable.as_str(),
                    "category": finding.category
                }
            })
        })
        .collect()
}

/// Rule property bag (SARIF 2.1.0 §3.49.15). GitHub code scanning ranks a
/// rule tagged `security` by `security-severity`, a score string in
/// (0.0, 10.0]: over 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9
/// low ("SARIF support for code scanning", reportingDescriptor
/// properties). The scores are the ones Trivy's SARIF output uses for its
/// severities (9.5, 8.0, 5.5, 2.0). Informational rules get no score, so
/// GitHub does not rank a note as a security alert.
fn rule_properties(severity: Severity) -> Value {
    let mut properties = json!({
        "severity": format!("{severity:?}").to_ascii_lowercase(),
        "tags": ["security"]
    });
    let score = match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "2.0",
        Severity::Info => return properties,
    };
    properties["security-severity"] = json!(score);
    properties
}

fn sarif_level(status: FindingStatus, severity: Severity) -> &'static str {
    if status != FindingStatus::ConfirmedVulnerable {
        return "note";
    }
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Low => "warning",
        Severity::Info => "note",
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::{VulnerabilityResult, VulnerabilityType};

    #[test]
    fn sarif_contains_only_actionable_or_uncertain_findings() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::Heartbleed,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "confirmed".to_string(),
                    cve: Some("CVE-2014-0160".to_string()),
                    cwe: None,
                    severity: Severity::Critical,
                },
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::BEAST,
                    vulnerable: false,
                    not_executed: false,
                    inconclusive: false,
                    details: "clean".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Medium,
                },
            ],
            ..Default::default()
        };

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["results"].as_array().unwrap().len(), 1);
        assert_eq!(value["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            value["runs"][0]["results"][0]["ruleId"],
            "CR-TLS-HEARTBLEED-001"
        );
    }

    #[test]
    fn sarif_evidence_names_the_endpoint_like_the_json_report() {
        let results = ScanResults {
            target: "192.0.2.7:8443".to_string(),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: Some("CVE-2014-0160".to_string()),
                cwe: None,
                severity: Severity::Critical,
            }],
            ..Default::default()
        };

        let sarif: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let json: Value =
            serde_json::from_str(&crate::output::json::generate_json(&results, false).unwrap())
                .unwrap();
        let evidence = &sarif["runs"][0]["results"][0]["properties"]["evidence"];
        assert_eq!(evidence["affected_ip"], "192.0.2.7");
        assert_eq!(evidence["port"], 8443);
        assert_eq!(evidence["sni"], "192.0.2.7");
        assert_eq!(evidence, &json["vulnerabilities"][0]["evidence"]);
    }

    #[test]
    fn sarif_reports_certificate_protocol_and_cipher_findings() {
        use crate::certificates::parser::CertificateChain;
        use crate::certificates::validator::{
            IssueSeverity, IssueType, ValidationIssue, ValidationResult,
        };
        let results = ScanResults {
            target: "self-signed.example:443".to_string(),
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::SSLv3,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                chain: CertificateChain {
                    certificates: Vec::new(),
                    chain_length: 0,
                    chain_size_bytes: 0,
                },
                validation: ValidationResult {
                    verified_path: None,
                    valid: false,
                    issues: vec![
                        ValidationIssue {
                            severity: IssueSeverity::Critical,
                            issue_type: IssueType::SelfSigned,
                            description: "Self-signed certificate".to_string(),
                        },
                        ValidationIssue {
                            severity: IssueSeverity::Medium,
                            issue_type: IssueType::ExpiringSoon,
                            description: "Expires in 10 days".to_string(),
                        },
                    ],
                    trust_chain_valid: false,
                    hostname_match: true,
                    not_expired: true,
                    signature_valid: true,
                    trusted_ca: None,
                    platform_trust: None,
                },
                revocation: None,
                sct_delivery: None,
            }),
            ..Default::default()
        };

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let run = &value["runs"][0];
        let summary: Vec<_> = run["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["ruleId"].as_str().unwrap(),
                    r["level"].as_str().unwrap(),
                    r["properties"]["category"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("CR-CERT-SELF-SIGNED-001", "error", "certificate"),
                ("CR-CERT-EXPIRING-SOON-001", "warning", "certificate"),
                ("CR-TLS-PROTOCOL-SSLV3-001", "error", "protocol"),
            ]
        );
        assert_eq!(
            run["results"][0]["message"]["text"],
            "Self-signed certificate"
        );
        assert_eq!(
            run["results"][0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            "self-signed.example:443"
        );
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[0],
            json!({
                "id": "CR-CERT-EXPIRING-SOON-001",
                "name": "CertificateExpiringSoon",
                "shortDescription": { "text": "CertificateExpiringSoon TLS certificate finding" },
                "properties": {
                    "severity": "medium",
                    "tags": ["security"],
                    "security-severity": "5.5"
                }
            })
        );
    }

    #[test]
    fn sarif_rules_carry_github_security_severity_scores() {
        let finding = |vuln_type, severity| VulnerabilityResult {
            vuln_type,
            vulnerable: true,
            not_executed: false,
            inconclusive: false,
            details: String::new(),
            cve: None,
            cwe: None,
            severity,
        };
        let results = ScanResults {
            vulnerabilities: vec![
                finding(VulnerabilityType::Heartbleed, Severity::Critical),
                finding(VulnerabilityType::POODLE, Severity::High),
                finding(VulnerabilityType::BEAST, Severity::Medium),
                finding(VulnerabilityType::CRIME, Severity::Low),
                finding(VulnerabilityType::DROWN, Severity::Info),
            ],
            ..Default::default()
        };

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let mut scores: Vec<_> = value["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| {
                assert_eq!(rule["properties"]["tags"], json!(["security"]));
                (
                    rule["properties"]["severity"].as_str().unwrap(),
                    rule["properties"]["security-severity"].as_str(),
                )
            })
            .collect();
        scores.sort_unstable();
        assert_eq!(
            scores,
            [
                ("critical", Some("9.5")),
                ("high", Some("8.0")),
                ("info", None),
                ("low", Some("2.0")),
                ("medium", Some("5.5")),
            ]
        );
    }

    #[test]
    fn sarif_run_properties_name_the_starttls_protocol() {
        let mut results = ScanResults::default();
        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        assert_eq!(value["runs"][0]["properties"], json!({}));
        results.scan_metadata.starttls_protocol = Some("xmpp-server".to_string());
        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        assert_eq!(
            value["runs"][0]["properties"],
            json!({ "starttls_protocol": "xmpp-server" })
        );
    }

    #[test]
    fn sarif_marks_a_run_with_an_unscanned_mx_host_unsuccessful() {
        let mut results = ScanResults::default();
        results.add_human_warning(
            "Incomplete MX coverage - at least one MX host failed during scanning",
        );
        results.scan_metadata.failed_mx_endpoints =
            vec![("mx2.example.com".to_string(), "timed out".to_string())];
        results.add_human_warning(crate::scanner::results::failed_mx_endpoint_warning(
            "mx2.example.com",
            "timed out",
        ));

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let invocation = &value["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], false);
        assert_eq!(
            invocation["toolExecutionNotifications"],
            json!([
                {
                    "level": "warning",
                    "message": { "text": "Incomplete MX coverage - at least one MX host failed during scanning" }
                },
                {
                    "level": "error",
                    "message": { "text": "mx2.example.com: scan failed (timed out); results cover the other MX hosts only" }
                }
            ])
        );
    }

    #[test]
    fn sarif_marks_a_run_with_an_unscanned_address_unsuccessful() {
        let mut results = crate::scanner::test_support::multi_ip_scan_with_failed_addresses(&[(
            "::1",
            "connection refused",
        )]);
        results.add_human_warning("Certificate phase could not complete");

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let invocation = &value["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], false);
        assert_eq!(
            invocation["toolExecutionNotifications"],
            json!([
                {
                    "level": "error",
                    "message": { "text": "::1: scan failed (connection refused); results cover the other addresses only" }
                },
                {
                    "level": "warning",
                    "message": { "text": "Certificate phase could not complete" }
                }
            ])
        );
    }

    /// Regression: a phase that left the scan incomplete exits 1, but SARIF
    /// reported it as a warning of a successful invocation. A phase failure
    /// that leaves the scan complete (the baseline's header request) stays
    /// a warning.
    #[test]
    fn sarif_marks_a_run_with_an_incomplete_phase_unsuccessful() {
        let mut results = ScanResults::default();
        results.add_failed_phase("Analyzing Certificate", "handshake failed");
        results.add_human_warning(crate::scanner::results::failed_phase_warning(
            "Analyzing Certificate",
            "handshake failed",
        ));
        results.add_human_warning(crate::scanner::results::failed_phase_warning(
            "HTTP Headers",
            "no HTTP service",
        ));

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let invocation = &value["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], false);
        assert_eq!(
            invocation["toolExecutionNotifications"],
            json!([
                {
                    "level": "error",
                    "message": { "text": "Analyzing Certificate could not complete: handshake failed" }
                },
                {
                    "level": "warning",
                    "message": { "text": "HTTP Headers could not complete: no HTTP service" }
                }
            ])
        );
    }

    #[test]
    fn sarif_reports_scan_warnings_as_tool_execution_notifications() {
        let mut results = ScanResults::default();
        results.scan_metadata.human_warnings =
            vec!["Certificate phase could not complete: 454 too many sessions".to_string()];

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let invocation = &value["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], true);
        assert_eq!(
            invocation["toolExecutionNotifications"],
            json!([{
                "level": "warning",
                "message": { "text": "Certificate phase could not complete: 454 too many sessions" }
            }])
        );
    }

    #[test]
    fn sarif_levels_reflect_confirmed_severity_and_uncertain_status() {
        let results = ScanResults {
            vulnerabilities: vec![
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::BEAST,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "medium confirmed".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Medium,
                },
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::CRIME,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "informational confirmed".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Info,
                },
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::POODLE,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: true,
                    details: "potential exposure".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::High,
                },
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::DROWN,
                    vulnerable: false,
                    not_executed: false,
                    inconclusive: true,
                    details: "inconclusive".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Critical,
                },
            ],
            ..Default::default()
        };

        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let levels: Vec<_> = value["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["level"].as_str().unwrap())
            .collect();

        assert_eq!(levels, ["warning", "note", "note", "note"]);
        assert_eq!(
            value["runs"][0]["invocations"][0]["toolExecutionNotifications"],
            json!([])
        );
        assert_eq!(
            value["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn a_check_that_was_not_run_stays_a_note_with_its_status() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult::not_executed(
                VulnerabilityType::ROBOT,
                "Not run: the target stopped answering during the scan",
            )],
            ..Default::default()
        };
        let value: Value = serde_json::from_str(&generate_sarif_report(&results).unwrap()).unwrap();
        let finding = &value["runs"][0]["results"][0];
        assert_eq!(finding["level"], "note");
        assert_eq!(finding["properties"]["status"], "not_executed");
    }
}
