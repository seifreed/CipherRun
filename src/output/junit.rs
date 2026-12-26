use crate::scanner::ScanResults;
use crate::scanner::findings::configuration_findings;
use crate::vulnerabilities::FindingStatus;

pub fn generate_junit_report(results: &ScanResults) -> String {
    // Certificate issues, deprecated protocols and weak cipher suites are
    // failed test cases too, so a CI gate on the report does not pass an
    // expired or SSLv3-offering server.
    let configuration = configuration_findings(results);
    let failures = configuration.len()
        + results
            .vulnerabilities
            .iter()
            .filter(|finding| finding.status() == FindingStatus::ConfirmedVulnerable)
            .count();
    let skipped = results
        .vulnerabilities
        .iter()
        .filter(|finding| {
            matches!(
                finding.status(),
                FindingStatus::PotentialExposure
                    | FindingStatus::Inconclusive
                    | FindingStatus::NotApplicable
                    | FindingStatus::NotExecuted
            )
        })
        .count();
    let escape = crate::output::xml::escape_xml;
    // An address a multi-IP scan could not scan is a test that could not
    // run (a JUnit error, `errors` in Jenkins junit-10.xsd): the run exits 1
    // and its findings cover the other addresses only.
    // So is a `--mx` host (or one of its addresses) that could not be scanned.
    let failed_addresses = results.failed_addresses();
    let failed_mx_endpoints = &results.scan_metadata.failed_mx_endpoints;
    // So is a phase whose failure leaves the scan incomplete (exit 1).
    let failed_phases = results.failed_phases();
    let errors = failed_addresses.len() + failed_mx_endpoints.len() + failed_phases.len();
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"CipherRun TLS scan\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" skipped=\"{skipped}\" time=\"{:.3}\">\n",
        results.vulnerabilities.len() + configuration.len() + errors,
        results.scan_time_ms as f64 / 1000.0
    );

    // JUnit's suite <properties> (before the test cases in the Jenkins
    // schema) name the plaintext negotiation the target was scanned through.
    if let Some(starttls) = &results.scan_metadata.starttls_protocol {
        xml.push_str(&format!(
            "  <properties>\n    <property name=\"starttls_protocol\" value=\"{}\" />\n  </properties>\n",
            escape(starttls)
        ));
    }
    for (ip, error) in &failed_addresses {
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"address {ip}\">\n    <error type=\"scan_failed\" message=\"{}\" />\n  </testcase>\n",
            escape(&results.target),
            escape(error)
        ));
    }
    for (endpoint, error) in failed_mx_endpoints {
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"mx host {}\">\n    <error type=\"scan_failed\" message=\"{}\" />\n  </testcase>\n",
            escape(&results.target),
            escape(endpoint),
            escape(error)
        ));
    }
    for failed in &failed_phases {
        let location = if failed.location.is_empty() {
            String::new()
        } else {
            format!(" ({})", failed.location.join(" "))
        };
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"phase {}{}\">\n    <error type=\"phase_failed\" message=\"{}\" />\n  </testcase>\n",
            escape(&results.target),
            escape(failed.phase),
            escape(&location),
            escape(failed.error)
        ));
    }
    for finding in &configuration {
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"{}\">\n    <failure type=\"tls_{}\" message=\"{:?}\">{}</failure>\n  </testcase>\n",
            escape(&results.target),
            finding.rule_id,
            finding.category,
            finding.severity,
            escape(&finding.message)
        ));
    }
    for finding in &results.vulnerabilities {
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"{}\">\n",
            escape(&results.target),
            finding.finding_id()
        ));
        match finding.status() {
            FindingStatus::ConfirmedVulnerable => xml.push_str(&format!(
                "    <failure type=\"security_vulnerability\" message=\"{}\">{}</failure>\n",
                escape(&format!("{:?}", finding.severity)),
                escape(&finding.details)
            )),
            FindingStatus::PotentialExposure
            | FindingStatus::Inconclusive
            | FindingStatus::NotApplicable
            | FindingStatus::NotExecuted => xml.push_str(&format!(
                "    <skipped message=\"{}\" />\n",
                escape(finding.status_label())
            )),
            FindingStatus::NotVulnerable => {}
        }
        xml.push_str("  </testcase>\n");
    }
    // Scan-level warnings (a phase that could not complete, an incomplete
    // cipher list, skipped addresses) explain missing test cases; the JUnit
    // schema's place for such output is the suite's <system-err>.
    if !results.scan_metadata.human_warnings.is_empty() {
        let warnings = results.scan_metadata.human_warnings.join("\n");
        xml.push_str(&format!(
            "  <system-err>{}</system-err>\n",
            escape(&warnings)
        ));
    }
    xml.push_str("</testsuite>\n");
    xml
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};

    #[test]
    fn junit_reports_each_unscanned_mx_endpoint_as_an_error() {
        let mut results = ScanResults {
            target: "example.com:25".to_string(),
            ..Default::default()
        };
        results.scan_metadata.failed_mx_endpoints = vec![
            (
                "mx1.example.com (192.0.2.9)".to_string(),
                "timed out".to_string(),
            ),
            (
                "mx2.example.com".to_string(),
                "554 <no service>".to_string(),
            ),
        ];

        let xml = generate_junit_report(&results);
        assert!(
            xml.contains("tests=\"2\" failures=\"0\" errors=\"2\" skipped=\"0\""),
            "{xml}"
        );
        assert!(xml.contains("<testcase classname=\"example.com:25\" name=\"mx host mx1.example.com (192.0.2.9)\">\n    <error type=\"scan_failed\" message=\"timed out\" />"), "{xml}");
        assert!(xml.contains("name=\"mx host mx2.example.com\">\n    <error type=\"scan_failed\" message=\"554 &lt;no service&gt;\" />"), "{xml}");
    }

    /// Regression: a phase that left the scan incomplete (exit 1) was only
    /// a `<system-err>` line, so the suite read as fully run.
    #[test]
    fn junit_reports_each_incomplete_phase_as_an_error() {
        let mut results = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        results.add_failed_phase("Analyzing Certificate", "refused <&>");
        let mut host = ScanResults::default();
        host.add_failed_phase("Cipher Suites", "timed out");
        results
            .scan_metadata
            .mx_hosts
            .push(("mx1.example.com".to_string(), host));

        let xml = generate_junit_report(&results);
        assert!(
            xml.contains("tests=\"2\" failures=\"0\" errors=\"2\" skipped=\"0\""),
            "{xml}"
        );
        assert!(xml.contains("<testcase classname=\"example.com:443\" name=\"phase Analyzing Certificate\">\n    <error type=\"phase_failed\" message=\"refused &lt;&amp;&gt;\" />"), "{xml}");
        assert!(xml.contains("name=\"phase Cipher Suites (mx1.example.com)\">\n    <error type=\"phase_failed\" message=\"timed out\" />"), "{xml}");
    }

    #[test]
    fn junit_reports_each_unscanned_address_as_an_error() {
        let mut results = crate::scanner::test_support::multi_ip_scan_with_failed_addresses(&[
            ("::1", "refused <&>"),
            ("192.0.2.9", "timed out"),
        ]);
        results.target = "example.com:443".to_string();

        let xml = generate_junit_report(&results);
        assert!(
            xml.contains("tests=\"2\" failures=\"0\" errors=\"2\" skipped=\"0\""),
            "{xml}"
        );
        let first = xml
            .find("name=\"address 192.0.2.9\">\n    <error type=\"scan_failed\" message=\"timed out\" />")
            .expect("IPv4 address error");
        let second = xml
            .find("name=\"address ::1\">\n    <error type=\"scan_failed\" message=\"refused &lt;&amp;&gt;\" />")
            .expect("IPv6 address error");
        assert!(first < second, "ordered by address: {xml}");
        assert!(xml.contains("<testcase classname=\"example.com:443\" name=\"address ::1\">"));

        let complete = generate_junit_report(
            &crate::scanner::test_support::multi_ip_scan_with_failures(0),
        );
        assert!(complete.contains("errors=\"0\""));
        assert!(!complete.contains("<error"));
    }

    #[test]
    fn junit_maps_confirmed_to_failures_and_uncertain_to_skipped() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::Heartbleed,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "bad & <unsafe>".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Critical,
                },
                VulnerabilityResult {
                    vuln_type: VulnerabilityType::BREACH,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: true,
                    details: "potential".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Medium,
                },
            ],
            ..Default::default()
        };

        let xml = generate_junit_report(&results);
        assert!(xml.contains("tests=\"2\" failures=\"1\" errors=\"0\" skipped=\"1\""));
        assert!(xml.contains("bad &amp; &lt;unsafe&gt;"));
        assert!(xml.contains("<skipped message=\"Potential Exposure\" />"));
    }

    #[test]
    fn junit_fails_deprecated_protocols_and_weak_ciphers() {
        let mut ciphers = std::collections::HashMap::new();
        ciphers.insert(
            crate::protocols::Protocol::TLS10,
            crate::ciphers::tester::ProtocolCipherSummary {
                protocol: crate::protocols::Protocol::TLS10,
                supported_ciphers: vec![crate::ciphers::CipherSuite {
                    hexcode: "0x05".to_string(),
                    openssl_name: "RC4-SHA".to_string(),
                    iana_name: "TLS_RSA_WITH_RC4_128_SHA".to_string(),
                    protocol: "SSLv3".to_string(),
                    key_exchange: "RSA".to_string(),
                    authentication: "RSA".to_string(),
                    encryption: "RC4(128)".to_string(),
                    mac: "SHA1".to_string(),
                    bits: 128,
                    export: false,
                }],
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::default(),
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: crate::ciphers::tester::CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );
        let results = ScanResults {
            target: "legacy.example:443".to_string(),
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::TLS10,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 1,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ciphers,
            ..Default::default()
        };

        let xml = generate_junit_report(&results);

        assert!(xml.contains("tests=\"2\" failures=\"2\" errors=\"0\" skipped=\"0\""));
        assert!(xml.contains(
            "  <testcase classname=\"legacy.example:443\" name=\"CR-TLS-PROTOCOL-TLS10-001\">\n    <failure type=\"tls_protocol\" message=\"Low\">TLS 1.0 is offered (deprecated)</failure>\n  </testcase>\n"
        ));
        assert!(xml.contains(
            "name=\"CR-TLS-CIPHER-LOW-001\">\n    <failure type=\"tls_cipher\" message=\"High\">"
        ));
    }

    #[test]
    fn junit_suite_properties_name_the_starttls_protocol() {
        let mut results = ScanResults::default();
        assert!(!generate_junit_report(&results).contains("<properties>"));
        results.scan_metadata.starttls_protocol = Some("smtp".to_string());
        assert!(generate_junit_report(&results).contains(
            "\">\n  <properties>\n    <property name=\"starttls_protocol\" value=\"smtp\" />\n  </properties>\n</testsuite>\n"
        ));
    }

    #[test]
    fn junit_carries_scan_warnings_in_the_suite_system_err() {
        let mut results = ScanResults::default();
        results.scan_metadata.human_warnings = vec![
            "Certificate phase could not complete: <refused>".to_string(),
            "Address 2001:db8::1 skipped".to_string(),
        ];

        let xml = generate_junit_report(&results);

        assert!(xml.ends_with(
            "  <system-err>Certificate phase could not complete: &lt;refused&gt;\nAddress 2001:db8::1 skipped</system-err>\n</testsuite>\n"
        ));
    }

    #[test]
    fn junit_leaves_not_vulnerable_findings_as_passed_testcases() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "No heartbeat leak".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Low,
            }],
            ..Default::default()
        };

        let xml = generate_junit_report(&results);

        assert!(xml.contains("tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\""));
        assert!(!xml.contains("<failure"));
        assert!(!xml.contains("<skipped"));
        assert!(!xml.contains("<system-err>"));
    }
}
