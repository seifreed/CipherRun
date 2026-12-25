// CipherRun - Multi-IP Terminal Output Module
// Copyright (C) 2024 Marc Rivero López
// Licensed under GPL-3.0

//! Terminal output formatting for multi-IP scan reports
//!
//! This module provides formatted terminal output for multi-IP scanning,
//! including per-IP breakdowns, inconsistency detection, and aggregated results.

use crate::scanner::aggregation::AggregatedScanResult;
use crate::scanner::inconsistency::{
    Inconsistency, InconsistencyDetails, InconsistencyType, SingleIpScanResult,
};
use crate::scanner::multi_ip::MultiIpScanReport;
use crate::utils::network::canonical_target;
use colored::Colorize;
use std::fmt;
use std::net::IpAddr;

fn sorted_ip_entries<V>(map: &std::collections::HashMap<IpAddr, V>) -> Vec<(&IpAddr, &V)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_by_key(|(ip, _)| **ip);
    entries
}

fn sorted_ip_list(ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut ips = ips.to_vec();
    ips.sort();
    ips
}

fn join_sorted_ips(ips: &[IpAddr]) -> String {
    sorted_ip_list(ips)
        .into_iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn join_sorted_strings(values: &[String]) -> String {
    let mut values = values.to_vec();
    values.sort();
    values.join(", ")
}

fn preview_fingerprint(fingerprint: &str) -> String {
    fingerprint.chars().take(16).collect()
}

/// Display implementation for MultiIpScanReport
impl fmt::Display for MultiIpScanReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Header
        writeln!(
            f,
            "\n╔═══════════════════════════════════════════════════════════╗"
        )?;
        writeln!(
            f,
            "║              MULTI-IP SCAN REPORT                         ║"
        )?;
        writeln!(
            f,
            "╚═══════════════════════════════════════════════════════════╝\n"
        )?;

        writeln!(
            f,
            "Target: {}",
            canonical_target(&self.target.hostname, self.target.port)
                .green()
                .bold()
        )?;
        writeln!(
            f,
            "IPs Scanned: {}/{} successful",
            self.successful_scans.to_string().green(),
            self.total_ips
        )?;
        writeln!(
            f,
            "Total Duration: {:.2}s\n",
            self.total_duration_ms as f64 / 1000.0
        )?;

        // Inconsistency warning if present
        if !self.inconsistencies.is_empty() {
            writeln!(
                f,
                "{}",
                "⚠ LOAD BALANCER INCONSISTENCIES DETECTED".yellow().bold()
            )?;
            writeln!(
                f,
                "  {} configuration difference{} found across backends\n",
                self.inconsistencies.len(),
                if self.inconsistencies.len() == 1 {
                    ""
                } else {
                    "s"
                }
            )?;
        }

        // Per-IP Results Section
        writeln!(f, "{}", "Per-IP Results:".cyan().bold())?;
        writeln!(f, "{}", "═".repeat(60))?;
        writeln!(f)?;

        // Sort IPs for consistent display
        let mut results: Vec<_> = self.per_ip_results.values().collect();
        results.sort_by_key(|result| result.ip);

        for result in results {
            self.display_single_ip_result(f, result)?;
        }

        // Inconsistencies Section
        if !self.inconsistencies.is_empty() {
            writeln!(f, "\n{}", "Inconsistencies Detected:".yellow().bold())?;
            writeln!(f, "{}", "═".repeat(60))?;
            writeln!(f)?;

            for inconsistency in &self.inconsistencies {
                self.display_inconsistency(f, inconsistency)?;
            }
        }

        // Aggregated Results Section
        writeln!(
            f,
            "\n{}",
            "Aggregated Results (Conservative):".cyan().bold()
        )?;
        writeln!(f, "{}", "═".repeat(60))?;
        writeln!(f)?;

        self.display_aggregated_results(f, &self.aggregated)?;

        // Recommendations Section
        if !self.inconsistencies.is_empty() {
            writeln!(f, "\n{}", "Recommendations:".green().bold())?;
            writeln!(f, "{}", "═".repeat(60))?;
            writeln!(f)?;
            self.display_recommendations(f)?;
        }

        Ok(())
    }
}

impl MultiIpScanReport {
    /// Display a single IP's scan result
    fn display_single_ip_result(
        &self,
        f: &mut fmt::Formatter<'_>,
        result: &SingleIpScanResult,
    ) -> fmt::Result {
        if let Some(ref error) = result.error {
            writeln!(
                f,
                "  {} {} - {}",
                "✗".red(),
                result.ip.to_string().yellow(),
                "FAILED".red().bold()
            )?;
            writeln!(f, "    Error: {}", error.red())?;
            writeln!(f, "    Scan Time: {}ms\n", result.scan_duration_ms)?;
        } else {
            writeln!(f, "  {} {}", "✓".green(), result.ip.to_string().yellow())?;

            // Display grade if available
            if let Some(rating) = result.scan_result.ssl_rating() {
                let grade_str = format!("{}", rating.grade);
                let grade_colored = Self::color_grade(&grade_str, rating.score);
                writeln!(f, "    Grade: {} ({}/100)", grade_colored, rating.score)?;
            }

            // Display protocol support
            let tls13 = result
                .scan_result
                .protocols
                .iter()
                .any(|p| p.protocol == crate::protocols::Protocol::TLS13 && p.supported);
            let tls12 = result
                .scan_result
                .protocols
                .iter()
                .any(|p| p.protocol == crate::protocols::Protocol::TLS12 && p.supported);

            writeln!(
                f,
                "    TLS 1.3: {}",
                if tls13 { "✓".green() } else { "✗".red() }
            )?;
            writeln!(
                f,
                "    TLS 1.2: {}",
                if tls12 { "✓".green() } else { "✗".red() }
            )?;

            // Display cipher count
            let cipher_count: usize = result
                .scan_result
                .ciphers
                .values()
                .map(|s| s.supported_ciphers.len())
                .sum();
            if cipher_count > 0 {
                writeln!(f, "    Cipher Suites: {} total", cipher_count)?;
            }

            // Display certificate info
            if let Some(ref cert_chain) = result.scan_result.certificate_chain {
                let cert_status = if cert_chain.validation.valid {
                    "Valid".green()
                } else {
                    "Invalid".red()
                };
                writeln!(f, "    Certificate: {}", cert_status)?;
            }

            writeln!(f, "    Scan Time: {}ms\n", result.scan_duration_ms)?;
        }

        Ok(())
    }

    /// Display a detected inconsistency
    fn display_inconsistency(
        &self,
        f: &mut fmt::Formatter<'_>,
        inconsistency: &Inconsistency,
    ) -> fmt::Result {
        let severity_colored = match inconsistency.severity {
            crate::vulnerabilities::Severity::Critical => "CRITICAL".red().bold(),
            crate::vulnerabilities::Severity::High => "HIGH".red(),
            crate::vulnerabilities::Severity::Medium => "MEDIUM".yellow(),
            crate::vulnerabilities::Severity::Low => "LOW".normal(),
            crate::vulnerabilities::Severity::Info => "INFO".cyan(),
        };

        writeln!(
            f,
            "{} {} - {}",
            "⚠".yellow(),
            inconsistency.inconsistency_type,
            severity_colored
        )?;
        writeln!(f, "  {}", inconsistency.description)?;

        // Display specific details based on type
        match &inconsistency.details {
            InconsistencyDetails::Protocols {
                protocol,
                ips_with_support,
                ips_without_support,
            } => {
                writeln!(
                    f,
                    "  IPs WITH {}: {}",
                    protocol.name(),
                    join_sorted_ips(ips_with_support).green()
                )?;
                writeln!(
                    f,
                    "  IPs WITHOUT {}: {}",
                    protocol.name(),
                    join_sorted_ips(ips_without_support).red()
                )?;
            }
            InconsistencyDetails::Certificates { fingerprints } => {
                writeln!(f, "  Different certificates detected:")?;
                for (ip, fingerprint) in sorted_ip_entries(fingerprints) {
                    writeln!(
                        f,
                        "    {} -> {}",
                        ip.to_string().yellow(),
                        preview_fingerprint(fingerprint).dimmed()
                    )?;
                }
            }
            InconsistencyDetails::Grades { grades } => {
                writeln!(f, "  Grade distribution:")?;
                for (ip, (grade, score)) in sorted_ip_entries(grades) {
                    let grade_colored = Self::color_grade(grade, *score);
                    writeln!(
                        f,
                        "    {} -> {} ({}/100)",
                        ip.to_string().yellow(),
                        grade_colored,
                        score
                    )?;
                }
            }
            InconsistencyDetails::CipherSuites { differences } => {
                // `differences` is keyed by IP, so its len is the backend count,
                // not the number of distinct configs. Count distinct cipher sets
                // (each value is sorted at insertion, so set-equality dedups).
                let unique_configs = differences
                    .values()
                    .collect::<std::collections::HashSet<_>>()
                    .len();
                writeln!(
                    f,
                    "  {} unique cipher configurations detected",
                    unique_configs
                )?;
            }
            InconsistencyDetails::SessionResumption {
                ips_with_caching,
                ips_with_tickets,
                ips_without,
            } => {
                if !ips_with_caching.is_empty() {
                    writeln!(f, "  With Caching: {}", join_sorted_ips(ips_with_caching))?;
                }
                if !ips_with_tickets.is_empty() {
                    writeln!(f, "  With Tickets: {}", join_sorted_ips(ips_with_tickets))?;
                }
                if !ips_without.is_empty() {
                    writeln!(
                        f,
                        "  Without Resumption: {}",
                        join_sorted_ips(ips_without).red()
                    )?;
                }
            }
            InconsistencyDetails::Alpn { protocols_by_ip } => {
                writeln!(f, "  ALPN protocols by IP:")?;
                for (ip, protocols) in sorted_ip_entries(protocols_by_ip) {
                    writeln!(
                        f,
                        "    {} -> {}",
                        ip.to_string().yellow(),
                        join_sorted_strings(protocols)
                    )?;
                }
            }
            InconsistencyDetails::Values {
                subject,
                values_by_ip,
            } => {
                writeln!(f, "  {subject} by IP:")?;
                for (ip, value) in sorted_ip_entries(values_by_ip) {
                    writeln!(f, "    {} -> {}", ip.to_string().yellow(), value)?;
                }
            }
        }

        writeln!(f)?;
        Ok(())
    }

    /// Display aggregated results
    fn display_aggregated_results(
        &self,
        f: &mut fmt::Formatter<'_>,
        aggregated: &AggregatedScanResult,
    ) -> fmt::Result {
        match &aggregated.grade {
            Some((grade, score)) => {
                let grade_colored = Self::color_grade(grade, *score);
                writeln!(f, "  Overall Grade: {} ({}/100)", grade_colored, score)?;
                writeln!(f, "  {} Based on WORST backend performance\n", "ℹ".cyan())?;
            }
            None => writeln!(f, "  Overall Grade: not rated\n")?,
        }

        writeln!(f, "  Protocols (supported by ALL backends):")?;
        for protocol_result in &aggregated.protocols {
            if protocol_result.supported {
                writeln!(f, "    {} {}", "✓".green(), protocol_result.protocol.name())?;
            }
        }

        if !aggregated.certificate_consistent {
            writeln!(
                f,
                "\n  {} Multiple different certificates detected across backends",
                "⚠".yellow()
            )?;
        }

        if !aggregated.alpn_protocols.is_empty() {
            writeln!(f, "\n  ALPN Protocols (supported by all):")?;
            writeln!(f, "    {}", aggregated.alpn_protocols.join(", ").cyan())?;
        }

        writeln!(f, "\n  Session Resumption:")?;
        writeln!(
            f,
            "    Caching: {}",
            match aggregated.session_resumption_caching {
                Some(true) => "✓ All measured backends".green(),
                Some(false) => "✗ Not all measured backends".red(),
                None => "? Inconclusive / not measured".yellow(),
            }
        )?;
        writeln!(
            f,
            "    Tickets: {}",
            match aggregated.session_resumption_tickets {
                Some(true) => "✓ All measured backends".green(),
                Some(false) => "✗ Not all measured backends".red(),
                None => "? Inconclusive / not measured".yellow(),
            }
        )?;

        Ok(())
    }

    /// Display recommendations based on detected inconsistencies
    fn display_recommendations(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_protocol_inconsistency = self
            .inconsistencies
            .iter()
            .any(|i| i.inconsistency_type == InconsistencyType::ProtocolSupport);
        let has_cert_inconsistency = self
            .inconsistencies
            .iter()
            .any(|i| i.inconsistency_type == InconsistencyType::Certificates);
        let has_cipher_inconsistency = self
            .inconsistencies
            .iter()
            .any(|i| i.inconsistency_type == InconsistencyType::CipherSuites);

        if has_protocol_inconsistency {
            writeln!(
                f,
                "  {} Standardize TLS protocol support across all backend servers",
                "⚠".yellow()
            )?;
            writeln!(
                f,
                "     Enable TLS 1.3 on all backends for consistent security posture"
            )?;
        }

        if has_cert_inconsistency {
            writeln!(
                f,
                "  {} Ensure all backend servers use the same certificate",
                "⚠".yellow()
            )?;
            writeln!(
                f,
                "     Different certificates can cause browser warnings and trust issues"
            )?;
        }

        if has_cipher_inconsistency {
            writeln!(
                f,
                "  {} Align cipher suite configurations across all backends",
                "⚠".yellow()
            )?;
            writeln!(
                f,
                "     Use the same cipher suite list and preferences on all servers"
            )?;
        }

        writeln!(
            f,
            "\n  {} Configuration inconsistencies can lead to:",
            "ℹ".cyan()
        )?;
        writeln!(f, "     - Unpredictable behavior for end users")?;
        writeln!(f, "     - Security vulnerabilities if weak backends exist")?;
        writeln!(f, "     - Difficult troubleshooting and maintenance")?;

        Ok(())
    }

    /// Helper to color grade strings using the explicit aggregated grade.
    fn color_grade(grade: &str, _score: u8) -> colored::ColoredString {
        match grade {
            "A+" | "A" => grade.green().bold(),
            "A-" | "B" => grade.blue().bold(),
            "C" => grade.yellow(),
            "D" | "E" | "F" => grade.red(),
            "T" | "M" => grade.red().bold(),
            "Unverified" => grade.yellow(),
            _ => grade.normal(),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::network::Target;
    use std::collections::HashMap;
    use std::fmt::Write as _;

    struct FailingWriter {
        fail_after: usize,
        writes: usize,
    }

    impl fmt::Write for FailingWriter {
        fn write_str(&mut self, _value: &str) -> fmt::Result {
            if self.writes == self.fail_after {
                return Err(fmt::Error);
            }
            self.writes += 1;
            Ok(())
        }
    }

    fn assert_write_failures_are_propagated(report: &MultiIpScanReport) {
        let mut reached_end = false;
        for fail_after in 0..512 {
            let mut writer = FailingWriter {
                fail_after,
                writes: 0,
            };
            if write!(&mut writer, "{report}").is_ok() {
                reached_end = true;
                break;
            }
        }
        assert!(reached_end, "the failure sweep should pass the final write");
    }

    fn aggregated_result(
        grade: &str,
        score: u8,
        certificate_consistent: bool,
    ) -> AggregatedScanResult {
        AggregatedScanResult {
            protocols: Vec::new(),
            ciphers: HashMap::new(),
            grade: Some((grade.to_string(), score)),
            certificate_info: None,
            certificate_consistent,
            inconsistencies: Vec::new(),
            alpn_protocols: Vec::new(),
            session_resumption_caching: Some(false),
            session_resumption_tickets: Some(false),
        }
    }

    fn example_target(ip: &str) -> Target {
        Target::with_ips("example.com".to_string(), 443, vec![ip.parse().unwrap()]).unwrap()
    }

    fn report(
        target: Target,
        totals: (usize, usize, usize, u64),
        aggregated: AggregatedScanResult,
        inconsistencies: Vec<Inconsistency>,
    ) -> MultiIpScanReport {
        let (total_ips, successful_scans, failed_scans, total_duration_ms) = totals;
        MultiIpScanReport {
            target,
            per_ip_results: HashMap::new(),
            total_ips,
            successful_scans,
            failed_scans,
            total_duration_ms,
            aggregated,
            inconsistencies,
        }
    }

    #[test]
    fn test_color_grade_includes_grade_text() {
        let grade = MultiIpScanReport::color_grade("A", 95).to_string();
        assert!(grade.contains('A'));

        let grade = MultiIpScanReport::color_grade("F", 10).to_string();
        assert!(grade.contains('F'));
    }

    #[test]
    fn test_color_grade_preserves_explicit_grade_when_score_disagrees() {
        let grade = MultiIpScanReport::color_grade("T", 95).to_string();
        assert!(grade.contains('T'));
        assert!(!grade.contains("A+"));
    }

    #[test]
    fn test_color_grade_handles_unverified() {
        let grade = MultiIpScanReport::color_grade("Unverified", 0).to_string();
        assert!(grade.contains("Unverified"));
    }

    #[test]
    fn test_color_grade_handles_remaining_categories() {
        for grade in ["A+", "A-", "C", "D", "E", "M", "custom"] {
            assert!(
                MultiIpScanReport::color_grade(grade, 50)
                    .to_string()
                    .contains(grade)
            );
        }
    }

    #[test]
    fn test_display_report_includes_header_and_target() {
        let target = example_target("192.0.2.10");

        let report = report(
            target,
            (1, 0, 1, 0),
            aggregated_result("F", 0, true),
            Vec::new(),
        );

        let output = format!("{}", report);
        assert!(output.contains("MULTI-IP SCAN REPORT"));
        assert!(output.contains("Target:"));
        assert!(output.contains("example.com"));
    }

    #[test]
    fn test_display_report_brackets_ipv6_target() {
        let target =
            Target::with_ips("::1".to_string(), 443, vec!["192.0.2.10".parse().unwrap()]).unwrap();

        let report = report(
            target,
            (1, 0, 1, 0),
            aggregated_result("F", 0, true),
            Vec::new(),
        );

        let output = format!("{}", report);
        assert!(output.contains("Target: [::1]:443"));
        assert!(!output.contains("Target: ::1:443"));
    }

    #[test]
    fn test_display_report_includes_totals() {
        let target = example_target("192.0.2.11");

        let report = report(
            target,
            (2, 1, 1, 123),
            aggregated_result("B", 80, true),
            Vec::new(),
        );

        let output = format!("{}", report);
        assert!(output.contains("IPs Scanned:"));
        assert!(output.contains("1"));
        assert!(output.contains("/2 successful"));
    }

    #[test]
    fn test_display_report_includes_inconsistency_warning() {
        let target = example_target("192.0.2.12");

        let inconsistency = Inconsistency {
            inconsistency_type: InconsistencyType::ProtocolSupport,
            severity: crate::vulnerabilities::Severity::High,
            description: "Protocol mismatch".to_string(),
            ips_affected: vec!["192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap()],
            details: InconsistencyDetails::Protocols {
                protocol: crate::protocols::Protocol::TLS12,
                ips_with_support: vec!["192.0.2.10".parse().unwrap()],
                ips_without_support: vec!["192.0.2.11".parse().unwrap()],
            },
        };

        let report = report(
            target,
            (2, 2, 0, 20),
            aggregated_result("A", 95, true),
            vec![inconsistency],
        );

        let output = format!("{}", report);
        assert!(output.contains("INCONSISTENCIES DETECTED"));
        assert!(output.contains("Protocol mismatch"));
    }

    #[test]
    fn test_display_report_without_inconsistencies() {
        let target = example_target("192.0.2.13");

        let report = report(
            target,
            (1, 1, 0, 5),
            aggregated_result("A", 95, true),
            Vec::new(),
        );

        let output = format!("{}", report);
        assert!(!output.contains("INCONSISTENCIES DETECTED"));
        assert!(!output.contains("Recommendations:"));
        assert!(output.contains("Aggregated Results"));
    }

    #[test]
    fn test_display_report_without_a_grade_says_not_rated() {
        let mut aggregated = aggregated_result("A", 95, true);
        aggregated.grade = None;
        let report = report(
            example_target("192.0.2.14"),
            (1, 1, 0, 5),
            aggregated,
            Vec::new(),
        );

        let output = format!("{}", report);
        assert!(output.contains("Overall Grade: not rated"));
        assert!(!output.contains("Based on WORST backend performance"));
        assert_write_failures_are_propagated(&report);
    }

    #[test]
    fn test_display_certificate_inconsistency_handles_short_fingerprint() {
        let target = example_target("192.0.2.14");

        let ip: IpAddr = "192.0.2.14".parse().unwrap();
        let mut fingerprints = HashMap::new();
        fingerprints.insert(ip, "<empty>".to_string());

        let report = report(
            target,
            (1, 1, 0, 1),
            aggregated_result("A", 95, false),
            vec![Inconsistency {
                inconsistency_type: InconsistencyType::Certificates,
                severity: crate::vulnerabilities::Severity::High,
                description: "Certificate mismatch".to_string(),
                ips_affected: vec![ip],
                details: InconsistencyDetails::Certificates { fingerprints },
            }],
        );

        let output = format!("{}", report);
        assert!(output.contains("Different certificates detected"));
        assert!(output.contains("<empty>"));
    }

    #[test]
    fn test_display_report_covers_all_inconsistency_details_and_recommendations() {
        use crate::protocols::{Protocol, ProtocolTestResult};
        use crate::vulnerabilities::Severity;

        let target = example_target("192.0.2.15");
        let ip_a: IpAddr = "192.0.2.10".parse().unwrap();
        let ip_b: IpAddr = "192.0.2.11".parse().unwrap();
        let mut grades = HashMap::new();
        grades.insert(ip_a, ("A".to_string(), 95));
        grades.insert(ip_b, ("C".to_string(), 70));
        let mut differences = HashMap::new();
        differences.insert(ip_a, vec!["TLS_AES_128_GCM_SHA256".to_string()]);
        differences.insert(ip_b, vec!["TLS_AES_256_GCM_SHA384".to_string()]);
        let mut protocols_by_ip = HashMap::new();
        protocols_by_ip.insert(ip_a, vec!["h2".to_string()]);
        protocols_by_ip.insert(ip_b, vec!["http/1.1".to_string()]);

        let inconsistencies = vec![
            Inconsistency {
                inconsistency_type: InconsistencyType::ProtocolSupport,
                severity: Severity::Critical,
                description: "Protocol mismatch".to_string(),
                ips_affected: vec![ip_a, ip_b],
                details: InconsistencyDetails::Protocols {
                    protocol: Protocol::TLS13,
                    ips_with_support: vec![ip_a],
                    ips_without_support: vec![ip_b],
                },
            },
            Inconsistency {
                inconsistency_type: InconsistencyType::Certificates,
                severity: Severity::High,
                description: "Certificate mismatch".to_string(),
                ips_affected: vec![ip_a, ip_b],
                details: InconsistencyDetails::Certificates {
                    fingerprints: HashMap::from([
                        (ip_a, "0123456789abcdef0123".to_string()),
                        (ip_b, "fedcba9876543210fedc".to_string()),
                    ]),
                },
            },
            Inconsistency {
                inconsistency_type: InconsistencyType::SecurityGrade,
                severity: Severity::Medium,
                description: "Grade mismatch".to_string(),
                ips_affected: vec![ip_a, ip_b],
                details: InconsistencyDetails::Grades { grades },
            },
            Inconsistency {
                inconsistency_type: InconsistencyType::CipherSuites,
                severity: Severity::Low,
                description: "Cipher mismatch".to_string(),
                ips_affected: vec![ip_a, ip_b],
                details: InconsistencyDetails::CipherSuites { differences },
            },
            Inconsistency {
                inconsistency_type: InconsistencyType::SessionResumption,
                severity: Severity::Info,
                description: "Session resumption mismatch".to_string(),
                ips_affected: vec![ip_a, ip_b],
                details: InconsistencyDetails::SessionResumption {
                    ips_with_caching: vec![ip_a],
                    ips_with_tickets: vec![ip_b],
                    ips_without: vec![ip_a, ip_b],
                },
            },
            Inconsistency {
                inconsistency_type: InconsistencyType::SessionResumption,
                severity: Severity::Info,
                description: "Session resumption unknown".to_string(),
                ips_affected: Vec::new(),
                details: InconsistencyDetails::SessionResumption {
                    ips_with_caching: Vec::new(),
                    ips_with_tickets: Vec::new(),
                    ips_without: Vec::new(),
                },
            },
            Inconsistency {
                inconsistency_type: InconsistencyType::Alpn,
                severity: Severity::Info,
                description: "ALPN mismatch".to_string(),
                ips_affected: vec![ip_a, ip_b],
                details: InconsistencyDetails::Alpn { protocols_by_ip },
            },
        ];
        let mut aggregate = aggregated_result("B", 80, false);
        aggregate.protocols.push(ProtocolTestResult {
            protocol: Protocol::TLS13,
            supported: true,
            inconclusive: false,
            preferred: true,
            ciphers_count: 1,
            handshake_time_ms: Some(10),
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        });
        aggregate.protocols.push(ProtocolTestResult {
            protocol: Protocol::TLS12,
            supported: false,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        });
        aggregate.alpn_protocols.push("h2".to_string());
        aggregate.session_resumption_caching = None;
        aggregate.session_resumption_tickets = Some(true);

        let full_report = report(target, (2, 2, 0, 20), aggregate, inconsistencies);
        let output = format!("{full_report}");

        for expected in [
            "CRITICAL",
            "Different certificates detected",
            "Grade distribution:",
            "2 unique cipher configurations detected",
            "With Caching:",
            "With Tickets:",
            "Without Resumption:",
            "ALPN protocols by IP:",
            "Enable TLS 1.3 on all backends",
            "Ensure all backend servers use the same certificate",
            "Align cipher suite configurations across all backends",
            "Multiple different certificates detected across backends",
            "ALPN Protocols (supported by all):",
            "? Inconclusive / not measured",
            "✓ All measured backends",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in:\n{output}"
            );
        }
        assert!(output.contains("0123456789abcdef"));

        assert_write_failures_are_propagated(&full_report);

        let mut aggregate = aggregated_result("B", 80, true);
        aggregate.session_resumption_caching = Some(false);
        aggregate.session_resumption_tickets = None;
        let output = format!(
            "{}",
            report(
                example_target("192.0.2.16"),
                (0, 0, 0, 0),
                aggregate,
                Vec::new()
            )
        );
        assert!(output.contains("✗ Not all measured backends"));
        assert!(output.contains("? Inconclusive / not measured"));
    }

    #[test]
    fn test_display_per_ip_results_includes_failed_and_successful_scans() {
        use crate::protocols::{Protocol, ProtocolTestResult};
        use crate::scanner::ScanResults;

        let ip_a: IpAddr = "192.0.2.10".parse().unwrap();
        let ip_b: IpAddr = "192.0.2.11".parse().unwrap();
        let mut scan_result = ScanResults::default();
        scan_result.rating_mut().ssl_rating = Some(crate::rating::scoring::RatingResult {
            grade: crate::rating::grader::Grade::A,
            score: 95,
            certificate_score: 95,
            protocol_score: 95,
            key_exchange_score: 95,
            cipher_strength_score: 95,
            warnings: Vec::new(),
        });
        scan_result.certificate_chain = Some(crate::scanner::CertificateAnalysisResult {
            sct_delivery: None,
            chain: crate::certificates::parser::CertificateChain {
                certificates: Vec::new(),
                chain_length: 0,
                chain_size_bytes: 0,
            },
            validation: crate::certificates::validator::ValidationResult {
                verified_path: None,
                valid: false,
                issues: Vec::new(),
                trust_chain_valid: false,
                hostname_match: false,
                not_expired: false,
                signature_valid: false,
                trusted_ca: None,
                platform_trust: None,
            },
            revocation: None,
        });
        scan_result.ciphers.insert(
            Protocol::TLS13,
            crate::ciphers::tester::ProtocolCipherSummary {
                protocol: Protocol::TLS13,
                supported_ciphers: vec![crate::ciphers::CipherSuite {
                    hexcode: "1301".to_string(),
                    openssl_name: "AES128-GCM-SHA256".to_string(),
                    iana_name: "TLS_AES_128_GCM_SHA256".to_string(),
                    protocol: "TLSv1.3".to_string(),
                    key_exchange: "any".to_string(),
                    authentication: "any".to_string(),
                    encryption: "AES128-GCM".to_string(),
                    mac: "AEAD".to_string(),
                    bits: 128,
                    export: false,
                }],
                server_ordered: true,
                cipher_order: crate::ciphers::tester::CipherOrder::Server,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: Default::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );
        scan_result.protocols = vec![
            ProtocolTestResult {
                protocol: Protocol::TLS13,
                supported: true,
                inconclusive: false,
                preferred: true,
                ciphers_count: 2,
                handshake_time_ms: Some(12),
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            },
            ProtocolTestResult {
                protocol: Protocol::TLS12,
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
        ];
        let mut per_ip_report = report(
            example_target("192.0.2.10"),
            (2, 1, 1, 120),
            aggregated_result("B", 80, true),
            Vec::new(),
        );
        per_ip_report.per_ip_results = HashMap::from([
            (
                ip_a,
                SingleIpScanResult {
                    ip: ip_a,
                    scan_result,
                    scan_duration_ms: 20,
                    error: None,
                },
            ),
            (
                ip_b,
                SingleIpScanResult {
                    ip: ip_b,
                    scan_result: ScanResults::default(),
                    scan_duration_ms: 100,
                    error: Some("connection refused".to_string()),
                },
            ),
        ]);

        let output = format!("{per_ip_report}");
        assert!(output.contains("192.0.2.10"));
        assert!(output.contains("TLS 1.3: ✓"));
        assert!(output.contains("TLS 1.2: ✗"));
        assert!(output.contains("Scan Time: 20ms"));
        assert!(output.contains("192.0.2.11 - FAILED"));
        assert!(output.contains("Error: connection refused"));
        assert!(output.contains("Scan Time: 100ms"));
        assert!(output.contains("Grade: A (95/100)"));
        assert!(output.contains("Certificate: Invalid"));
        assert!(output.contains("Cipher Suites: 1 total"));
        assert_write_failures_are_propagated(&per_ip_report);
        per_ip_report
            .per_ip_results
            .get_mut(&ip_a)
            .expect("the successful scan should exist")
            .scan_result
            .certificate_chain
            .as_mut()
            .expect("the test scan has a certificate")
            .validation
            .valid = true;
        assert!(format!("{per_ip_report}").contains("Certificate: Valid"));

        let mut aggregate = aggregated_result("A", 95, true);
        aggregate.session_resumption_caching = Some(true);
        let output = format!(
            "{}",
            report(
                example_target("192.0.2.17"),
                (0, 0, 0, 0),
                aggregate,
                Vec::new()
            )
        );
        assert!(output.contains("Caching: ✓ All measured backends"));
    }

    #[test]
    fn test_display_successful_scan_omits_unavailable_optional_details() {
        use crate::scanner::ScanResults;

        let ip: IpAddr = "192.0.2.18".parse().unwrap();
        let mut per_ip_report = report(
            example_target("192.0.2.18"),
            (1, 1, 0, 1),
            aggregated_result("A", 95, true),
            Vec::new(),
        );
        per_ip_report.per_ip_results.insert(
            ip,
            SingleIpScanResult {
                ip,
                scan_result: ScanResults::default(),
                scan_duration_ms: 1,
                error: None,
            },
        );

        let output = format!("{per_ip_report}");
        assert!(output.contains("192.0.2.18"));
        assert!(!output.contains("    Grade:"));
        assert!(!output.contains("    Cipher Suites:"));
        assert!(!output.contains("    Certificate:"));
    }
}
