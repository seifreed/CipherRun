// Formatting methods for ScanComparator

use super::{CertSummary, CipherDetailInfo, ScanComparator, ScanComparison};
use crate::output::scanner_formatter::truncate_with_ellipsis;
use crate::utils::network::canonical_target;

fn format_cipher_detail(cipher: &CipherDetailInfo) -> String {
    let bits = cipher
        .bits
        .map(|value| value.to_string())
        .unwrap_or_else(|| "N/A".to_string());

    format!(
        "{} [{}] strength={} fs={} key_exchange={} authentication={} encryption={} mac={} bits={}",
        cipher.name.as_str(),
        cipher.protocol.as_str(),
        cipher.strength.as_str(),
        cipher.forward_secrecy,
        cipher.key_exchange.as_deref().unwrap_or("N/A"),
        cipher.authentication.as_deref().unwrap_or("N/A"),
        cipher.encryption.as_deref().unwrap_or("N/A"),
        cipher.mac.as_deref().unwrap_or("N/A"),
        bits
    )
}

fn format_endpoint_cert(cert: &CertSummary) -> String {
    format!(
        "{} (expires {}, key {})",
        cert.subject,
        cert.not_after.format("%Y-%m-%d"),
        format_key_size_bits(cert.key_size)
    )
}

fn format_rating_detail(
    score: Option<i32>,
    grade: Option<&str>,
    rationale: Option<&str>,
) -> String {
    let score = score
        .map(|value| value.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let grade = grade.unwrap_or("N/A");
    let rationale = rationale
        .map(|value| truncate_with_ellipsis(value, 96))
        .unwrap_or_else(|| "N/A".to_string());

    format!("score={} grade={} rationale={}", score, grade, rationale)
}

fn format_overall_rating(grade: Option<&String>, score: Option<i32>) -> String {
    let grade = grade.map(String::as_str).unwrap_or("N/A");
    let score = score
        .map(|value| value.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    format!("{grade} ({score})")
}

fn format_key_size_bits(size: Option<i32>) -> String {
    size.map(|value| format!("{value} bits"))
        .unwrap_or_else(|| "N/A".to_string())
}

impl ScanComparator {
    /// Format comparison as string
    #[cfg_attr(coverage_nightly, inline(never))]
    pub fn format_comparison(
        &self,
        comparison: &ScanComparison,
        format: &str,
    ) -> crate::Result<String> {
        match format.to_lowercase().as_str() {
            "json" => Ok(serde_json::to_string_pretty(comparison)
                .expect("ScanComparison contains only JSON-serializable fields")),
            "terminal" | "text" => Self::format_terminal(comparison),
            _ => Err(crate::TlsError::DatabaseError(format!(
                "Unknown format: {}",
                format
            ))),
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn format_terminal(comp: &ScanComparison) -> crate::Result<String> {
        let mut output = String::new();
        let target_port = u16::try_from(comp.scan_1.target_port).map_err(|_| {
            crate::TlsError::DatabaseError(format!(
                "Invalid scan field target_port for scan {:?}: {}",
                comp.scan_1.scan_id, comp.scan_1.target_port
            ))
        })?;
        let scan_1_id = comp
            .scan_1
            .scan_id
            .ok_or_else(|| crate::TlsError::DatabaseError("Scan 1 missing scan_id".to_string()))?;
        let scan_2_id = comp
            .scan_2
            .scan_id
            .ok_or_else(|| crate::TlsError::DatabaseError("Scan 2 missing scan_id".to_string()))?;

        output.push_str("╔════════════════════════════════════════════════════════════════════╗\n");
        output.push_str("║                        SCAN COMPARISON                             ║\n");
        output
            .push_str("╚════════════════════════════════════════════════════════════════════╝\n\n");

        // Scan info
        output.push_str(&format!(
            "Scan 1: {} (ID: {})\n",
            comp.scan_1.scan_timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            scan_1_id
        ));
        output.push_str(&format!(
            "Scan 2: {} (ID: {})\n",
            comp.scan_2.scan_timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            scan_2_id
        ));
        output.push_str(&format!(
            "Target: {}\n\n",
            canonical_target(&comp.scan_1.target_hostname, target_port)
        ));

        // Summary
        output.push_str("SUMMARY\n");
        output.push_str("───────────────────────────────────────────────────────────────────\n");
        output.push_str(&format!(
            "Total changes:        {}\n",
            comp.summary.total_changes
        ));
        output.push_str(&format!(
            "Protocol changes:     {}\n",
            comp.summary.protocol_changes
        ));
        output.push_str(&format!(
            "Cipher changes:       {}\n",
            comp.summary.cipher_changes
        ));
        output.push_str(&format!(
            "Certificate changes:  {}\n",
            comp.summary.certificate_changes
        ));
        output.push_str(&format!(
            "Vulnerability changes:{}\n",
            comp.summary.vulnerability_changes
        ));
        output.push_str(&format!(
            "Rating changes:       {}\n",
            comp.summary.rating_changes
        ));
        output.push_str(&format!(
            "Time between scans:   {} seconds\n\n",
            comp.summary.time_between_scans
        ));

        // Rating comparison
        let has_rating_changes = comp.rating_diff.overall_changed
            || comp
                .rating_diff
                .component_diffs
                .iter()
                .any(|component| component.changed);
        if has_rating_changes {
            output.push_str("RATING CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            output.push_str(&format!(
                "Overall: {} → {}\n\n",
                format_overall_rating(
                    comp.rating_diff.scan_1_grade.as_ref(),
                    comp.rating_diff.scan_1_score
                ),
                format_overall_rating(
                    comp.rating_diff.scan_2_grade.as_ref(),
                    comp.rating_diff.scan_2_score
                )
            ));

            for component in &comp.rating_diff.component_diffs {
                if component.changed {
                    let mut changed_fields = Vec::new();
                    if component.scan_1_score != component.scan_2_score {
                        changed_fields.push("score");
                    }
                    if component.scan_1_grade != component.scan_2_grade {
                        changed_fields.push("grade");
                    }
                    if component.scan_1_rationale != component.scan_2_rationale {
                        changed_fields.push("rationale");
                    }

                    output.push_str(&format!("  {}:\n", component.category));
                    if !changed_fields.is_empty() {
                        output.push_str(&format!("    Fields: {}\n", changed_fields.join(", ")));
                    }
                    output.push_str(&format!(
                        "    Before: {}\n",
                        format_rating_detail(
                            component.scan_1_score,
                            component.scan_1_grade.as_deref(),
                            component.scan_1_rationale.as_deref()
                        )
                    ));
                    output.push_str(&format!(
                        "    After:  {}\n",
                        format_rating_detail(
                            component.scan_2_score,
                            component.scan_2_grade.as_deref(),
                            component.scan_2_rationale.as_deref()
                        )
                    ));
                }
            }
            output.push('\n');
        }

        // Protocol changes
        let has_protocol_changes = !comp.protocol_diff.added.is_empty()
            || !comp.protocol_diff.removed.is_empty()
            || comp.protocol_diff.preferred_change.is_some();
        if has_protocol_changes {
            output.push_str("PROTOCOL CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            if !comp.protocol_diff.added.is_empty() {
                output.push_str("Added:\n");
                for proto in &comp.protocol_diff.added {
                    output.push_str(&format!("  + {}\n", proto));
                }
            }
            if !comp.protocol_diff.removed.is_empty() {
                output.push_str("Removed:\n");
                for proto in &comp.protocol_diff.removed {
                    output.push_str(&format!("  - {}\n", proto));
                }
            }
            if let Some((old_pref, new_pref)) = &comp.protocol_diff.preferred_change {
                // A scan without a preferred protocol (none offered, or a
                // higher one inconclusive) reads "none", not Rust's `None`.
                let label = |preferred: &Option<String>| {
                    preferred.clone().unwrap_or_else(|| "none".to_string())
                };
                output.push_str(&format!(
                    "Preferred: {} → {}\n",
                    label(old_pref),
                    label(new_pref)
                ));
            }
            output.push('\n');
        }

        // Cipher changes
        if !comp.cipher_diff.added.is_empty()
            || !comp.cipher_diff.removed.is_empty()
            || !comp.cipher_diff.changed.is_empty()
        {
            output.push_str("CIPHER SUITE CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            if !comp.cipher_diff.added.is_empty() {
                output.push_str(&format!("Added ({}):\n", comp.cipher_diff.added.len()));
                for cipher in comp.cipher_diff.added.iter().take(5) {
                    output.push_str(&format!(
                        "  + {} [{}] ({})\n",
                        cipher.name, cipher.protocol, cipher.strength
                    ));
                }
                if comp.cipher_diff.added.len() > 5 {
                    output.push_str(&format!(
                        "  ... and {} more\n",
                        comp.cipher_diff.added.len() - 5
                    ));
                }
            }
            if !comp.cipher_diff.removed.is_empty() {
                output.push_str(&format!("Removed ({}):\n", comp.cipher_diff.removed.len()));
                for cipher in comp.cipher_diff.removed.iter().take(5) {
                    output.push_str(&format!(
                        "  - {} [{}] ({})\n",
                        cipher.name, cipher.protocol, cipher.strength
                    ));
                }
                if comp.cipher_diff.removed.len() > 5 {
                    output.push_str(&format!(
                        "  ... and {} more\n",
                        comp.cipher_diff.removed.len() - 5
                    ));
                }
            }
            if !comp.cipher_diff.changed.is_empty() {
                output.push_str(&format!("Changed ({}):\n", comp.cipher_diff.changed.len()));
                for cipher in comp.cipher_diff.changed.iter().take(5) {
                    output.push_str(&format!(
                        "  * {} [{}]\n",
                        cipher.current.name, cipher.current.protocol
                    ));
                    if !cipher.changed_fields.is_empty() {
                        output.push_str(&format!(
                            "    Fields: {}\n",
                            cipher.changed_fields.join(", ")
                        ));
                    }
                    output.push_str(&format!(
                        "    Before: {}\n",
                        format_cipher_detail(&cipher.previous)
                    ));
                    output.push_str(&format!(
                        "    After:  {}\n",
                        format_cipher_detail(&cipher.current)
                    ));
                }
                if comp.cipher_diff.changed.len() > 5 {
                    output.push_str(&format!(
                        "  ... and {} more\n",
                        comp.cipher_diff.changed.len() - 5
                    ));
                }
            }
            output.push('\n');
        }

        // Certificate changes
        if comp.certificate_diff.fingerprint_changed {
            output.push_str("CERTIFICATE CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            if let Some(cert1) = &comp.certificate_diff.scan_1_cert {
                output.push_str("Old Certificate:\n");
                output.push_str(&format!("  Subject:  {}\n", cert1.subject));
                output.push_str(&format!("  Issuer:   {}\n", cert1.issuer));
                output.push_str(&format!(
                    "  Expires:  {}\n",
                    cert1.not_after.format("%Y-%m-%d")
                ));
                output.push_str(&format!(
                    "  Key Size: {}\n",
                    format_key_size_bits(cert1.key_size)
                ));
            }
            if let Some(cert2) = &comp.certificate_diff.scan_2_cert {
                output.push_str("New Certificate:\n");
                output.push_str(&format!("  Subject:  {}\n", cert2.subject));
                output.push_str(&format!("  Issuer:   {}\n", cert2.issuer));
                output.push_str(&format!(
                    "  Expires:  {}\n",
                    cert2.not_after.format("%Y-%m-%d")
                ));
                output.push_str(&format!(
                    "  Key Size: {}\n",
                    format_key_size_bits(cert2.key_size)
                ));
            }
            output.push('\n');
        }

        if !comp.certificate_diff.endpoint_changes.is_empty() {
            output.push_str("ENDPOINT CERTIFICATE CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            for change in &comp.certificate_diff.endpoint_changes {
                // A chain of another key type the older scan lacked was not
                // served then; any other endpoint was not reached.
                let absent =
                    if crate::certificates::endpoint_leaves::key_type_chain_base(&change.endpoint)
                        .is_some()
                    {
                        "(not served)"
                    } else {
                        "(not scanned)"
                    };
                let previous = change
                    .scan_1_cert
                    .as_ref()
                    .map_or_else(|| absent.to_string(), format_endpoint_cert);
                let current = change
                    .scan_2_cert
                    .as_ref()
                    .map_or_else(|| "(no longer served)".to_string(), format_endpoint_cert);
                output.push_str(&format!(
                    "  {}: {} → {}\n",
                    change.endpoint, previous, current
                ));
            }
            output.push('\n');
        }

        if !comp.endpoint_changes.is_empty() {
            output.push_str("ENDPOINT CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            let mut lines = Vec::new();
            for change in &comp.endpoint_changes {
                crate::scanner::diff::endpoints::push_endpoint_change(&mut lines, change);
            }
            for line in lines {
                output.push_str(&format!("  {line}\n"));
            }
            output.push('\n');
        }

        if let (true, Some(old), Some(new)) = (
            comp.certificate_diff.revocation_changed,
            comp.certificate_diff.scan_1_revocation,
            comp.certificate_diff.scan_2_revocation,
        ) {
            output.push_str("CERTIFICATE REVOCATION\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            output.push_str(&format!("  {old:?} → {new:?}\n\n"));
        }

        // Vulnerability changes
        if !comp.vulnerability_diff.new.is_empty()
            || !comp.vulnerability_diff.resolved.is_empty()
            || !comp.vulnerability_diff.changed.is_empty()
        {
            output.push_str("VULNERABILITY CHANGES\n");
            output
                .push_str("───────────────────────────────────────────────────────────────────\n");
            if !comp.vulnerability_diff.new.is_empty() {
                output.push_str("New Vulnerabilities:\n");
                for vuln in &comp.vulnerability_diff.new {
                    output.push_str(&format!("  + {} [{}]\n", vuln.vuln_type, vuln.severity));
                }
            }
            if !comp.vulnerability_diff.resolved.is_empty() {
                output.push_str("Resolved Vulnerabilities:\n");
                for vuln in &comp.vulnerability_diff.resolved {
                    output.push_str(&format!("  - {} [{}]\n", vuln.vuln_type, vuln.severity));
                }
            }
            if !comp.vulnerability_diff.changed.is_empty() {
                output.push_str("Changed Vulnerabilities:\n");
                for vuln in &comp.vulnerability_diff.changed {
                    output.push_str(&format!("  * {} [{}]\n", vuln.vuln_type, vuln.severity));
                }
            }
            output.push('\n');
        }

        Ok(output)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ScanRecord;
    use crate::db::analytics::scan_comparator::{
        CertificateDiff, CipherChangeInfo, CipherDiff, ComparisonSummary, ComponentRatingDiff,
        ProtocolDiff, RatingDiff, VulnerabilityDiff,
    };

    fn minimal_comparison() -> ScanComparison {
        let scan = ScanRecord::new("example.com".to_string(), 443);
        ScanComparison {
            scan_1: scan.clone(),
            scan_2: scan,
            protocol_diff: ProtocolDiff {
                added: Vec::new(),
                removed: Vec::new(),
                unchanged: Vec::new(),
                preferred_change: None,
            },
            cipher_diff: CipherDiff {
                added: Vec::new(),
                removed: Vec::new(),
                unchanged: Vec::new(),
                changed: Vec::new(),
            },
            certificate_diff: CertificateDiff {
                fingerprint_changed: false,
                subject_changed: false,
                issuer_changed: false,
                key_size_changed: false,
                expiry_changed: false,
                scan_1_cert: None,
                scan_2_cert: None,
                endpoint_changes: Vec::new(),
                revocation_changed: false,
                scan_1_revocation: None,
                scan_2_revocation: None,
            },
            vulnerability_diff: VulnerabilityDiff {
                resolved: Vec::new(),
                new: Vec::new(),
                changed: Vec::new(),
                unchanged: Vec::new(),
            },
            rating_diff: RatingDiff {
                overall_changed: false,
                scan_1_grade: None,
                scan_1_score: None,
                scan_2_grade: None,
                scan_2_score: None,
                component_diffs: Vec::new(),
            },
            endpoint_changes: Vec::new(),
            summary: ComparisonSummary {
                total_changes: 0,
                protocol_changes: 0,
                cipher_changes: 0,
                certificate_changes: 0,
                vulnerability_changes: 0,
                rating_changes: 0,
                time_between_scans: 0,
            },
        }
    }

    #[test]
    fn terminal_formatter_rejects_invalid_target_port() {
        let mut comparison = minimal_comparison();
        comparison.scan_1.target_port = 70_000;

        let err = ScanComparator::format_terminal(&comparison)
            .expect_err("invalid target port should fail");

        assert!(err.to_string().contains("target_port"));
    }

    #[test]
    fn terminal_formatter_rejects_missing_scan_id() {
        let mut comparison = minimal_comparison();
        comparison.scan_1.scan_id = None;

        let err =
            ScanComparator::format_terminal(&comparison).expect_err("missing scan id should fail");

        assert!(err.to_string().contains("missing scan_id"));
    }

    #[test]
    fn terminal_formatter_rejects_missing_second_scan_id() {
        let mut comparison = minimal_comparison();
        comparison.scan_1.scan_id = Some(1);

        let error = ScanComparator::format_terminal(&comparison)
            .expect_err("a missing second scan ID should fail");

        assert!(error.to_string().contains("Scan 2 missing scan_id"));
    }

    #[tokio::test]
    async fn formatter_covers_supported_formats_and_rejects_unknown_format() {
        let comparator = ScanComparator::new(
            crate::db::analytics::test_support::setup_db("scan-comparator-formats").await,
        );
        let mut comparison = minimal_comparison();
        comparison.scan_1.scan_id = Some(1);
        comparison.scan_2.scan_id = Some(2);

        let json = comparator.format_comparison(&comparison, "JSON");
        assert!(
            json.expect("JSON format should serialize")
                .contains("scan_1")
        );

        let terminal = comparator.format_comparison(&comparison, "text");
        assert!(
            terminal
                .expect("text is a terminal alias")
                .contains("SCAN COMPARISON")
        );

        let error = comparator
            .format_comparison(&comparison, "yaml")
            .expect_err("unsupported formats should fail");
        assert!(error.to_string().contains("Unknown format: yaml"));
    }

    #[test]
    fn terminal_formatter_renders_all_change_sections_and_truncates_long_rationale() {
        let mut comparison = minimal_comparison();
        comparison.scan_1.scan_id = Some(1);
        comparison.scan_2.scan_id = Some(2);
        comparison.scan_1.target_hostname = "example.com".to_string();
        comparison.scan_1.target_port = 443;
        comparison.rating_diff.overall_changed = true;
        comparison.rating_diff.scan_1_grade = Some("B".to_string());
        comparison.rating_diff.scan_1_score = Some(80);
        comparison.rating_diff.scan_2_grade = Some("A".to_string());
        comparison.rating_diff.scan_2_score = Some(95);
        comparison
            .rating_diff
            .component_diffs
            .push(ComponentRatingDiff {
                category: "protocol".to_string(),
                scan_1_score: Some(80),
                scan_1_grade: Some("B".to_string()),
                scan_1_rationale: Some("x".repeat(120)),
                scan_2_score: Some(95),
                scan_2_grade: Some("A".to_string()),
                scan_2_rationale: Some("improved".to_string()),
                changed: true,
            });
        comparison
            .rating_diff
            .component_diffs
            .push(ComponentRatingDiff {
                category: "unknown".to_string(),
                scan_1_score: None,
                scan_1_grade: None,
                scan_1_rationale: None,
                scan_2_score: None,
                scan_2_grade: None,
                scan_2_rationale: None,
                changed: true,
            });
        comparison.protocol_diff.added.push("TLS 1.3".to_string());
        comparison.protocol_diff.removed.push("TLS 1.0".to_string());
        comparison.protocol_diff.preferred_change = Some((None, None));
        comparison.cipher_diff.added = (0..6)
            .map(|index| crate::db::analytics::scan_comparator::CipherInfo {
                name: format!("added-{index}"),
                protocol: "TLS 1.3".to_string(),
                strength: "strong".to_string(),
                forward_secrecy: true,
            })
            .collect();
        comparison.cipher_diff.removed = comparison.cipher_diff.added.clone();
        comparison.cipher_diff.changed.push(CipherChangeInfo {
            previous: CipherDetailInfo {
                name: "old-cipher".to_string(),
                protocol: "TLS 1.2".to_string(),
                key_exchange: None,
                authentication: None,
                encryption: None,
                mac: None,
                bits: None,
                forward_secrecy: false,
                strength: "weak".to_string(),
            },
            current: CipherDetailInfo {
                name: "new-cipher".to_string(),
                protocol: "TLS 1.3".to_string(),
                key_exchange: Some("ECDHE".to_string()),
                authentication: Some("RSA".to_string()),
                encryption: Some("AES".to_string()),
                mac: Some("AEAD".to_string()),
                bits: Some(256),
                forward_secrecy: true,
                strength: "strong".to_string(),
            },
            changed_fields: vec!["strength".to_string()],
        });
        let mut unchanged_fields = comparison.cipher_diff.changed[0].clone();
        unchanged_fields.changed_fields.clear();
        for _ in 0..6 {
            comparison
                .cipher_diff
                .changed
                .push(unchanged_fields.clone());
        }
        comparison.certificate_diff.fingerprint_changed = true;
        comparison.certificate_diff.scan_1_cert =
            Some(crate::db::analytics::scan_comparator::CertSummary {
                subject: "old subject".to_string(),
                issuer: "old issuer".to_string(),
                not_before: chrono::Utc::now(),
                not_after: chrono::Utc::now(),
                key_size: None,
                fingerprint: "old".to_string(),
            });
        comparison.certificate_diff.scan_2_cert =
            Some(crate::db::analytics::scan_comparator::CertSummary {
                subject: "new subject".to_string(),
                issuer: "new issuer".to_string(),
                not_before: chrono::Utc::now(),
                not_after: chrono::Utc::now(),
                key_size: Some(2048),
                fingerprint: "new".to_string(),
            });
        let weak = crate::db::analytics::scan_comparator::CertSummary {
            subject: "CN=weak".to_string(),
            issuer: "CN=Example CA".to_string(),
            not_before: chrono::Utc::now(),
            not_after: chrono::Utc::now(),
            key_size: Some(1024),
            fingerprint: "weak".to_string(),
        };
        for (endpoint, scan_1_cert) in [
            (
                "2001:db8::1",
                comparison.certificate_diff.scan_1_cert.clone(),
            ),
            ("2001:db8::2", None),
        ] {
            comparison.certificate_diff.endpoint_changes.push(
                crate::db::analytics::scan_comparator::EndpointCertificateChange {
                    endpoint: endpoint.to_string(),
                    scan_1_cert,
                    scan_2_cert: Some(weak.clone()),
                },
            );
        }
        comparison
            .endpoint_changes
            .push(crate::scanner::diff::EndpointChange {
                endpoint: "2001:db8::1".to_string(),
                protocols: crate::scanner::diff::SetDiff {
                    added: vec!["TLS 1.0".to_string()],
                    removed: Vec::new(),
                },
                ciphers: crate::scanner::diff::SetDiff {
                    added: Vec::new(),
                    removed: vec!["TLS 1.3:TLS_AES_128_GCM_SHA256".to_string()],
                },
                previous_rating: Some(crate::scanner::diff::RatingSnapshot {
                    grade: "A".to_string(),
                    score: 95,
                }),
                current_rating: Some(crate::scanner::diff::RatingSnapshot {
                    grade: "B".to_string(),
                    score: 80,
                }),
            });
        comparison
            .vulnerability_diff
            .new
            .push(crate::db::analytics::scan_comparator::VulnInfo {
                vuln_type: "new finding".to_string(),
                severity: "high".to_string(),
                description: None,
            });
        comparison.vulnerability_diff.resolved.push(
            crate::db::analytics::scan_comparator::VulnInfo {
                vuln_type: "resolved finding".to_string(),
                severity: "low".to_string(),
                description: None,
            },
        );
        comparison.vulnerability_diff.changed.push(
            crate::db::analytics::scan_comparator::VulnInfo {
                vuln_type: "changed finding".to_string(),
                severity: "medium".to_string(),
                description: None,
            },
        );

        let output =
            ScanComparator::format_terminal(&comparison).expect("comparison should format");

        for expected in [
            "example.com:443",
            "RATING CHANGES",
            "rationale=",
            "...",
            "PROTOCOL CHANGES",
            "... and 1 more",
            "CIPHER SUITE CHANGES",
            "Old Certificate:",
            "New Certificate:",
            "ENDPOINT CERTIFICATE CHANGES",
            "2001:db8::1: old subject (expires ",
            "→ CN=weak (expires ",
            "1024 bits",
            "2001:db8::2: (not scanned) → CN=weak",
            "ENDPOINT CHANGES\n",
            "  Protocols added on 2001:db8::1: TLS 1.0\n",
            "  Ciphers removed on 2001:db8::1: TLS 1.3:TLS_AES_128_GCM_SHA256\n",
            "  Rating on 2001:db8::1: A (95) -> B (80)\n",
            "VULNERABILITY CHANGES",
            "new finding",
            "resolved finding",
            "changed finding",
        ] {
            assert!(output.contains(expected), "missing {expected:?} in output");
        }

        // Short lists, an unchanged component, and no changed findings take
        // the non-truncating and skipped-section branches.
        let mut short = comparison.clone();
        short.rating_diff.component_diffs[1].changed = false;
        short.cipher_diff.added.truncate(2);
        short.cipher_diff.removed.truncate(2);
        short.cipher_diff.changed.truncate(2);
        short.vulnerability_diff.changed.clear();
        let output =
            ScanComparator::format_terminal(&short).expect("short comparison should format");
        assert!(!output.contains("... and"));
        assert!(!output.contains("  unknown:"));
        assert!(!output.contains("Changed Vulnerabilities:"));
        assert!(output.contains("New Vulnerabilities:"));
        short.cipher_diff.changed.clear();
        let output = ScanComparator::format_terminal(&short)
            .expect("added and removed ciphers alone should format");
        assert!(output.contains("CIPHER SUITE CHANGES"));
        assert!(!output.contains("Changed ("));

        comparison.protocol_diff.preferred_change = None;
        comparison.certificate_diff.scan_1_cert = None;
        comparison.certificate_diff.scan_2_cert = None;
        let output = ScanComparator::format_terminal(&comparison)
            .expect("missing optional comparison details remain formatable");
        assert!(output.contains("PROTOCOL CHANGES"));
        assert!(!output.contains("Preferred:"));
        assert!(!output.contains("Old Certificate:"));
        assert!(!output.contains("New Certificate:"));

        comparison.rating_diff.overall_changed = false;
        assert!(
            ScanComparator::format_terminal(&comparison)
                .expect("component rating changes should format")
                .contains("RATING CHANGES")
        );

        comparison.protocol_diff.added.clear();
        assert!(
            ScanComparator::format_terminal(&comparison)
                .expect("removed protocol changes should format")
                .contains("PROTOCOL CHANGES")
        );
        comparison.protocol_diff.removed.clear();
        comparison.protocol_diff.preferred_change = Some((None, Some("TLS 1.3".to_string())));
        let output = ScanComparator::format_terminal(&comparison)
            .expect("preferred protocol changes should format");
        assert!(output.contains("Preferred: none → TLS 1.3\n"), "{output}");
        assert!(!output.contains("Some("), "{output}");

        comparison.cipher_diff.added.clear();
        assert!(
            ScanComparator::format_terminal(&comparison)
                .expect("removed cipher changes should format")
                .contains("CIPHER SUITE CHANGES")
        );
        comparison.cipher_diff.removed.clear();
        assert!(
            ScanComparator::format_terminal(&comparison)
                .expect("changed cipher details should format")
                .contains("Changed (")
        );

        comparison.vulnerability_diff.new.clear();
        assert!(
            ScanComparator::format_terminal(&comparison)
                .expect("resolved vulnerabilities should format")
                .contains("VULNERABILITY CHANGES")
        );
        comparison.vulnerability_diff.resolved.clear();
        assert!(
            ScanComparator::format_terminal(&comparison)
                .expect("changed vulnerabilities should format")
                .contains("VULNERABILITY CHANGES")
        );
    }
}
