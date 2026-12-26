// CSV Output Module

use super::certificate_tables::certificate_validation_tables;
use super::cipher_tables::cipher_tables;
use super::delegated_credential_tables::delegated_credential_tables;
use super::ech_tables::ech_tables;
use super::mail_security_tables::mail_security_tables;
use super::multi_ip_tables::multi_ip_tables;
use super::pqc_tables::{ReportTable, pqc_tables};
use super::tls_detail_tables::{scan_warnings_table, tls_detail_tables};
use crate::Result;
use crate::scanner::ScanResults;
use csv::Writer;

/// Sanitize a string for CSV to prevent formula injection (CWE-1236).
/// Prefixes cells starting with =, +, -, @, tab, or CR with a single quote.
fn csv_safe(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with('=')
        || trimmed.starts_with('+')
        || trimmed.starts_with('-')
        || trimmed.starts_with('@')
        || trimmed.starts_with('\t')
        || trimmed.starts_with('\r')
    {
        format!("'{}", trimmed)
    } else {
        trimmed.to_string()
    }
}

/// Escape a value for the hand-written multi-table CSV in `generate_csv`.
///
/// `generate_csv` builds rows with `format!` rather than `csv::Writer`, so it
/// must neutralize the field separator (comma) and record separators (newline,
/// carriage return, tab) itself — otherwise a value containing any of them
/// shifts columns or splits the row. Double quotes become single quotes: a
/// cell that starts with `"` is read as a quoted field, so `"=cmd"` from a
/// server header would reach the spreadsheet as the formula `=cmd`. The
/// formula-injection guard from `csv_safe` is applied afterwards.
fn csv_cell(value: &str) -> String {
    let neutralized: String = value
        .chars()
        .map(|c| match c {
            ',' => ';',
            '"' => '\'',
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect();
    csv_safe(&neutralized)
}

/// Join a list with "; ", or "None" when it is empty.
fn joined_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "None".to_string()
    } else {
        values.join("; ")
    }
}

fn optional_u64_cell(value: Option<u64>) -> String {
    value
        .map(|number| number.to_string())
        .unwrap_or_else(|| "N/A".to_string())
}

fn optional_i64_cell(value: Option<i64>) -> String {
    value
        .map(|number| number.to_string())
        .unwrap_or_else(|| "N/A".to_string())
}

/// Generate CSV output from scan results
/// Produces multiple CSV tables: protocols, vulnerabilities, and summary
/// The per-protocol features the terminal prints under "Protocol Features",
/// with the same labels ("Not measured"/"Inconclusive" for `null`, "N/A
/// (TLS 1.3)" for features TLS 1.3 does not have). A protocol that was not
/// offered (or has no TLS extensions) was never probed for them: "N/A".
fn protocol_feature_cells(protocol: &crate::protocols::ProtocolTestResult) -> String {
    if !(protocol.supported && protocol.protocol.has_tls_extension_features()) {
        return ["N/A"; 4].join(",");
    }
    crate::output::scanner_formatter::protocol_feature_lines(protocol)
        .iter()
        .map(|(_, status)| csv_cell(status))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn generate_csv(results: &ScanResults) -> Result<String> {
    let mut output = String::new();

    // Summary
    output.push_str("=== SCAN SUMMARY ===\n");
    output.push_str("Target,Scan Time (ms),Protocols Tested,Vulnerabilities Tested,STARTTLS\n");
    output.push_str(&format!(
        "{},{},{},{},{}\n",
        csv_cell(&results.target),
        results.scan_time_ms,
        results.protocols.len(),
        results.vulnerabilities.len(),
        csv_cell(
            results
                .scan_metadata
                .starttls_protocol
                .as_deref()
                .unwrap_or("")
        )
    ));
    output.push('\n');

    // Protocols
    output.push_str("=== PROTOCOLS ===\n");
    output.push_str("Protocol,Status,Supported,Deprecated,Heartbeat Extension,Secure Renegotiation,Session ID Caching,Session Tickets\n");
    for protocol in &results.protocols {
        output.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_cell(&format!("{}", protocol.protocol)),
            csv_cell(protocol.status_label()),
            protocol.supported,
            protocol.protocol.is_deprecated(),
            protocol_feature_cells(protocol)
        ));
    }
    output.push('\n');

    // Accepted cipher suites per protocol and the server's cipher order.
    for table in cipher_tables(results) {
        write_report_table(&mut output, &table);
    }

    // Certificate (if available). Mirrors the certificate data the terminal,
    // JSON, and XML formats expose so --csv is not missing the central TLS
    // artifact.
    if let Some(cert_data) = &results.certificate_chain {
        output.push_str("=== CERTIFICATE ===\n");
        output.push_str(
            "Subject,Issuer,Serial,Valid From,Valid To,Expires,Signature Algorithm,Certificate Authority,Public Key Algorithm,Public Key Size,RSA Exponent,SANs,Key Usage,Extended Key Usage,EV OIDs,Fingerprint SHA256,Pin SHA256,Extended Validation,Debian Weak Key,AIA URL,Certificate Transparency,Valid,Hostname Match,Trust Chain Valid,Not Expired\n",
        );
        let validation = &cert_data.validation;
        if let Some(leaf) = cert_data.chain.leaf() {
            let sans = if leaf.san.is_empty() {
                "N/A".to_string()
            } else {
                leaf.san.join("; ")
            };
            let key_usage = if leaf.key_usage.is_empty() {
                "N/A".to_string()
            } else {
                leaf.key_usage.join("; ")
            };
            let extended_key_usage = if leaf.extended_key_usage.is_empty() {
                "N/A".to_string()
            } else {
                leaf.extended_key_usage.join("; ")
            };
            let ev_oids = if leaf.ev_oids.is_empty() {
                "N/A".to_string()
            } else {
                leaf.ev_oids.join("; ")
            };
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_cell(&leaf.subject),
                csv_cell(&leaf.issuer),
                csv_cell(&leaf.serial_number),
                csv_cell(&leaf.not_before),
                csv_cell(&leaf.not_after),
                csv_cell(leaf.expiry_countdown.as_deref().unwrap_or("N/A")),
                csv_cell(&leaf.signature_algorithm),
                leaf.is_ca,
                csv_cell(&leaf.public_key_algorithm),
                csv_cell(
                    leaf.public_key_size
                        .map(|size| size.to_string())
                        .as_deref()
                        .unwrap_or("N/A")
                ),
                csv_cell(leaf.rsa_exponent.as_deref().unwrap_or("N/A")),
                csv_cell(&sans),
                csv_cell(&key_usage),
                csv_cell(&extended_key_usage),
                csv_cell(&ev_oids),
                csv_cell(leaf.fingerprint_sha256.as_deref().unwrap_or("N/A")),
                csv_cell(leaf.pin_sha256.as_deref().unwrap_or("N/A")),
                leaf.extended_validation,
                csv_cell(match leaf.debian_weak_key {
                    Some(true) => "Yes",
                    Some(false) => "No",
                    None => "N/A",
                }),
                csv_cell(leaf.aia_url.as_deref().unwrap_or("N/A")),
                csv_cell(leaf.certificate_transparency.as_deref().unwrap_or("N/A")),
                validation.valid,
                validation.hostname_match,
                validation.trust_chain_valid,
                validation.not_expired
            ));
        }
        output.push('\n');

        if let Some(revocation) = &cert_data.revocation {
            output.push_str("=== REVOCATION ===\n");
            output.push_str(
                "Status,Method,Details,OCSP Stapling,Must Staple,Stapling Supported,Stapled Response Present,Stapled Response Valid,Stapling Details\n",
            );
            let stapling_details = revocation
                .ocsp_stapling_details
                .as_ref()
                .map(|details| details.details.as_str())
                .unwrap_or("N/A");
            let stapling_supported = revocation
                .ocsp_stapling_details
                .as_ref()
                .map(|details| details.stapling_supported)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "N/A".to_string());
            let stapled_response_present = revocation
                .ocsp_stapling_details
                .as_ref()
                .map(|details| details.stapled_response_present)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "N/A".to_string());
            let stapled_response_valid = revocation
                .ocsp_stapling_details
                .as_ref()
                .and_then(|details| details.stapled_response_valid)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "N/A".to_string());
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{},{}\n",
                csv_cell(&format!("{:?}", revocation.status)),
                csv_cell(&format!("{:?}", revocation.method)),
                csv_cell(&revocation.details),
                // Unknown, not "false", when no handshake reported stapling.
                stapled_response_present,
                revocation.must_staple,
                stapling_supported,
                stapled_response_present,
                stapled_response_valid,
                csv_cell(stapling_details)
            ));
            output.push('\n');
        }
    }
    for table in certificate_validation_tables(results) {
        write_report_table(&mut output, &table);
    }

    // Vulnerabilities
    output.push_str("=== VULNERABILITIES ===\n");
    output.push_str("Type,Status,Severity,CVE,Details\n");
    for vuln in &results.vulnerabilities {
        output.push_str(&format!(
            "{},{},{:?},{},{}\n",
            csv_cell(&format!("{:?}", vuln.vuln_type)),
            csv_cell(vuln.status_csv_value()),
            vuln.severity,
            csv_cell(vuln.cve.as_deref().unwrap_or("N/A")),
            csv_cell(&vuln.details)
        ));
    }
    output.push('\n');

    // HTTP Headers Issues (if available)
    if let Some(headers) = results.http_headers() {
        output.push_str("=== HTTP SECURITY HEADERS ===\n");
        output.push_str("Grade,Score\n");
        output.push_str(&format!("{},{}\n", headers.grade, headers.score));
        output.push('\n');
        if let Some(table) = super::http_tables::observatory_table(headers) {
            write_report_table(&mut output, &table);
        }

        if !headers.redirect_chain.is_empty() {
            output.push_str("=== HTTP REDIRECTS ===\n");
            output.push_str("Hop,Status,Location,Not Followed\n");
            for (index, hop) in headers.redirect_chain.iter().enumerate() {
                output.push_str(&format!(
                    "{},{},{},{}\n",
                    index + 1,
                    hop.status,
                    csv_cell(&hop.location),
                    hop.not_followed.map_or("", |stop| stop.label())
                ));
            }
            output.push('\n');
        }

        if !headers.issues.is_empty() {
            output.push_str("=== HEADER ISSUES ===\n");
            output.push_str("Header,Type,Severity,Description,Recommendation\n");
            for issue in &headers.issues {
                output.push_str(&format!(
                    "{},{:?},{:?},{},{}\n",
                    csv_cell(&issue.header_name),
                    issue.issue_type,
                    issue.severity,
                    csv_cell(&issue.description),
                    csv_cell(&issue.recommendation)
                ));
            }
            output.push('\n');
        }

        // Advanced Header Analysis
        if let Some(hsts) = &headers.hsts_analysis {
            output.push_str("=== HSTS ANALYSIS ===\n");
            output.push_str("Enabled,Grade,Max-Age,IncludeSubDomains,Preload,Details\n");
            output.push_str(&format!(
                "{},{:?},{},{},{},{}\n",
                hsts.enabled,
                hsts.grade,
                optional_u64_cell(hsts.max_age),
                hsts.include_subdomains,
                hsts.preload,
                csv_cell(&hsts.details)
            ));
            output.push('\n');
        }

        if let Some(preload) = &headers.hsts_preload {
            output.push_str("=== HSTS PRELOAD LIST ===\n");
            output.push_str("Domain,Status,List Status,Preloaded Domain,Summary\n");
            output.push_str(&format!(
                "{},{},{},{},{}\n",
                csv_cell(&preload.domain),
                preload.state.label(),
                csv_cell(preload.list_status.as_deref().unwrap_or("")),
                csv_cell(preload.preloaded_domain.as_deref().unwrap_or("")),
                csv_cell(&preload.summary())
            ));
            output.push('\n');
        }

        if let Some(cookies) = &headers.cookie_analysis {
            output.push_str("=== COOKIE SECURITY ===\n");
            output.push_str(
                "Total Cookies,Secure Count,HttpOnly Count,SameSite Count,Insecure Count,Grade\n",
            );
            output.push_str(&format!(
                "{},{},{},{},{},{:?}\n",
                cookies.cookies.len(),
                cookies.secure_count,
                cookies.httponly_count,
                cookies.samesite_count,
                cookies.insecure_count,
                cookies.grade
            ));
            output.push('\n');

            if !cookies.cookies.is_empty() {
                output.push_str("=== COOKIE DETAILS ===\n");
                output.push_str("Name,Secure,HttpOnly,SameSite,Domain,Path\n");
                for cookie in &cookies.cookies {
                    output.push_str(&format!(
                        "{},{},{},{},{},{}\n",
                        csv_cell(&cookie.name),
                        cookie.secure,
                        cookie.httponly,
                        csv_cell(cookie.samesite.as_deref().unwrap_or("N/A")),
                        csv_cell(cookie.domain.as_deref().unwrap_or("N/A")),
                        csv_cell(cookie.path.as_deref().unwrap_or("N/A"))
                    ));
                }
                output.push('\n');
            }
        }

        if let Some(datetime) = &headers.datetime_check {
            output.push_str("=== DATE/TIME CHECK ===\n");
            output.push_str("Server Date,Synchronized,Skew (seconds),Details\n");
            output.push_str(&format!(
                "{},{},{},{}\n",
                csv_cell(datetime.server_date.as_deref().unwrap_or("N/A")),
                // Not compared (no Date header) is N/A, not "false".
                datetime
                    .synchronized
                    .map_or_else(|| "N/A".to_string(), |synced| synced.to_string()),
                optional_i64_cell(datetime.skew_seconds),
                csv_cell(&datetime.details)
            ));
            output.push('\n');
        }

        if let Some(banners) = &headers.banner_detection {
            output.push_str("=== SERVER BANNERS ===\n");
            output.push_str("Server,X-Powered-By,Application,Version Exposed,Grade\n");
            output.push_str(&format!(
                "{},{},{},{},{:?}\n",
                csv_cell(banners.server.as_deref().unwrap_or("N/A")),
                csv_cell(banners.powered_by.as_deref().unwrap_or("N/A")),
                csv_cell(banners.application.as_deref().unwrap_or("N/A")),
                banners.version_exposed,
                banners.grade
            ));
            output.push('\n');
        }

        if let Some(proxy) = &headers.reverse_proxy_detection {
            output.push_str("=== REVERSE PROXY DETECTION ===\n");
            output
                .push_str("Detected,Type,Via Header,X-Forwarded-For,X-Real-IP,X-Forwarded-Proto\n");
            output.push_str(&format!(
                "{},{},{},{},{},{}\n",
                proxy.detected,
                csv_cell(proxy.proxy_type.as_deref().unwrap_or("N/A")),
                csv_cell(proxy.via_header.as_deref().unwrap_or("N/A")),
                proxy.x_forwarded_for,
                proxy.x_real_ip,
                proxy.x_forwarded_proto
            ));
            output.push('\n');
        }
    }

    // Rating (if available)
    if let Some(rating) = results.ssl_rating() {
        output.push_str("=== SSL LABS RATING ===\n");
        output.push_str("Grade,Overall Score,Certificate Score,Protocol Score,Key Exchange Score,Cipher Strength Score,Warnings\n");
        output.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            rating.grade,
            rating.score,
            rating.certificate_score,
            rating.protocol_score,
            rating.key_exchange_score,
            rating.cipher_strength_score,
            csv_cell(&joined_or_none(&rating.warnings))
        ));
        output.push('\n');
    }

    // Key exchange groups, PQC readiness and sibling hosts, TLS fingerprints,
    // ALPN, intolerance, signature algorithms and client CAs, when measured,
    // then the `--mx` mail transport security tables.
    for table in pqc_tables(results)
        .into_iter()
        .chain(tls_detail_tables(results))
        .chain(mail_security_tables(results))
        .chain(ech_tables(results))
        .chain(delegated_credential_tables(results))
    {
        write_report_table(&mut output, &table);
    }

    if let Some(cdn) = results.cdn_detection() {
        let indicators = if cdn.indicators.is_empty() {
            "N/A".to_string()
        } else {
            cdn.indicators.join("; ")
        };
        output.push_str("=== CDN DETECTION ===\n");
        output.push_str("Is CDN,Provider,Confidence,Indicators\n");
        output.push_str(&format!(
            "{},{},{},{}\n",
            cdn.is_cdn,
            csv_cell(cdn.cdn_provider.as_deref().unwrap_or("N/A")),
            cdn.confidence,
            csv_cell(&indicators)
        ));
        output.push('\n');
    }

    if let Some(load_balancer) = results.load_balancer_info() {
        let indicators = if load_balancer.indicators.is_empty() {
            "N/A".to_string()
        } else {
            load_balancer.indicators.join("; ")
        };
        output.push_str("=== LOAD BALANCER INFO ===\n");
        output.push_str("Detected,Type,Sticky Sessions,Indicators\n");
        output.push_str(&format!(
            "{},{},{},{}\n",
            load_balancer.detected,
            csv_cell(load_balancer.lb_type.as_deref().unwrap_or("N/A")),
            load_balancer.sticky_sessions,
            csv_cell(&indicators)
        ));
        output.push('\n');
    }

    // Client Simulations (if available)
    if let Some(clients) = results.client_simulations() {
        output.push_str("=== CLIENT COMPATIBILITY ===\n");
        output.push_str("Client,Success,Protocol,Cipher,Handshake Time (ms),ALPN,Error\n");
        for client in clients {
            output.push_str(&format!(
                "{},{},{},{},{},{},{}\n",
                csv_cell(&client.client_name),
                if client.inconclusive {
                    "inconclusive".to_string()
                } else if client.client_certificate_note().is_some() {
                    "client certificate required".to_string()
                } else {
                    client.success.to_string()
                },
                csv_cell(
                    &client
                        .protocol
                        .as_ref()
                        .map(|p| format!("{}", p))
                        .unwrap_or_else(|| "N/A".to_string())
                ),
                csv_cell(client.cipher.as_deref().unwrap_or("N/A")),
                optional_u64_cell(client.handshake_time_ms),
                csv_cell(client.alpn.as_deref().unwrap_or("N/A")),
                // Why the handshake failed, as the terminal and HTML show it.
                csv_cell(client.error.as_deref().unwrap_or(""))
            ));
        }
        output.push('\n');
    }

    for table in multi_ip_tables(results) {
        write_report_table(&mut output, &table);
    }

    if let Some(table) = scan_warnings_table(results) {
        write_report_table(&mut output, &table);
    }

    Ok(output)
}

/// Append one PQC table as a `=== TITLE ===` section: a header row, then one
/// row per entry, every cell escaped with [`csv_cell`].
fn write_report_table(output: &mut String, table: &ReportTable) {
    output.push_str(&format!("=== {} ===\n", table.title.to_uppercase()));
    output.push_str(&table.headers.join(","));
    output.push('\n');
    for row in &table.rows {
        let cells: Vec<String> = row.iter().map(|cell| csv_cell(cell)).collect();
        output.push_str(&cells.join(","));
        output.push('\n');
    }
    output.push('\n');
}

/// Write CSV to file
pub fn write_csv_file(results: &ScanResults, path: &str) -> Result<()> {
    let csv = generate_csv(results)?;
    std::fs::write(path, csv)?;
    Ok(())
}

/// Generate CSV for vulnerabilities only (traditional format)
pub fn generate_vulnerabilities_csv(results: &ScanResults) -> Result<String> {
    let mut wtr = Writer::from_writer(vec![]);

    // Write header
    wtr.write_record(["Type", "Severity", "Status", "CVE", "Details"])?;

    // Write data
    for vuln in &results.vulnerabilities {
        wtr.write_record(&[
            csv_safe(&format!("{:?}", vuln.vuln_type)),
            csv_safe(&format!("{:?}", vuln.severity)),
            csv_safe(vuln.status_csv_value()),
            csv_safe(vuln.cve.as_deref().unwrap_or("N/A")),
            csv_safe(&vuln.details),
        ])
        .expect("writing CSV rows to an in-memory buffer cannot fail");
    }

    let data = wtr.into_inner()?;
    Ok(String::from_utf8(data)?)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::{RevocationMethod, RevocationResult, RevocationStatus};
    use crate::client_sim::simulator::ClientSimulationResult;
    use crate::fingerprint::{CdnDetection, LoadBalancerInfo};
    use crate::http::headers::{HeaderIssue, IssueSeverity, IssueType};
    use crate::http::headers_advanced::{
        BannerDetection, CookieAnalysis, CookieInfo, DateTimeCheck, Grade as HeaderGrade,
        HstsAnalysis, ReverseProxyDetection,
    };
    use crate::http::tester::{HeaderAnalysisResult, SecurityGrade};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::rating::RatingResult;
    use crate::scanner::{AdvancedResults, HttpResults, RatingResults};
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
    use std::collections::HashMap;

    #[test]
    fn test_csv_summary_names_the_starttls_protocol() {
        let mut results = ScanResults {
            target: "mail.example:25".to_string(),
            ..Default::default()
        };
        assert!(generate_csv(&results).unwrap().contains(
            "Target,Scan Time (ms),Protocols Tested,Vulnerabilities Tested,STARTTLS\nmail.example:25,0,0,0,\n"
        ));
        results.scan_metadata.starttls_protocol = Some("smtp".to_string());
        assert!(
            generate_csv(&results)
                .unwrap()
                .contains("\nmail.example:25,0,0,0,smtp\n")
        );
    }

    #[test]
    fn test_csv_includes_certificate_section() {
        use crate::certificates::parser::{CertificateChain, CertificateInfo};
        use crate::certificates::validator::ValidationResult;

        let cert = CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            serial_number: "01AB".to_string(),
            not_before: "2026-01-01".to_string(),
            not_after: "2027-01-01".to_string(),
            expiry_countdown: Some("expires in 1 year".to_string()),
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            is_ca: false,
            public_key_algorithm: "RSA".to_string(),
            public_key_size: Some(2048),
            rsa_exponent: Some("e 65537".to_string()),
            san: vec!["example.com".to_string(), "www.example.com".to_string()],
            key_usage: vec![
                "Digital Signature".to_string(),
                "Key Encipherment".to_string(),
            ],
            extended_key_usage: vec!["Server Authentication".to_string()],
            ev_oids: vec!["1.2.3.4".to_string()],
            fingerprint_sha256: Some("AA:BB".to_string()),
            pin_sha256: Some("pin".to_string()),
            extended_validation: false,
            debian_weak_key: Some(true),
            aia_url: Some("http://ca.example.com".to_string()),
            certificate_transparency: Some("Yes (certificate)".to_string()),
            ..Default::default()
        };
        let results = ScanResults {
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: CertificateChain {
                    certificates: vec![cert],
                    chain_length: 1,
                    chain_size_bytes: 1,
                },
                validation: ValidationResult {
                    verified_path: None,
                    valid: false,
                    issues: Vec::new(),
                    trust_chain_valid: true,
                    hostname_match: false,
                    not_expired: true,
                    signature_valid: true,
                    trusted_ca: None,
                    platform_trust: None,
                },
                revocation: Some(RevocationResult {
                    status: RevocationStatus::Good,
                    method: RevocationMethod::OCSP,
                    details: "OCSP check via https://ocsp.example.com".to_string(),
                    ocsp_stapling: true,
                    ocsp_stapling_details: None,
                    must_staple: false,
                }),
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("=== CERTIFICATE ==="));
        assert!(csv.contains("CN=example.com"));
        assert!(csv.contains("CN=Test CA"));
        assert!(csv.contains("expires in 1 year"));
        assert!(csv.contains("sha256WithRSAEncryption"));
        assert!(csv.contains("false"));
        assert!(csv.contains("RSA"));
        assert!(csv.contains("2048"));
        assert!(csv.contains("e 65537"));
        assert!(csv.contains("example.com; www.example.com"));
        assert!(csv.contains("Digital Signature; Key Encipherment"));
        assert!(csv.contains("Server Authentication"));
        assert!(csv.contains("1.2.3.4"));
        assert!(csv.contains("AA:BB"));
        assert!(csv.contains("pin"));
        assert!(csv.contains("Yes"));
        assert!(csv.contains("http://ca.example.com"));
        assert!(csv.contains("Yes (certificate)"));
        assert!(csv.contains("=== REVOCATION ==="));
        // No stapling evidence: the stapling cells are unknown, not false.
        assert!(csv.contains(",N/A,false,N/A,N/A,N/A,N/A"), "{csv}");
        assert!(csv.contains("Good"));
        assert!(csv.contains("OCSP"));
        assert!(csv.contains("OCSP check via https://ocsp.example.com"));
    }

    #[test]
    fn test_csv_marks_missing_certificate_metadata_as_na() {
        use crate::certificates::parser::{CertificateChain, CertificateInfo};
        use crate::certificates::validator::ValidationResult;

        let results = ScanResults {
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: CertificateChain {
                    certificates: vec![CertificateInfo {
                        debian_weak_key: Some(false),
                        ..Default::default()
                    }],
                    chain_length: 1,
                    chain_size_bytes: 0,
                },
                validation: ValidationResult {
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
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("certificate output should render");

        assert!(csv.contains("N/A,N/A,N/A,N/A,N/A,N/A,N/A"));
        assert!(csv.contains(",No,N/A,"));
        assert!(!csv.contains("=== REVOCATION ==="));
    }

    #[test]
    fn test_csv_keeps_certificate_section_when_chain_has_no_leaf() {
        use crate::certificates::parser::CertificateChain;
        use crate::certificates::validator::ValidationResult;

        let results = ScanResults {
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: CertificateChain {
                    certificates: Vec::new(),
                    chain_length: 0,
                    chain_size_bytes: 0,
                },
                validation: ValidationResult {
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
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("empty chain should render");

        assert!(csv.contains("=== CERTIFICATE ==="));
        assert!(!csv.contains("CN=example.com"));
    }

    #[test]
    fn test_csv_includes_populated_ocsp_stapling_details() {
        use crate::certificates::parser::{CertificateChain, CertificateInfo};
        use crate::certificates::revocation::{
            OcspStaplingResult, RevocationMethod, RevocationResult, RevocationStatus,
        };
        use crate::certificates::validator::ValidationResult;

        let results = ScanResults {
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: CertificateChain {
                    certificates: vec![CertificateInfo::default()],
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
                revocation: Some(RevocationResult {
                    status: RevocationStatus::Good,
                    method: RevocationMethod::OCSP,
                    details: "checked".to_string(),
                    ocsp_stapling: true,
                    ocsp_stapling_details: Some(OcspStaplingResult {
                        stapling_supported: false,
                        stapled_response_present: true,
                        stapled_response_valid: Some(false),
                        details: "invalid stapled response".to_string(),
                    }),
                    must_staple: true,
                }),
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("stapling details should render");

        assert!(csv.contains("true,true,false,true,false,invalid stapled response"));
    }

    #[test]
    fn test_csv_omits_certificate_section_when_absent() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(!csv.contains("=== CERTIFICATE ==="));
    }

    #[test]
    fn test_csv_includes_cdn_and_load_balancer_sections() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            advanced: Some(AdvancedResults {
                cdn_detection: Some(CdnDetection {
                    is_cdn: true,
                    cdn_provider: Some("Cloudflare".to_string()),
                    confidence: 0.95,
                    indicators: vec!["cdn".to_string()],
                }),
                load_balancer_info: Some(LoadBalancerInfo {
                    detected: true,
                    lb_type: Some("AWS ALB".to_string()),
                    sticky_sessions: true,
                    indicators: vec!["sticky sessions".to_string()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("=== CDN DETECTION ==="));
        assert!(csv.contains("Cloudflare"));
        assert!(csv.contains("=== LOAD BALANCER INFO ==="));
        assert!(csv.contains("AWS ALB"));
    }

    #[test]
    fn test_csv_marks_empty_detection_indicators_as_na() {
        let results = ScanResults {
            advanced: Some(AdvancedResults {
                cdn_detection: Some(CdnDetection {
                    is_cdn: false,
                    cdn_provider: None,
                    confidence: 0.0,
                    indicators: Vec::new(),
                }),
                load_balancer_info: Some(LoadBalancerInfo {
                    detected: false,
                    lb_type: None,
                    sticky_sessions: false,
                    indicators: Vec::new(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("empty indicators should render");

        assert!(csv.contains("false,N/A,0,N/A"));
        assert!(csv.contains("false,N/A,false,N/A"));
    }

    #[test]
    fn test_csv_lists_fingerprints_alpn_intolerance_signatures_and_client_cas() {
        let csv = generate_csv(&crate::output::tls_detail_tables::tests::detail_results())
            .expect("CSV should render");
        for section in [
            "=== TLS FINGERPRINTS ===",
            "=== ALPN PROTOCOL NEGOTIATION ===",
            "=== TLS INTOLERANCE ===",
            "=== DH PRIME CHECK ===",
            "=== SIGNATURE ALGORITHMS ===",
            "=== CLIENT CERTIFICATE CAS ===",
        ] {
            assert!(csv.contains(section), "missing {section}");
        }
        assert!(csv.contains("JA3S Hash,ja3shash"));
        assert!(csv.contains("Incorrect SNI Alerts,Inconclusive,N/A"));
    }

    #[test]
    fn test_csv_lists_certificate_issues_and_platform_trust() {
        let csv = generate_csv(
            &crate::output::certificate_tables::tests::untrusted_certificate_results(),
        )
        .expect("csv renders");
        assert!(csv.contains(
            "=== CERTIFICATE ISSUES ===\nSeverity,Issue,Description\nCritical,SelfSigned,Certificate is self-signed\nMedium,ExpiringSoon,Certificate expires soon (29 days remaining)\n"
        ), "{csv}");
        assert!(csv.contains(
            "=== PLATFORM TRUST ===\nPlatform,Trusted,Details\nApple,Yes,CN=Root CA\nMicrosoft Windows,No,not trusted by Microsoft Windows\n"
        ), "{csv}");
    }

    #[test]
    fn test_csv_lists_scanned_addresses_and_inconsistencies() {
        let csv = generate_csv(&crate::output::multi_ip_tables::tests::multi_ip_results())
            .expect("csv renders");
        assert!(csv.contains(
            "=== SCANNED ADDRESSES ===\nAddress,Grade,Score,Error\n192.0.2.1,B,80,\n192.0.2.2,N/A,N/A,connection refused\n"
        ), "{csv}");
        assert!(csv.contains("=== ADDRESS INCONSISTENCIES ===\nType,Severity,Description,Addresses,Details\nProtocol Support,High,Backends differ,192.0.2.1; 192.0.2.2,"), "{csv}");
    }

    #[test]
    fn test_csv_lists_scan_warnings() {
        let csv = generate_csv(&crate::output::tls_detail_tables::tests::warned_results())
            .expect("csv renders");
        assert!(csv.ends_with(
            "=== SCAN WARNINGS ===\nWarning\nCertificate phase could not complete: 454 too many sessions\nCipher list incomplete\n\n"
        ), "{csv}");
        let clean = generate_csv(&ScanResults::default()).expect("csv renders");
        assert!(!clean.contains("SCAN WARNINGS"));
    }

    #[test]
    fn test_csv_cell_neutralizes_separators() {
        // Commas, newlines, CRs and tabs must not survive into a hand-written
        // CSV cell, otherwise they shift columns or split the row.
        let escaped = csv_cell("a,b\nc\rd\te");
        assert!(!escaped.contains(','));
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\r'));
        assert!(!escaped.contains('\t'));
    }

    #[test]
    fn test_csv_cell_preserves_formula_injection_guard() {
        assert!(csv_cell("=1+1").starts_with('\''));
        assert!(csv_cell("@SUM(A1)").starts_with('\''));
        // A leading double quote would open a quoted field whose content is
        // the formula; reading the cell back must not yield `=...`.
        let cell = csv_cell("\"=HYPERLINK(\"\"http://evil.test\"\")\"");
        assert_eq!(cell, "'=HYPERLINK(''http://evil.test'')'");
        let parsed = ::csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(format!("{cell},x\n").as_bytes())
            .records()
            .next()
            .unwrap()
            .unwrap();
        assert!(!parsed[0].starts_with('='), "{parsed:?}");
    }

    #[test]
    fn test_csv_generation() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1000,
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("SCAN SUMMARY"));
        assert!(csv.contains("example.com"));
    }

    #[test]
    fn test_csv_generation_includes_protocols_section() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1000,
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("=== PROTOCOLS ==="));
    }

    #[test]
    fn test_csv_protocol_inconclusive_status_distinct_from_not_supported() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS10,
                supported: false,
                inconclusive: true,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("Protocol,Status,Supported,Deprecated,Heartbeat Extension,Secure Renegotiation,Session ID Caching,Session Tickets\n"));
        // The three-state status must distinguish inconclusive from a definitive
        // not-supported, while the boolean Supported column stays false.
        assert!(csv.contains("TLS 1.0,Inconclusive,false,true,N/A,N/A,N/A,N/A\n"));
    }

    #[test]
    fn test_csv_protocol_rows_carry_the_terminal_protocol_features() {
        let row = |protocol| ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let mut tls12 = row(Protocol::TLS12);
        tls12.heartbeat_enabled = Some(true);
        tls12.secure_renegotiation = Some(false);
        tls12.session_resumption_caching = Some(true);
        let mut tls13 = row(Protocol::TLS13);
        tls13.session_resumption_tickets = Some(false);
        let csv = generate_csv(&ScanResults {
            protocols: vec![tls12, tls13],
            ..Default::default()
        })
        .expect("csv renders");
        assert!(
            csv.contains("TLS 1.2,Supported,true,false,Yes,Not supported,Yes,Not measured\n"),
            "{csv}"
        );
        assert!(
            csv.contains(
                "TLS 1.3,Supported,true,false,Not visible (encrypted in TLS 1.3),N/A (TLS 1.3),N/A (TLS 1.3),No\n"
            ),
            "{csv}"
        );
    }

    #[test]
    fn test_csv_includes_optional_sections() {
        let mut headers = HashMap::new();
        headers.insert(
            "strict-transport-security".to_string(),
            "max-age=63072000; includeSubDomains; preload".to_string(),
        );

        let header_result = HeaderAnalysisResult {
            headers,
            issues: vec![HeaderIssue {
                header_name: "Content-Security-Policy".to_string(),
                severity: IssueSeverity::High,
                issue_type: IssueType::Missing,
                description: "CSP missing".to_string(),
                recommendation: "Add CSP".to_string(),
                preload_status: None,
            }],
            score: 75,
            grade: SecurityGrade::B,
            hsts_preload: Some(crate::http::hsts_preload::PreloadStatus {
                domain: "www.example.com".to_string(),
                state: crate::http::hsts_preload::PreloadState::Preloaded,
                list_status: Some("preloaded".to_string()),
                preloaded_domain: Some("example.com".to_string()),
                source: crate::http::hsts_preload::PreloadSource::Api,
            }),
            hsts_analysis: Some(HstsAnalysis {
                enabled: true,
                max_age: Some(63_072_000),
                include_subdomains: true,
                preload: true,
                details: "Strong policy".to_string(),
                grade: HeaderGrade::A,
            }),
            hpkp_analysis: None,
            cookie_analysis: Some(CookieAnalysis {
                cookies: vec![CookieInfo {
                    name: "session".to_string(),
                    secure: true,
                    httponly: true,
                    samesite: Some("Lax".to_string()),
                    domain: Some("example.com".to_string()),
                    path: Some("/".to_string()),
                    expires: None,
                }],
                secure_count: 1,
                httponly_count: 1,
                samesite_count: 1,
                insecure_count: 0,
                details: "Cookies are secure".to_string(),
                grade: HeaderGrade::A,
            }),
            datetime_check: Some(DateTimeCheck {
                server_date: Some("Tue, 01 Jan 2026 00:00:00 GMT".to_string()),
                skew_seconds: Some(5),
                synchronized: Some(true),
                details: "Clock OK".to_string(),
            }),
            banner_detection: Some(BannerDetection {
                server: Some("nginx".to_string()),
                powered_by: Some("Rust".to_string()),
                application: Some("CipherRun".to_string()),
                framework: Some("axum".to_string()),
                version_exposed: true,
                details: "Version exposed".to_string(),
                grade: HeaderGrade::C,
            }),
            reverse_proxy_detection: Some(ReverseProxyDetection {
                detected: true,
                via_header: Some("1.1 proxy".to_string()),
                x_forwarded_for: true,
                x_real_ip: false,
                x_forwarded_proto: true,
                proxy_type: Some("CDN".to_string()),
                details: "Proxy detected".to_string(),
            }),
            http_status_code: Some(200),
            redirect_location: None,
            redirect_chain: vec![
                crate::http::redirects::RedirectHop {
                    status: 301,
                    location: "https://www.example.com/".to_string(),
                    not_followed: None,
                },
                crate::http::redirects::RedirectHop {
                    status: 302,
                    location: "http://www.example.com/".to_string(),
                    not_followed: Some(crate::http::redirects::RedirectStop::NotHttps),
                },
            ],
            observatory_tests: Vec::new(),
            server_hostname: Some("example.com".to_string()),
        };

        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1500,
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS12,
                supported: true,
                inconclusive: false,
                preferred: true,
                ciphers_count: 3,
                handshake_time_ms: Some(45),
                heartbeat_enabled: Some(true),
                session_resumption_caching: Some(false),
                session_resumption_tickets: Some(true),
                secure_renegotiation: Some(true),
            }],
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "No issues, all good\nnewline".to_string(),
                cve: Some("CVE-2014-0160".to_string()),
                cwe: None,
                severity: Severity::Low,
            }],
            http: Some(HttpResults {
                http_headers: Some(header_result),
            }),
            rating: Some(RatingResults {
                ssl_rating: Some(RatingResult {
                    grade: crate::rating::Grade::B,
                    score: 80,
                    certificate_score: 90,
                    protocol_score: 85,
                    key_exchange_score: 78,
                    cipher_strength_score: 82,
                    warnings: vec!["Warn".to_string()],
                }),
            }),
            advanced: Some(AdvancedResults {
                client_simulations: Some(vec![ClientSimulationResult {
                    client_name: "Firefox".to_string(),
                    inconclusive: false,
                    client_certificate_required: false,
                    client_id: "fx".to_string(),
                    success: true,
                    protocol: Some(Protocol::TLS13),
                    cipher: Some("TLS_AES_128_GCM_SHA256".to_string()),
                    error: None,
                    handshake_time_ms: Some(12),
                    alpn: Some("h2".to_string()),
                    key_exchange: Some("ECDHE".to_string()),
                    forward_secrecy: true,
                    certificate_type: Some("RSA 2048".to_string()),
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("HTTP SECURITY HEADERS"));
        assert!(csv.contains(
            "=== HTTP REDIRECTS ===\nHop,Status,Location,Not Followed\n1,301,https://www.example.com/,\n2,302,http://www.example.com/,not https\n"
        ));
        assert!(csv.contains("HSTS ANALYSIS"));
        assert!(csv.contains(
            "=== HSTS PRELOAD LIST ===\nDomain,Status,List Status,Preloaded Domain,Summary\nwww.example.com,preloaded,preloaded,example.com,preloaded (via example.com)\n"
        ));
        assert!(csv.contains("COOKIE SECURITY"));
        assert!(csv.contains("DATE/TIME CHECK"));
        assert!(csv.contains("SERVER BANNERS"));
        assert!(csv.contains("REVERSE PROXY DETECTION"));

        let mut empty_cookie_results = results.clone();
        empty_cookie_results
            .http
            .as_mut()
            .and_then(|http| http.http_headers.as_mut())
            .and_then(|headers| headers.cookie_analysis.as_mut())
            .expect("test has cookie analysis")
            .cookies
            .clear();
        let csv = generate_csv(&empty_cookie_results).expect("empty cookie output should render");
        assert!(csv.contains("=== COOKIE SECURITY ==="));
        assert!(!csv.contains("=== COOKIE DETAILS ==="));
        assert!(csv.contains("SSL LABS RATING"));
        assert!(csv.contains("CLIENT COMPATIBILITY"));
        assert!(csv.contains("Handshake Time (ms),ALPN,Error\n"));
        assert!(csv.contains("Firefox,true,TLS 1.3,TLS_AES_128_GCM_SHA256,12,h2,\n"));

        let mut failed = results.clone();
        let client = &mut failed
            .advanced
            .as_mut()
            .and_then(|advanced| advanced.client_simulations.as_mut())
            .expect("test has client simulations")[0];
        client.success = false;
        client.protocol = None;
        client.cipher = None;
        client.handshake_time_ms = None;
        client.alpn = None;
        client.error = Some("I/O error: received corrupt message, InvalidContentType".to_string());
        let csv = generate_csv(&failed).expect("failed client renders");
        assert!(
            csv.contains(
                "Firefox,false,N/A,N/A,N/A,N/A,I/O error: received corrupt message; InvalidContentType\n"
            ),
            "{csv}"
        );
    }

    fn cipher_results() -> ScanResults {
        let cipher = crate::ciphers::CipherSuite {
            hexcode: "c02f".to_string(),
            openssl_name: "ECDHE-RSA-AES128-GCM-SHA256".to_string(),
            iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDH".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AESGCM(128)".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        };
        let mut results = ScanResults::default();
        results.ciphers.insert(
            crate::protocols::Protocol::TLS12,
            crate::ciphers::tester::ProtocolCipherSummary {
                protocol: crate::protocols::Protocol::TLS12,
                supported_ciphers: vec![cipher.clone()],
                server_ordered: true,
                cipher_order: crate::ciphers::tester::CipherOrder::Server,
                server_preference: Vec::new(),
                preferred_cipher: Some(cipher),
                counts: crate::ciphers::tester::CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );
        results
    }

    #[test]
    fn test_csv_lists_accepted_cipher_suites() {
        let csv = generate_csv(&cipher_results()).expect("csv renders");
        assert!(csv.contains(
            "=== CIPHER SUITES ===\nProtocol,Cipher Suite (IANA),OpenSSL Name,Hex Code,Key Exchange,Authentication,Encryption,Bits,Strength,Forward Secrecy,AEAD\n\
             TLS 1.2,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,ECDHE-RSA-AES128-GCM-SHA256,0xc02f,ECDH,RSA,AESGCM(128),128,MEDIUM,Yes,Yes\n"
        ));
        assert!(csv.contains(
            "=== CIPHER ORDER ===\nProtocol,Accepted Suites,Server Enforces Order,Preferred Cipher\n\
             TLS 1.2,1,Yes,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
        ));
        assert!(
            !generate_csv(&ScanResults::default())
                .expect("csv renders")
                .contains("CIPHER SUITES")
        );
    }

    #[test]
    fn test_csv_keeps_undetermined_cipher_order_apart_from_client_order() {
        let mut results = cipher_results();
        let summary = results
            .ciphers
            .get_mut(&crate::protocols::Protocol::TLS12)
            .expect("TLS 1.2 summary");
        summary.server_ordered = false;
        summary.cipher_order = crate::ciphers::tester::CipherOrder::Undetermined;
        summary.preferred_cipher = None;
        let csv = generate_csv(&results).expect("csv renders");
        assert!(csv.contains(
            "=== CIPHER ORDER ===\nProtocol,Accepted Suites,Server Enforces Order,Preferred Cipher\n\
             TLS 1.2,1,Undetermined,N/A\n"
        ));
    }

    #[test]
    fn test_csv_rating_row_carries_warnings() {
        let mut results = ScanResults {
            rating: Some(RatingResults {
                ssl_rating: Some(RatingResult {
                    grade: crate::rating::Grade::F,
                    score: 19,
                    certificate_score: 95,
                    protocol_score: 92,
                    key_exchange_score: 80,
                    cipher_strength_score: 75,
                    warnings: vec![
                        "Only RC4 cipher suites supported - grade F".to_string(),
                        "Critical vulnerability: Heartbleed, confirmed".to_string(),
                    ],
                }),
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("csv renders");
        assert!(csv.contains(
            "Grade,Overall Score,Certificate Score,Protocol Score,Key Exchange Score,Cipher Strength Score,Warnings\n\
             F,19,95,92,80,75,Only RC4 cipher suites supported - grade F; Critical vulnerability: Heartbleed; confirmed\n"
        ));

        results
            .rating
            .as_mut()
            .and_then(|rating| rating.ssl_rating.as_mut())
            .expect("rating")
            .warnings
            .clear();
        let csv = generate_csv(&results).expect("csv renders");
        assert!(csv.contains("F,19,95,92,80,75,None\n"));
    }

    #[test]
    fn test_csv_formats_missing_hsts_max_age_as_unknown() {
        let header_result = HeaderAnalysisResult {
            headers: HashMap::new(),
            issues: Vec::new(),
            score: 0,
            grade: SecurityGrade::F,
            hsts_preload: None,
            hsts_analysis: Some(HstsAnalysis {
                enabled: false,
                max_age: None,
                include_subdomains: false,
                preload: false,
                details: "HSTS not enabled".to_string(),
                grade: HeaderGrade::F,
            }),
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        };
        let results = ScanResults {
            http: Some(HttpResults {
                http_headers: Some(header_result),
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");

        assert!(csv.contains("false,F,N/A,false,false,HSTS not enabled"));
        assert!(!csv.contains("false,F,0,false,false,HSTS not enabled"));
        assert!(!csv.contains("=== OBSERVATORY TESTS ==="));
    }

    #[test]
    fn test_csv_lists_observatory_tests_behind_the_header_score() {
        let sri = "sri-not-implemented-and-external-scripts-not-loaded-securely";
        let mut results = crate::scanner::test_support::http_scan(
            50,
            &[("subresource-integrity", sri)],
            &[],
            None,
            None,
        );
        results
            .http
            .as_mut()
            .unwrap()
            .http_headers
            .as_mut()
            .unwrap()
            .observatory_tests[0]
            .modifier = -50;
        let csv = generate_csv(&results).expect("csv renders");
        assert!(csv.contains(
            "=== OBSERVATORY TESTS ===\nTest,Result,Modifier\nsubresource-integrity,sri-not-implemented-and-external-scripts-not-loaded-securely,'-50\n"
        ), "{csv}");
    }

    #[test]
    fn test_csv_formats_missing_datetime_skew_as_unknown() {
        let header_result = HeaderAnalysisResult {
            headers: HashMap::new(),
            issues: Vec::new(),
            score: 0,
            grade: SecurityGrade::F,
            hsts_analysis: None,
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: Some(DateTimeCheck {
                server_date: None,
                skew_seconds: None,
                synchronized: None,
                details: "No Date header found".to_string(),
            }),
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        };
        let results = ScanResults {
            http: Some(HttpResults {
                http_headers: Some(header_result),
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");

        assert!(csv.contains("N/A,N/A,N/A,No Date header found"), "{csv}");
        assert!(!csv.contains("N/A,false,"), "{csv}");
    }

    #[test]
    fn test_csv_omits_reverse_proxy_section_when_not_detected() {
        let header_result = HeaderAnalysisResult {
            headers: HashMap::new(),
            issues: Vec::new(),
            score: 100,
            grade: SecurityGrade::A,
            hsts_analysis: None,
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: Some(ReverseProxyDetection {
                detected: false,
                via_header: None,
                x_forwarded_for: false,
                x_real_ip: false,
                x_forwarded_proto: false,
                proxy_type: None,
                details: "None".to_string(),
            }),
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        };

        let results = ScanResults {
            http: Some(HttpResults {
                http_headers: Some(header_result),
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        // Proxy section is always included when proxy data exists for consistent CSV structure
        assert!(csv.contains("REVERSE PROXY DETECTION"));
    }

    #[test]
    fn test_write_csv_file_round_trip() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1000,
            ..Default::default()
        };
        let path = std::env::temp_dir().join("cipherrun_test_output.csv");
        write_csv_file(&results, path.to_str().unwrap()).expect("write should succeed");
        let contents = std::fs::read_to_string(&path).expect("read should succeed");
        assert!(contents.contains("SCAN SUMMARY"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_vulnerabilities_csv() {
        let results = ScanResults::default();
        let csv = generate_vulnerabilities_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("Type,Severity,Status,CVE,Details"));
    }

    #[test]
    fn test_vulnerabilities_csv_sanitizes_commas() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::DROWN,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "Has,comma".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            }],
            ..Default::default()
        };
        let csv = generate_vulnerabilities_csv(&results).expect("test assertion should succeed");
        // csv::Writer handles commas by quoting the field
        assert!(csv.contains("\"Has,comma\""));
    }

    #[test]
    fn test_vulnerabilities_csv_includes_na_cve() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::DROWN,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "None".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Low,
            }],
            ..Default::default()
        };
        let csv = generate_vulnerabilities_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("N/A"));
    }

    #[test]
    fn test_generate_csv_replaces_newlines_in_details() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 10,
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "line1\nline2".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Low,
            }],
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("line1 line2"));
        assert!(csv.contains("Heartbleed,not_vulnerable,Low"));
    }

    #[test]
    fn test_generate_csv_client_simulation_defaults_to_na() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 5,
            advanced: Some(AdvancedResults {
                client_simulations: Some(vec![ClientSimulationResult {
                    client_name: "TestClient".to_string(),
                    inconclusive: false,
                    client_certificate_required: false,
                    client_id: "tc".to_string(),
                    success: false,
                    protocol: None,
                    cipher: None,
                    error: Some("fail".to_string()),
                    handshake_time_ms: None,
                    alpn: None,
                    key_exchange: None,
                    forward_secrecy: false,
                    certificate_type: None,
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("CLIENT COMPATIBILITY"));
        assert!(csv.contains("TestClient,false,N/A,N/A,N/A,N/A,fail\n"));
        assert!(!csv.contains("TestClient,false,N/A,N/A,0"));
    }

    #[test]
    fn test_generate_csv_marks_inconclusive_client_simulation() {
        let results = ScanResults {
            advanced: Some(AdvancedResults {
                client_simulations: Some(vec![ClientSimulationResult {
                    client_name: "Chrome".to_string(),
                    inconclusive: true,
                    client_certificate_required: false,
                    client_id: "chrome".to_string(),
                    success: false,
                    protocol: None,
                    cipher: None,
                    error: Some("Inconclusive".to_string()),
                    handshake_time_ms: None,
                    alpn: None,
                    key_exchange: None,
                    forward_secrecy: false,
                    certificate_type: None,
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("CSV should render");
        assert!(csv.contains("Chrome,inconclusive,N/A,N/A,N/A,N/A,Inconclusive\n"));
    }

    #[test]
    fn test_generate_csv_marks_simulation_needing_a_client_certificate() {
        let mut results = ScanResults::default();
        results.advanced_mut().client_simulations = Some(vec![ClientSimulationResult {
            client_name: "Chrome".to_string(),
            inconclusive: false,
            client_certificate_required: true,
            client_id: "chrome".to_string(),
            success: true,
            protocol: None,
            cipher: None,
            error: None,
            handshake_time_ms: None,
            alpn: None,
            key_exchange: None,
            forward_secrecy: false,
            certificate_type: None,
        }]);

        let csv = generate_csv(&results).expect("CSV should render");
        assert!(csv.contains("Chrome,client certificate required,"), "{csv}");
    }

    #[test]
    fn test_vulnerabilities_csv_includes_type_name() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "issue".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            }],
            ..Default::default()
        };

        let csv = generate_vulnerabilities_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("Heartbleed"));
    }

    #[test]
    fn test_generate_csv_preserves_inconclusive_status() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::GREASE,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "Heuristic only".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Info,
            }],
            ..Default::default()
        };

        let csv = generate_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("GREASE,inconclusive,Info"));
    }

    #[test]
    fn test_vulnerabilities_csv_empty_has_header() {
        let results = ScanResults::default();
        let csv = generate_vulnerabilities_csv(&results).expect("test assertion should succeed");
        assert!(csv.contains("Type,Severity,Status,CVE,Details"));
    }
    #[test]
    fn test_csv_includes_pqc_sections_with_escaped_cells() {
        use crate::output::pqc_tables::tests::full_pqc_results;
        let csv = generate_csv(&full_pqc_results()).expect("pqc csv should render");
        assert!(csv.contains(
        "=== KEY EXCHANGE GROUPS ===\nGroup,Type,Post-Quantum,Supported\nX25519MLKEM768,Post-quantum,Yes,Yes\nx25519,Elliptic curve,No,Yes\n"
    ));
        assert!(csv.contains("=== POST-QUANTUM READINESS ===\nField,Value\nScore,70/100\nLevel,Hybrid\nHNDL Risk,Yes\n"));
        assert!(csv.contains("PQ-Safe Groups,X25519MLKEM768\n"));
        assert!(csv.contains("ClientHello Tolerance,tolerant (accepted)\n"));
        assert!(csv.contains("=== PQC MIGRATION ROADMAP ===\nPhase,Priority,Step,Timeline,Action\n2,HIGH,Deploy X25519MLKEM768 hybrid key exchange,0-6 months,Configure X25519MLKEM768 as preferred key share\n"));
        assert!(csv.contains("=== CLIENTHELLO TOLERANCE PROBES ===\n"));
        assert!(csv.contains("Certificate Chain,2400 B -> 11000 B (+358.3%)\n"));
        assert!(csv.contains("=== ML-DSA SIZE THRESHOLDS ===\n"));
        assert!(csv.contains("=== DNSSEC ===\nField,Value\nZone,example.com\nStatus,signed\n"));
        assert!(csv.contains("=== SIBLING HOST PQC CHECK ===\nHost,IP,PQ Hybrid,Negotiated Group,Sources\nwww.example.com,192.0.2.1,yes,X25519MLKEM768,ct; san\n"));
        // Hostile server text: formula prefix neutralized, separators replaced,
        // so the row keeps its column count.
        assert!(
            csv.contains("\n'=cmd|' /C calc'!A0;<script>alert(1)</script>,Finite field,No,No\n")
        );
        assert!(csv.contains("\n'=cmd|' /C calc'!A0;<script>alert(1)</script>\nDisable x25519\n"));
        for line in csv
            .lines()
            .filter(|line| line.starts_with("192.0.2.1:443,"))
        {
            assert_eq!(line.split(',').count(), 8, "{line}");
        }
        assert!(!csv.contains("\n=cmd"));
        // Fixed order, identical across runs.
        let groups = csv.find("=== KEY EXCHANGE GROUPS ===").unwrap();
        let readiness = csv.find("=== POST-QUANTUM READINESS ===").unwrap();
        let siblings = csv.find("=== SIBLING HOSTS ===").unwrap();
        assert!(groups < readiness && readiness < siblings);
        assert_eq!(csv, generate_csv(&full_pqc_results()).unwrap());
    }

    #[test]
    fn test_csv_omits_pqc_sections_when_not_measured() {
        let csv = generate_csv(&ScanResults::default()).expect("csv should render");
        assert!(!csv.contains("KEY EXCHANGE GROUPS"));
        assert!(!csv.contains("POST-QUANTUM READINESS"));
        assert!(!csv.contains("SIBLING HOSTS"));
    }
}
