// HTML Report Generator

use super::certificate_tables::certificate_validation_tables;
use super::cipher_tables::cipher_tables;
use super::delegated_credential_tables::delegated_credential_tables;
use super::ech_tables::ech_tables;
use super::http_tables::http_tables;
use super::mail_security_tables::mail_security_tables;
use super::multi_ip_tables::multi_ip_tables;
use super::pqc_tables::{ReportTable, pqc_tables};
use super::tls_detail_tables::{scan_warnings_table, tls_detail_tables};
use crate::Result;
use crate::scanner::ScanResults;
use handlebars::Handlebars;
use serde_json::json;

const HTML_TEMPLATE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CipherRun Security Scan Report - {{target}}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; background: #f5f5f5; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        h1 { color: #2c3e50; margin-bottom: 10px; font-size: 2.5em; }
        h2 { color: #34495e; margin-top: 30px; margin-bottom: 15px; padding-bottom: 10px; border-bottom: 2px solid #3498db; }
        section > h3 { color: #34495e; margin-top: 20px; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 40px; border-radius: 8px; margin-bottom: 30px; }
        .header h1 { color: white; }
        .grade-box { display: inline-block; padding: 20px 40px; font-size: 3em; font-weight: bold; border-radius: 8px; margin: 20px 0; }
        .grade-A-plus, .grade-A { background: #27ae60; color: white; }
        .grade-A-minus, .grade-B-plus, .grade-B { background: #3498db; color: white; }
        .grade-B-minus, .grade-C { background: #f39c12; color: white; }
        .grade-D, .grade-E, .grade-F, .grade-T, .grade-M { background: #e74c3c; color: white; }
        .grade-Unverified { background: #95a5a6; color: white; font-size: 1.5em; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin: 20px 0; }
        .summary-card { background: #f8f9fa; padding: 20px; border-radius: 8px; border-left: 4px solid #3498db; }
        .summary-card .value { font-size: 2em; font-weight: bold; color: #3498db; margin-top: 10px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #34495e; color: white; }
        tr:hover { background: #f8f9fa; }
        .status-success { color: #27ae60; font-weight: bold; }
        .status-fail { color: #e74c3c; font-weight: bold; }
        .status-warn { color: #f39c12; font-weight: bold; }
        .severity-critical { background: #c0392b; color: white; padding: 4px 8px; border-radius: 4px; }
        .severity-high { background: #e74c3c; color: white; padding: 4px 8px; border-radius: 4px; }
        .severity-medium { background: #f39c12; color: white; padding: 4px 8px; border-radius: 4px; }
        .severity-low { background: #95a5a6; color: white; padding: 4px 8px; border-radius: 4px; }
        .severity-info { background: #3498db; color: white; padding: 4px 8px; border-radius: 4px; }
        .score-bar { height: 30px; background: #ecf0f1; border-radius: 15px; overflow: hidden; margin: 10px 0; }
        .score-fill { height: 100%; background: linear-gradient(90deg, #e74c3c 0%, #f39c12 50%, #27ae60 100%); display: flex; align-items: center; justify-content: center; color: white; font-weight: bold; }
        .footer { margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; color: #7f8c8d; text-align: center; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>CipherRun Security Scan Report</h1>
            <div>Target: {{target}}{{#if starttls_protocol}} | STARTTLS: {{starttls_protocol}}{{/if}} | Scan Time: {{scan_time_ms}}ms | Generated: {{timestamp}}</div>
        </div>

        {{#if rating}}
        <section>
            <h2>Overall Security Rating</h2>
            <div style="text-align: center;">
                <div class="grade-box grade-{{rating.grade_class}}">{{rating.grade}}</div>
                <div class="score-bar">
                    <div class="score-fill" style="width: {{rating.score}}%">{{rating.score}}/100</div>
                </div>
            </div>
            <div class="summary-grid">
                <div class="summary-card"><h3>Certificate</h3><div class="value">{{rating.certificate_score}}/100</div></div>
                <div class="summary-card"><h3>Protocols</h3><div class="value">{{rating.protocol_score}}/100</div></div>
                <div class="summary-card"><h3>Key Exchange</h3><div class="value">{{rating.key_exchange_score}}/100</div></div>
                <div class="summary-card"><h3>Cipher Strength</h3><div class="value">{{rating.cipher_strength_score}}/100</div></div>
            </div>
            {{#if rating.warnings}}
            <h3>Rating Warnings</h3>
            <ul>
            {{#each rating.warnings}}
                <li class="status-warn">{{this}}</li>
            {{/each}}
            </ul>
            {{/if}}
        </section>
        {{/if}}

        <section>
            <h2>Supported Protocols</h2>
            <table>
                <thead><tr><th>Protocol</th><th>Status</th><th>Secure Renegotiation</th><th>Session Resumption (Caching)</th><th>Session Resumption (Tickets)</th><th>Heartbeat Extension</th></tr></thead>
                <tbody>
                {{#each protocols}}
                    <tr>
                        <td>{{protocol}}</td>
                        <td>{{#if supported}}<span class="status-success">Supported</span>{{else}}{{#if inconclusive}}<span class="status-warn">Inconclusive</span>{{else}}<span class="status-fail">Not Supported</span>{{/if}}{{/if}}</td>
                        <td>{{{secure_renegotiation_html}}}</td>
                        <td>{{{session_resumption_caching_html}}}</td>
                        <td>{{{session_resumption_tickets_html}}}</td>
                        <td>{{{heartbeat_html}}}</td>
                    </tr>
                {{/each}}
                </tbody>
            </table>
        </section>

        {{#if vulnerabilities}}
        <section>
            <h2>Vulnerabilities</h2>
            <table>
                <thead><tr><th>Vulnerability</th><th>Status</th><th>Severity</th><th>Details</th></tr></thead>
                <tbody>
                {{#each vulnerabilities}}
                    <tr>
                        <td>{{vuln_type}}</td>
                        <td>
                            {{#if confirmed}}
                                <span class="status-fail">VULNERABLE</span>
                            {{else}}
                                {{#if potential}}
                                    <span class="status-warn">POTENTIAL EXPOSURE</span>
                                {{else}}
                                    {{#if not_executed}}
                                        <span class="status-warn">NOT EXECUTED</span>
                                    {{else}}
                                    {{#if inconclusive}}
                                        <span class="status-warn">INCONCLUSIVE</span>
                                    {{else}}
                                        <span class="status-success">{{status}}</span>
                                    {{/if}}
                                    {{/if}}
                                {{/if}}
                            {{/if}}
                        </td>
                        <td><span class="severity-{{severity}}">{{severity}}</span></td>
                        <td>{{details}}</td>
                    </tr>
                {{/each}}
                </tbody>
            </table>
        </section>
        {{/if}}

        {{#if certificate_chain}}
        <section>
            <h2>Certificate</h2>
            <table>
                <tbody>
                    <tr><th>Subject</th><td>{{certificate_chain.subject}}</td></tr>
                    <tr><th>Issuer</th><td>{{certificate_chain.issuer}}</td></tr>
                    <tr><th>Serial</th><td>{{certificate_chain.serial_number}}</td></tr>
                    <tr><th>Valid From</th><td>{{certificate_chain.valid_from}}</td></tr>
                    <tr><th>Valid To</th><td>{{certificate_chain.valid_to}}</td></tr>
                    <tr><th>Expires</th><td>{{certificate_chain.expires}}</td></tr>
                    <tr><th>Certificate Authority</th><td>{{certificate_chain.is_ca}}</td></tr>
                    <tr><th>Signature Algorithm</th><td>{{certificate_chain.signature_algorithm}}</td></tr>
                    <tr><th>Public Key</th><td>{{certificate_chain.public_key_algorithm}} {{certificate_chain.public_key_size}}</td></tr>
                    <tr><th>RSA Exponent</th><td>{{certificate_chain.rsa_exponent}}</td></tr>
                    <tr><th>SANs</th><td>{{certificate_chain.sans}}</td></tr>
                    <tr><th>Fingerprint SHA256</th><td>{{certificate_chain.fingerprint_sha256}}</td></tr>
                    <tr><th>Certificate Transparency</th><td>{{certificate_chain.certificate_transparency}}</td></tr>
                    <tr><th>Validation</th><td>Valid: {{certificate_chain.validation_valid}} | Hostname Match: {{certificate_chain.validation_hostname_match}} | Trust Chain: {{certificate_chain.validation_trust_chain_valid}} | Not Expired: {{certificate_chain.validation_not_expired}}</td></tr>
                </tbody>
            </table>
        </section>
        {{/if}}

        {{#if revocation}}
        <section>
            <h2>Revocation</h2>
            <table>
                <tbody>
                    <tr><th>Status</th><td>{{revocation.status}}</td></tr>
                    <tr><th>Method</th><td>{{revocation.method}}</td></tr>
                    <tr><th>Details</th><td>{{revocation.details}}</td></tr>
                    <tr><th>OCSP Stapling</th><td>{{revocation.ocsp_stapling}}</td></tr>
                    <tr><th>Must Staple</th><td>{{revocation.must_staple}}</td></tr>
                    <tr><th>Stapling Supported</th><td>{{revocation.ocsp_stapling_supported}}</td></tr>
                    <tr><th>Stapled Response Present</th><td>{{revocation.ocsp_stapling_present}}</td></tr>
                    <tr><th>Stapled Response Valid</th><td>{{revocation.ocsp_stapling_valid}}</td></tr>
                    <tr><th>Stapling Details</th><td>{{revocation.ocsp_stapling_details}}</td></tr>
                </tbody>
            </table>
        </section>
        {{/if}}

        {{#each pqc_tables}}
        <section>
            {{#if subsection}}<h3>{{title}}</h3>{{else}}<h2>{{title}}</h2>{{/if}}
            <table>
                {{#if key_value}}
                <tbody>
                {{#each fields}}
                    <tr><th>{{field}}</th><td>{{value}}</td></tr>
                {{/each}}
                </tbody>
                {{else}}
                <thead><tr>{{#each headers}}<th>{{this}}</th>{{/each}}</tr></thead>
                <tbody>
                {{#each rows}}
                    <tr>{{#each this}}<td>{{this}}</td>{{/each}}</tr>
                {{/each}}
                </tbody>
                {{/if}}
            </table>
        </section>
        {{/each}}

        {{#if cdn_detection}}
        <section>
            <h2>CDN Detection</h2>
            <table>
                <tbody>
                    <tr><th>Detected</th><td>{{cdn_detection.is_cdn}}</td></tr>
                    <tr><th>Provider</th><td>{{cdn_detection.cdn_provider}}</td></tr>
                    <tr><th>Confidence</th><td>{{cdn_detection.confidence}}</td></tr>
                    <tr><th>Indicators</th><td>{{cdn_detection.indicators}}</td></tr>
                </tbody>
            </table>
        </section>
        {{/if}}

        {{#if load_balancer_info}}
        <section>
            <h2>Load Balancer</h2>
            <table>
                <tbody>
                    <tr><th>Detected</th><td>{{load_balancer_info.detected}}</td></tr>
                    <tr><th>Type</th><td>{{load_balancer_info.lb_type}}</td></tr>
                    <tr><th>Sticky Sessions</th><td>{{load_balancer_info.sticky_sessions}}</td></tr>
                    <tr><th>Indicators</th><td>{{load_balancer_info.indicators}}</td></tr>
                </tbody>
            </table>
        </section>
        {{/if}}

        <div class="footer">
            <p>Generated by CipherRun - A fast, modular TLS/SSL security scanner</p>
        </div>
    </div>
</body>
</html>"#;

/// Generate HTML report from scan results
pub fn generate_html_report(results: &ScanResults) -> Result<String> {
    let handlebars = Handlebars::new();
    // Default escape function handles HTML escaping for {{double-brace}} fields.
    // Fields needing raw HTML use {{{triple-brace}}} in the template.

    let data = json!({
        "target": results.target,
        "starttls_protocol": results.scan_metadata.starttls_protocol,
        "scan_time_ms": results.scan_time_ms,
        "timestamp": chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        "rating": results.ssl_rating().map(|r| {
            let grade_str = format!("{}", r.grade);
            let grade_class = match grade_str.as_str() {
                "A+" => "A-plus",
                "A-" => "A-minus",
                other => other,
            };
            json!({
                "grade": grade_str,
                "grade_class": grade_class,
                "score": r.score,
                "certificate_score": r.certificate_score,
                "protocol_score": r.protocol_score,
                "key_exchange_score": r.key_exchange_score,
                "cipher_strength_score": r.cipher_strength_score,
                "warnings": r.warnings,
            })
        }),
        "protocols": results.protocols.iter().map(|p| json!({
            "protocol": format!("{}", p.protocol),
            "supported": p.supported,
            "inconclusive": p.inconclusive,
            "secure_renegotiation_html": if p.protocol.has_renegotiation() {
                render_optional_protocol_status(
                    p.protocol,
                    p.supported,
                    p.secure_renegotiation,
                    "Supported",
                    "Not supported",
                )
            } else if p.supported {
                // TLS 1.3 removed renegotiation (RFC 8446 section 4.1.2), as
                // the terminal and CSV say.
                "N/A (TLS 1.3)".to_string()
            } else {
                "-".to_string()
            },
            // TLS 1.3 has no session-ID resumption, so caching is null by
            // design there, not an unfinished measurement.
            "session_resumption_caching_html": if p.protocol == crate::protocols::Protocol::TLS13 {
                "N/A (TLS 1.3)".to_string()
            } else {
                render_optional_protocol_status(
                    p.protocol,
                    p.supported,
                    p.session_resumption_caching,
                    "Yes",
                    "No",
                )
            },
            "session_resumption_tickets_html": render_optional_protocol_status(
                p.protocol,
                p.supported,
                p.session_resumption_tickets,
                "Yes",
                "No",
            ),
            "heartbeat_html": render_heartbeat_status(p),
        })).collect::<Vec<_>>(),
        "vulnerabilities": results.vulnerabilities.iter().map(|v| json!({
            "finding_id": v.finding_id(),
            "vuln_type": format!("{:?}", v.vuln_type),
            "status": v.status_csv_value(),
            "confirmed": v.status() == crate::vulnerabilities::FindingStatus::ConfirmedVulnerable,
            "potential": v.status() == crate::vulnerabilities::FindingStatus::PotentialExposure,
            "not_executed": v.status() == crate::vulnerabilities::FindingStatus::NotExecuted,
            "detection_method": v.detection_method(),
            "confidence": v.confidence(),
            "vulnerable": v.vulnerable,
            "inconclusive": v.inconclusive,
            "severity": format!("{:?}", v.severity).to_lowercase(),
            "details": v.details,
        })).collect::<Vec<_>>(),
        "certificate_chain": results.certificate_chain.as_ref().and_then(|cert| {
            cert.chain.leaf().map(|leaf| json!({
                "subject": leaf.subject,
                "issuer": leaf.issuer,
                "serial_number": leaf.serial_number,
                "valid_from": leaf.not_before,
                "valid_to": leaf.not_after,
                "expires": leaf.expiry_countdown.as_deref().unwrap_or("N/A"),
                "is_ca": if leaf.is_ca { "Yes" } else { "No" },
                "signature_algorithm": leaf.signature_algorithm,
                "public_key_algorithm": leaf.public_key_algorithm,
                "public_key_size": leaf.public_key_size
                    .map(|size| size.to_string())
                    .unwrap_or_else(|| "N/A".to_string()),
                "rsa_exponent": leaf.rsa_exponent.as_deref().unwrap_or("N/A"),
                "sans": if leaf.san.is_empty() { "N/A".to_string() } else { leaf.san.join("; ") },
                "fingerprint_sha256": leaf.fingerprint_sha256.as_deref().unwrap_or("N/A"),
                "certificate_transparency": leaf
                    .certificate_transparency
                    .as_deref()
                    .unwrap_or("N/A"),
                "validation_valid": cert.validation.valid,
                "validation_hostname_match": cert.validation.hostname_match,
                "validation_trust_chain_valid": cert.validation.trust_chain_valid,
                "validation_not_expired": cert.validation.not_expired,
            }))
        }),
        "revocation": results.certificate_chain.as_ref().and_then(|cert| {
            cert.revocation.as_ref().map(|revocation| json!({
                "status": format!("{:?}", revocation.status),
                "method": format!("{:?}", revocation.method),
                "details": revocation.details,
                // Unknown, not "false", when no handshake reported stapling.
                "ocsp_stapling": revocation
                    .ocsp_stapling_details
                    .as_ref()
                    .map_or("N/A".to_string(), |details| {
                        details.stapled_response_present.to_string()
                    }),
                "must_staple": revocation.must_staple,
                "ocsp_stapling_supported": revocation
                    .ocsp_stapling_details
                    .as_ref()
                    .map(|details| details.stapling_supported)
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "N/A".to_string()),
                "ocsp_stapling_present": revocation
                    .ocsp_stapling_details
                    .as_ref()
                    .map(|details| details.stapled_response_present)
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "N/A".to_string()),
                "ocsp_stapling_valid": revocation
                    .ocsp_stapling_details
                    .as_ref()
                    .and_then(|details| details.stapled_response_valid)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "N/A".to_string()),
                "ocsp_stapling_details": revocation
                    .ocsp_stapling_details
                    .as_ref()
                    .map(|details| details.details.clone())
                    .unwrap_or_else(|| "N/A".to_string()),
            }))
        }),
        "cdn_detection": results.cdn_detection().map(|cdn| json!({
            "is_cdn": cdn.is_cdn,
            "cdn_provider": cdn.cdn_provider.as_deref().unwrap_or("N/A"),
            "confidence": format!("{:.2}", cdn.confidence),
            "indicators": if cdn.indicators.is_empty() {
                "N/A".to_string()
            } else {
                cdn.indicators.join("; ")
            },
        })),
        "pqc_tables": certificate_validation_tables(results)
            .iter()
            .chain(&cipher_tables(results))
            .chain(&http_tables(results))
            .chain(&pqc_tables(results))
            .chain(&tls_detail_tables(results))
            .chain(&mail_security_tables(results))
            .chain(&ech_tables(results))
            .chain(&delegated_credential_tables(results))
            .chain(&multi_ip_tables(results))
            .chain(&scan_warnings_table(results))
            .map(table_json)
            .collect::<Vec<_>>(),
        "load_balancer_info": results.load_balancer_info().map(|load_balancer| json!({
            "detected": load_balancer.detected,
            "lb_type": load_balancer.lb_type.as_deref().unwrap_or("N/A"),
            "sticky_sessions": load_balancer.sticky_sessions,
            "indicators": if load_balancer.indicators.is_empty() {
                "N/A".to_string()
            } else {
                load_balancer.indicators.join("; ")
            },
        })),
    });

    let html = handlebars.render_template(HTML_TEMPLATE, &data)?;
    Ok(html)
}

/// Template data for one PQC table. Every value is plain text: the template
/// renders it with `{{...}}`, so Handlebars HTML-escapes server-controlled
/// names, details and recommendations.
fn table_json(table: &ReportTable) -> serde_json::Value {
    json!({
        "title": table.title,
        "subsection": table.subsection,
        "key_value": table.key_value,
        "headers": table.headers,
        "rows": table.rows,
        "fields": if table.key_value {
            table
                .rows
                .iter()
                .map(|row| json!({ "field": row[0], "value": row[1] }))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        },
    })
}

fn render_optional_protocol_status(
    protocol: crate::protocols::Protocol,
    protocol_supported: bool,
    value: Option<bool>,
    true_label: &str,
    false_label: &str,
) -> String {
    match value {
        Some(true) => format!("<span class=\"status-success\">{}</span>", true_label),
        Some(false) => format!("<span class=\"status-fail\">{}</span>", false_label),
        None if protocol.has_tls_extension_features() && protocol_supported => {
            "<span class=\"status-warn\">Inconclusive</span>".to_string()
        }
        None => "-".to_string(),
    }
}

/// Heartbeat extension column: offering it is the Heartbleed attack surface,
/// so "Yes" is a warning; `null` on an offered TLS protocol is
/// "Inconclusive", as in the terminal.
fn render_heartbeat_status(protocol: &crate::protocols::ProtocolTestResult) -> String {
    match protocol.heartbeat_enabled {
        Some(true) => "<span class=\"status-warn\">Yes</span>".to_string(),
        Some(false) => "<span class=\"status-success\">No</span>".to_string(),
        None if protocol.supported && protocol.protocol == crate::protocols::Protocol::TLS13 => {
            crate::output::scanner_formatter::TLS13_HEARTBEAT_STATUS.to_string()
        }
        None if protocol.supported && protocol.protocol.has_tls_extension_features() => {
            "<span class=\"status-warn\">Inconclusive</span>".to_string()
        }
        None => "-".to_string(),
    }
}

/// Write HTML report to file
pub fn write_html_file(results: &ScanResults, path: &str) -> Result<()> {
    let html = generate_html_report(results)?;
    std::fs::write(path, html)?;
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::{
        OcspStaplingResult, RevocationMethod, RevocationResult, RevocationStatus,
    };
    use crate::certificates::{
        parser::CertificateChain, parser::CertificateInfo, validator::ValidationResult,
    };
    use crate::fingerprint::{CdnDetection, LoadBalancerInfo};
    use crate::rating::{Grade, RatingResult};
    use crate::scanner::{AdvancedResults, RatingResults};
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};

    #[test]
    fn html_header_names_the_starttls_protocol() {
        let mut results = crate::scanner::ScanResults {
            target: "mail.example:25".to_string(),
            ..Default::default()
        };
        let html = generate_html_report(&results).expect("HTML should render");
        assert!(
            html.contains("<div>Target: mail.example:25 | Scan Time:"),
            "{html}"
        );
        results.scan_metadata.starttls_protocol = Some("smtp".to_string());
        let html = generate_html_report(&results).expect("HTML should render");
        assert!(
            html.contains("<div>Target: mail.example:25 | STARTTLS: smtp | Scan Time:"),
            "{html}"
        );
    }

    #[test]
    fn html_lists_certificate_issues_and_platform_trust() {
        let html = generate_html_report(
            &crate::output::certificate_tables::tests::untrusted_certificate_results(),
        )
        .expect("HTML should render");
        assert!(html.contains("<h2>Certificate Issues</h2>"), "{html}");
        assert!(html.contains("<td>SelfSigned</td>"), "{html}");
        assert!(
            html.contains("<td>Certificate is self-signed</td>"),
            "{html}"
        );
        assert!(html.contains("<h2>Platform Trust</h2>"), "{html}");
        assert!(
            html.contains("<td>not trusted by Microsoft Windows</td>"),
            "{html}"
        );
    }

    #[test]
    fn html_lists_fingerprints_alpn_intolerance_signatures_and_client_cas() {
        let html = generate_html_report(&crate::output::tls_detail_tables::tests::detail_results())
            .expect("HTML should render");
        for title in [
            "<h2>TLS Fingerprints</h2>",
            "<h2>ALPN Protocol Negotiation</h2>",
            "<h2>TLS Intolerance</h2>",
            "<h2>DH Prime Check</h2>",
            "<h2>Signature Algorithms</h2>",
            "<h2>Client Certificate CAs</h2>",
        ] {
            assert!(html.contains(title), "missing {title}");
        }
        assert!(html.contains("ja3shash"));
        assert!(html.contains("jarmhash"));
    }

    #[test]
    fn quic_feature_cells_are_not_applicable_not_inconclusive() {
        use crate::protocols::Protocol;
        assert_eq!(
            render_optional_protocol_status(Protocol::QUIC, true, None, "Yes", "No"),
            "-"
        );
        assert!(
            render_optional_protocol_status(Protocol::TLS12, true, None, "Yes", "No")
                .contains("Inconclusive")
        );
    }

    #[test]
    fn tls13_secure_renegotiation_cell_is_not_applicable() {
        use crate::protocols::{Protocol, ProtocolTestResult};
        let results = ScanResults {
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS13,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: Some(false),
                session_resumption_caching: Some(false),
                session_resumption_tickets: Some(false),
                secure_renegotiation: None,
            }],
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("TLS 1.3"));
        assert!(!html.contains("Inconclusive"), "{html}");
        // Secure renegotiation and session-ID caching both say "N/A", as
        // in the terminal and CSV, not "-" (no data).
        assert_eq!(html.matches("<td>N/A (TLS 1.3)</td>").count(), 2, "{html}");
    }

    #[test]
    fn unsupported_tls13_has_no_renegotiation_status() {
        use crate::protocols::{Protocol, ProtocolTestResult};
        let results = ScanResults {
            protocols: vec![ProtocolTestResult {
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
            }],
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("test assertion should succeed");
        // Only session-ID caching says "N/A": an unsupported TLS 1.3 has no
        // renegotiation status to report, so that cell is "-".
        assert_eq!(html.matches("<td>N/A (TLS 1.3)</td>").count(), 1, "{html}");
        assert!(html.contains("<td>-</td>"), "{html}");
    }

    fn scan_results() -> ScanResults {
        ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        }
    }

    fn rating_results(grade: Grade, score: u8) -> RatingResults {
        RatingResults {
            ssl_rating: Some(RatingResult {
                grade,
                score,
                certificate_score: score,
                protocol_score: score,
                key_exchange_score: score,
                cipher_strength_score: score,
                warnings: Vec::new(),
            }),
        }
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
    fn test_html_lists_accepted_cipher_suites() {
        let html = generate_html_report(&cipher_results()).expect("html renders");
        assert!(html.contains("<h2>Cipher Suites</h2>"));
        assert!(html.contains("<td>TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</td>"));
        assert!(html.contains("<h3>Cipher Order</h3>"));
    }

    #[test]
    fn test_html_keeps_undetermined_cipher_order_apart_from_client_order() {
        let mut results = cipher_results();
        let summary = results
            .ciphers
            .get_mut(&crate::protocols::Protocol::TLS12)
            .expect("TLS 1.2 summary");
        summary.server_ordered = false;
        summary.cipher_order = crate::ciphers::tester::CipherOrder::Undetermined;
        summary.preferred_cipher = None;
        let html = generate_html_report(&results).expect("html renders");
        assert!(html.contains("<td>Undetermined</td>"));
        assert!(!html.contains("<td>No</td>"));
    }

    #[test]
    fn test_html_lists_http_headers_and_client_simulation() {
        let results = ScanResults {
            http: Some(crate::scanner::HttpResults {
                http_headers: Some(crate::http::tester::HeaderAnalysisResult {
                    headers: Default::default(),
                    issues: Vec::new(),
                    score: 90,
                    grade: crate::http::tester::SecurityGrade::A,
                    hsts_analysis: None,
                    hsts_preload: None,
                    hpkp_analysis: None,
                    cookie_analysis: None,
                    datetime_check: None,
                    banner_detection: None,
                    reverse_proxy_detection: None,
                    http_status_code: None,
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
                    server_hostname: None,
                }),
            }),
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("html renders");
        assert!(html.contains("<h2>HTTP Security Headers</h2>"));
        assert!(html.contains("<tr><th>Score</th><td>90/100</td></tr>"));
        assert!(html.contains("HTTP Redirects"), "{html}");
        assert!(html.contains("<td>not https</td>"), "{html}");
    }

    #[test]
    fn test_html_lists_observatory_tests_behind_the_header_score() {
        let mut results = crate::scanner::test_support::http_scan(
            95,
            &[(
                "subresource-integrity",
                "sri-not-implemented-but-external-scripts-loaded-securely",
            )],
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
            .modifier = -5;
        let html = generate_html_report(&results).expect("html renders");
        assert!(html.contains("<h3>Observatory Tests</h3>"), "{html}");
        assert!(html.contains(
            "<tr><td>subresource-integrity</td><td>sri-not-implemented-but-external-scripts-loaded-securely</td><td>-5</td></tr>"
        ), "{html}");
    }

    #[test]
    fn test_html_lists_scanned_addresses_and_inconsistencies() {
        let html = generate_html_report(&crate::output::multi_ip_tables::tests::multi_ip_results())
            .expect("html renders");
        assert!(html.contains("<h2>Scanned Addresses</h2>"), "{html}");
        assert!(html.contains("<h3>Address Inconsistencies</h3>"), "{html}");
        assert!(html.contains("<td>connection refused</td>"), "{html}");
    }

    #[test]
    fn test_html_lists_scan_warnings() {
        let html = generate_html_report(&crate::output::tls_detail_tables::tests::warned_results())
            .expect("html renders");
        assert!(html.contains("<h2>Scan Warnings</h2>"), "{html}");
        assert!(html.contains("<td>Cipher list incomplete</td>"), "{html}");
    }

    #[test]
    fn test_html_rating_lists_escaped_warnings() {
        let mut rating = rating_results(Grade::F, 19);
        rating.ssl_rating.as_mut().expect("rating").warnings =
            vec!["Only RC4 cipher suites supported - grade F <b>".to_string()];
        let results = ScanResults {
            rating: Some(rating),
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("html renders");
        assert!(html.contains("<h3>Rating Warnings</h3>"));
        assert!(html.contains(
            "<li class=\"status-warn\">Only RC4 cipher suites supported - grade F &lt;b&gt;</li>"
        ));

        let clean = ScanResults {
            rating: Some(rating_results(Grade::A, 90)),
            ..scan_results()
        };
        assert!(
            !generate_html_report(&clean)
                .expect("html renders")
                .contains("Rating Warnings")
        );
    }

    #[test]
    fn test_html_generation() {
        let results = ScanResults {
            scan_time_ms: 5000,
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("CipherRun Security Scan Report"));
        assert!(html.contains("example.com:443"));
    }

    #[test]
    fn test_html_generation_includes_certificate_section() {
        let mut results = ScanResults {
            scan_time_ms: 5000,
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: CertificateChain {
                    certificates: vec![CertificateInfo {
                        subject: "CN=example.com".to_string(),
                        issuer: "CN=Test CA".to_string(),
                        serial_number: "01AB".to_string(),
                        not_before: "2026-01-01".to_string(),
                        not_after: "2027-01-01".to_string(),
                        expiry_countdown: Some("expires in 1 year".to_string()),
                        signature_algorithm: "sha256WithRSAEncryption".to_string(),
                        public_key_algorithm: "RSA".to_string(),
                        public_key_size: Some(2048),
                        rsa_exponent: Some("e 65537".to_string()),
                        san: vec!["example.com".to_string(), "www.example.com".to_string()],
                        is_ca: false,
                        key_usage: vec![],
                        extended_key_usage: vec![],
                        extended_validation: false,
                        ev_oids: vec![],
                        pin_sha256: None,
                        fingerprint_sha256: Some("AA:BB".to_string()),
                        debian_weak_key: None,
                        aia_url: None,
                        certificate_transparency: Some("Yes (certificate)".to_string()),
                        der_bytes: vec![],
                    }],
                    chain_length: 1,
                    chain_size_bytes: 1,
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
                    details: "OCSP check via https://ocsp.example.com".to_string(),
                    ocsp_stapling: true,
                    ocsp_stapling_details: None,
                    must_staple: false,
                }),
            }),
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("<h2>Certificate</h2>"));
        assert!(html.contains("Certificate Authority"));
        assert!(html.contains("expires in 1 year"));
        assert!(html.contains("<h2>Revocation</h2>"));
        assert!(html.contains("OCSP"));
        assert!(html.contains("OCSP check via https://ocsp.example.com"));
        assert!(html.contains("<tr><th>Stapling Supported</th><td>N/A</td></tr>"));
        assert!(html.contains("<tr><th>Stapled Response Present</th><td>N/A</td></tr>"));
        // No stapling evidence: unknown, not the default `false`.
        assert!(html.contains("<tr><th>OCSP Stapling</th><td>N/A</td></tr>"));

        {
            let certificate = results.certificate_chain.as_mut().unwrap();
            certificate.chain.certificates[0].public_key_size = None;
            certificate
                .revocation
                .as_mut()
                .unwrap()
                .ocsp_stapling_details = Some(OcspStaplingResult {
                stapling_supported: true,
                stapled_response_present: false,
                stapled_response_valid: None,
                details: "Stapled response was absent".to_string(),
            });
        }
        let html =
            generate_html_report(&results).expect("report with stapling details should render");
        assert!(html.contains("<tr><th>Public Key</th><td>RSA N/A</td></tr>"));
        assert!(html.contains("<tr><th>Stapling Supported</th><td>true</td></tr>"));
        assert!(html.contains("<tr><th>Stapled Response Present</th><td>false</td></tr>"));
        assert!(html.contains("<tr><th>OCSP Stapling</th><td>false</td></tr>"));
        assert!(html.contains("<tr><th>Stapled Response Valid</th><td>N/A</td></tr>"));
        assert!(html.contains("Stapled response was absent"));

        results
            .certificate_chain
            .as_mut()
            .unwrap()
            .revocation
            .as_mut()
            .unwrap()
            .ocsp_stapling_details
            .as_mut()
            .unwrap()
            .stapled_response_valid = Some(true);
        let html = generate_html_report(&results).expect("valid stapling status should render");
        assert!(html.contains("<tr><th>Stapled Response Valid</th><td>true</td></tr>"));
    }

    #[test]
    fn test_html_generation_includes_fingerprint_sections() {
        let mut results = ScanResults {
            scan_time_ms: 5000,
            advanced: Some(AdvancedResults {
                cdn_detection: Some(CdnDetection {
                    is_cdn: true,
                    cdn_provider: Some("Cloudflare".to_string()),
                    confidence: 0.95,
                    indicators: vec!["cf-ray".to_string()],
                }),
                load_balancer_info: Some(LoadBalancerInfo {
                    detected: true,
                    lb_type: Some("AWS ALB".to_string()),
                    sticky_sessions: true,
                    indicators: vec!["sticky sessions".to_string()],
                }),
                ..Default::default()
            }),
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("<h2>CDN Detection</h2>"));
        assert!(html.contains("<h2>Load Balancer</h2>"));
        assert!(html.contains("Cloudflare"));
        assert!(html.contains("AWS ALB"));

        let advanced = results.advanced.as_mut().unwrap();
        advanced.cdn_detection.as_mut().unwrap().indicators.clear();
        advanced
            .load_balancer_info
            .as_mut()
            .unwrap()
            .indicators
            .clear();
        let html = generate_html_report(&results).expect("empty indicators should render");
        assert!(html.contains("<tr><th>Indicators</th><td>N/A</td></tr>"));
    }

    #[test]
    fn test_html_grade_class_red_for_trust_and_mismatch_grades() {
        // Grades T (certificate not trusted) and M (hostname mismatch) are failure
        // grades and must render with a red grade-box class, matching Grade::color()
        // (F/T/M -> red). Previously the CSS only coloured F, leaving T/M unstyled.
        for (grade, expected_class) in [(Grade::T, "grade-T"), (Grade::M, "grade-M")] {
            let results = ScanResults {
                rating: Some(rating_results(grade, 0)),
                ..scan_results()
            };
            let html = generate_html_report(&results).expect("test assertion should succeed");
            assert!(
                html.contains(expected_class),
                "grade {grade:?} must emit class {expected_class}"
            );
        }
    }

    #[test]
    fn test_html_grade_class_formatting() {
        let results = ScanResults {
            scan_time_ms: 10,
            rating: Some(rating_results(Grade::APlus, 95)),
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("grade-A-plus"));
        assert!(html.contains(">A+<"));

        let results = ScanResults {
            rating: Some(rating_results(Grade::AMinus, 80)),
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("A- grade report should render");
        assert!(html.contains("grade-A-minus"));
    }

    #[test]
    fn test_html_includes_vulnerabilities() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "Test detail".to_string(),
                cve: Some("CVE-2014-0160".to_string()),
                cwe: None,
                severity: Severity::High,
            }],
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("VULNERABLE"));
        assert!(html.contains("severity-high"));
        assert!(html.contains("Test detail"));
    }

    #[test]
    fn test_html_marks_checks_that_were_not_run() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult::not_executed(
                VulnerabilityType::ROBOT,
                "Not run: the target stopped answering during the scan",
            )],
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("report renders");
        assert!(html.contains("NOT EXECUTED"), "{html}");
        assert!(!html.contains("INCONCLUSIVE"));
    }

    #[test]
    fn test_html_distinguishes_potential_exposure() {
        let results = ScanResults {
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::BREACH,
                vulnerable: true,
                not_executed: false,
                inconclusive: true,
                details: "BREACH prerequisites observed".to_string(),
                cve: Some("CVE-2013-3587".to_string()),
                cwe: Some("CWE-200".to_string()),
                severity: Severity::Medium,
            }],
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("POTENTIAL EXPOSURE"));
        assert!(!html.contains(">VULNERABLE<"));
    }

    #[test]
    fn test_html_protocol_none_is_inconclusive() {
        let results = ScanResults {
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::TLS12,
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
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("Inconclusive"));
    }

    #[test]
    fn test_html_inconclusive_protocol_not_rendered_as_not_supported() {
        let results = ScanResults {
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::TLS10,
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
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("Inconclusive"));
        assert!(
            !html.contains("Not Supported"),
            "an inconclusive protocol must not be rendered as a definitive Not Supported"
        );
    }

    #[test]
    fn test_html_protocol_optional_statuses_render_supported_and_unsupported() {
        let results = ScanResults {
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::TLS12,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: Some(false),
                session_resumption_tickets: Some(true),
                secure_renegotiation: Some(true),
            }],
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("protocol statuses should render");
        assert!(html.contains("status-success\">Supported</span>"));
        assert!(html.contains("status-fail\">No</span>"));
        assert!(!html.contains("IDs empty"));
        assert!(html.contains("status-success\">Yes</span>"));
    }

    /// TLS 1.3 has no session-ID caching: its null value reads N/A, not
    /// Inconclusive, like the terminal.
    #[test]
    fn test_html_tls13_session_id_caching_is_not_applicable() {
        let results = ScanResults {
            protocols: vec![crate::protocols::ProtocolTestResult {
                protocol: crate::protocols::Protocol::TLS13,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: Some(false),
                session_resumption_caching: None,
                session_resumption_tickets: Some(true),
                secure_renegotiation: None,
            }],
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("TLS 1.3 statuses should render");
        assert!(html.contains("N/A (TLS 1.3)"), "{html}");
        assert!(!html.contains("Inconclusive"), "{html}");
    }

    #[test]
    fn test_html_protocol_rows_show_the_heartbeat_extension() {
        let row = |protocol, supported, heartbeat_enabled| crate::protocols::ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        use crate::protocols::Protocol;
        let results = ScanResults {
            protocols: vec![
                row(Protocol::TLS10, false, None),
                row(Protocol::TLS11, true, Some(false)),
                row(Protocol::TLS12, true, Some(true)),
                row(Protocol::SSLv3, true, None),
                row(Protocol::TLS13, true, None),
            ],
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("protocol rows render");
        assert!(html.contains("<th>Heartbeat Extension</th>"), "{html}");
        for cell in [
            "<td>-</td>\n                    </tr>",
            "<td><span class=\"status-success\">No</span></td>\n                    </tr>",
            "<td><span class=\"status-warn\">Yes</span></td>\n                    </tr>",
            "<td><span class=\"status-warn\">Inconclusive</span></td>\n                    </tr>",
            // TLS 1.3 answers heartbeat in the encrypted EncryptedExtensions.
            "<td>Not visible (encrypted in TLS 1.3)</td>\n                    </tr>",
        ] {
            assert!(html.contains(cell), "missing {cell}: {html}");
        }
    }

    #[test]
    fn test_write_html_file_round_trip() {
        let results = ScanResults {
            scan_time_ms: 1,
            ..scan_results()
        };
        let path = std::env::temp_dir().join("cipherrun-report.html");
        write_html_file(&results, path.to_str().unwrap()).expect("write should succeed");
        let contents = std::fs::read_to_string(&path).expect("read should succeed");
        assert!(contents.contains("CipherRun Security Scan Report"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_html_omits_vulnerabilities_when_empty() {
        let results = ScanResults {
            scan_time_ms: 1,
            vulnerabilities: Vec::new(),
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(!html.contains("<h2>Vulnerabilities</h2>"));
    }

    #[test]
    fn test_html_includes_protocol_section_even_when_empty() {
        let results = ScanResults {
            scan_time_ms: 1,
            protocols: Vec::new(),
            ..scan_results()
        };

        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("<h2>Supported Protocols</h2>"));
    }

    #[test]
    fn test_html_contains_head_and_body() {
        let results = ScanResults {
            scan_time_ms: 1,
            ..scan_results()
        };
        let html = generate_html_report(&results).expect("test assertion should succeed");
        assert!(html.contains("<head>"));
        assert!(html.contains("<body>"));
    }
    #[test]
    fn test_html_includes_pqc_sections_and_escapes_server_text() {
        use crate::output::pqc_tables::tests::{HOSTILE, full_pqc_results};
        let html = generate_html_report(&full_pqc_results()).expect("pqc report should render");
        assert!(html.contains("<h2>Key Exchange Groups</h2>"));
        assert!(
            html.contains("<th>Group</th><th>Type</th><th>Post-Quantum</th><th>Supported</th>")
        );
        assert!(html.contains(
            "<tr><td>X25519MLKEM768</td><td>Post-quantum</td><td>Yes</td><td>Yes</td></tr>"
        ));
        assert!(html.contains("<h2>Post-Quantum Readiness</h2>"));
        assert!(html.contains("<tr><th>Score</th><td>70/100</td></tr>"));
        assert!(html.contains("<tr><th>HNDL Risk</th><td>Yes</td></tr>"));
        assert!(html.contains("<h3>PQC Migration Roadmap</h3>"));
        assert!(html.contains("<tr><td>2</td><td>HIGH</td><td>Deploy X25519MLKEM768 hybrid key exchange</td><td>0-6 months</td><td>Configure X25519MLKEM768 as preferred key share</td></tr>"));
        assert!(html.contains("<h3>ClientHello Tolerance Probes</h3>"));
        assert!(html.contains("<h3>ML-DSA Size Thresholds</h3>"));
        assert!(html.contains("<h3>DNSSEC</h3>"));
        assert!(html.contains("<h2>Sibling Hosts</h2>"));
        assert!(html.contains("<td>www.example.com</td>"));
        // B -> must be escaped too: the arrow's '>' is plain text.
        assert!(html.contains("2400 B -&gt; 11000 B (+358.3%)"));
        // Server-controlled text never reaches the page as markup.
        assert!(!html.contains("<script>"));
        assert!(!html.contains(HOSTILE));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        // Report order is fixed.
        let groups = html.find("<h2>Key Exchange Groups</h2>").unwrap();
        let readiness = html.find("<h2>Post-Quantum Readiness</h2>").unwrap();
        let siblings = html.find("<h2>Sibling Hosts</h2>").unwrap();
        assert!(groups < readiness && readiness < siblings);
    }

    #[test]
    fn test_html_omits_pqc_sections_when_not_measured() {
        let html = generate_html_report(&scan_results()).expect("report should render");
        assert!(!html.contains("Key Exchange Groups"));
        assert!(!html.contains("Post-Quantum Readiness"));
        assert!(!html.contains("Sibling Hosts"));
    }
}
