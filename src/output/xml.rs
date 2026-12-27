// XML Output Format

use crate::Result;
use crate::scanner::ScanResults;

pub fn generate_xml_report(results: &ScanResults) -> Result<String> {
    let mut xml = String::new();

    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<document title=\"CipherRun Scan Results\">\n");

    // Target info
    xml.push_str(&format!(
        "  <target>{}</target>\n",
        escape_xml(&results.target)
    ));
    if let Some(starttls) = &results.scan_metadata.starttls_protocol {
        xml.push_str(&format!(
            "  <starttls_protocol>{}</starttls_protocol>\n",
            escape_xml(starttls)
        ));
    }
    xml.push_str(&format!(
        "  <scantime_ms>{}</scantime_ms>\n",
        results.scan_time_ms
    ));

    // Protocols
    write_protocols_block(&mut xml, &results.protocols);

    // Accepted cipher suites per protocol, with the same field names as the
    // JSON `ciphers` object (protocols come out in sorted key order).
    if !results.ciphers.is_empty() {
        write_serde_section(&mut xml, "ciphers", &results.ciphers)?;
    }

    // Vulnerabilities
    write_vulnerabilities_block(&mut xml, &results.vulnerabilities);

    // Certificate
    if let Some(cert_data) = &results.certificate_chain {
        xml.push_str("  <certificate>\n");
        if let Some(leaf) = cert_data.chain.leaf() {
            xml.push_str(&format!(
                "    <subject>{}</subject>\n",
                escape_xml(&leaf.subject)
            ));
            xml.push_str(&format!(
                "    <issuer>{}</issuer>\n",
                escape_xml(&leaf.issuer)
            ));
            xml.push_str(&format!(
                "    <serial>{}</serial>\n",
                escape_xml(&leaf.serial_number)
            ));
            xml.push_str(&format!(
                "    <valid_from>{}</valid_from>\n",
                escape_xml(&leaf.not_before)
            ));
            xml.push_str(&format!(
                "    <valid_to>{}</valid_to>\n",
                escape_xml(&leaf.not_after)
            ));
            if let Some(ref countdown) = leaf.expiry_countdown {
                xml.push_str(&format!(
                    "    <expires>{}</expires>\n",
                    escape_xml(countdown)
                ));
            }
            xml.push_str(&format!(
                "    <signature_algorithm>{}</signature_algorithm>\n",
                escape_xml(&leaf.signature_algorithm)
            ));
            xml.push_str(&format!("    <is_ca>{}</is_ca>\n", leaf.is_ca));
            xml.push_str(&format!(
                "    <public_key_algorithm>{}</public_key_algorithm>\n",
                escape_xml(&leaf.public_key_algorithm)
            ));
            if let Some(key_size) = leaf.public_key_size {
                xml.push_str(&format!(
                    "    <public_key_size>{}</public_key_size>\n",
                    key_size
                ));
            }
            if let Some(ref exponent) = leaf.rsa_exponent {
                xml.push_str(&format!(
                    "    <rsa_exponent>{}</rsa_exponent>\n",
                    escape_xml(exponent)
                ));
            }
            if !leaf.san.is_empty() {
                xml.push_str("    <sans>\n");
                for san in &leaf.san {
                    xml.push_str(&format!("      <san>{}</san>\n", escape_xml(san)));
                }
                xml.push_str("    </sans>\n");
            }
            if !leaf.key_usage.is_empty() {
                xml.push_str("    <key_usage>\n");
                for usage in &leaf.key_usage {
                    xml.push_str(&format!("      <usage>{}</usage>\n", escape_xml(usage)));
                }
                xml.push_str("    </key_usage>\n");
            }
            if !leaf.extended_key_usage.is_empty() {
                xml.push_str("    <extended_key_usage>\n");
                for usage in &leaf.extended_key_usage {
                    xml.push_str(&format!("      <usage>{}</usage>\n", escape_xml(usage)));
                }
                xml.push_str("    </extended_key_usage>\n");
            }
            if !leaf.ev_oids.is_empty() {
                xml.push_str("    <ev_oids>\n");
                for oid in &leaf.ev_oids {
                    xml.push_str(&format!("      <oid>{}</oid>\n", escape_xml(oid)));
                }
                xml.push_str("    </ev_oids>\n");
            }
            if let Some(ref fingerprint) = leaf.fingerprint_sha256 {
                xml.push_str(&format!(
                    "    <fingerprint_sha256>{}</fingerprint_sha256>\n",
                    escape_xml(fingerprint)
                ));
            }
            if let Some(ref pin) = leaf.pin_sha256 {
                xml.push_str(&format!(
                    "    <pin_sha256>{}</pin_sha256>\n",
                    escape_xml(pin)
                ));
            }
            xml.push_str(&format!(
                "    <extended_validation>{}</extended_validation>\n",
                leaf.extended_validation
            ));
            if let Some(debian_weak_key) = leaf.debian_weak_key {
                xml.push_str(&format!(
                    "    <debian_weak_key>{}</debian_weak_key>\n",
                    debian_weak_key
                ));
            }
            if let Some(ref aia_url) = leaf.aia_url {
                xml.push_str(&format!("    <aia_url>{}</aia_url>\n", escape_xml(aia_url)));
            }
            if let Some(ref ct) = leaf.certificate_transparency {
                xml.push_str(&format!(
                    "    <certificate_transparency>{}</certificate_transparency>\n",
                    escape_xml(ct)
                ));
            }
        }
        xml.push_str(&format!(
            "    <valid>{}</valid>\n",
            cert_data.validation.valid
        ));
        // Hostname, trust chain, expiry, issues and platform trust, with the
        // JSON report's field names.
        write_json_value(
            &mut xml,
            "validation",
            &serde_json::to_value(&cert_data.validation)?,
            2,
        );
        if let Some(revocation) = &cert_data.revocation {
            xml.push_str("    <revocation>\n");
            xml.push_str(&format!("      <status>{:?}</status>\n", revocation.status));
            xml.push_str(&format!("      <method>{:?}</method>\n", revocation.method));
            xml.push_str(&format!(
                "      <details>{}</details>\n",
                escape_xml(&revocation.details)
            ));
            xml.push_str(&format!(
                "      <ocsp_stapling>{}</ocsp_stapling>\n",
                revocation.ocsp_stapling
            ));
            xml.push_str(&format!(
                "      <must_staple>{}</must_staple>\n",
                revocation.must_staple
            ));
            if let Some(stapling) = &revocation.ocsp_stapling_details {
                xml.push_str("      <ocsp_stapling_details>\n");
                xml.push_str(&format!(
                    "        <stapling_supported>{}</stapling_supported>\n",
                    stapling.stapling_supported
                ));
                xml.push_str(&format!(
                    "        <stapled_response_present>{}</stapled_response_present>\n",
                    stapling.stapled_response_present
                ));
                if let Some(valid) = stapling.stapled_response_valid {
                    xml.push_str(&format!(
                        "        <stapled_response_valid>{}</stapled_response_valid>\n",
                        valid
                    ));
                }
                xml.push_str(&format!(
                    "        <details>{}</details>\n",
                    escape_xml(&stapling.details)
                ));
                xml.push_str("      </ocsp_stapling_details>\n");
            }
            xml.push_str("    </revocation>\n");
        }
        if let Some(sct_delivery) = &cert_data.sct_delivery {
            write_json_value(
                &mut xml,
                "sct_delivery",
                &serde_json::to_value(sct_delivery)?,
                2,
            );
        }
        xml.push_str("  </certificate>\n");
    }

    // Chains served for other key types, as JSON names them; the DER of
    // each certificate stays in the JSON report only.
    if !results.additional_certificate_chains.is_empty() {
        let mut chains = serde_json::to_value(&results.additional_certificate_chains)?;
        for certificate in chains
            .as_array_mut()
            .into_iter()
            .flatten()
            .filter_map(|chain| chain.pointer_mut("/chain/certificates"))
            .filter_map(serde_json::Value::as_array_mut)
            .flatten()
        {
            strip_keys(certificate, &["der_bytes"]);
        }
        write_json_value(&mut xml, "additional_certificate_chains", &chains, 1);
    }
    write_unprobed_key_types(&mut xml, &results.unprobed_certificate_key_types, 1);

    // Rating
    if let Some(rating) = results.ssl_rating() {
        xml.push_str("  <rating>\n");
        xml.push_str(&format!("    <grade>{}</grade>\n", rating.grade));
        xml.push_str(&format!("    <score>{}</score>\n", rating.score));
        xml.push_str(&format!(
            "    <certificate_score>{}</certificate_score>\n    <protocol_score>{}</protocol_score>\n    <key_exchange_score>{}</key_exchange_score>\n    <cipher_strength_score>{}</cipher_strength_score>\n",
            rating.certificate_score,
            rating.protocol_score,
            rating.key_exchange_score,
            rating.cipher_strength_score
        ));
        // The warnings carry the reason for a capped or failed grade (for
        // example "Only RC4 cipher suites supported - grade F").
        if !rating.warnings.is_empty() {
            xml.push_str("    <warnings>\n");
            for warning in &rating.warnings {
                xml.push_str(&format!(
                    "      <warning>{}</warning>\n",
                    escape_xml(warning)
                ));
            }
            xml.push_str("    </warnings>\n");
        }
        xml.push_str("  </rating>\n");
    }

    if let Some(cdn) = results.cdn_detection() {
        xml.push_str("  <cdn_detection>\n");
        xml.push_str(&format!("    <is_cdn>{}</is_cdn>\n", cdn.is_cdn));
        if let Some(provider) = &cdn.cdn_provider {
            xml.push_str(&format!(
                "    <provider>{}</provider>\n",
                escape_xml(provider)
            ));
        }
        xml.push_str(&format!(
            "    <confidence>{}</confidence>\n",
            cdn.confidence
        ));
        if !cdn.indicators.is_empty() {
            xml.push_str("    <indicators>\n");
            for indicator in &cdn.indicators {
                xml.push_str(&format!(
                    "      <indicator>{}</indicator>\n",
                    escape_xml(indicator)
                ));
            }
            xml.push_str("    </indicators>\n");
        }
        xml.push_str("  </cdn_detection>\n");
    }

    if let Some(load_balancer) = results.load_balancer_info() {
        xml.push_str("  <load_balancer_info>\n");
        xml.push_str(&format!(
            "    <detected>{}</detected>\n",
            load_balancer.detected
        ));
        if let Some(lb_type) = &load_balancer.lb_type {
            xml.push_str(&format!("    <type>{}</type>\n", escape_xml(lb_type)));
        }
        xml.push_str(&format!(
            "    <sticky_sessions>{}</sticky_sessions>\n",
            load_balancer.sticky_sessions
        ));
        if !load_balancer.indicators.is_empty() {
            xml.push_str("    <indicators>\n");
            for indicator in &load_balancer.indicators {
                xml.push_str(&format!(
                    "      <indicator>{}</indicator>\n",
                    escape_xml(indicator)
                ));
            }
            xml.push_str("    </indicators>\n");
        }
        xml.push_str("  </load_balancer_info>\n");
    }

    if let Some(groups) = results.key_exchange_groups() {
        write_serde_section(&mut xml, "key_exchange_groups", groups)?;
    }

    if let Some(chain) = results
        .http_headers()
        .map(|headers| &headers.redirect_chain)
        .filter(|chain| !chain.is_empty())
    {
        write_serde_section(&mut xml, "http_redirect_chain", chain)?;
    }

    if let Some(preload) = results
        .http_headers()
        .and_then(|headers| headers.hsts_preload.as_ref())
    {
        write_serde_section(&mut xml, "hsts_preload", preload)?;
    }

    if let Some(pqc) = results.pqc_readiness() {
        write_serde_section(&mut xml, "pqc_readiness", pqc)?;
    }
    write_detail_sections(&mut xml, results)?;
    if let Some(mail) = &results.mail_security {
        write_serde_section(&mut xml, "mail_security", mail)?;
    }
    if let Some(ech) = &results.ech {
        write_serde_section(&mut xml, "ech", ech)?;
    }
    if let Some(credential) = &results.delegated_credential {
        write_serde_section(&mut xml, "delegated_credential", credential)?;
    }
    write_scanned_addresses(&mut xml, results);
    if let Some(inconsistencies) = results
        .scan_metadata
        .inconsistencies
        .as_ref()
        .filter(|list| !list.is_empty())
    {
        // Written by hand: the generic plural rule would name each entry
        // `inconsistencie`.
        xml.push_str("  <inconsistencies>\n");
        for inconsistency in inconsistencies {
            write_json_value(
                &mut xml,
                "inconsistency",
                &serde_json::to_value(inconsistency)?,
                2,
            );
        }
        xml.push_str("  </inconsistencies>\n");
    }
    if !results.scan_metadata.human_warnings.is_empty() {
        write_serde_section(
            &mut xml,
            "scan_warnings",
            &results.scan_metadata.human_warnings,
        )?;
    }

    xml.push_str("</document>\n");

    Ok(xml)
}

/// Every address of a multi-IP scan with its grade and score, or the error
/// that stopped its scan, as the terminal, CSV and HTML "Scanned Addresses"
/// table and the JSON `scanned_ips` list them; nothing for a single-address
/// scan.
fn write_scanned_addresses(xml: &mut String, results: &ScanResults) {
    let scanned = &results.scan_metadata.scanned_ips;
    if scanned.is_empty() {
        return;
    }
    xml.push_str("  <scanned_addresses>\n");
    for address in scanned {
        xml.push_str(&format!(
            "    <scanned_address>\n      <ip>{}</ip>\n",
            address.ip
        ));
        if let Some(rating) = address.results.ssl_rating() {
            xml.push_str(&format!(
                "      <grade>{}</grade>\n      <score>{}</score>\n",
                escape_xml(&rating.grade.to_string()),
                rating.score
            ));
        }
        if let Some(error) = &address.error {
            xml.push_str(&format!("      <error>{}</error>\n", escape_xml(error)));
        }
        write_unprobed_key_types(xml, &address.results.unprobed_certificate_key_types, 3);
        xml.push_str("    </scanned_address>\n");
    }
    xml.push_str("  </scanned_addresses>\n");
}

/// Key types whose certificate probe failed, as the JSON
/// `unprobed_certificate_key_types` lists them (per address on a multi-IP
/// scan); nothing when every probe ran.
fn write_unprobed_key_types(xml: &mut String, key_types: &[String], depth: usize) {
    if key_types.is_empty() {
        return;
    }
    let indent = "  ".repeat(depth);
    xml.push_str(&format!("{indent}<unprobed_certificate_key_types>\n"));
    for key_type in key_types {
        xml.push_str(&format!(
            "{indent}  <key_type>{}</key_type>\n",
            escape_xml(key_type)
        ));
    }
    xml.push_str(&format!("{indent}</unprobed_certificate_key_types>\n"));
}

fn write_optional_bool_field(xml: &mut String, tag: &str, value: Option<bool>) {
    xml.push_str(&format!(
        "      <{}_status>{}</{}_status>\n",
        tag,
        option_status_label(value),
        tag
    ));
    if let Some(v) = value {
        xml.push_str(&format!("      <{0}>{1}</{0}>\n", tag, v));
    }
}

fn write_protocol_feature_fields(
    xml: &mut String,
    protocol: &crate::protocols::ProtocolTestResult,
) {
    if protocol.protocol.has_renegotiation() {
        write_optional_bool_field(xml, "secure_renegotiation", protocol.secure_renegotiation);
    }
    // TLS 1.3 has no session-ID resumption: caching is null by design there,
    // not an unfinished measurement (the terminal and HTML say N/A).
    if protocol.protocol != crate::protocols::Protocol::TLS13 {
        write_optional_bool_field(
            xml,
            "session_resumption_caching",
            protocol.session_resumption_caching,
        );
    }
    write_optional_bool_field(
        xml,
        "session_resumption_tickets",
        protocol.session_resumption_tickets,
    );
    // Nor is the TLS 1.3 heartbeat measured: it travels in the encrypted
    // EncryptedExtensions, so `null` there is not an unfinished probe.
    if protocol.protocol.has_server_hello_heartbeat() || protocol.heartbeat_enabled.is_some() {
        write_optional_bool_field(xml, "heartbeat_enabled", protocol.heartbeat_enabled);
    }
}

fn write_protocols_block(xml: &mut String, protocols: &[crate::protocols::ProtocolTestResult]) {
    xml.push_str("  <protocols>\n");
    for protocol in protocols {
        xml.push_str("    <protocol>\n");
        xml.push_str(&format!(
            "      <name>{}</name>\n",
            escape_xml(&protocol.protocol.to_string())
        ));
        xml.push_str(&format!(
            "      <status>{}</status>\n",
            escape_xml(protocol.status_label())
        ));
        xml.push_str(&format!(
            "      <supported>{}</supported>\n",
            protocol.supported
        ));
        xml.push_str(&format!(
            "      <inconclusive>{}</inconclusive>\n",
            protocol.inconclusive
        ));
        // Features are only probed on an offered TLS protocol; on a refused or
        // untested one they were never measured, so omit them rather than
        // report "inconclusive".
        if protocol.supported && protocol.protocol.has_tls_extension_features() {
            write_protocol_feature_fields(xml, protocol);
        }
        xml.push_str("    </protocol>\n");
    }
    xml.push_str("  </protocols>\n");
}

fn write_vulnerabilities_block(
    xml: &mut String,
    vulnerabilities: &[crate::vulnerabilities::VulnerabilityResult],
) {
    xml.push_str("  <vulnerabilities>\n");
    for vuln in vulnerabilities {
        xml.push_str("    <vulnerability>\n");
        xml.push_str(&format!(
            "      <finding_id>{}</finding_id>\n",
            vuln.finding_id()
        ));
        xml.push_str(&format!("      <type>{:?}</type>\n", vuln.vuln_type));
        xml.push_str(&format!(
            "      <status>{}</status>\n",
            escape_xml(vuln.status_label())
        ));
        xml.push_str(&format!(
            "      <detection_method>{:?}</detection_method>\n",
            vuln.detection_method()
        ));
        xml.push_str(&format!(
            "      <confidence>{:?}</confidence>\n",
            vuln.confidence()
        ));
        xml.push_str(&format!(
            "      <vulnerable>{}</vulnerable>\n",
            vuln.vulnerable
        ));
        xml.push_str(&format!(
            "      <inconclusive>{}</inconclusive>\n",
            vuln.inconclusive
        ));
        xml.push_str(&format!("      <severity>{:?}</severity>\n", vuln.severity));
        if let Some(cve) = &vuln.cve {
            xml.push_str(&format!("      <cve>{}</cve>\n", escape_xml(cve)));
        }
        xml.push_str(&format!(
            "      <details>{}</details>\n",
            escape_xml(&vuln.details)
        ));
        xml.push_str("    </vulnerability>\n");
    }
    xml.push_str("  </vulnerabilities>\n");
}

/// Sections the terminal and JSON reports carry beyond the fixed blocks above:
/// the HTTP header grade and analysis, client simulations, TLS fingerprints,
/// ALPN, intolerance, signature algorithms and client CAs, each with the JSON
/// field names and only when measured. The raw response headers, and the
/// redirect chain and preload status (own sections), are left out of
/// `http_headers`; the raw hello bytes (a JSON-only export) out of
/// `fingerprints`.
fn write_detail_sections(xml: &mut String, results: &ScanResults) -> Result<()> {
    if let Some(headers) = results.http_headers() {
        let mut value = serde_json::to_value(headers)?;
        strip_keys(&mut value, &["headers", "redirect_chain", "hsts_preload"]);
        write_json_value(xml, "http_headers", &value, 1);
    }
    if let Some(clients) = results.client_simulations() {
        write_serde_section(xml, "client_simulations", clients)?;
    }
    if let Some(fingerprints) = &results.fingerprints {
        let mut value = serde_json::to_value(fingerprints)?;
        strip_keys(&mut value, &["client_hello_raw", "server_hello_raw"]);
        write_json_value(xml, "fingerprints", &value, 1);
    }
    if let Some(alpn) = results.alpn_result() {
        write_serde_section(xml, "alpn_result", alpn)?;
    }
    if let Some(intolerance) = results.intolerance() {
        write_serde_section(xml, "intolerance", intolerance)?;
    }
    if let Some(signatures) = results.signature_algorithms() {
        write_serde_section(xml, "signature_algorithms", signatures)?;
    }
    if let Some(client_cas) = results.client_cas() {
        write_serde_section(xml, "client_cas", client_cas)?;
    }
    Ok(())
}

fn strip_keys(value: &mut serde_json::Value, keys: &[&str]) {
    if let Some(map) = value.as_object_mut() {
        for key in keys {
            map.remove(*key);
        }
    }
}

/// Render a serializable section through its JSON form, so element names and
/// enum values mirror the JSON report exactly. Object keys come out in sorted
/// order (deterministic), `null` fields are omitted like every other optional
/// XML field, and arrays become a plural container holding one singular child
/// element per entry (`<groups><group>..</group></groups>`).
fn write_serde_section<T: serde::Serialize>(xml: &mut String, tag: &str, value: &T) -> Result<()> {
    let value = serde_json::to_value(value)?;
    write_json_value(xml, tag, &value, 1);
    Ok(())
}

fn write_json_value(xml: &mut String, tag: &str, value: &serde_json::Value, depth: usize) {
    use serde_json::Value;
    let indent = "  ".repeat(depth);
    let tag = xml_element_name(tag);
    match value {
        Value::Null => {}
        Value::Bool(b) => xml.push_str(&format!("{indent}<{tag}>{b}</{tag}>\n")),
        Value::Number(n) => xml.push_str(&format!("{indent}<{tag}>{n}</{tag}>\n")),
        Value::String(s) => {
            xml.push_str(&format!("{indent}<{tag}>{}</{tag}>\n", escape_xml(s)));
        }
        Value::Array(items) => {
            let child = singular_element_name(&tag);
            xml.push_str(&format!("{indent}<{tag}>\n"));
            for item in items {
                write_json_value(xml, &child, item, depth + 1);
            }
            xml.push_str(&format!("{indent}</{tag}>\n"));
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            xml.push_str(&format!("{indent}<{tag}>\n"));
            for (key, item) in entries {
                write_json_value(xml, key, item, depth + 1);
            }
            xml.push_str(&format!("{indent}</{tag}>\n"));
        }
    }
}

/// Child element name for an array container: `groups` -> `group`,
/// otherwise `item`.
fn singular_element_name(container: &str) -> String {
    match container.strip_suffix('s') {
        Some(stem) if !stem.is_empty() => stem.to_string(),
        _ => "item".to_string(),
    }
}

/// Make a JSON key usable as an XML element name: keep ASCII letters, digits,
/// `_`, `-` and `.`, replace anything else with `_`, and prefix `_` when the
/// name would not start with a letter or underscore.
fn xml_element_name(key: &str) -> String {
    let mut name: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        name.insert(0, '_');
    }
    name
}

pub(crate) fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // XML 1.0 permits only tab, LF and CR among the C0 control characters.
            '\t' | '\n' | '\r' => out.push(c),
            // Drop other control characters: emitting them verbatim would produce
            // non-well-formed XML, and these fields carry server-controlled data
            // (certificate subjects, serials, vulnerability details).
            c if (c as u32) < 0x20 => {}
            // U+FFFE and U+FFFF are outside the XML 1.0 Char production too
            // (a certificate name can carry them in a UTF8String).
            '\u{FFFE}' | '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

fn option_status_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "supported",
        Some(false) => "not_supported",
        None => "inconclusive",
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::{
        OcspStaplingResult, RevocationMethod, RevocationResult, RevocationStatus,
    };
    use crate::fingerprint::{CdnDetection, LoadBalancerInfo};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::rating::{Grade, RatingResult};
    use crate::scanner::RatingResults;
    use crate::scanner::ScanResults;
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};

    #[test]
    fn test_generate_xml_report_escapes_and_includes_sections() {
        let mut results = ScanResults {
            target: "exa&<>'\"".to_string(),
            scan_time_ms: 123,
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS12,
                supported: true,
                inconclusive: false,
                preferred: false,
                ciphers_count: 1,
                handshake_time_ms: Some(10),
                heartbeat_enabled: Some(false),
                session_resumption_caching: Some(true),
                session_resumption_tickets: Some(false),
                secure_renegotiation: Some(true),
            }],
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "detail & <tag>".to_string(),
                cve: Some("CVE-2014-0160".to_string()),
                cwe: None,
                severity: Severity::High,
            }],
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: Some(crate::certificates::ct::SctDeliveryReport {
                    embedded: crate::certificates::ct::SctSource {
                        count: 1,
                        log_ids: vec!["bG9n".to_string()],
                        ..Default::default()
                    },
                    tls_extension: Some(Default::default()),
                    ocsp_response: None,
                }),
                chain: crate::certificates::parser::CertificateChain {
                    certificates: vec![crate::certificates::parser::CertificateInfo {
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
                        debian_weak_key: Some(true),
                        aia_url: Some("http://ca.example.com".to_string()),
                        certificate_transparency: Some("Yes (certificate)".to_string()),
                        extended_validation: false,
                        ..Default::default()
                    }],
                    chain_length: 1,
                    chain_size_bytes: 1,
                },
                validation: crate::certificates::validator::ValidationResult {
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
                    ocsp_stapling_details: Some(OcspStaplingResult {
                        stapling_supported: true,
                        stapled_response_present: false,
                        stapled_response_valid: None,
                        details: "Stapled response absent".to_string(),
                    }),
                    must_staple: false,
                }),
            }),
            ..Default::default()
        };

        let xml = generate_xml_report(&results).expect("test assertion should succeed");

        assert!(xml.contains("<target>exa&amp;&lt;&gt;&apos;&quot;</target>"));
        assert!(xml.contains("<scantime_ms>123</scantime_ms>"));
        assert!(xml.contains("<name>TLS 1.2</name>"));
        assert!(xml.contains("<secure_renegotiation>true</secure_renegotiation>"));
        assert!(xml.contains("<expires>expires in 1 year</expires>"));
        assert!(xml.contains("<signature_algorithm>sha256WithRSAEncryption</signature_algorithm>"));
        assert!(xml.contains("<is_ca>false</is_ca>"));
        assert!(xml.contains("<public_key_algorithm>RSA</public_key_algorithm>"));
        assert!(xml.contains("<public_key_size>2048</public_key_size>"));
        assert!(xml.contains("<rsa_exponent>e 65537</rsa_exponent>"));
        assert!(xml.contains("<sans>"));
        assert!(xml.contains("<san>example.com</san>"));
        assert!(xml.contains("<key_usage>"));
        assert!(xml.contains("<usage>Digital Signature</usage>"));
        assert!(xml.contains("<extended_key_usage>"));
        assert!(xml.contains("<ev_oids>"));
        assert!(xml.contains("<fingerprint_sha256>AA:BB</fingerprint_sha256>"));
        assert!(xml.contains("<pin_sha256>pin</pin_sha256>"));
        assert!(xml.contains("<debian_weak_key>true</debian_weak_key>"));
        assert!(xml.contains("<aia_url>http://ca.example.com</aia_url>"));
        assert!(
            xml.contains("<certificate_transparency>Yes (certificate)</certificate_transparency>")
        );
        assert!(xml.contains(
            "    <sct_delivery>\n      <embedded>\n        <count>1</count>\n        <log_ids>\n          <log_id>bG9n</log_id>"
        ));
        assert!(xml.contains("<tls_extension>\n        <count>0</count>"));
        assert!(!xml.contains("<ocsp_response>"));
        assert!(xml.contains("<revocation>"));
        assert!(xml.contains("<status>Good</status>"));
        assert!(xml.contains("<method>OCSP</method>"));
        assert!(xml.contains("<details>OCSP check via https://ocsp.example.com</details>"));
        assert!(xml.contains("<stapling_supported>true</stapling_supported>"));
        assert!(xml.contains("<stapled_response_present>false</stapled_response_present>"));
        assert!(xml.contains("<details>Stapled response absent</details>"));
        assert!(!xml.contains("<stapled_response_valid>"));
        assert!(xml.contains("<details>detail &amp; &lt;tag&gt;</details>"));
        assert!(xml.contains("<cve>CVE-2014-0160</cve>"));
        assert!(xml.contains("<status>Not Vulnerable</status>"));
        assert!(xml.contains("<inconclusive>false</inconclusive>"));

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
        let xml =
            generate_xml_report(&results).expect("valid stapling status should be serialized");
        assert!(xml.contains("<stapled_response_valid>true</stapled_response_valid>"));
    }

    #[test]
    fn test_xml_protocol_inconclusive_emits_status_and_flag() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1,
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

        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.contains("<status>Inconclusive</status>"));
        assert!(xml.contains("<inconclusive>true</inconclusive>"));
        assert!(xml.contains("<supported>false</supported>"));
    }

    #[test]
    fn test_xml_unsupported_protocol_omits_feature_fields() {
        let feature_less = |protocol, supported, inconclusive| ProtocolTestResult {
            protocol,
            supported,
            inconclusive,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let results = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![
                feature_less(Protocol::TLS10, false, false),
                feature_less(Protocol::TLS11, false, true),
            ],
            ..Default::default()
        };

        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.contains("<name>TLS 1.0</name>"));
        assert!(xml.contains("<name>TLS 1.1</name>"));
        assert!(!xml.contains("heartbeat_enabled"));
        assert!(!xml.contains("secure_renegotiation"));
        assert!(!xml.contains("session_resumption"));

        let mut offered = feature_less(Protocol::TLS12, true, false);
        offered.secure_renegotiation = Some(true);
        let xml = generate_xml_report(&ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![offered],
            ..Default::default()
        })
        .expect("test assertion should succeed");
        assert!(xml.contains("<secure_renegotiation>true</secure_renegotiation>"));
        assert!(xml.contains("<heartbeat_enabled_status>inconclusive</heartbeat_enabled_status>"));
    }

    #[test]
    fn test_xml_tls13_omits_secure_renegotiation_and_session_id_caching() {
        let xml = generate_xml_report(&ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS13,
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
            ..Default::default()
        })
        .expect("test assertion should succeed");
        assert!(!xml.contains("secure_renegotiation"));
        assert!(!xml.contains("session_resumption_caching"), "{xml}");
        assert!(xml.contains("<session_resumption_tickets_status>"));
        // TLS 1.3 sends heartbeat encrypted: not a ServerHello measurement.
        assert!(!xml.contains("heartbeat_enabled"), "{xml}");
    }

    #[test]
    fn test_xml_quic_protocol_omits_tls_extension_feature_fields() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::QUIC,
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
            ..Default::default()
        };

        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.contains("<name>QUIC</name>"));
        assert!(!xml.contains("heartbeat_enabled"));
        assert!(!xml.contains("secure_renegotiation"));
        assert!(!xml.contains("session_resumption"));
    }

    #[test]
    fn test_xml_reports_hsts_preload_status_only_when_looked_up() {
        use crate::http::tester::{HeaderAnalysisResult, SecurityGrade};
        let mut headers = HeaderAnalysisResult {
            headers: Default::default(),
            issues: Vec::new(),
            score: 100,
            grade: SecurityGrade::A,
            hsts_analysis: None,
            hsts_preload: None,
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
        let with_headers = |headers: HeaderAnalysisResult| ScanResults {
            target: "example.com:443".to_string(),
            http: Some(crate::scanner::HttpResults {
                http_headers: Some(headers),
            }),
            ..Default::default()
        };
        let xml = generate_xml_report(&with_headers(headers.clone())).unwrap();
        assert!(!xml.contains("hsts_preload"));
        assert!(!xml.contains("http_redirect_chain"));

        headers.redirect_chain = vec![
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
        ];

        headers.hsts_preload = Some(crate::http::hsts_preload::PreloadStatus {
            domain: "example.com".to_string(),
            state: crate::http::hsts_preload::PreloadState::NotPreloaded,
            list_status: Some("unknown".to_string()),
            preloaded_domain: None,
            source: crate::http::hsts_preload::PreloadSource::Api,
        });
        let xml = generate_xml_report(&with_headers(headers)).unwrap();
        assert!(xml.contains("<hsts_preload>"), "{xml}");
        assert!(xml.contains("<state>not_preloaded</state>"), "{xml}");
        assert!(xml.contains("<list_status>unknown</list_status>"), "{xml}");
        assert!(xml.contains("<http_redirect_chain>"), "{xml}");
        assert!(
            xml.contains("<not_followed>not_https</not_followed>"),
            "{xml}"
        );
    }

    #[test]
    fn test_xml_carries_certificate_validation_issues_and_platform_trust() {
        let xml = generate_xml_report(
            &crate::output::certificate_tables::tests::untrusted_certificate_results(),
        )
        .expect("xml renders");
        for element in [
            "<hostname_match>true</hostname_match>",
            "<trust_chain_valid>false</trust_chain_valid>",
            "<not_expired>true</not_expired>",
            "<issue_type>SelfSigned</issue_type>",
            "<severity>Critical</severity>",
            "<description>Certificate expires soon (29 days remaining)</description>",
            "<message>not trusted by Microsoft Windows</message>",
            "<trusted_root>CN=Root CA</trusted_root>",
        ] {
            assert!(xml.contains(element), "missing {element}: {xml}");
        }
    }

    #[test]
    fn test_xml_carries_header_grade_clients_fingerprints_and_tls_details() {
        use crate::http::tester::{HeaderAnalysisResult, SecurityGrade};
        let mut results = crate::output::tls_detail_tables::tests::detail_results();
        let mut raw_headers = std::collections::HashMap::new();
        raw_headers.insert("x-request-id".to_string(), "abc".to_string());
        results.http = Some(crate::scanner::HttpResults {
            http_headers: Some(HeaderAnalysisResult {
                headers: raw_headers,
                issues: Vec::new(),
                score: 65,
                grade: SecurityGrade::C,
                hsts_analysis: None,
                hsts_preload: None,
                hpkp_analysis: None,
                cookie_analysis: None,
                datetime_check: None,
                banner_detection: None,
                reverse_proxy_detection: None,
                http_status_code: Some(200),
                redirect_location: None,
                redirect_chain: Vec::new(),
                observatory_tests: Vec::new(),
                server_hostname: None,
            }),
        });
        results
            .advanced
            .as_mut()
            .expect("advanced")
            .client_simulations =
            Some(vec![crate::client_sim::simulator::ClientSimulationResult {
                client_name: "Chrome".to_string(),
                client_id: "chrome".to_string(),
                success: false,
                protocol: None,
                cipher: None,
                error: None,
                handshake_time_ms: None,
                alpn: None,
                key_exchange: None,
                forward_secrecy: false,
                certificate_type: None,
                inconclusive: true,
                client_certificate_required: false,
            }]);

        let xml = generate_xml_report(&results).expect("XML should render");
        assert!(xml.contains("<http_headers>"), "{xml}");
        assert!(xml.contains("<grade>C</grade>"), "{xml}");
        assert!(xml.contains("<score>65</score>"), "{xml}");
        assert!(
            xml.contains("<http_status_code>200</http_status_code>"),
            "{xml}"
        );
        assert!(!xml.contains("x-request-id"), "{xml}");
        assert!(xml.contains("<client_simulations>"), "{xml}");
        assert!(xml.contains("<client_name>Chrome</client_name>"), "{xml}");
        assert!(xml.contains("<inconclusive>true</inconclusive>"), "{xml}");
        assert!(xml.contains("<ja3_hash>ja3hash</ja3_hash>"), "{xml}");
        assert!(xml.contains("<ja3s_hash>ja3shash</ja3s_hash>"), "{xml}");
        assert!(xml.contains("<raw_response>|||</raw_response>"), "{xml}");
        assert!(xml.contains("<name>Cloudflare</name>"), "{xml}");
        assert!(!xml.contains("client_hello_raw"), "{xml}");
        assert!(!xml.contains("server_hello_raw"), "{xml}");
        assert!(xml.contains("<alpn_result>"), "{xml}");
        assert!(
            xml.contains("<negotiated_protocol>h2</negotiated_protocol>"),
            "{xml}"
        );
        assert!(xml.contains("<intolerance>"), "{xml}");
        assert!(
            xml.contains("<inconclusive_check>incorrect_sni_alerts</inconclusive_check>"),
            "{xml}"
        );
        assert!(xml.contains("<signature_algorithms>"), "{xml}");
        assert!(xml.contains("<client_cas>"), "{xml}");
        assert!(
            xml.contains("<distinguished_name>CN=Client Root</distinguished_name>"),
            "{xml}"
        );
    }

    /// A key type whose certificate probe failed is listed as the JSON lists
    /// it, on the scan and on each address of a multi-IP scan.
    #[test]
    fn unprobed_certificate_key_types_are_listed() {
        let mut results = ScanResults::default();
        let xml = generate_xml_report(&results).expect("XML renders");
        assert!(!xml.contains("unprobed_certificate_key_types"), "{xml}");
        results.unprobed_certificate_key_types = vec!["RSA".to_string()];
        let xml = generate_xml_report(&results).expect("XML renders");
        assert!(
            xml.contains("  <unprobed_certificate_key_types>\n    <key_type>RSA</key_type>\n  </unprobed_certificate_key_types>\n"),
            "{xml}"
        );

        let address = ScanResults {
            unprobed_certificate_key_types: vec!["EdDSA".to_string()],
            ..ScanResults::default()
        };
        let mut multi = ScanResults::default();
        multi.scan_metadata.scanned_ips = vec![crate::utils::anycast::IpScanResult {
            ip: "192.0.2.1".parse().expect("ip"),
            results: address,
            error: None,
        }];
        let xml = generate_xml_report(&multi).expect("XML renders");
        assert!(
            xml.contains("      <unprobed_certificate_key_types>\n        <key_type>EdDSA</key_type>\n      </unprobed_certificate_key_types>\n    </scanned_address>"),
            "{xml}"
        );
    }

    #[test]
    fn chains_of_other_key_types_are_listed_without_der() {
        let mut results = crate::output::certificate_tables::tests::untrusted_certificate_results();
        let mut rsa = results.certificate_chain.clone().expect("certificate");
        rsa.chain.certificates[0].subject = "CN=rsa.example".to_string();
        rsa.chain.certificates[0].der_bytes = vec![0x30, 0x82];
        results.additional_certificate_chains = vec![crate::scanner::KeyTypeCertificateChain {
            key_type: "RSA".to_string(),
            analysis: rsa,
        }];
        let xml = generate_xml_report(&results).expect("XML renders");
        assert!(xml.contains("<additional_certificate_chains>"), "{xml}");
        assert!(xml.contains("<key_type>RSA</key_type>"), "{xml}");
        assert!(xml.contains("CN=rsa.example"), "{xml}");
        assert!(!xml.contains("der_bytes"), "{xml}");
    }

    #[test]
    fn test_generate_xml_without_optional_sections() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1,
            ..Default::default()
        };

        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.contains("<target>example.com:443</target>"));
        assert!(!xml.contains("<certificate>"));
        assert!(!xml.contains("<rating>"));
    }

    #[test]
    fn test_xml_handles_absent_optional_certificate_and_finding_fields() {
        let mut results = ScanResults {
            certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
                sct_delivery: None,
                chain: crate::certificates::parser::CertificateChain {
                    certificates: vec![crate::certificates::parser::CertificateInfo::default()],
                    chain_length: 1,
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
            }),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "not tested".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            }],
            advanced: Some(crate::scanner::AdvancedResults {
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

        let xml = generate_xml_report(&results).expect("optional fields should serialize");

        assert!(xml.contains("<certificate>"));
        assert!(xml.contains("<valid>false</valid>"));
        assert!(xml.contains("<subject></subject>"));
        for optional_field in [
            "expires",
            "public_key_size",
            "rsa_exponent",
            "sans",
            "key_usage",
            "extended_key_usage",
            "ev_oids",
            "fingerprint_sha256",
            "pin_sha256",
            "debian_weak_key",
            "aia_url",
            "certificate_transparency",
        ] {
            assert!(
                !xml.contains(&format!("<{optional_field}>")),
                "absent certificate metadata should omit <{optional_field}>"
            );
        }
        assert!(!xml.contains("<revocation>"));
        assert!(xml.contains("<finding_id>"));
        assert!(!xml.contains("<cve>"));
        assert!(xml.contains("<cdn_detection>"));
        assert!(!xml.contains("<provider>"));
        assert!(!xml.contains("<indicators>"));
        assert!(xml.contains("<load_balancer_info>"));
        assert!(!xml.contains("<type>AWS ALB</type>"));

        results
            .certificate_chain
            .as_mut()
            .expect("certificate analysis should be present")
            .revocation = Some(RevocationResult {
            status: RevocationStatus::Unknown,
            method: RevocationMethod::OCSP,
            details: "No stapled response was provided".to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        });
        let xml =
            generate_xml_report(&results).expect("revocation without stapling should serialize");
        assert!(xml.contains("<status>Unknown</status>"));
        assert!(!xml.contains("<ocsp_stapling_details>"));

        results
            .certificate_chain
            .as_mut()
            .expect("certificate analysis should be present")
            .chain
            .certificates
            .clear();
        let xml =
            generate_xml_report(&results).expect("an empty certificate chain should serialize");
        assert!(xml.contains("<certificate>"));
        assert!(xml.contains("<valid>false</valid>"));
        assert!(!xml.contains("<subject>"));
    }

    #[test]
    fn test_xml_lists_address_inconsistencies() {
        let xml = generate_xml_report(&crate::output::multi_ip_tables::tests::multi_ip_results())
            .expect("xml renders");
        assert!(
            xml.contains("  <inconsistencies>\n    <inconsistency>\n"),
            "{xml}"
        );
        assert!(
            xml.contains("<description>Backends differ</description>"),
            "{xml}"
        );
        let mut empty = ScanResults::default();
        empty.scan_metadata.inconsistencies = Some(Vec::new());
        assert!(
            !generate_xml_report(&empty)
                .unwrap()
                .contains("inconsistencies")
        );
    }

    /// Each address of a multi-IP scan is listed with its grade and score,
    /// or the error that stopped it, as the terminal, CSV, HTML and JSON
    /// reports list them.
    #[test]
    fn test_xml_lists_scanned_addresses() {
        let mut results = crate::output::multi_ip_tables::tests::multi_ip_results();
        results.scan_metadata.scanned_ips[1].error = Some("refused <&>".to_string());
        let xml = generate_xml_report(&results).expect("xml renders");
        assert!(
            xml.contains(
                "  <scanned_addresses>\n    <scanned_address>\n      <ip>192.0.2.1</ip>\n      <grade>B</grade>\n      <score>80</score>\n    </scanned_address>\n    <scanned_address>\n      <ip>192.0.2.2</ip>\n      <error>refused &lt;&amp;&gt;</error>\n    </scanned_address>\n  </scanned_addresses>\n"
            ),
            "{xml}"
        );
        let single = generate_xml_report(&ScanResults::default()).expect("xml renders");
        assert!(!single.contains("scanned_addresses"));
    }

    #[test]
    fn test_xml_lists_scan_warnings() {
        let xml = generate_xml_report(&crate::output::tls_detail_tables::tests::warned_results())
            .expect("xml renders");
        assert!(
            xml.contains("  <scan_warnings>\n    <scan_warning>Certificate phase could not complete: 454 too many sessions</scan_warning>\n"),
            "{xml}"
        );
        let clean = generate_xml_report(&ScanResults::default()).expect("xml renders");
        assert!(!clean.contains("scan_warnings"));
    }

    #[test]
    fn test_xml_escape_quotes() {
        let escaped = escape_xml("a\"b'c");
        assert!(escaped.contains("&quot;"));
        assert!(escaped.contains("&apos;"));
    }

    #[test]
    fn test_xml_escape_drops_forbidden_control_chars_keeps_whitespace() {
        // C0 control chars (other than tab/LF/CR) are illegal in XML 1.0 and must
        // be dropped so server-controlled data cannot break well-formedness.
        let escaped = escape_xml("a\u{0}b\u{8}c\u{1f}d\tline\nbreak\r");
        assert_eq!(escaped, "abcd\tline\nbreak\r");
        // Noncharacters outside the XML Char range are dropped too; the rest
        // of the BMP and the astral planes are kept.
        assert_eq!(
            escape_xml("CN=bad\u{FFFF}na\u{FFFE}me\u{FFFD}\u{1F600}"),
            "CN=badname\u{FFFD}\u{1F600}"
        );
    }

    #[test]
    fn test_xml_includes_rating_section() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1,
            rating: Some(RatingResults {
                ssl_rating: Some(RatingResult {
                    grade: Grade::A,
                    score: 90,
                    certificate_score: 90,
                    protocol_score: 90,
                    key_exchange_score: 90,
                    cipher_strength_score: 90,
                    warnings: Vec::new(),
                }),
            }),
            ..Default::default()
        };

        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.contains("<rating>"));
        assert!(xml.contains("<grade>A</grade>"));
        assert!(xml.contains("<score>90</score>"));
    }

    #[test]
    fn test_xml_rating_carries_component_scores_and_warnings() {
        let results = ScanResults {
            rating: Some(RatingResults {
                ssl_rating: Some(RatingResult {
                    grade: Grade::F,
                    score: 19,
                    certificate_score: 95,
                    protocol_score: 92,
                    key_exchange_score: 80,
                    cipher_strength_score: 75,
                    warnings: vec!["Only RC4 cipher suites supported - grade F <x>".to_string()],
                }),
            }),
            ..Default::default()
        };

        let xml = generate_xml_report(&results).expect("xml renders");
        assert!(xml.contains("<certificate_score>95</certificate_score>"));
        assert!(xml.contains("<protocol_score>92</protocol_score>"));
        assert!(xml.contains("<key_exchange_score>80</key_exchange_score>"));
        assert!(xml.contains("<cipher_strength_score>75</cipher_strength_score>"));
        assert!(xml.contains(
            "<warnings>\n      <warning>Only RC4 cipher suites supported - grade F &lt;x&gt;</warning>\n    </warnings>"
        ));

        // No warnings: no empty <warnings> element.
        let mut clean = results.clone();
        clean
            .rating
            .as_mut()
            .and_then(|rating| rating.ssl_rating.as_mut())
            .expect("rating")
            .warnings
            .clear();
        assert!(
            !generate_xml_report(&clean)
                .expect("xml renders")
                .contains("<warnings>")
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
    fn test_xml_lists_accepted_cipher_suites() {
        let xml = generate_xml_report(&cipher_results()).expect("xml renders");
        assert!(xml.contains("  <ciphers>\n    <TLS12>\n"));
        assert!(xml.contains("<iana_name>TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</iana_name>"));
        assert!(xml.contains("<server_ordered>true</server_ordered>"));
        assert!(xml.contains("<preferred_cipher>"));

        let empty = generate_xml_report(&ScanResults::default()).expect("xml renders");
        assert!(!empty.contains("<ciphers>"));
    }

    #[test]
    fn test_xml_keeps_undetermined_cipher_order_apart_from_client_order() {
        let mut results = cipher_results();
        let summary = results
            .ciphers
            .get_mut(&crate::protocols::Protocol::TLS12)
            .expect("TLS 1.2 summary");
        summary.server_ordered = false;
        summary.cipher_order = crate::ciphers::tester::CipherOrder::Undetermined;
        summary.preferred_cipher = None;
        let xml = generate_xml_report(&results).expect("xml renders");
        assert!(xml.contains("<cipher_order>undetermined</cipher_order>"));
        assert!(xml.contains("<server_ordered>false</server_ordered>"));
        let server = generate_xml_report(&cipher_results()).expect("xml renders");
        assert!(server.contains("<cipher_order>server</cipher_order>"));
    }

    #[test]
    fn test_xml_includes_cdn_and_load_balancer_sections() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            advanced: Some(crate::scanner::AdvancedResults {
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

        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.contains("<cdn_detection>"));
        assert!(xml.contains("<provider>Cloudflare</provider>"));
        assert!(xml.contains("<load_balancer_info>"));
        assert!(xml.contains("<type>AWS ALB</type>"));
    }

    #[test]
    fn test_xml_escape_safe_string() {
        let escaped = escape_xml("plain-text");
        assert_eq!(escaped, "plain-text");
    }

    #[test]
    fn test_generate_xml_has_root_element() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 1,
            ..Default::default()
        };
        let xml = generate_xml_report(&results).expect("test assertion should succeed");
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document"));
        assert!(xml.ends_with("</document>\n"));
    }

    fn pqc_results() -> ScanResults {
        use crate::pqc::dnssec::{DnssecAssessment, DnssecStatus, DnssecValidation};
        use crate::pqc::{PqcLevel, PqcReadinessAssessment};
        use crate::protocols::groups::{GroupEnumerationResult, GroupType, KeyExchangeGroup};
        use crate::protocols::pq_client_hello::{
            ClientHelloToleranceVerdict, HelloProbeKind, HelloProbeOutcome, HelloProbeResult,
            PqClientHelloToleranceResult,
        };
        use crate::scanner::AdvancedResults;

        ScanResults {
            target: "example.com:443".to_string(),
            advanced: Some(AdvancedResults {
                key_exchange_groups: Some(GroupEnumerationResult {
                    groups: vec![
                        KeyExchangeGroup {
                            name: "X25519MLKEM768".to_string(),
                            iana_value: 0x11EC,
                            group_type: GroupType::PostQuantum,
                            bits: 768,
                            supported: true,
                            quantum_vulnerable: false,
                        },
                        KeyExchangeGroup {
                            name: "x25519".to_string(),
                            iana_value: 29,
                            group_type: GroupType::EllipticCurve,
                            bits: 253,
                            supported: true,
                            quantum_vulnerable: true,
                        },
                    ],
                    measured: true,
                    details: "2 groups <probed> & ok".to_string(),
                }),
                pqc_readiness: Some(PqcReadinessAssessment {
                    score: 70,
                    level: PqcLevel::Hybrid,
                    pq_safe_groups: vec!["X25519MLKEM768".to_string()],
                    quantum_vulnerable_only: false,
                    hndl_risk: true,
                    recommendations: vec!["Disable classical-only groups & <x25519>".to_string()],
                    chain_size_projection: None,
                    dnssec: Some(DnssecAssessment {
                        hostname: "example.com".to_string(),
                        zone: None,
                        status: DnssecStatus::Inconclusive,
                        validation: DnssecValidation::NotPerformed,
                        ds_records: Vec::new(),
                        dnskeys: Vec::new(),
                        algorithms: Vec::new(),
                        quantum_vulnerable: None,
                        legacy_sha1: false,
                        findings: Vec::new(),
                        error: Some("dns_lookup_failed".to_string()),
                    }),
                    client_hello_tolerance: Some(PqClientHelloToleranceResult {
                        verdict: ClientHelloToleranceVerdict::Tolerant,
                        probes: vec![HelloProbeResult {
                            kind: HelloProbeKind::LargeSingleRecord,
                            outcome: HelloProbeOutcome::ServerHello,
                            client_hello_bytes: 1800,
                            records: 1,
                            alert: None,
                            selected_group: Some("X25519MLKEM768".to_string()),
                            detail: None,
                        }],
                        details: "accepted".to_string(),
                        address: Some("192.0.2.1:443".to_string()),
                        addresses: Vec::new(),
                    }),
                    negotiated_group: None,
                    server_group_preference: None,
                    migration_roadmap: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_xml_includes_key_exchange_groups_section() {
        let xml = generate_xml_report(&pqc_results()).expect("xml report");
        assert!(xml.contains("  <key_exchange_groups>\n"));
        assert!(xml.contains("    <measured>true</measured>\n"));
        assert!(xml.contains("<details>2 groups &lt;probed&gt; &amp; ok</details>"));
        assert!(xml.contains("    <groups>\n      <group>\n"));
        assert!(xml.contains("<name>X25519MLKEM768</name>"));
        assert!(xml.contains("<iana_value>4588</iana_value>"));
        assert!(xml.contains("<group_type>PostQuantum</group_type>"));
        assert!(xml.contains("<quantum_vulnerable>true</quantum_vulnerable>"));
        // Enumeration order is preserved; fields are sorted alphabetically.
        let pq = xml.find("<name>X25519MLKEM768</name>").expect("pq group");
        let classical = xml.find("<name>x25519</name>").expect("classical group");
        assert!(pq < classical);
        assert!(xml.find("<bits>768</bits>").expect("bits") < pq);
    }

    #[test]
    fn test_xml_includes_pqc_readiness_section() {
        let xml = generate_xml_report(&pqc_results()).expect("xml report");
        assert!(xml.contains("  <pqc_readiness>\n"));
        assert!(xml.contains("    <score>70</score>\n"));
        assert!(xml.contains("    <level>Hybrid</level>\n"));
        assert!(xml.contains("    <hndl_risk>true</hndl_risk>\n"));
        assert!(xml.contains("<quantum_vulnerable_only>false</quantum_vulnerable_only>"));
        assert!(xml.contains(
            "    <pq_safe_groups>\n      <pq_safe_group>X25519MLKEM768</pq_safe_group>\n"
        ));
        assert!(xml.contains(
            "<recommendation>Disable classical-only groups &amp; &lt;x25519&gt;</recommendation>"
        ));
        assert!(xml.contains("<verdict>tolerant</verdict>"));
        assert!(xml.contains("<kind>large_single_record</kind>"));
        assert!(xml.contains("<selected_group>X25519MLKEM768</selected_group>"));
        assert!(xml.contains("<status>inconclusive</status>"));
        assert!(xml.contains("<validation>not_performed</validation>"));
        assert!(xml.contains("<error>dns_lookup_failed</error>"));
        // Unknown (null) values are omitted rather than rendered as a guess.
        assert!(!xml.contains("<chain_size_projection"));
        assert!(!xml.contains("<zone>"));
        assert!(!xml.contains("<alert>"));
        // Empty lists stay as empty containers.
        assert!(xml.contains("<ds_records>\n      </ds_records>"));
        // Twice-rendered output is identical (sorted keys, no map iteration order).
        assert_eq!(
            xml,
            generate_xml_report(&pqc_results()).expect("xml report")
        );
    }

    #[test]
    fn test_xml_names_the_starttls_protocol() {
        let mut results = ScanResults::default();
        assert!(
            !generate_xml_report(&results)
                .unwrap()
                .contains("<starttls_protocol>")
        );
        results.scan_metadata.starttls_protocol = Some("imap".to_string());
        assert!(
            generate_xml_report(&results)
                .unwrap()
                .contains("  <starttls_protocol>imap</starttls_protocol>\n")
        );
    }

    #[test]
    fn test_xml_omits_pqc_sections_when_not_scanned() {
        let xml = generate_xml_report(&ScanResults::default()).expect("xml report");
        assert!(!xml.contains("<key_exchange_groups>"));
        assert!(!xml.contains("<pqc_readiness>"));
    }

    #[test]
    fn test_write_json_value_handles_floats_nested_arrays_and_odd_keys() {
        let value = serde_json::json!({
            "chain_increase_percent": 512.5,
            "matrix": [[1, 2]],
            "9 bad<key>": "v",
            "s": [true],
        });
        let mut xml = String::new();
        write_json_value(&mut xml, "root", &value, 0);
        assert!(xml.contains("<chain_increase_percent>512.5</chain_increase_percent>"));
        assert!(xml.contains("<matrix>\n    <item>\n      <item>1</item>"));
        assert!(xml.contains("<_9_bad_key_>v</_9_bad_key_>"));
        assert!(xml.contains("<s>\n    <item>true</item>\n  </s>"));
    }

    #[test]
    fn test_singular_and_element_names() {
        assert_eq!(singular_element_name("groups"), "group");
        assert_eq!(singular_element_name("s"), "item");
        assert_eq!(singular_element_name("matrix"), "item");
        assert_eq!(xml_element_name("score"), "score");
        assert_eq!(xml_element_name("_x"), "_x");
        assert_eq!(xml_element_name("a-b.c"), "a-b.c");
    }

    #[test]
    fn test_strip_keys_removes_object_keys_and_leaves_other_values() {
        let mut object = serde_json::json!({"headers": {"a": "b"}, "grade": "A"});
        strip_keys(&mut object, &["headers", "missing"]);
        assert_eq!(object, serde_json::json!({"grade": "A"}));

        let mut array = serde_json::json!([{"headers": 1}]);
        strip_keys(&mut array, &["headers"]);
        assert_eq!(array, serde_json::json!([{"headers": 1}]));
    }
}
