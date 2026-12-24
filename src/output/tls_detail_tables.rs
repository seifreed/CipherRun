// TLS fingerprint, ALPN, intolerance, signature-algorithm and client-CA
// tables shared by the HTML and CSV reports.
//
// The terminal and JSON reports carry these results; these tables give the
// file reports the same data, with the same three-state verdicts (a probe
// that completed nothing is "Inconclusive", never a negative answer).
// Sections that were not measured produce no table.

use super::pqc_tables::ReportTable;
use crate::fingerprint::{Ja3Signature, Ja3sSignature, JarmFingerprint};
use crate::output::scanner_formatter::{IntoleranceCheck, build_intolerance_checks};
use crate::protocols::alpn::AlpnReport;
use crate::protocols::client_cas::ClientCAsResult;
use crate::protocols::intolerance::IntoleranceTestResult;
use crate::protocols::signatures::SignatureEnumerationResult;
use crate::scanner::ScanResults;

const FIELD_VALUE: [&str; 2] = ["Field", "Value"];

/// A JARM probe that got no ServerHello is recorded as `|||`.
const JARM_EMPTY_RESPONSE: &str = "|||";

fn top_level_fields(title: &'static str, rows: Vec<(&str, String)>) -> ReportTable {
    ReportTable {
        title,
        subsection: false,
        key_value: true,
        headers: FIELD_VALUE.to_vec(),
        rows: rows
            .into_iter()
            .map(|(field, value)| vec![field.to_string(), value])
            .collect(),
    }
}

fn tri_state(value: Option<bool>, yes: &str, no: &str) -> String {
    match value {
        Some(true) => yes.to_string(),
        Some(false) => no.to_string(),
        None => "Inconclusive".to_string(),
    }
}

fn joined_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "None".to_string()
    } else {
        values.join("; ")
    }
}

fn ja3_match(signature: Option<&Ja3Signature>) -> String {
    signature.map_or_else(
        || "No match".to_string(),
        |sig| format!("{} ({})", sig.name, sig.category),
    )
}

fn ja3s_match(signature: Option<&Ja3sSignature>) -> String {
    signature.map_or_else(
        || "No match".to_string(),
        |sig| format!("{} ({})", sig.name, sig.server_type),
    )
}

fn jarm_rows(jarm: &JarmFingerprint) -> Vec<(&'static str, String)> {
    let answered = jarm
        .raw_responses
        .iter()
        .filter(|response| *response != JARM_EMPTY_RESPONSE)
        .count();
    vec![
        ("JARM Hash", jarm.hash.clone()),
        (
            "JARM Match",
            jarm.signature.as_ref().map_or_else(
                || "No match".to_string(),
                |sig| format!("{} ({})", sig.name, sig.server_type),
            ),
        ),
        (
            "JARM Probes Answered",
            format!("{answered}/{}", jarm.raw_responses.len()),
        ),
        (
            "JARM Probes Failed",
            format!("{}/{}", jarm.failed_probes, jarm.raw_responses.len()),
        ),
    ]
}

/// "TLS Fingerprints": JA3 (the scanner's own ClientHello), JA3S and JARM.
fn fingerprint_table(results: &ScanResults) -> Option<ReportTable> {
    let mut rows = Vec::new();
    if let Some(ja3) = results.ja3_fingerprint() {
        rows.push(("JA3 Hash", ja3.ja3_hash.clone()));
        rows.push(("JA3 String", ja3.ja3_string.clone()));
        rows.push(("JA3 Match", ja3_match(results.ja3_match())));
    }
    if let Some(ja3s) = results.ja3s_fingerprint() {
        rows.push(("JA3S Hash", ja3s.ja3s_hash.clone()));
        rows.push(("JA3S String", ja3s.ja3s_string.clone()));
        rows.push(("JA3S Match", ja3s_match(results.ja3s_match())));
    }
    if let Some(jarm) = results.jarm_fingerprint() {
        rows.extend(jarm_rows(jarm));
    }
    (!rows.is_empty()).then(|| top_level_fields("TLS Fingerprints", rows))
}

fn alpn_table(report: &AlpnReport) -> ReportTable {
    let result = &report.alpn_result;
    top_level_fields(
        "ALPN Protocol Negotiation",
        vec![
            (
                "ALPN",
                tri_state(report.support(), "Enabled", "Not enabled"),
            ),
            (
                "Supported Protocols",
                joined_or_none(&result.supported_protocols),
            ),
            (
                "Server Preferred",
                result
                    .negotiated_protocol
                    .clone()
                    .unwrap_or_else(|| "N/A".to_string()),
            ),
            (
                "HTTP/2",
                tri_state(Some(result.http2_supported), "Yes", "No"),
            ),
            (
                "HTTP/3",
                tri_state(
                    (!result.http3_inconclusive).then_some(result.http3_supported),
                    "Yes",
                    "No",
                ),
            ),
            ("Recommendations", joined_or_none(&report.recommendations)),
        ],
    )
}

/// The connectivity checks ("TLS Intolerance") and, apart, the
/// common-DH-prime check, which is a key exchange weakness, not intolerance.
fn intolerance_tables(result: &IntoleranceTestResult) -> [ReportTable; 2] {
    let (connectivity, key_exchange): (Vec<_>, Vec<_>) = build_intolerance_checks(result)
        .into_iter()
        .partition(|check| check.connectivity);
    let rows = |checks: Vec<IntoleranceCheck<'_>>, [found, clean]: [&str; 2]| {
        checks
            .into_iter()
            .map(|check| {
                let verdict = if check.is_intolerant {
                    found
                } else if check.inconclusive {
                    "Inconclusive"
                } else {
                    clean
                };
                vec![
                    check.name.to_string(),
                    verdict.to_string(),
                    result
                        .details
                        .get(check.detail_key)
                        .cloned()
                        .unwrap_or_else(|| "N/A".to_string()),
                ]
            })
            .collect()
    };
    let table = |title, rows| ReportTable {
        title,
        subsection: false,
        key_value: false,
        headers: vec!["Check", "Result", "Details"],
        rows,
    };
    [
        table(
            "TLS Intolerance",
            rows(connectivity, ["Intolerant", "Tolerant"]),
        ),
        table(
            "DH Prime Check",
            rows(key_exchange, ["Detected", "Not detected"]),
        ),
    ]
}

fn signature_table(result: &SignatureEnumerationResult) -> ReportTable {
    let rows = if result.inconclusive {
        vec![vec![
            "All".to_string(),
            "N/A".to_string(),
            "Inconclusive".to_string(),
        ]]
    } else {
        result
            .algorithms
            .iter()
            .map(|algorithm| {
                vec![
                    algorithm.name.clone(),
                    format!("0x{:04x}", algorithm.iana_value),
                    tri_state(Some(algorithm.supported), "Supported", "Not supported"),
                ]
            })
            .collect()
    };
    ReportTable {
        title: "Signature Algorithms",
        subsection: false,
        key_value: false,
        headers: vec!["Algorithm", "IANA Value", "Result"],
        rows,
    }
}

fn client_ca_table(result: &ClientCAsResult) -> ReportTable {
    // testssl.sh's clientAuth verdict (none, optional, required).
    let mut verdict = result.client_auth_label().to_string();
    verdict[..1].make_ascii_uppercase();
    let mut rows = vec![("Client Authentication", verdict)];
    rows.extend(
        result
            .cas
            .iter()
            .map(|ca| ("Acceptable CA", ca.distinguished_name.clone())),
    );
    top_level_fields("Client Certificate CAs", rows)
}

/// "Scan Warnings": one row per distinct scan-level warning (a phase that
/// could not complete, an incomplete cipher list, skipped addresses), sorted
/// like the terminal summary; `None` when there are none. Without it a file
/// report shows a missing section with no reason.
pub(crate) fn scan_warnings_table(results: &ScanResults) -> Option<ReportTable> {
    let mut warnings = results.scan_metadata.human_warnings.clone();
    if warnings.is_empty() {
        return None;
    }
    warnings.sort();
    warnings.dedup();
    Some(ReportTable {
        title: "Scan Warnings",
        subsection: false,
        key_value: false,
        headers: vec!["Warning"],
        rows: warnings.into_iter().map(|warning| vec![warning]).collect(),
    })
}

/// Fingerprint, ALPN, intolerance, signature-algorithm and client-CA tables,
/// each only when measured.
pub(crate) fn tls_detail_tables(results: &ScanResults) -> Vec<ReportTable> {
    let mut tables: Vec<ReportTable> = fingerprint_table(results).into_iter().collect();
    tables.extend(results.alpn_result().map(alpn_table));
    tables.extend(
        results
            .intolerance()
            .into_iter()
            .flat_map(intolerance_tables),
    );
    tables.extend(results.signature_algorithms().map(signature_table));
    tables.extend(results.client_cas().map(client_ca_table));
    tables
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::fingerprint::{Ja3Fingerprint, Ja3sFingerprint, JarmSignature, ServerType};
    use crate::protocols::alpn::AlpnResult;
    use crate::protocols::client_cas::ClientCA;
    use crate::protocols::signatures::SignatureAlgorithm;
    use crate::scanner::{AdvancedResults, FingerprintResults};
    use std::collections::HashMap;

    /// A scan whose certificate phase failed and whose warning was recorded
    /// twice (multi-IP merges can repeat one).
    pub(crate) fn warned_results() -> ScanResults {
        let mut results = ScanResults::default();
        results.add_human_warning("Certificate phase could not complete: 454 too many sessions");
        results.add_human_warning("Cipher list incomplete");
        results.add_human_warning("Certificate phase could not complete: 454 too many sessions");
        results
    }

    #[test]
    fn scan_warnings_table_lists_each_warning_once_in_order() {
        assert!(scan_warnings_table(&ScanResults::default()).is_none());
        let table = scan_warnings_table(&warned_results()).expect("warnings table");
        assert_eq!(table.title, "Scan Warnings");
        assert_eq!(table.headers, ["Warning"]);
        assert_eq!(
            table.rows,
            [
                ["Certificate phase could not complete: 454 too many sessions"],
                ["Cipher list incomplete"],
            ]
        );
    }

    fn alpn(enabled: bool, inconclusive: bool) -> AlpnReport {
        AlpnReport {
            alpn_enabled: enabled,
            alpn_result: AlpnResult {
                supported_protocols: if enabled {
                    vec!["h2".to_string(), "http/1.1".to_string()]
                } else {
                    Vec::new()
                },
                http2_supported: enabled,
                http3_supported: false,
                http3_inconclusive: false,
                negotiated_protocol: enabled.then(|| "h2".to_string()),
                details: Vec::new(),
                inconclusive,
            },
            spdy_supported: false,
            recommendations: vec!["retry".to_string()],
            inconclusive,
        }
    }

    /// Scan results with every section these tables render.
    pub(crate) fn detail_results() -> ScanResults {
        let mut details = HashMap::new();
        details.insert(
            "version_intolerance".to_string(),
            "rejects 0x0304".to_string(),
        );
        ScanResults {
            target: "example.com:443".to_string(),
            fingerprints: Some(FingerprintResults {
                ja3_fingerprint: Some(Ja3Fingerprint {
                    ja3_string: "771,4865,0,29,0".to_string(),
                    ja3_hash: "ja3hash".to_string(),
                    ssl_version: 771,
                    ciphers: vec![4865],
                    extensions: vec![0],
                    curves: vec![29],
                    point_formats: vec![0],
                }),
                ja3_match: Some(Ja3Signature {
                    name: "curl".to_string(),
                    category: "Tool".to_string(),
                    description: String::new(),
                    threat_level: "none".to_string(),
                }),
                ja3s_fingerprint: Some(Ja3sFingerprint {
                    ja3s_string: "771,4865,43-51".to_string(),
                    ja3s_hash: "ja3shash".to_string(),
                    ssl_version: 771,
                    cipher: 4865,
                    extensions: vec![43, 51],
                }),
                ja3s_match: Some(Ja3sSignature {
                    name: "nginx".to_string(),
                    server_type: ServerType::WebServer,
                    description: String::new(),
                    common_ports: vec![443],
                    indicators: Vec::new(),
                }),
                jarm_fingerprint: Some(JarmFingerprint {
                    hash: "jarmhash".to_string(),
                    raw_responses: vec!["c02b|0303|h2|0000".to_string(), "|||".to_string()],
                    failed_probes: 1,
                    signature: Some(JarmSignature {
                        hash: "jarmhash".to_string(),
                        name: "Cloudflare".to_string(),
                        server_type: "CDN".to_string(),
                        description: None,
                        threat_level: None,
                    }),
                }),
                client_hello_raw: Some(vec![0x16, 0x03]),
                server_hello_raw: Some(vec![0x16, 0x03]),
            }),
            advanced: Some(AdvancedResults {
                alpn_result: Some(alpn(true, false)),
                intolerance: Some(IntoleranceTestResult {
                    version_intolerance: true,
                    uses_common_dh_primes: true,
                    inconclusive: true,
                    inconclusive_checks: vec!["incorrect_sni_alerts".to_string()],
                    details,
                    ..Default::default()
                }),
                signature_algorithms: Some(SignatureEnumerationResult {
                    algorithms: vec![
                        SignatureAlgorithm {
                            name: "ecdsa_secp256r1_sha256".to_string(),
                            iana_value: 0x0403,
                            supported: true,
                        },
                        SignatureAlgorithm {
                            name: "rsa_pkcs1_sha1".to_string(),
                            iana_value: 0x0201,
                            supported: false,
                        },
                    ],
                    inconclusive: false,
                }),
                client_cas: Some(ClientCAsResult {
                    cas: vec![ClientCA {
                        distinguished_name: "CN=Client Root".to_string(),
                        organization: None,
                        common_name: Some("Client Root".to_string()),
                    }],
                    requires_client_auth: true,
                    inconclusive: false,
                    client_auth: Some(crate::protocols::client_cas::ClientAuthMode::Required),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn table<'a>(tables: &'a [ReportTable], title: &str) -> &'a ReportTable {
        tables
            .iter()
            .find(|table| table.title == title)
            .unwrap_or_else(|| panic!("missing table {title}"))
    }

    fn cell<'a>(table: &'a ReportTable, first: &str) -> &'a str {
        table
            .rows
            .iter()
            .find(|row| row[0] == first)
            .map(|row| row[1].as_str())
            .unwrap_or_else(|| panic!("missing row {first} in {}", table.title))
    }

    #[test]
    fn no_tables_when_nothing_was_measured() {
        assert!(tls_detail_tables(&ScanResults::default()).is_empty());
        let empty_fingerprints = ScanResults {
            fingerprints: Some(FingerprintResults::default()),
            ..Default::default()
        };
        assert!(tls_detail_tables(&empty_fingerprints).is_empty());
    }

    #[test]
    fn renders_every_measured_section() {
        let tables = tls_detail_tables(&detail_results());
        let titles: Vec<_> = tables.iter().map(|table| table.title).collect();
        assert_eq!(
            titles,
            vec![
                "TLS Fingerprints",
                "ALPN Protocol Negotiation",
                "TLS Intolerance",
                "DH Prime Check",
                "Signature Algorithms",
                "Client Certificate CAs",
            ]
        );

        let fingerprints = table(&tables, "TLS Fingerprints");
        assert_eq!(cell(fingerprints, "JA3 Hash"), "ja3hash");
        assert_eq!(cell(fingerprints, "JA3 String"), "771,4865,0,29,0");
        assert_eq!(cell(fingerprints, "JA3 Match"), "curl (Tool)");
        assert_eq!(cell(fingerprints, "JA3S Hash"), "ja3shash");
        assert_eq!(cell(fingerprints, "JA3S Match"), "nginx (Web Server)");
        assert_eq!(cell(fingerprints, "JARM Hash"), "jarmhash");
        assert_eq!(cell(fingerprints, "JARM Match"), "Cloudflare (CDN)");
        assert_eq!(cell(fingerprints, "JARM Probes Answered"), "1/2");
        assert_eq!(cell(fingerprints, "JARM Probes Failed"), "1/2");

        let alpn = table(&tables, "ALPN Protocol Negotiation");
        assert_eq!(cell(alpn, "ALPN"), "Enabled");
        assert_eq!(cell(alpn, "Supported Protocols"), "h2; http/1.1");
        assert_eq!(cell(alpn, "Server Preferred"), "h2");
        assert_eq!(cell(alpn, "HTTP/2"), "Yes");
        assert_eq!(cell(alpn, "HTTP/3"), "No");

        let intolerance = table(&tables, "TLS Intolerance");
        // The DH prime check is a key exchange weakness, listed apart.
        assert_eq!(intolerance.rows.len(), 4);
        assert!(
            intolerance
                .rows
                .iter()
                .all(|row| row[0] != "Common DH Primes")
        );
        let dh_primes = table(&tables, "DH Prime Check");
        assert_eq!(dh_primes.rows.len(), 1);
        assert_eq!(dh_primes.rows[0][..2], ["Common DH Primes", "Detected"]);
        let row = |name: &str| {
            intolerance
                .rows
                .iter()
                .find(|row| row[0] == name)
                .expect("intolerance row")
                .clone()
        };
        assert_eq!(row("Version Intolerance")[1], "Intolerant");
        assert_eq!(row("Version Intolerance")[2], "rejects 0x0304");
        assert_eq!(row("Incorrect SNI Alerts")[1], "Inconclusive");
        assert_eq!(row("Extension Intolerance")[1], "Tolerant");
        assert_eq!(row("Extension Intolerance")[2], "N/A");

        let signatures = table(&tables, "Signature Algorithms");
        assert_eq!(
            signatures.rows[0],
            vec!["ecdsa_secp256r1_sha256", "0x0403", "Supported"]
        );
        assert_eq!(signatures.rows[1][2], "Not supported");

        let client_cas = table(&tables, "Client Certificate CAs");
        assert_eq!(cell(client_cas, "Client Authentication"), "Required");
        assert_eq!(cell(client_cas, "Acceptable CA"), "CN=Client Root");
    }

    #[test]
    fn inconclusive_probes_are_not_reported_as_negative() {
        let mut results = detail_results();
        let fingerprints = results.fingerprints.as_mut().expect("fingerprints");
        fingerprints.ja3_match = None;
        fingerprints.ja3s_match = None;
        fingerprints
            .jarm_fingerprint
            .as_mut()
            .expect("jarm")
            .signature = None;
        let advanced = results.advanced.as_mut().expect("advanced");
        let mut unknown_h3 = alpn(false, true);
        unknown_h3.alpn_result.http3_inconclusive = true;
        advanced.alpn_result = Some(unknown_h3);
        advanced.signature_algorithms = Some(SignatureEnumerationResult {
            algorithms: Vec::new(),
            inconclusive: true,
        });
        advanced.client_cas = Some(ClientCAsResult {
            cas: Vec::new(),
            requires_client_auth: false,
            inconclusive: true,
            client_auth: None,
        });

        let tables = tls_detail_tables(&results);
        let fingerprints = table(&tables, "TLS Fingerprints");
        assert_eq!(cell(fingerprints, "JA3 Match"), "No match");
        assert_eq!(cell(fingerprints, "JA3S Match"), "No match");
        assert_eq!(cell(fingerprints, "JARM Match"), "No match");
        let alpn_table = table(&tables, "ALPN Protocol Negotiation");
        assert_eq!(cell(alpn_table, "ALPN"), "Inconclusive");
        assert_eq!(cell(alpn_table, "Supported Protocols"), "None");
        assert_eq!(cell(alpn_table, "Server Preferred"), "N/A");
        // A QUIC request that did not complete leaves HTTP/3 unknown, not "No".
        assert_eq!(cell(alpn_table, "HTTP/3"), "Inconclusive");
        assert_eq!(
            table(&tables, "Signature Algorithms").rows,
            vec![vec!["All", "N/A", "Inconclusive"]]
        );
        assert_eq!(
            cell(
                table(&tables, "Client Certificate CAs"),
                "Client Authentication"
            ),
            "Inconclusive"
        );

        let advanced = results.advanced.as_mut().expect("advanced");
        advanced.alpn_result = Some(alpn(false, false));
        advanced.client_cas = Some(ClientCAsResult {
            cas: Vec::new(),
            requires_client_auth: false,
            inconclusive: false,
            client_auth: None,
        });
        let tables = tls_detail_tables(&results);
        assert_eq!(
            cell(table(&tables, "ALPN Protocol Negotiation"), "ALPN"),
            "Not enabled"
        );
        assert_eq!(
            cell(
                table(&tables, "Client Certificate CAs"),
                "Client Authentication"
            ),
            "None"
        );
    }
}
