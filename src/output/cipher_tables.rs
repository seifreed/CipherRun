// Cipher suite tables shared by the HTML and CSV reports.
//
// The JSON report carries every accepted cipher suite per protocol; these
// tables give the HTML and CSV reports the same data. Protocols are listed
// oldest first and suites keep the order the scan recorded them in, so the
// output is deterministic. A scan without a cipher phase produces no table.

use super::pqc_tables::ReportTable;
use crate::ciphers::tester::{CipherOrder, ProtocolCipherSummary};
use crate::protocols::Protocol;
use crate::scanner::ScanResults;

const SUITE_HEADERS: [&str; 11] = [
    "Protocol",
    "Cipher Suite (IANA)",
    "OpenSSL Name",
    "Hex Code",
    "Key Exchange",
    "Authentication",
    "Encryption",
    "Bits",
    "Strength",
    "Forward Secrecy",
    "AEAD",
];

const ORDER_HEADERS: [&str; 4] = [
    "Protocol",
    "Accepted Suites",
    "Server Enforces Order",
    "Preferred Cipher",
];

fn yes_no(value: bool) -> String {
    if value { "Yes" } else { "No" }.to_string()
}

/// "Server Enforces Order": Yes, No (the client chooses) or Undetermined
/// (inconsistent server choices or failed order probes), never collapsing
/// the last into "No".
fn server_order_cell(summary: &ProtocolCipherSummary) -> String {
    match summary.cipher_order {
        CipherOrder::Server | CipherOrder::Client => yes_no(summary.server_ordered),
        CipherOrder::Undetermined => "Undetermined".to_string(),
    }
}

/// Protocols with at least one accepted suite, oldest first.
fn sorted_summaries(results: &ScanResults) -> Vec<(&Protocol, &ProtocolCipherSummary)> {
    let mut summaries: Vec<_> = results
        .ciphers
        .iter()
        .filter(|(_, summary)| !summary.supported_ciphers.is_empty())
        .collect();
    summaries.sort_by_key(|(protocol, _)| **protocol);
    summaries
}

/// "Cipher Suites" (one row per accepted suite) and "Cipher Order" (one row
/// per protocol) tables, or nothing when no suite was enumerated.
pub(crate) fn cipher_tables(results: &ScanResults) -> Vec<ReportTable> {
    let summaries = sorted_summaries(results);
    if summaries.is_empty() {
        return Vec::new();
    }

    let suites = summaries
        .iter()
        .flat_map(|(protocol, summary)| {
            summary.supported_ciphers.iter().map(move |cipher| {
                vec![
                    protocol.to_string(),
                    cipher.iana_name.clone(),
                    cipher.openssl_name.clone(),
                    format!("0x{}", cipher.hexcode),
                    cipher.key_exchange.clone(),
                    cipher.authentication.clone(),
                    cipher.encryption.clone(),
                    cipher.bits.to_string(),
                    cipher.strength().to_string(),
                    yes_no(cipher.has_forward_secrecy()),
                    yes_no(cipher.is_aead()),
                ]
            })
        })
        .collect();

    let order = summaries
        .iter()
        .map(|(protocol, summary)| {
            vec![
                protocol.to_string(),
                summary.supported_ciphers.len().to_string(),
                server_order_cell(summary),
                summary
                    .preferred_cipher
                    .as_ref()
                    .map(|cipher| cipher.iana_name.clone())
                    .unwrap_or_else(|| "N/A".to_string()),
            ]
        })
        .collect();

    vec![
        ReportTable {
            title: "Cipher Suites",
            subsection: false,
            key_value: false,
            headers: SUITE_HEADERS.to_vec(),
            rows: suites,
        },
        ReportTable {
            title: "Cipher Order",
            subsection: true,
            key_value: false,
            headers: ORDER_HEADERS.to_vec(),
            rows: order,
        },
    ]
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::CipherCounts;

    fn suite(
        hexcode: &str,
        iana: &str,
        openssl: &str,
        kx: &str,
        enc: &str,
        bits: u16,
    ) -> CipherSuite {
        CipherSuite {
            hexcode: hexcode.to_string(),
            openssl_name: openssl.to_string(),
            iana_name: iana.to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: kx.to_string(),
            authentication: "RSA".to_string(),
            encryption: enc.to_string(),
            mac: "AEAD".to_string(),
            bits,
            export: false,
        }
    }

    fn summary(
        protocol: Protocol,
        ciphers: Vec<CipherSuite>,
        server_ordered: bool,
    ) -> ProtocolCipherSummary {
        ProtocolCipherSummary {
            protocol,
            preferred_cipher: server_ordered.then(|| ciphers[0].clone()),
            supported_ciphers: ciphers,
            server_ordered,
            cipher_order: if server_ordered {
                CipherOrder::Server
            } else {
                CipherOrder::Client
            },
            server_preference: Vec::new(),
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        }
    }

    #[test]
    fn no_cipher_phase_produces_no_table() {
        assert!(cipher_tables(&ScanResults::default()).is_empty());

        let mut results = ScanResults::default();
        results
            .ciphers
            .insert(Protocol::TLS10, summary(Protocol::TLS10, Vec::new(), false));
        assert!(cipher_tables(&results).is_empty());
    }

    #[test]
    fn suites_are_listed_per_protocol_oldest_first() {
        let mut results = ScanResults::default();
        let mut tls13 = suite(
            "1301",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "any",
            "AESGCM(128)",
            128,
        );
        tls13.protocol = "TLSv1.3".to_string();
        results.ciphers.insert(
            Protocol::TLS13,
            summary(Protocol::TLS13, vec![tls13], false),
        );
        results.ciphers.insert(
            Protocol::TLS12,
            summary(
                Protocol::TLS12,
                vec![
                    suite(
                        "c02f",
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                        "ECDHE-RSA-AES128-GCM-SHA256",
                        "ECDH",
                        "AESGCM(128)",
                        128,
                    ),
                    suite(
                        "000a",
                        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                        "DES-CBC3-SHA",
                        "RSA",
                        "3DES(168)",
                        112,
                    ),
                ],
                true,
            ),
        );

        let tables = cipher_tables(&results);
        assert_eq!(tables.len(), 2);

        let suites = &tables[0];
        assert_eq!(suites.title, "Cipher Suites");
        assert!(!suites.subsection);
        assert_eq!(suites.headers, SUITE_HEADERS.to_vec());
        assert_eq!(
            suites.rows,
            vec![
                vec![
                    "TLS 1.2",
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                    "ECDHE-RSA-AES128-GCM-SHA256",
                    "0xc02f",
                    "ECDH",
                    "RSA",
                    "AESGCM(128)",
                    "128",
                    "MEDIUM",
                    "Yes",
                    "Yes",
                ],
                vec![
                    "TLS 1.2",
                    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                    "DES-CBC3-SHA",
                    "0x000a",
                    "RSA",
                    "RSA",
                    "3DES(168)",
                    "112",
                    "LOW",
                    "No",
                    "No",
                ],
                vec![
                    "TLS 1.3",
                    "TLS_AES_128_GCM_SHA256",
                    "TLS_AES_128_GCM_SHA256",
                    "0x1301",
                    "any",
                    "RSA",
                    "AESGCM(128)",
                    "128",
                    "MEDIUM",
                    "Yes",
                    "Yes",
                ],
            ]
        );

        let order = &tables[1];
        assert_eq!(order.title, "Cipher Order");
        assert!(order.subsection);
        assert_eq!(
            order.rows,
            vec![
                vec![
                    "TLS 1.2",
                    "2",
                    "Yes",
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                ],
                vec!["TLS 1.3", "1", "No", "N/A"],
            ]
        );
    }

    #[test]
    fn undetermined_cipher_order_is_not_reported_as_client_order() {
        let mut undetermined = summary(
            Protocol::TLS12,
            vec![suite(
                "c02f",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDH",
                "AESGCM(128)",
                128,
            )],
            false,
        );
        undetermined.cipher_order = CipherOrder::Undetermined;
        let mut results = ScanResults::default();
        results.ciphers.insert(Protocol::TLS12, undetermined);

        let tables = cipher_tables(&results);
        assert_eq!(
            tables[1].rows,
            vec![vec!["TLS 1.2", "1", "Undetermined", "N/A"]]
        );
    }
}
