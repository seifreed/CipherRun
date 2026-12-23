// Multi-IP tables shared by the HTML and CSV reports.
//
// A host that resolves to several addresses is scanned on each of them and
// the report shows the worst case. The terminal and JSON reports also list
// every address with its own result and the differences found between them;
// these tables give the file reports the same data. A single-address scan
// produces no table.

use super::pqc_tables::ReportTable;
use crate::scanner::ScanResults;
use crate::scanner::inconsistency::{Inconsistency, InconsistencyDetails};
use std::net::IpAddr;

/// Addresses sorted and joined with ", ".
fn addresses(ips: &[IpAddr]) -> String {
    let mut ips = ips.to_vec();
    ips.sort();
    ips.iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `address: value` pairs sorted by address and joined with "; ".
fn by_address(mut entries: Vec<(IpAddr, String)>) -> String {
    entries.sort();
    entries
        .into_iter()
        .map(|(ip, value)| format!("{ip}: {value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// What each address answered, in one cell.
pub(crate) fn details_cell(details: &InconsistencyDetails) -> String {
    match details {
        InconsistencyDetails::Protocols {
            protocol,
            ips_with_support,
            ips_without_support,
        } => format!(
            "{protocol} supported: {}; not supported: {}",
            addresses(ips_with_support),
            addresses(ips_without_support)
        ),
        InconsistencyDetails::Certificates { fingerprints } => by_address(
            fingerprints
                .iter()
                .map(|(ip, fingerprint)| (*ip, fingerprint.clone()))
                .collect(),
        ),
        InconsistencyDetails::Grades { grades } => by_address(
            grades
                .iter()
                .map(|(ip, (grade, score))| (*ip, format!("{grade} ({score}/100)")))
                .collect(),
        ),
        InconsistencyDetails::CipherSuites { differences } => by_address(
            differences
                .iter()
                .map(|(ip, suites)| (*ip, suites.join(" ")))
                .collect(),
        ),
        InconsistencyDetails::SessionResumption {
            ips_with_caching,
            ips_with_tickets,
            ips_without,
        } => format!(
            "caching: {}; tickets: {}; none: {}",
            addresses(ips_with_caching),
            addresses(ips_with_tickets),
            addresses(ips_without)
        ),
        InconsistencyDetails::Alpn { protocols_by_ip } => by_address(
            protocols_by_ip
                .iter()
                .map(|(ip, protocols)| (*ip, protocols.join(" ")))
                .collect(),
        ),
        InconsistencyDetails::Values {
            subject,
            values_by_ip,
        } => format!(
            "{subject}: {}",
            by_address(
                values_by_ip
                    .iter()
                    .map(|(ip, value)| (*ip, value.clone()))
                    .collect()
            )
        ),
    }
}

fn inconsistency_row(inconsistency: &Inconsistency) -> Vec<String> {
    vec![
        inconsistency.inconsistency_type.to_string(),
        format!("{:?}", inconsistency.severity),
        inconsistency.description.clone(),
        addresses(&inconsistency.ips_affected),
        details_cell(&inconsistency.details),
    ]
}

/// "Scanned Addresses" (each address with its grade, or the error that
/// stopped its scan) and "Address Inconsistencies" (what differs between the
/// addresses), each only when the scan covered several addresses.
pub(crate) fn multi_ip_tables(results: &ScanResults) -> Vec<ReportTable> {
    let mut tables = Vec::new();
    let scanned = &results.scan_metadata.scanned_ips;
    if !scanned.is_empty() {
        tables.push(ReportTable {
            title: "Scanned Addresses",
            subsection: false,
            key_value: false,
            headers: vec!["Address", "Grade", "Score", "Error"],
            rows: scanned
                .iter()
                .map(|address| {
                    let rating = address.results.ssl_rating();
                    vec![
                        address.ip.to_string(),
                        rating.map_or("N/A".to_string(), |r| r.grade.to_string()),
                        rating.map_or("N/A".to_string(), |r| r.score.to_string()),
                        address.error.clone().unwrap_or_default(),
                    ]
                })
                .collect(),
        });
    }
    if let Some(inconsistencies) = results
        .scan_metadata
        .inconsistencies
        .as_ref()
        .filter(|list| !list.is_empty())
    {
        tables.push(ReportTable {
            title: "Address Inconsistencies",
            subsection: true,
            key_value: false,
            headers: vec!["Type", "Severity", "Description", "Addresses", "Details"],
            rows: inconsistencies.iter().map(inconsistency_row).collect(),
        });
    }
    tables
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::protocols::Protocol;
    use crate::rating::{Grade, RatingResult};
    use crate::scanner::RatingResults;
    use crate::scanner::inconsistency::InconsistencyType;
    use crate::utils::anycast::IpScanResult;
    use crate::vulnerabilities::Severity;
    use std::collections::HashMap;

    const A: &str = "192.0.2.1";
    const B: &str = "192.0.2.2";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn graded(grade: Grade, score: u8) -> ScanResults {
        ScanResults {
            rating: Some(RatingResults {
                ssl_rating: Some(RatingResult {
                    grade,
                    score,
                    certificate_score: 100,
                    protocol_score: 100,
                    key_exchange_score: 100,
                    cipher_strength_score: 100,
                    warnings: Vec::new(),
                }),
            }),
            ..Default::default()
        }
    }

    fn inconsistency(details: InconsistencyDetails) -> Inconsistency {
        Inconsistency {
            inconsistency_type: InconsistencyType::ProtocolSupport,
            severity: Severity::High,
            description: "Backends differ".to_string(),
            ips_affected: vec![ip(B), ip(A)],
            details,
        }
    }

    /// A two-address scan: the second address failed, and the addresses
    /// disagree on TLS 1.0 and on a check's result.
    pub(crate) fn multi_ip_results() -> ScanResults {
        let mut results = ScanResults::default();
        results.scan_metadata.scanned_ips = vec![
            IpScanResult {
                ip: ip(A),
                results: graded(Grade::B, 80),
                error: None,
            },
            IpScanResult {
                ip: ip(B),
                results: ScanResults::default(),
                error: Some("connection refused".to_string()),
            },
        ];
        results.scan_metadata.inconsistencies = Some(vec![
            inconsistency(InconsistencyDetails::Protocols {
                protocol: Protocol::TLS10,
                ips_with_support: vec![ip(A)],
                ips_without_support: vec![ip(B)],
            }),
            inconsistency(InconsistencyDetails::Values {
                subject: "Heartbleed".to_string(),
                values_by_ip: HashMap::from([
                    (ip(B), "not vulnerable".to_string()),
                    (ip(A), "vulnerable".to_string()),
                ]),
            }),
        ]);
        results
    }

    #[test]
    fn single_address_scans_produce_no_table() {
        assert!(multi_ip_tables(&ScanResults::default()).is_empty());
        let mut no_differences = ScanResults::default();
        no_differences.scan_metadata.inconsistencies = Some(Vec::new());
        assert!(multi_ip_tables(&no_differences).is_empty());
    }

    #[test]
    fn addresses_and_inconsistencies_are_tabulated() {
        let tables = multi_ip_tables(&multi_ip_results());
        assert_eq!(tables[0].title, "Scanned Addresses");
        assert_eq!(
            tables[0].rows,
            [[A, "B", "80", ""], [B, "N/A", "N/A", "connection refused"],]
        );
        assert_eq!(tables[1].title, "Address Inconsistencies");
        assert!(tables[1].subsection);
        assert_eq!(
            tables[1].rows,
            [
                [
                    "Protocol Support",
                    "High",
                    "Backends differ",
                    "192.0.2.1, 192.0.2.2",
                    "TLS 1.0 supported: 192.0.2.1; not supported: 192.0.2.2",
                ],
                [
                    "Protocol Support",
                    "High",
                    "Backends differ",
                    "192.0.2.1, 192.0.2.2",
                    "Heartbleed: 192.0.2.1: vulnerable; 192.0.2.2: not vulnerable",
                ],
            ]
        );
    }

    #[test]
    fn every_detail_kind_names_each_address() {
        let one = |value: &str| HashMap::from([(ip(B), value.to_string()), (ip(A), "x".into())]);
        let cases = [
            (
                InconsistencyDetails::Certificates {
                    fingerprints: one("ab:cd"),
                },
                "192.0.2.1: x; 192.0.2.2: ab:cd",
            ),
            (
                InconsistencyDetails::Grades {
                    grades: HashMap::from([(ip(A), ("A".to_string(), 95))]),
                },
                "192.0.2.1: A (95/100)",
            ),
            (
                InconsistencyDetails::CipherSuites {
                    differences: HashMap::from([(
                        ip(A),
                        vec!["TLS_A".to_string(), "TLS_B".to_string()],
                    )]),
                },
                "192.0.2.1: TLS_A TLS_B",
            ),
            (
                InconsistencyDetails::SessionResumption {
                    ips_with_caching: vec![ip(A)],
                    ips_with_tickets: Vec::new(),
                    ips_without: vec![ip(B)],
                },
                "caching: 192.0.2.1; tickets: ; none: 192.0.2.2",
            ),
            (
                InconsistencyDetails::Alpn {
                    protocols_by_ip: HashMap::from([(ip(A), vec!["h2".to_string()])]),
                },
                "192.0.2.1: h2",
            ),
        ];
        for (details, expected) in cases {
            assert_eq!(details_cell(&details), expected);
        }
    }
}
