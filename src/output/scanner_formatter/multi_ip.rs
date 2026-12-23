use super::super::ScannerFormatter;
use crate::output::multi_ip_tables::details_cell;
use crate::scanner::ScanResults;
use colored::Colorize;

/// Plain lines for the "Scanned Addresses" and "Address Inconsistencies"
/// sections of a multi-IP scan: the facts the CSV, HTML and XML reports carry
/// as tables. The protocol and cipher sections above show the aggregate, so
/// without these a protocol offered by only one backend, or an address whose
/// scan failed, was visible in the file reports but not on screen.
fn multi_ip_lines(results: &ScanResults) -> Vec<(&'static str, Vec<String>)> {
    let mut sections = Vec::new();
    let scanned = &results.scan_metadata.scanned_ips;
    if !scanned.is_empty() {
        let lines = scanned
            .iter()
            .map(|address| {
                let ip = address.ip.to_string();
                match (&address.error, address.results.ssl_rating()) {
                    (Some(error), _) => format!("{ip:<39} ERROR: {error}"),
                    (None, Some(rating)) => {
                        format!("{ip:<39} Grade {} ({}/100)", rating.grade, rating.score)
                    }
                    (None, None) => format!("{ip:<39} scanned (no rating)"),
                }
            })
            .collect();
        sections.push(("Scanned Addresses", lines));
    }
    if let Some(inconsistencies) = results
        .scan_metadata
        .inconsistencies
        .as_ref()
        .filter(|list| !list.is_empty())
    {
        let lines = inconsistencies
            .iter()
            .flat_map(|inconsistency| {
                [
                    format!(
                        "[{}] {}: {}",
                        format!("{:?}", inconsistency.severity).to_uppercase(),
                        inconsistency.inconsistency_type,
                        inconsistency.description
                    ),
                    format!("    {}", details_cell(&inconsistency.details)),
                ]
            })
            .collect();
        sections.push(("Address Inconsistencies", lines));
    }
    sections
}

impl<'a> ScannerFormatter<'a> {
    /// Per-address results and the differences between addresses of a
    /// multi-IP scan; nothing for a single-address scan.
    pub fn display_multi_ip(&self, results: &ScanResults) {
        for (title, lines) in multi_ip_lines(results) {
            self.print_section(&format!("{title}:"), 50);
            for line in lines {
                println!("  {}", line.yellow());
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::multi_ip_tables::tests::multi_ip_results;

    #[test]
    fn multi_ip_lines_list_addresses_and_inconsistencies() {
        let mut results = multi_ip_results();
        results
            .scan_metadata
            .scanned_ips
            .push(crate::utils::anycast::IpScanResult {
                ip: "192.0.2.3".parse().unwrap(),
                results: ScanResults::default(),
                error: None,
            });
        let sections = multi_ip_lines(&results);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].0, "Scanned Addresses");
        assert_eq!(
            sections[0].1,
            [
                format!("{:<39} Grade B (80/100)", "192.0.2.1"),
                format!("{:<39} ERROR: connection refused", "192.0.2.2"),
                format!("{:<39} scanned (no rating)", "192.0.2.3"),
            ]
        );
        assert_eq!(sections[1].0, "Address Inconsistencies");
        assert_eq!(
            sections[1].1[..2],
            [
                "[HIGH] Protocol Support: Backends differ".to_string(),
                "    TLS 1.0 supported: 192.0.2.1; not supported: 192.0.2.2".to_string(),
            ]
        );
        assert_eq!(sections[1].1.len(), 4);
    }

    #[test]
    fn single_address_scans_print_nothing() {
        assert!(multi_ip_lines(&ScanResults::default()).is_empty());
        let args = crate::Args::default();
        ScannerFormatter::new(&args).display_multi_ip(&multi_ip_results());
    }
}
