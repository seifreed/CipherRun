// Encrypted ClientHello table of an `--ech` scan for the HTML and CSV
// reports (rendered by the shared table writers, which escape every cell).

use super::pqc_tables::ReportTable;
use crate::protocols::ech::EchConfigInfo;
use crate::scanner::ScanResults;

fn configs(configs: &[EchConfigInfo]) -> String {
    if configs.is_empty() {
        "None".to_string()
    } else {
        configs
            .iter()
            .map(EchConfigInfo::summary)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// The ECH verdict table, when the scan probed ECH.
pub(crate) fn ech_tables(results: &ScanResults) -> Vec<ReportTable> {
    let Some(report) = &results.ech else {
        return Vec::new();
    };
    let rows = vec![
        vec!["Status".to_string(), report.status.label().to_string()],
        vec![
            "Published Configs".to_string(),
            configs(&report.published_configs),
        ],
        vec![
            "Retry Configs".to_string(),
            report
                .retry_configs
                .as_deref()
                .map_or_else(|| "None sent".to_string(), configs),
        ],
        vec![
            "Reason".to_string(),
            report
                .error_code
                .clone()
                .unwrap_or_else(|| "N/A".to_string()),
        ],
    ];
    vec![ReportTable {
        title: "Encrypted ClientHello (ECH)",
        subsection: false,
        key_value: true,
        headers: vec!["Field", "Value"],
        rows,
    }]
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::ech::{EchReport, EchStatus, config_list_fixture, parse_config_list};

    #[test]
    fn no_table_without_an_ech_probe() {
        assert!(ech_tables(&ScanResults::default()).is_empty());
    }

    #[test]
    fn the_table_lists_status_configs_and_retry_configs() {
        let published = parse_config_list(&config_list_fixture(1, "public.example")).unwrap();
        let mut report = EchReport::new(EchStatus::AcceptedAfterRetry, published.clone());
        report.retry_configs = Some(published);
        let results = ScanResults {
            ech: Some(report),
            ..Default::default()
        };
        let tables = ech_tables(&results);
        assert_eq!(tables.len(), 1);
        let rows = &tables[0].rows;
        assert_eq!(rows[0][1], "Accepted after retry (stale DNS config)");
        assert!(rows[1][1].contains("public name public.example"));
        assert!(rows[2][1].contains("id 1"));
        assert_eq!(rows[3][1], "N/A");

        let results = ScanResults {
            ech: Some(EchReport::inconclusive(Vec::new(), "connect_failed")),
            ..Default::default()
        };
        let rows = &ech_tables(&results)[0].rows;
        assert_eq!(rows[1][1], "None");
        assert_eq!(rows[2][1], "None sent");
        assert_eq!(rows[3][1], "connect_failed");
    }

    #[test]
    fn every_report_format_carries_the_verdict() {
        let published = parse_config_list(&config_list_fixture(7, "cover.example")).unwrap();
        let results = ScanResults {
            target: "ech.example:443".to_string(),
            ech: Some(EchReport::new(EchStatus::Accepted, published)),
            ..Default::default()
        };
        let xml = crate::output::xml::generate_xml_report(&results).unwrap();
        assert!(xml.contains("<ech>"));
        assert!(xml.contains("<status>accepted</status>"));
        assert!(xml.contains("<public_name>cover.example</public_name>"));
        let csv = crate::output::csv::generate_csv(&results).unwrap();
        assert!(csv.contains("=== ENCRYPTED CLIENTHELLO (ECH) ==="));
        assert!(csv.contains("cover.example"));
        let html = crate::output::html::generate_html_report(&results).unwrap();
        assert!(html.contains("Encrypted ClientHello (ECH)"));
        let json = serde_json::to_value(&results).unwrap();
        assert_eq!(json["ech"]["status"], "accepted");
        assert_eq!(json["ech"]["published_configs"][0]["config_id"], 7);
        assert!(json["ech"].get("error_code").is_none());
        let back: ScanResults = serde_json::from_value(json).unwrap();
        assert_eq!(back.ech, results.ech);
        let plain = serde_json::to_value(ScanResults::default()).unwrap();
        assert!(plain.get("ech").is_none());
    }
}
