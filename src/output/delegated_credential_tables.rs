// RFC 9345 delegated-credential table for the HTML and CSV reports
// (rendered by the shared table writers, which escape every cell).

use super::pqc_tables::ReportTable;
use crate::certificates::delegated_credentials::scheme_label;
use crate::scanner::ScanResults;

/// The delegated-credential verdict table, when the certificate phase ran.
pub(crate) fn delegated_credential_tables(results: &ScanResults) -> Vec<ReportTable> {
    let Some(report) = &results.delegated_credential else {
        return Vec::new();
    };
    let scheme = |scheme: Option<u16>| scheme.map_or_else(|| "N/A".to_string(), scheme_label);
    let rows = vec![
        vec!["Status".to_string(), report.status.label().to_string()],
        vec!["Details".to_string(), report.details.clone()],
        vec![
            "Credential Key".to_string(),
            scheme(report.credential_scheme),
        ],
        vec!["Signed With".to_string(), scheme(report.signature_scheme)],
        vec![
            "Expires".to_string(),
            report
                .expires_at
                .map_or_else(|| "N/A".to_string(), |expires| expires.to_rfc3339()),
        ],
        vec![
            "Issues".to_string(),
            if report.issues.is_empty() {
                "None".to_string()
            } else {
                report.issues.join("; ")
            },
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
        title: "Delegated Credential (RFC 9345)",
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
    use crate::certificates::delegated_credentials::{
        DelegatedCredentialReport, DelegatedCredentialStatus,
    };

    fn served() -> DelegatedCredentialReport {
        let mut report = DelegatedCredentialReport::inconclusive("unused");
        report.status = DelegatedCredentialStatus::Invalid;
        report.error_code = None;
        report.details =
            "The server sent a delegated credential a conforming client rejects".into();
        report.credential_scheme = Some(0x0403);
        report.signature_scheme = Some(0x0804);
        report.expires_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
        report.issues = vec!["The delegated credential has expired".to_string()];
        report
    }

    #[test]
    fn no_table_without_the_certificate_phase() {
        assert!(delegated_credential_tables(&ScanResults::default()).is_empty());
    }

    #[test]
    fn the_table_lists_status_schemes_and_issues() {
        let results = ScanResults {
            delegated_credential: Some(served()),
            ..Default::default()
        };
        let rows = &delegated_credential_tables(&results)[0].rows;
        assert_eq!(rows[0][1], "Served but invalid");
        assert_eq!(rows[2][1], "ecdsa_secp256r1_sha256 (0x0403)");
        assert_eq!(rows[3][1], "rsa_pss_rsae_sha256 (0x0804)");
        assert!(rows[4][1].starts_with("2023-11-14"));
        assert_eq!(rows[5][1], "The delegated credential has expired");
        assert_eq!(rows[6][1], "N/A");

        let results = ScanResults {
            delegated_credential: Some(DelegatedCredentialReport::inconclusive("tls_error")),
            ..Default::default()
        };
        let rows = &delegated_credential_tables(&results)[0].rows;
        assert_eq!(rows[2][1], "N/A");
        assert_eq!(rows[4][1], "N/A");
        assert_eq!(rows[5][1], "None");
        assert_eq!(rows[6][1], "tls_error");
    }

    #[test]
    fn every_report_format_carries_the_verdict() {
        let results = ScanResults {
            target: "dc.example:443".to_string(),
            delegated_credential: Some(served()),
            ..Default::default()
        };
        let xml = crate::output::xml::generate_xml_report(&results).unwrap();
        assert!(xml.contains("<delegated_credential>"));
        assert!(xml.contains("<status>invalid</status>"));
        let csv = crate::output::csv::generate_csv(&results).unwrap();
        assert!(csv.contains("=== DELEGATED CREDENTIAL (RFC 9345) ==="));
        assert!(csv.contains("has expired"));
        let html = crate::output::html::generate_html_report(&results).unwrap();
        assert!(html.contains("Delegated Credential (RFC 9345)"));
        let json = serde_json::to_value(&results).unwrap();
        assert_eq!(json["delegated_credential"]["status"], "invalid");
        assert_eq!(json["delegated_credential"]["signature_scheme"], 0x0804);
        let back: ScanResults = serde_json::from_value(json).unwrap();
        assert_eq!(back.delegated_credential, results.delegated_credential);
        let plain = serde_json::to_value(ScanResults::default()).unwrap();
        assert!(plain.get("delegated_credential").is_none());
    }
}
