// MTA-STS, TLS-RPT and DANE tables of an `--mx` scan for the HTML and CSV
// reports (rendered by the same table writers as the PQC tables, which
// escape every cell).

use super::pqc_tables::ReportTable;
use crate::mail_security::MailSecurityReport;
use crate::mail_security::dane::{DaneMxReport, TlsaRecordInfo};
use crate::scanner::ScanResults;

const FIELD_VALUE: [&str; 2] = ["Field", "Value"];
const COVERAGE_HEADERS: [&str; 3] = ["MX Host", "Matched Pattern", "Certificate Valid"];
const DANE_HEADERS: [&str; 7] = [
    "MX Host",
    "TLSA Name",
    "Status",
    "TLSA DNSSEC",
    "Address DNSSEC",
    "TLSA Records",
    "Error",
];

fn or_na(value: Option<&str>) -> String {
    value.unwrap_or("N/A").to_string()
}

fn joined(values: &[String]) -> String {
    if values.is_empty() {
        "N/A".to_string()
    } else {
        values.join("; ")
    }
}

fn optional_bool(value: Option<bool>) -> String {
    match value {
        Some(true) => "Yes",
        Some(false) => "No",
        None => "Unknown",
    }
    .to_string()
}

/// `DANE-EE 3 1 1 <hex> (matches)`; the outcome names why a usable record
/// did not match.
fn tlsa_record(record: &TlsaRecordInfo) -> String {
    let outcome = match (record.usable, record.matched) {
        (false, _) => "unusable for SMTP".to_string(),
        (true, None) => "not checked".to_string(),
        (true, Some(true)) => "matches".to_string(),
        (true, Some(false)) => record
            .failure
            .clone()
            .unwrap_or_else(|| "no_match".to_string()),
    };
    format!(
        "{} {} {} {} {} ({outcome})",
        record.usage_name, record.usage, record.selector, record.matching_type, record.data
    )
}

fn dane_row(mx: &DaneMxReport) -> Vec<String> {
    let records: Vec<String> = mx.records.iter().map(tlsa_record).collect();
    vec![
        mx.hostname.clone(),
        mx.tlsa_name.clone(),
        mx.status.label().to_string(),
        or_na(mx.tlsa_dnssec.as_deref()),
        or_na(mx.address_dnssec.as_deref()),
        joined(&records),
        or_na(mx.error_code.as_deref()),
    ]
}

fn summary_table(report: &MailSecurityReport) -> ReportTable {
    let sts = &report.mta_sts;
    let policy = sts.policy.as_ref();
    let rows: Vec<(&str, String)> = vec![
        ("Domain", report.domain.clone()),
        ("Scanned Port", report.port.to_string()),
        ("MTA-STS", sts.status.label().to_string()),
        ("MTA-STS TXT", or_na(sts.txt_record.as_deref())),
        ("MTA-STS Policy URL", sts.policy_url.clone()),
        ("Policy Mode", or_na(policy.and_then(|p| p.mode.as_deref()))),
        (
            "Policy Max Age",
            policy
                .and_then(|p| p.max_age)
                .map_or_else(|| "N/A".to_string(), |age| age.to_string()),
        ),
        ("Policy MX", joined(policy.map_or(&[][..], |p| &p.mx))),
        ("MTA-STS Errors", joined(&sts.errors)),
        ("MTA-STS Warnings", joined(&sts.warnings)),
        ("TLS-RPT", optional_bool(Some(report.tls_rpt.published))),
        ("TLS-RPT Record", or_na(report.tls_rpt.record.as_deref())),
        ("TLS-RPT rua", joined(&report.tls_rpt.rua)),
        ("TLS-RPT Errors", joined(&report.tls_rpt.errors)),
        ("MX DNSSEC", report.mx_dnssec.clone()),
    ];
    ReportTable {
        title: "Mail Transport Security (MTA-STS / TLS-RPT)",
        subsection: false,
        key_value: true,
        headers: FIELD_VALUE.to_vec(),
        rows: rows
            .into_iter()
            .map(|(field, value)| vec![field.to_string(), value])
            .collect(),
    }
}

/// Mail transport security tables for an aggregated `--mx` result.
pub(crate) fn mail_security_tables(results: &ScanResults) -> Vec<ReportTable> {
    let Some(report) = &results.mail_security else {
        return Vec::new();
    };
    let mut tables = vec![summary_table(report)];
    if !report.mta_sts.mx_coverage.is_empty() {
        let rows = report
            .mta_sts
            .mx_coverage
            .iter()
            .map(|mx| {
                vec![
                    mx.hostname.clone(),
                    or_na(mx.matched_pattern.as_deref()),
                    optional_bool(mx.certificate_valid),
                ]
            })
            .collect();
        tables.push(ReportTable {
            title: "MTA-STS MX Coverage",
            subsection: true,
            key_value: false,
            headers: COVERAGE_HEADERS.to_vec(),
            rows,
        });
    }
    tables.push(ReportTable {
        title: "DANE (TLSA per MX host)",
        subsection: true,
        key_value: false,
        headers: DANE_HEADERS.to_vec(),
        rows: report.dane.iter().map(dane_row).collect(),
    });
    tables
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mail_security::dane::DaneStatus;
    use crate::mail_security::mta_sts::{
        MtaStsPolicy, MtaStsReport, MtaStsStatus, MxPolicyMatch, TlsRptReport,
    };

    pub(crate) const HOSTILE: &str = "<script>a,\"b\"</script>";

    fn tlsa(usable: bool, matched: Option<bool>, failure: Option<&str>) -> TlsaRecordInfo {
        TlsaRecordInfo {
            usage: 2,
            selector: 0,
            matching_type: 1,
            usage_name: "DANE-TA".into(),
            data: "ab".into(),
            usable,
            matched,
            failure: failure.map(str::to_string),
        }
    }

    pub(crate) fn mail_report() -> MailSecurityReport {
        MailSecurityReport {
            domain: "example.com".into(),
            port: 25,
            mta_sts: MtaStsReport {
                status: MtaStsStatus::Valid,
                txt_record: Some(format!("v=STSv1; id={HOSTILE}")),
                id: Some("1".into()),
                policy_url: "https://mta-sts.example.com/.well-known/mta-sts.txt".into(),
                policy: Some(MtaStsPolicy {
                    version: Some("STSv1".into()),
                    mode: Some("enforce".into()),
                    mx: vec!["*.example.com".into(), "mx.other.net".into()],
                    max_age: Some(86400),
                }),
                mx_coverage: vec![
                    MxPolicyMatch {
                        hostname: "mx1.example.com".into(),
                        matched_pattern: Some("*.example.com".into()),
                        certificate_valid: Some(true),
                    },
                    MxPolicyMatch {
                        hostname: "mx2.example.org".into(),
                        matched_pattern: None,
                        certificate_valid: None,
                    },
                    MxPolicyMatch {
                        hostname: "mx3.example.com".into(),
                        matched_pattern: Some("*.example.com".into()),
                        certificate_valid: Some(false),
                    },
                ],
                errors: Vec::new(),
                warnings: vec!["w1".into()],
            },
            tls_rpt: TlsRptReport {
                published: true,
                record: Some("v=TLSRPTv1; rua=mailto:tls@example.com".into()),
                rua: vec!["mailto:tls@example.com".into()],
                errors: Vec::new(),
            },
            mx_dnssec: "secure".into(),
            dane: vec![
                DaneMxReport {
                    hostname: "mx1.example.com".into(),
                    tlsa_name: "_25._tcp.mx1.example.com".into(),
                    status: DaneStatus::Mismatch,
                    tlsa_dnssec: Some("secure".into()),
                    address_dnssec: Some("secure".into()),
                    records: vec![
                        tlsa(true, Some(true), None),
                        tlsa(true, Some(false), Some("name_mismatch")),
                        tlsa(true, Some(false), None),
                        tlsa(true, None, None),
                        tlsa(false, None, None),
                    ],
                    error_code: None,
                },
                DaneMxReport {
                    hostname: HOSTILE.into(),
                    tlsa_name: String::new(),
                    status: DaneStatus::DnsError,
                    tlsa_dnssec: None,
                    address_dnssec: None,
                    records: Vec::new(),
                    error_code: Some("servfail".into()),
                },
            ],
        }
    }

    pub(crate) fn mail_results() -> ScanResults {
        ScanResults {
            mail_security: Some(mail_report()),
            ..Default::default()
        }
    }

    #[test]
    fn no_tables_without_mail_security() {
        assert!(mail_security_tables(&ScanResults::default()).is_empty());
    }

    #[test]
    fn tables_cover_mta_sts_tls_rpt_and_dane() {
        let tables = mail_security_tables(&mail_results());
        assert_eq!(tables.len(), 3);
        let summary = &tables[0];
        assert!(!summary.subsection && summary.key_value);
        let field = |name: &str| {
            summary
                .rows
                .iter()
                .find(|row| row[0] == name)
                .map(|row| row[1].clone())
                .unwrap()
        };
        assert_eq!(field("Scanned Port"), "25");
        assert_eq!(field("MTA-STS"), "valid");
        assert_eq!(field("Policy Mode"), "enforce");
        assert_eq!(field("Policy Max Age"), "86400");
        assert_eq!(field("Policy MX"), "*.example.com; mx.other.net");
        assert_eq!(field("MTA-STS Errors"), "N/A");
        assert_eq!(field("TLS-RPT"), "Yes");
        assert_eq!(field("MX DNSSEC"), "secure");
        let coverage: Vec<&str> = tables[1].rows.iter().map(|r| r[2].as_str()).collect();
        assert_eq!(coverage, ["Yes", "Unknown", "No"]);
        assert_eq!(tables[1].rows[1][1], "N/A");
        let dane = &tables[2];
        assert_eq!(dane.headers, DANE_HEADERS);
        assert_eq!(
            dane.rows[0][1..3],
            [
                "_25._tcp.mx1.example.com",
                "MISMATCH (no TLSA record matches the certificate)"
            ]
        );
        assert_eq!(
            dane.rows[0][5],
            "DANE-TA 2 0 1 ab (matches); DANE-TA 2 0 1 ab (name_mismatch); \
             DANE-TA 2 0 1 ab (no_match); DANE-TA 2 0 1 ab (not checked); \
             DANE-TA 2 0 1 ab (unusable for SMTP)"
        );
        assert_eq!(
            dane.rows[1][..],
            [
                HOSTILE,
                "",
                "TLSA lookup failed",
                "N/A",
                "N/A",
                "N/A",
                "servfail"
            ]
        );
    }

    #[test]
    fn minimal_report_has_no_coverage_table() {
        let mut report = mail_report();
        report.mta_sts.policy = None;
        report.mta_sts.mx_coverage.clear();
        let results = ScanResults {
            mail_security: Some(report),
            ..Default::default()
        };
        let tables = mail_security_tables(&results);
        assert_eq!(tables.len(), 2);
        let row = |name: &str| tables[0].rows.iter().find(|r| r[0] == name).unwrap()[1].clone();
        assert_eq!(row("Policy MX"), "N/A");
        assert_eq!(row("Policy Max Age"), "N/A");
    }

    #[test]
    fn report_round_trips_through_scan_results_json() {
        let json = serde_json::to_string(&mail_results()).unwrap();
        let back: ScanResults = serde_json::from_str(&json).unwrap();
        assert_eq!(back.mail_security, Some(mail_report()));
        let plain = serde_json::to_value(ScanResults::default()).unwrap();
        assert!(plain.get("mail_security").is_none());
    }
}
