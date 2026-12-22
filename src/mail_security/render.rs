// Terminal rendering of the mail transport security section.

use super::MailSecurityReport;
use super::dane::{DaneMxReport, DaneStatus};
use super::mta_sts::{MtaStsReport, MtaStsStatus, TlsRptReport};
use colored::Colorize;
use std::fmt::Write;

/// Hex digits of TLSA association data shown before truncation.
const DATA_PREVIEW: usize = 16;

/// Escape control characters in a value that came from DNS or the policy
/// body, so a hostile record cannot inject terminal escape sequences.
fn safe(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn safe_join(values: &[String]) -> String {
    safe(&values.join(", "))
}

/// Render the MTA-STS / TLS-RPT / DANE section for one domain.
pub fn render_mail_security(report: &MailSecurityReport) -> String {
    let mut out = String::new();
    let title = format!(
        "Mail Transport Security (MTA-STS / DANE): {}",
        report.domain
    );
    let _ = writeln!(out, "\n{}", title.cyan().bold());
    let _ = writeln!(out, "{}", "=".repeat(title.len()));
    render_mta_sts(&mut out, &report.mta_sts);
    render_tls_rpt(&mut out, &report.tls_rpt);
    let dane = format!("DANE (TLSA _{}._tcp.<mx>):", report.port);
    let _ = writeln!(out, "{} [MX DNSSEC: {}]", dane.bold(), report.mx_dnssec);
    for mx in &report.dane {
        render_dane(&mut out, mx);
    }
    out
}

fn mta_sts_status(status: MtaStsStatus) -> String {
    match status {
        MtaStsStatus::Valid => status.label().green().to_string(),
        MtaStsStatus::NotPublished => status.label().yellow().to_string(),
        _ => status.label().red().to_string(),
    }
}

fn render_mta_sts(out: &mut String, report: &MtaStsReport) {
    let mut line = format!("{} {}", "MTA-STS:".bold(), mta_sts_status(report.status));
    if let Some(policy) = &report.policy {
        let mode = safe(policy.mode.as_deref().unwrap_or("?"));
        let max_age = policy
            .max_age
            .map_or("?".to_string(), |age| age.to_string());
        let _ = write!(line, " (mode {mode}, max_age {max_age})");
    }
    let _ = writeln!(out, "{line}");
    if let Some(id) = &report.id {
        let _ = writeln!(out, "  TXT id: {}", safe(id));
    }
    if report.txt_record.is_some() {
        let _ = writeln!(out, "  Policy: {}", report.policy_url);
    }
    if let Some(policy) = &report.policy {
        let _ = writeln!(out, "  MX patterns: {}", safe_join(&policy.mx));
        for mx in &report.mx_coverage {
            let coverage = match &mx.matched_pattern {
                Some(pattern) => format!("covered by {}", safe(pattern)).green().to_string(),
                None => "not covered by policy".red().to_string(),
            };
            let cert = match mx.certificate_valid {
                Some(true) => ", certificate valid".to_string(),
                Some(false) => ", certificate INVALID".red().to_string(),
                None => String::new(),
            };
            let _ = writeln!(out, "    {}: {coverage}{cert}", safe(&mx.hostname));
        }
    }
    for error in &report.errors {
        let _ = writeln!(out, "  {} {}", "Error:".red(), safe(error));
    }
    for warning in &report.warnings {
        let _ = writeln!(out, "  {} {}", "Warning:".yellow(), safe(warning));
    }
}

fn render_tls_rpt(out: &mut String, report: &TlsRptReport) {
    let status = if report.published {
        format!("published (rua: {})", safe_join(&report.rua))
            .green()
            .to_string()
    } else {
        "not published".yellow().to_string()
    };
    let _ = writeln!(out, "{} {status}", "TLS-RPT:".bold());
    for error in &report.errors {
        let _ = writeln!(out, "  {} {}", "Error:".red(), safe(error));
    }
}

fn dane_status(status: DaneStatus) -> String {
    match status {
        DaneStatus::Valid => status.label().green().to_string(),
        DaneStatus::NotPublished
        | DaneStatus::Insecure
        | DaneStatus::Indeterminate
        | DaneStatus::MxInsecure
        | DaneStatus::MxIndeterminate
        | DaneStatus::AnchorNotPresented
        | DaneStatus::AddressInsecure
        | DaneStatus::AddressIndeterminate => status.label().yellow().to_string(),
        _ => status.label().red().to_string(),
    }
}

fn render_dane(out: &mut String, report: &DaneMxReport) {
    let mut line = format!("  {}: {}", report.hostname, dane_status(report.status));
    if let Some(dnssec) = &report.tlsa_dnssec {
        let address = report.address_dnssec.as_deref().unwrap_or("?");
        let _ = write!(line, " [TLSA DNSSEC: {dnssec}, address DNSSEC: {address}]");
    }
    if let Some(code) = &report.error_code {
        let _ = write!(line, " ({code})");
    }
    let _ = writeln!(out, "{line}");
    for record in &report.records {
        let data = if record.data.len() > DATA_PREVIEW {
            format!("{}...", &record.data[..DATA_PREVIEW])
        } else {
            record.data.clone()
        };
        let matched = match (record.usable, record.matched) {
            (false, _) => " (unusable for SMTP)".to_string(),
            (true, Some(true)) => " matches".green().to_string(),
            (true, Some(false)) => match record.failure.as_deref() {
                Some("chain_not_verified") => " anchor found, chain does not verify to it".red(),
                Some("name_mismatch") => {
                    " anchor found, certificate does not name the MX host".red()
                }
                Some("anchor_not_presented") => {
                    " anchor not sent by the server, digest cannot be checked".yellow()
                }
                _ => " no match".red(),
            }
            .to_string(),
            (true, None) => String::new(),
        };
        let _ = writeln!(
            out,
            "    {} {} {} {} {data}{matched}",
            record.usage_name, record.usage, record.selector, record.matching_type
        );
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_security::dane::TlsaRecordInfo;
    use crate::mail_security::mta_sts::{MtaStsPolicy, MxPolicyMatch};

    fn tlsa(usable: bool, matched: Option<bool>, data: &str) -> TlsaRecordInfo {
        TlsaRecordInfo {
            usage: 3,
            selector: 1,
            matching_type: 1,
            usage_name: "DANE-EE".into(),
            data: data.into(),
            usable,
            matched,
            failure: None,
        }
    }

    fn dane(status: DaneStatus, records: Vec<TlsaRecordInfo>) -> DaneMxReport {
        DaneMxReport {
            hostname: "mx1.example.com".into(),
            tlsa_name: "_25._tcp.mx1.example.com".into(),
            status,
            tlsa_dnssec: Some("secure".into()),
            address_dnssec: None,
            records,
            error_code: Some("servfail".into()),
        }
    }

    #[test]
    fn renders_every_section_and_state() {
        colored::control::set_override(false);
        let report = MailSecurityReport {
            domain: "example.com".into(),
            port: 25,
            mx_dnssec: "secure".into(),
            mta_sts: MtaStsReport {
                status: MtaStsStatus::Invalid,
                txt_record: Some("v=STSv1; id=1".into()),
                id: Some("1".into()),
                policy_url: "https://mta-sts.example.com/.well-known/mta-sts.txt".into(),
                policy: Some(MtaStsPolicy {
                    version: Some("STSv1".into()),
                    mode: Some("enforce".into()),
                    mx: vec!["*.example.com".into()],
                    max_age: Some(86400),
                }),
                mx_coverage: vec![
                    MxPolicyMatch {
                        hostname: "mx1.example.com".into(),
                        matched_pattern: Some("*.example.com".into()),
                        certificate_valid: Some(true),
                    },
                    MxPolicyMatch {
                        hostname: "mx.other.net".into(),
                        matched_pattern: None,
                        certificate_valid: Some(false),
                    },
                    MxPolicyMatch {
                        hostname: "mx3.example.com".into(),
                        matched_pattern: Some("*.example.com".into()),
                        certificate_valid: None,
                    },
                ],
                errors: vec!["mx_not_in_policy: mx.other.net".into()],
                warnings: vec!["policy_content_type_not_text_plain".into()],
            },
            tls_rpt: TlsRptReport {
                published: true,
                record: None,
                rua: vec!["mailto:r@example.com".into()],
                errors: vec!["missing_rua".into()],
            },
            dane: vec![
                dane(
                    DaneStatus::Valid,
                    vec![
                        tlsa(true, Some(true), &"ab".repeat(32)),
                        tlsa(true, Some(false), "cd"),
                        tlsa(true, None, "ef"),
                        tlsa(false, None, "01"),
                    ],
                ),
                dane(DaneStatus::Mismatch, Vec::new()),
                DaneMxReport {
                    tlsa_dnssec: None,
                    error_code: None,
                    ..dane(DaneStatus::NotPublished, Vec::new())
                },
            ],
        };
        let text = render_mail_security(&report);
        for expected in [
            "Mail Transport Security (MTA-STS / DANE): example.com",
            "MTA-STS: INVALID (mode enforce, max_age 86400)",
            "TXT id: 1",
            "Policy: https://mta-sts.example.com/.well-known/mta-sts.txt",
            "MX patterns: *.example.com",
            "mx1.example.com: covered by *.example.com, certificate valid",
            "mx.other.net: not covered by policy, certificate INVALID",
            "mx3.example.com: covered by *.example.com\n",
            "Error: mx_not_in_policy: mx.other.net",
            "Warning: policy_content_type_not_text_plain",
            "TLS-RPT: published (rua: mailto:r@example.com)",
            "Error: missing_rua",
            "mx1.example.com: valid (TLSA matches certificate) [TLSA DNSSEC: secure, address DNSSEC: ?] (servfail)",
            "DANE-EE 3 1 1 abababababababab... matches",
            "DANE-EE 3 1 1 cd no match",
            "DANE-EE 3 1 1 ef\n",
            "DANE-EE 3 1 1 01 (unusable for SMTP)",
            "MISMATCH",
            "mx1.example.com: not published\n",
            "[MX DNSSEC: secure]",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }

        let minimal = MailSecurityReport {
            domain: "example.org".into(),
            port: 25,
            mx_dnssec: "insecure".into(),
            mta_sts: MtaStsReport {
                status: MtaStsStatus::NotPublished,
                txt_record: None,
                id: None,
                policy_url: String::new(),
                policy: None,
                mx_coverage: Vec::new(),
                errors: Vec::new(),
                warnings: Vec::new(),
            },
            tls_rpt: TlsRptReport {
                published: false,
                record: None,
                rua: Vec::new(),
                errors: Vec::new(),
            },
            dane: Vec::new(),
        };
        let text = render_mail_security(&minimal);
        assert!(text.contains("MTA-STS: not published\n"), "{text}");
        assert!(text.contains("TLS-RPT: not published"), "{text}");
        assert!(text.contains("DANE (TLSA _25._tcp.<mx>):"), "{text}");
        assert!(!text.contains("Policy:"));

        let mut partial = minimal;
        partial.port = 465;
        assert!(render_mail_security(&partial).contains("DANE (TLSA _465._tcp.<mx>):"));
        partial.mta_sts.status = MtaStsStatus::Valid;
        partial.mta_sts.policy = Some(MtaStsPolicy::default());
        assert!(render_mail_security(&partial).contains("(mode ?, max_age ?)"));
    }

    #[test]
    fn hostile_dns_and_policy_values_cannot_inject_terminal_escapes() {
        colored::control::set_override(false);
        let esc = "\u{1b}]0;pwned\u{7}\u{1b}[2J";
        let report = MailSecurityReport {
            domain: "example.com".into(),
            port: 25,
            mx_dnssec: "insecure".into(),
            mta_sts: MtaStsReport {
                status: MtaStsStatus::Invalid,
                txt_record: Some(format!("v=STSv1; id={esc}")),
                id: Some(esc.into()),
                policy_url: String::new(),
                policy: Some(MtaStsPolicy {
                    mode: Some(esc.into()),
                    mx: vec![esc.into()],
                    ..MtaStsPolicy::default()
                }),
                mx_coverage: vec![MxPolicyMatch {
                    hostname: esc.into(),
                    matched_pattern: Some(esc.into()),
                    certificate_valid: None,
                }],
                errors: vec![format!("invalid_max_age: {esc}")],
                warnings: vec![esc.into()],
            },
            tls_rpt: TlsRptReport {
                published: true,
                record: None,
                rua: vec![esc.into()],
                errors: vec![esc.into()],
            },
            dane: Vec::new(),
        };
        let text = render_mail_security(&report);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{7}'), "{text:?}");
        assert!(
            text.contains("invalid_max_age: \\u{1b}]0;pwned\\u{7}"),
            "{text}"
        );
        assert_eq!(safe("tab\there"), "tab\\there");
    }

    #[test]
    fn dane_ta_failures_are_explained() {
        let failed = |failure: &str| TlsaRecordInfo {
            failure: Some(failure.into()),
            ..tlsa(true, Some(false), "ab")
        };
        let report = DaneMxReport {
            hostname: "mx.example.test".into(),
            tlsa_name: "_25._tcp.mx.example.test".into(),
            status: DaneStatus::Mismatch,
            tlsa_dnssec: Some("secure".into()),
            address_dnssec: Some("secure".into()),
            records: vec![
                failed("chain_not_verified"),
                failed("name_mismatch"),
                failed("no_match"),
                failed("anchor_not_presented"),
            ],
            error_code: None,
        };
        let mut out = String::new();
        render_dane(&mut out, &report);
        assert!(out.contains("chain does not verify to it"));
        assert!(out.contains("does not name the MX host"));
        assert!(out.contains(" no match"));
        assert!(out.contains("anchor not sent by the server"));
    }
}
