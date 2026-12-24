// Drift between two `--mx` results

use super::{ScanDiff, SetDiff, push_set, set_diff};
use crate::mail_security::MailSecurityReport;
use crate::mail_security::dane::DaneStatus;
use crate::mail_security::mta_sts::MtaStsStatus;
use crate::scanner::ScanResults;
use crate::{Result, TlsError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One MX host of a `--mx` result (`results[]` in its JSON).
#[derive(Debug, Clone, Deserialize)]
pub struct MxHostScan {
    pub priority: u16,
    pub hostname: String,
    /// The host's results; `None` when it could not be scanned.
    pub scan_results: Option<ScanResults>,
}

/// A `--mx` result: the `scan_type` `mx_records` JSON, or the same built
/// from a running `--mx` scan for `--baseline`.
#[derive(Debug, Clone, Deserialize)]
pub struct MxScan {
    pub domain: String,
    #[serde(rename = "results")]
    pub hosts: Vec<MxHostScan>,
    pub mail_security: Option<MailSecurityReport>,
}

/// An MX host whose preference changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxPriorityChange {
    pub hostname: String,
    pub previous: u16,
    pub current: u16,
}

/// The drift of an MX host both results scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxHostDiff {
    pub hostname: String,
    pub diff: ScanDiff,
}

/// A mail transport security property (MTA-STS, TLS-RPT, DANE, MX DNSSEC)
/// that differs between the two results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MailSecurityChange {
    pub field: String,
    pub previous: Option<String>,
    pub current: Option<String>,
}

/// Drift between two `--mx` results of one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxScanDiff {
    pub domain: String,
    /// MX hosts the domain added or removed.
    pub mx_hosts: SetDiff,
    pub priority_changes: Vec<MxPriorityChange>,
    /// MX hosts both results scanned whose own results drifted, compared as
    /// `diff` compares two scans (per-address changes included).
    pub hosts: Vec<MxHostDiff>,
    pub mail_security: Vec<MailSecurityChange>,
    /// What one result could not establish: an MX host one of them could
    /// not scan (`<host>`), a host's own `not_compared` entries
    /// (`<host>: <entry>`), mail security only one result carries
    /// (`mail_security`), and verdicts a lookup left unsettled in either
    /// result (`mx_dnssec`, `mta_sts` on a DNS error, `dane on <host>`
    /// when indeterminate or a DNS error).
    pub not_compared: Vec<String>,
}

/// MX host names compare case-insensitively and without the root dot.
fn host_key(hostname: &str) -> String {
    hostname.trim_end_matches('.').to_ascii_lowercase()
}

fn hosts_by_name(scan: &MxScan) -> BTreeMap<String, &MxHostScan> {
    scan.hosts
        .iter()
        .map(|host| (host_key(&host.hostname), host))
        .collect()
}

impl MxScanDiff {
    pub fn compare(previous: &MxScan, current: &MxScan) -> Result<Self> {
        if host_key(&previous.domain) != host_key(&current.domain) {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Cannot compare different MX domains: '{}' and '{}'",
                    previous.domain, current.domain
                ),
            });
        }
        let before = hosts_by_name(previous);
        let after = hosts_by_name(current);
        let mut not_compared = Vec::new();
        let mut priority_changes = Vec::new();
        let mut hosts = Vec::new();
        for (name, current_host) in &after {
            let Some(previous_host) = before.get(name) else {
                continue;
            };
            if previous_host.priority != current_host.priority {
                priority_changes.push(MxPriorityChange {
                    hostname: name.clone(),
                    previous: previous_host.priority,
                    current: current_host.priority,
                });
            }
            let (Some(previous_scan), Some(current_scan)) =
                (&previous_host.scan_results, &current_host.scan_results)
            else {
                #[rustfmt::skip]
                tracing::debug!(event_name = "scan_diff.section_not_compared", section = "mx_host", outcome = "scanned_by_one_result", "An MX host was scanned by only one result; not compared");
                not_compared.push(name.clone());
                continue;
            };
            let diff = ScanDiff::compare(previous_scan, current_scan)?;
            not_compared.extend(
                diff.not_compared
                    .iter()
                    .map(|section| format!("{name}: {section}")),
            );
            if diff.has_changes() {
                hosts.push(MxHostDiff {
                    hostname: name.clone(),
                    diff,
                });
            }
        }
        let mail_security = match (&previous.mail_security, &current.mail_security) {
            (Some(previous), Some(current)) => {
                let hosts_in_both: BTreeSet<String> = before
                    .keys()
                    .filter(|host| after.contains_key(*host))
                    .cloned()
                    .collect();
                mail_security_changes(previous, current, &hosts_in_both, &mut not_compared)
            }
            (None, None) => Vec::new(),
            _ => {
                not_compared.push("mail_security".to_string());
                Vec::new()
            }
        };
        Ok(Self {
            domain: current.domain.clone(),
            mx_hosts: set_diff(
                before.keys().cloned().collect(),
                after.keys().cloned().collect(),
            ),
            priority_changes,
            hosts,
            mail_security,
            not_compared,
        })
    }

    pub fn has_changes(&self) -> bool {
        !self.mx_hosts.added.is_empty()
            || !self.mx_hosts.removed.is_empty()
            || !self.priority_changes.is_empty()
            || !self.hosts.is_empty()
            || !self.mail_security.is_empty()
    }

    pub fn to_terminal(&self) -> String {
        let mut lines = if self.has_changes() {
            vec![format!("MX drift detected for {}", self.domain)]
        } else {
            vec![format!("No MX drift detected for {}", self.domain)]
        };
        push_set(&mut lines, "MX hosts added", &self.mx_hosts.added);
        push_set(&mut lines, "MX hosts removed", &self.mx_hosts.removed);
        for change in &self.priority_changes {
            lines.push(format!(
                "MX {} priority: {} -> {}",
                change.hostname, change.previous, change.current
            ));
        }
        for host in &self.hosts {
            lines.extend(
                host.diff
                    .change_lines()
                    .into_iter()
                    .map(|line| format!("{}: {line}", host.hostname)),
            );
        }
        for change in &self.mail_security {
            lines.push(format!(
                "Mail security {}: {} -> {}",
                change.field,
                change.previous.as_deref().unwrap_or("missing"),
                change.current.as_deref().unwrap_or("missing")
            ));
        }
        if !self.not_compared.is_empty() {
            lines.push(format!(
                "Not compared (missing or inconclusive in one scan): {}",
                self.not_compared.join(", ")
            ));
        }
        lines.join("\n")
    }
}

/// A DANE verdict that says nothing about the host's records.
fn dane_unsettled(status: DaneStatus) -> bool {
    matches!(status, DaneStatus::Indeterminate | DaneStatus::DnsError)
}

/// A DNSSEC status the resolver could not establish.
fn dnssec_unsettled(status: &str) -> bool {
    matches!(status, "indeterminate" | "not performed")
}

/// The DANE report of each MX host, by host name.
fn dane_by_host(
    report: &MailSecurityReport,
) -> BTreeMap<String, &crate::mail_security::dane::DaneMxReport> {
    report
        .dane
        .iter()
        .map(|dane| (host_key(&dane.hostname), dane))
        .collect()
}

/// The mail transport security state of a result, leaving out the verdicts
/// in `skip` (`mx_dnssec`, `mta_sts`, a host name for its DANE entries).
fn mail_security_snapshot(
    report: &MailSecurityReport,
    skip: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut snapshot = BTreeMap::new();
    if !skip.contains("mx_dnssec") {
        snapshot.insert("mx_dnssec".to_string(), report.mx_dnssec.clone());
    }
    if !skip.contains("mta_sts") {
        let mta_sts = &report.mta_sts;
        snapshot.insert(
            "mta_sts.status".to_string(),
            format!("{:?}", mta_sts.status),
        );
        if let Some(policy) = &mta_sts.policy {
            snapshot.insert(
                "mta_sts.mode".to_string(),
                policy.mode.clone().unwrap_or_default(),
            );
            snapshot.insert("mta_sts.mx".to_string(), policy.mx.join(","));
            snapshot.insert(
                "mta_sts.max_age".to_string(),
                policy
                    .max_age
                    .map(|age| age.to_string())
                    .unwrap_or_default(),
            );
        }
        for coverage in &mta_sts.mx_coverage {
            let host = host_key(&coverage.hostname);
            snapshot.insert(
                format!("mta_sts.coverage on {host}"),
                coverage.matched_pattern.clone().unwrap_or_default(),
            );
            if let Some(valid) = coverage.certificate_valid {
                snapshot.insert(
                    format!("mta_sts.certificate_valid on {host}"),
                    valid.to_string(),
                );
            }
        }
    }
    snapshot.insert(
        "tls_rpt.published".to_string(),
        report.tls_rpt.published.to_string(),
    );
    snapshot.insert("tls_rpt.rua".to_string(), report.tls_rpt.rua.join(","));
    for (host, dane) in dane_by_host(report) {
        if skip.contains(&host) {
            continue;
        }
        snapshot.insert(
            format!("dane.status on {host}"),
            format!("{:?}", dane.status),
        );
        snapshot.insert(
            format!("dane.records on {host}"),
            dane.records
                .iter()
                .map(|record| {
                    format!(
                        "{} {} {} {}",
                        record.usage, record.selector, record.matching_type, record.data
                    )
                })
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    snapshot
}

/// Changes of the mail transport security verdicts both results settled.
fn mail_security_changes(
    previous: &MailSecurityReport,
    current: &MailSecurityReport,
    hosts_in_both: &BTreeSet<String>,
    not_compared: &mut Vec<String>,
) -> Vec<MailSecurityChange> {
    let mut skip = BTreeSet::new();
    if dnssec_unsettled(&previous.mx_dnssec) || dnssec_unsettled(&current.mx_dnssec) {
        skip.insert("mx_dnssec".to_string());
        not_compared.push("mx_dnssec".to_string());
    }
    if [previous, current]
        .iter()
        .any(|report| report.mta_sts.status == MtaStsStatus::DnsError)
    {
        skip.insert("mta_sts".to_string());
        not_compared.push("mta_sts".to_string());
    }
    let previous_dane = dane_by_host(previous);
    for (host, dane) in dane_by_host(current) {
        if let Some(before) = previous_dane.get(&host)
            && (dane_unsettled(before.status) || dane_unsettled(dane.status))
        {
            not_compared.push(format!("dane on {host}"));
            skip.insert(host);
        }
    }
    #[rustfmt::skip]
    tracing::debug!(event_name = "scan_diff.mail_security.compared", skipped = skip.len(), "Mail transport security compared");
    let before = mail_security_snapshot(previous, &skip);
    let after = mail_security_snapshot(current, &skip);
    // DANE and MTA-STS coverage of an MX host only one result lists follow
    // the MX host list (`mx_hosts`), not drift of their own.
    let per_host_field_of_one_result = |field: &str| {
        field
            .split_once(" on ")
            .is_some_and(|(_, host)| !hosts_in_both.contains(host))
    };
    before
        .keys()
        .chain(after.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|field| !per_host_field_of_one_result(field))
        .filter_map(|field| {
            let previous = before.get(field);
            let current = after.get(field);
            (previous != current).then(|| MailSecurityChange {
                field: field.clone(),
                previous: previous.cloned(),
                current: current.cloned(),
            })
        })
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_security::dane::{DaneMxReport, TlsaRecordInfo};
    use crate::mail_security::mta_sts::{MtaStsPolicy, MtaStsReport, MxPolicyMatch, TlsRptReport};
    use crate::protocols::{Protocol, ProtocolTestResult};

    fn host_scan(hostname: &str, supported: &[Protocol]) -> ScanResults {
        ScanResults {
            target: format!("{hostname}:25"),
            protocols: [Protocol::TLS12, Protocol::TLS13]
                .into_iter()
                .map(|protocol| ProtocolTestResult {
                    protocol,
                    supported: supported.contains(&protocol),
                    inconclusive: false,
                    preferred: false,
                    ciphers_count: 0,
                    handshake_time_ms: None,
                    heartbeat_enabled: None,
                    session_resumption_caching: None,
                    session_resumption_tickets: None,
                    secure_renegotiation: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn host(priority: u16, hostname: &str, scan: Option<ScanResults>) -> MxHostScan {
        MxHostScan {
            priority,
            hostname: hostname.to_string(),
            scan_results: scan,
        }
    }

    fn dane(hostname: &str, status: DaneStatus, data: &str) -> DaneMxReport {
        DaneMxReport {
            hostname: hostname.to_string(),
            tlsa_name: format!("_25._tcp.{hostname}"),
            status,
            tlsa_dnssec: Some("secure".into()),
            address_dnssec: None,
            records: vec![TlsaRecordInfo {
                usage: 3,
                selector: 1,
                matching_type: 1,
                usage_name: "DANE-EE".into(),
                data: data.into(),
                usable: true,
                matched: Some(true),
                failure: None,
            }],
            error_code: None,
        }
    }

    fn mail_security(mode: &str, dane: Vec<DaneMxReport>) -> MailSecurityReport {
        MailSecurityReport {
            domain: "example.com".into(),
            port: 25,
            mx_dnssec: "secure".into(),
            mta_sts: MtaStsReport {
                status: MtaStsStatus::Valid,
                txt_record: Some("v=STSv1; id=1".into()),
                id: Some("1".into()),
                policy_url: "https://mta-sts.example.com/.well-known/mta-sts.txt".into(),
                policy: Some(MtaStsPolicy {
                    version: Some("STSv1".into()),
                    mode: Some(mode.into()),
                    mx: vec!["*.example.com".into()],
                    max_age: Some(86400),
                }),
                mx_coverage: vec![MxPolicyMatch {
                    hostname: "mx1.example.com".into(),
                    matched_pattern: Some("*.example.com".into()),
                    certificate_valid: Some(true),
                }],
                errors: Vec::new(),
                warnings: Vec::new(),
            },
            tls_rpt: TlsRptReport {
                published: true,
                record: Some("v=TLSRPTv1; rua=mailto:tls@example.com".into()),
                rua: vec!["mailto:tls@example.com".into()],
                errors: Vec::new(),
            },
            dane,
        }
    }

    fn mx_scan(hosts: Vec<MxHostScan>, mail_security: Option<MailSecurityReport>) -> MxScan {
        MxScan {
            domain: "example.com".into(),
            hosts,
            mail_security,
        }
    }

    #[test]
    fn mx_host_mail_security_and_priority_changes_are_drift() {
        use Protocol::{TLS12, TLS13};
        let previous = mx_scan(
            vec![
                host(
                    10,
                    "mx1.example.com",
                    Some(host_scan("mx1.example.com", &[TLS12, TLS13])),
                ),
                host(
                    20,
                    "mx2.example.com",
                    Some(host_scan("mx2.example.com", &[TLS12])),
                ),
                host(30, "old.example.com", None),
            ],
            Some(mail_security(
                "enforce",
                vec![dane("mx1.example.com", DaneStatus::Valid, "aa")],
            )),
        );
        let mut testing = mail_security(
            "testing",
            vec![
                dane("mx1.example.com", DaneStatus::Mismatch, "bb"),
                dane("new.example.com", DaneStatus::Valid, "cc"),
            ],
        );
        testing.mta_sts.mx_coverage[0].certificate_valid = Some(false);
        let current = mx_scan(
            vec![
                host(
                    10,
                    "MX1.example.com.",
                    Some(host_scan("mx1.example.com", &[TLS12])),
                ),
                host(
                    5,
                    "mx2.example.com",
                    Some(host_scan("mx2.example.com", &[TLS12])),
                ),
                host(40, "new.example.com", None),
            ],
            Some(testing),
        );

        let diff = MxScanDiff::compare(&previous, &current).unwrap();
        assert!(diff.has_changes());
        assert_eq!(diff.mx_hosts.added, ["new.example.com"]);
        assert_eq!(diff.mx_hosts.removed, ["old.example.com"]);
        assert_eq!(
            diff.priority_changes,
            [MxPriorityChange {
                hostname: "mx2.example.com".into(),
                previous: 20,
                current: 5,
            }]
        );
        let [host_diff] = diff.hosts.as_slice() else {
            panic!("{:?}", diff.hosts);
        };
        assert_eq!(host_diff.hostname, "mx1.example.com");
        assert_eq!(host_diff.diff.protocols.removed, ["TLS13"]);
        let fields: Vec<&str> = diff
            .mail_security
            .iter()
            .map(|c| c.field.as_str())
            .collect();
        // The DANE entries of the new host follow the MX host list.
        assert_eq!(
            fields,
            [
                "dane.records on mx1.example.com",
                "dane.status on mx1.example.com",
                "mta_sts.certificate_valid on mx1.example.com",
                "mta_sts.mode",
            ]
        );
        let rendered = diff.to_terminal();
        for expected in [
            "MX drift detected for example.com",
            "MX hosts added: new.example.com",
            "MX hosts removed: old.example.com",
            "MX mx2.example.com priority: 20 -> 5",
            "mx1.example.com: Protocols removed: TLS13",
            "Mail security dane.status on mx1.example.com: Valid -> Mismatch",
            "Mail security mta_sts.mode: enforce -> testing",
        ] {
            assert!(rendered.contains(expected), "{expected}\n{rendered}");
        }
        let json = serde_json::to_value(&diff).unwrap();
        assert_eq!(json["hosts"][0]["diff"]["protocols"]["removed"][0], "TLS13");

        let same = MxScanDiff::compare(&previous, &previous).unwrap();
        assert!(!same.has_changes());
        // A host neither result could scan is not compared.
        assert_eq!(
            same.to_terminal(),
            "No MX drift detected for example.com\nNot compared (missing or inconclusive in one scan): old.example.com"
        );
    }

    #[test]
    fn unsettled_mx_results_are_not_compared() {
        use Protocol::TLS12;
        let mut flaky = mail_security(
            "enforce",
            vec![dane("mx1.example.com", DaneStatus::Indeterminate, "")],
        );
        flaky.mx_dnssec = "indeterminate".into();
        flaky.mta_sts.status = MtaStsStatus::DnsError;
        flaky.mta_sts.policy = None;
        let mut mx1 = host_scan("mx1.example.com", &[TLS12]);
        mx1.protocols[0].inconclusive = true;
        let previous = mx_scan(
            vec![
                host(
                    10,
                    "mx1.example.com",
                    Some(host_scan("mx1.example.com", &[TLS12])),
                ),
                host(
                    20,
                    "mx2.example.com",
                    Some(host_scan("mx2.example.com", &[TLS12])),
                ),
            ],
            Some(mail_security(
                "enforce",
                vec![dane("mx1.example.com", DaneStatus::Valid, "aa")],
            )),
        );
        let current = mx_scan(
            vec![
                host(10, "mx1.example.com", Some(mx1)),
                host(20, "mx2.example.com", None),
            ],
            Some(flaky),
        );
        let diff = MxScanDiff::compare(&previous, &current).unwrap();
        assert!(!diff.has_changes(), "{diff:?}");
        assert_eq!(
            diff.not_compared,
            [
                "mx1.example.com: protocols.TLS12",
                "mx2.example.com",
                "mx_dnssec",
                "mta_sts",
                "dane on mx1.example.com",
            ]
        );
        assert!(diff.to_terminal().contains(
            "Not compared (missing or inconclusive in one scan): mx1.example.com: protocols.TLS12"
        ));

        // Mail security only one result carries is not compared either.
        let without = mx_scan(Vec::new(), None);
        let diff = MxScanDiff::compare(&without, &previous).unwrap();
        assert_eq!(diff.not_compared, ["mail_security"]);
        assert!(
            MxScanDiff::compare(&without, &without)
                .unwrap()
                .not_compared
                .is_empty()
        );
    }

    #[test]
    fn a_withdrawn_mta_sts_policy_and_unchecked_certificates_are_compared() {
        use Protocol::TLS12;
        let hosts = || {
            vec![host(
                10,
                "mx1.example.com",
                Some(host_scan("mx1.example.com", &[TLS12])),
            )]
        };
        let previous = mx_scan(hosts(), Some(mail_security("enforce", Vec::new())));

        // The domain withdrew MTA-STS: no policy and no MX coverage.
        let mut withdrawn = mail_security("enforce", Vec::new());
        withdrawn.mta_sts.status = MtaStsStatus::NotPublished;
        withdrawn.mta_sts.policy = None;
        withdrawn.mta_sts.mx_coverage.clear();
        let diff = MxScanDiff::compare(&previous, &mx_scan(hosts(), Some(withdrawn))).unwrap();
        let changes: Vec<(&str, Option<&str>, Option<&str>)> = diff
            .mail_security
            .iter()
            .map(|change| {
                (
                    change.field.as_str(),
                    change.previous.as_deref(),
                    change.current.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            changes,
            [
                (
                    "mta_sts.certificate_valid on mx1.example.com",
                    Some("true"),
                    None
                ),
                (
                    "mta_sts.coverage on mx1.example.com",
                    Some("*.example.com"),
                    None
                ),
                ("mta_sts.max_age", Some("86400"), None),
                ("mta_sts.mode", Some("enforce"), None),
                ("mta_sts.mx", Some("*.example.com"), None),
                ("mta_sts.status", Some("Valid"), Some("NotPublished")),
            ]
        );

        // Certificates that neither result checked (`--mx --port 587`) are
        // no field of either snapshot, not a change.
        let unchecked = |mode: &str| {
            let mut report = mail_security(mode, Vec::new());
            report.mta_sts.mx_coverage[0].certificate_valid = None;
            report
        };
        let diff = MxScanDiff::compare(
            &mx_scan(hosts(), Some(unchecked("enforce"))),
            &mx_scan(hosts(), Some(unchecked("testing"))),
        )
        .unwrap();
        let fields: Vec<&str> = diff
            .mail_security
            .iter()
            .map(|change| change.field.as_str())
            .collect();
        assert_eq!(fields, ["mta_sts.mode"]);
    }

    #[test]
    fn mx_results_of_different_domains_or_ports_are_refused() {
        let previous = mx_scan(Vec::new(), None);
        let mut other = previous.clone();
        other.domain = "example.net".into();
        let error = MxScanDiff::compare(&previous, &other).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Cannot compare different MX domains")
        );
        let mut cased = previous.clone();
        cased.domain = "Example.COM.".into();
        assert!(MxScanDiff::compare(&previous, &cased).is_ok());

        let mut submission = host_scan("mx1.example.com", &[]);
        submission.target = "mx1.example.com:465".into();
        let error = MxScanDiff::compare(
            &mx_scan(
                vec![host(
                    10,
                    "mx1.example.com",
                    Some(host_scan("mx1.example.com", &[])),
                )],
                None,
            ),
            &mx_scan(vec![host(10, "mx1.example.com", Some(submission))], None),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Cannot compare different targets")
        );
    }
}
