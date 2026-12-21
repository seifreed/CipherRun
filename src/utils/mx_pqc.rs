// Mail transport PQC summary - post-quantum readiness of each MX host

use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::groups::{GroupEnumerationResult, GroupType};
use crate::scanner::ScanResults;
use crate::utils::mx::MxRecord;
use colored::Colorize;
use serde::Serialize;
use tracing::info;

/// Error codes meaning the MX host could not be reached over TCP at all.
const UNREACHABLE_ERROR_CODES: &[&str] = &[
    "target_unreachable",
    "connection_timeout",
    "connection_refused",
    "timeout",
];

/// Whether an MX host's STARTTLS transport could be assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MailTransportStatus {
    /// At least one TLS version or key exchange group was measured.
    Measured,
    /// The scan ran but no TLS handshake completed, so nothing was measured.
    Unmeasured,
    /// No TCP connection to port 25 was possible from this network.
    Unreachable,
    /// The scan failed for another reason.
    Error,
}

impl MailTransportStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Unmeasured => "no TLS handshake",
            Self::Unreachable => "unreachable from this network",
            Self::Error => "scan error",
        }
    }
}

/// Post-quantum readiness of one MX host's SMTP STARTTLS transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxPqcSummary {
    pub priority: u16,
    pub hostname: String,
    pub status: MailTransportStatus,
    /// A hybrid post-quantum group (classical + ML-KEM) is accepted; `None`
    /// when key exchange groups were not measured.
    pub hybrid_kex: Option<bool>,
    /// Accepted post-quantum groups (hybrid and pure ML-KEM), in probe order.
    pub pq_groups: Vec<String>,
    /// TLS 1.3 is accepted; `None` when it was not conclusively tested.
    pub tls13: Option<bool>,
    /// Accepted TLS versions.
    pub tls_versions: Vec<String>,
    pub pqc_level: Option<String>,
    pub pqc_score: Option<u8>,
}

/// Summarize the PQC readiness of every MX host, in MX priority order.
pub fn summarize_mail_transport_pqc(
    results: &[(MxRecord, Result<ScanResults>)],
) -> Vec<MxPqcSummary> {
    let summaries: Vec<MxPqcSummary> = results
        .iter()
        .map(|(record, result)| summarize_mx(record, result))
        .collect();
    let hybrid = summaries
        .iter()
        .filter(|s| s.hybrid_kex == Some(true))
        .count();
    let unreachable = summaries
        .iter()
        .filter(|s| s.status == MailTransportStatus::Unreachable)
        .count();
    #[rustfmt::skip]
    info!(event_name = "dns.mx.pqc.summarized", operation = "summarize_mail_transport_pqc", total_records = summaries.len(), hybrid_kex_hosts = hybrid, unreachable_hosts = unreachable, outcome = "success", "Mail transport PQC summary built");
    summaries
}

fn summarize_mx(record: &MxRecord, result: &Result<ScanResults>) -> MxPqcSummary {
    let mut summary = MxPqcSummary {
        priority: record.priority,
        hostname: record.hostname.clone(),
        status: MailTransportStatus::Error,
        hybrid_kex: None,
        pq_groups: Vec::new(),
        tls13: None,
        tls_versions: Vec::new(),
        pqc_level: None,
        pqc_score: None,
    };
    let scan = match result {
        Ok(scan) => scan,
        Err(error) => {
            if UNREACHABLE_ERROR_CODES.contains(&error.observability_code()) {
                summary.status = MailTransportStatus::Unreachable;
            }
            return summary;
        }
    };

    summary.tls_versions = scan
        .protocols
        .iter()
        .filter(|p| p.supported)
        .map(|p| p.protocol.to_string())
        .collect();
    summary.tls13 = scan
        .protocols
        .iter()
        .find(|p| p.protocol == Protocol::TLS13 && (p.supported || !p.inconclusive))
        .map(|p| p.supported);

    let advanced = scan.advanced.as_ref();
    let groups = advanced
        .and_then(|a| a.key_exchange_groups.as_ref())
        .filter(|g| g.measured);
    if let Some(groups) = groups {
        summary.pq_groups = pq_group_names(groups);
        summary.hybrid_kex = Some(summary.pq_groups.iter().any(|name| is_hybrid(name)));
    }
    if let Some(pqc) = advanced.and_then(|a| a.pqc_readiness.as_ref()) {
        summary.pqc_level = Some(pqc.level.label().to_string());
        summary.pqc_score = Some(pqc.score);
    }

    summary.status = if summary.tls_versions.is_empty() && groups.is_none() {
        MailTransportStatus::Unmeasured
    } else {
        MailTransportStatus::Measured
    };
    summary
}

fn pq_group_names(groups: &GroupEnumerationResult) -> Vec<String> {
    groups
        .groups
        .iter()
        .filter(|g| g.supported && g.group_type == GroupType::PostQuantum)
        .map(|g| g.name.clone())
        .collect()
}

/// Pure ML-KEM groups are named `MLKEM<n>`; every other post-quantum group
/// (X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00...) is a hybrid.
fn is_hybrid(name: &str) -> bool {
    !name.starts_with("MLKEM")
}

/// Whether any MX scan carries key exchange group or PQC readiness data,
/// i.e. the user asked for it (`--pq-readiness`, `--show-groups`, `--full`).
pub fn has_pqc_data(results: &[(MxRecord, Result<ScanResults>)]) -> bool {
    results.iter().any(|(_, result)| {
        result
            .as_ref()
            .ok()
            .and_then(|scan| scan.advanced.as_ref())
            .is_some_and(|a| a.key_exchange_groups.is_some() || a.pqc_readiness.is_some())
    })
}

fn yes_no(value: Option<bool>) -> colored::ColoredString {
    match value {
        Some(true) => "yes".green(),
        Some(false) => "no".red(),
        None => "?".yellow(),
    }
}

/// Terminal table: host, priority, hybrid PQ key exchange, PQ groups, TLS 1.3.
pub fn render_mail_transport_pqc(summaries: &[MxPqcSummary]) -> String {
    let mut out = format!(
        "\n{}\n",
        "Mail Transport PQC (SMTP STARTTLS, port 25)".bold()
    );
    out.push_str(&format!("{}\n", "-".repeat(80)));
    for s in summaries {
        let detail = if s.status == MailTransportStatus::Measured {
            let groups = if s.pq_groups.is_empty() {
                "-".to_string()
            } else {
                s.pq_groups.join(", ")
            };
            format!(
                "Hybrid PQ: {:<3} | TLS 1.3: {:<3} | PQ groups: {}",
                yes_no(s.hybrid_kex),
                yes_no(s.tls13),
                groups
            )
        } else {
            s.status.label().yellow().to_string()
        };
        out.push_str(&format!(
            "Priority {:<3} | {:<40} | {}\n",
            s.priority, s.hostname, detail
        ));
    }

    let measured = summaries
        .iter()
        .filter(|s| s.status == MailTransportStatus::Measured)
        .count();
    let hybrid = summaries
        .iter()
        .filter(|s| s.hybrid_kex == Some(true))
        .count();
    if measured == 0 {
        out.push_str(&format!(
            "{}\n",
            "No MX host completed a TLS handshake. Outbound port 25 is often blocked by ISPs and cloud providers; run from a network allowed to reach port 25.".yellow()
        ));
    } else {
        out.push_str(&format!(
            "{hybrid}/{} MX hosts accept a hybrid post-quantum key exchange.\n",
            summaries.len()
        ));
    }
    out
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "mx_pqc_tests.rs"]
mod tests;
