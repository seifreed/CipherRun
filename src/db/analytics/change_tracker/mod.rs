// Change Tracker
// Detects and reports changes between consecutive scans

use crate::db::analytics::protocol_identity::{
    is_ssl_protocol, is_tls_version, protocol_identity, uncertain_protocols,
};
use crate::db::analytics::vulnerability_matching::{
    ComparableVulnerabilityChecks, allows_ambiguous_zero_score_pairing, vulnerability_match_score,
    vulnerability_record_changed, vulnerability_sort_key,
};
use crate::db::connection::DatabasePool;
use crate::db::{
    CipherRecord, CipherRunDatabase, ProtocolRecord, RatingRecord, ScanRecord, VulnerabilityRecord,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::Hash;
use std::sync::Arc;

macro_rules! dual_query_fetch_all {
    ($self:expr, $pg_query:expr, $sqlite_query:expr, $err_msg:expr, $( $bind:expr ),* ) => {{
        match $self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let q = sqlx::query_as($pg_query);
                $( let q = q.bind($bind); )*
                q.fetch_all(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("{}: {}", $err_msg, e)))
            }
            DatabasePool::Sqlite(pool) => {
                let q = sqlx::query_as($sqlite_query);
                $( let q = q.bind($bind); )*
                q.fetch_all(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("{}: {}", $err_msg, e)))
            }
        }
    }};
}

macro_rules! dual_query_fetch_optional {
    ($self:expr, $pg_query:expr, $sqlite_query:expr, $err_msg:expr, $( $bind:expr ),* ) => {{
        match $self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let q = sqlx::query_as($pg_query);
                $( let q = q.bind($bind); )*
                q.fetch_optional(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("{}: {}", $err_msg, e)))
            }
            DatabasePool::Sqlite(pool) => {
                let q = sqlx::query_as($sqlite_query);
                $( let q = q.bind($bind); )*
                q.fetch_optional(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("{}: {}", $err_msg, e)))
            }
        }
    }};
}

mod certificates;
mod ciphers;
mod protocols;
mod ratings;
mod vulnerabilities;

struct SetDifferences<T> {
    removed: Vec<T>,
    added: Vec<T>,
}

#[derive(Debug)]
struct VulnerabilityPairCandidate<'a> {
    score: usize,
    old_index: usize,
    new_index: usize,
    old_key: (String, String, String, String),
    new_key: (String, String, String, String),
    old: &'a VulnerabilityRecord,
    new: &'a VulnerabilityRecord,
}

fn detect_set_differences<T: Eq + Hash + Clone>(
    old: &HashSet<T>,
    new: &HashSet<T>,
) -> SetDifferences<T> {
    SetDifferences {
        removed: old.difference(new).cloned().collect(),
        added: new.difference(old).cloned().collect(),
    }
}

fn change_type_rank(change_type: &ChangeType) -> usize {
    match change_type {
        ChangeType::Protocol => 0,
        ChangeType::Cipher => 1,
        ChangeType::Certificate => 2,
        ChangeType::Vulnerability => 3,
        ChangeType::Rating => 4,
    }
}

fn change_type_label(change_type: &ChangeType) -> &'static str {
    match change_type {
        ChangeType::Protocol => "Protocol",
        ChangeType::Cipher => "Cipher",
        ChangeType::Certificate => "Certificate",
        ChangeType::Vulnerability => "Vulnerability",
        ChangeType::Rating => "Rating",
    }
}

fn change_severity_rank(severity: &ChangeSeverity) -> usize {
    match severity {
        ChangeSeverity::Critical => 0,
        ChangeSeverity::High => 1,
        ChangeSeverity::Medium => 2,
        ChangeSeverity::Low => 3,
        ChangeSeverity::Info => 4,
    }
}

fn compare_change_events(a: &ChangeEvent, b: &ChangeEvent) -> Ordering {
    change_type_rank(&a.change_type)
        .cmp(&change_type_rank(&b.change_type))
        .then_with(|| change_severity_rank(&a.severity).cmp(&change_severity_rank(&b.severity)))
        .then_with(|| a.timestamp.cmp(&b.timestamp))
        .then_with(|| a.description.cmp(&b.description))
        .then_with(|| a.previous_value.cmp(&b.previous_value))
        .then_with(|| a.current_value.cmp(&b.current_value))
}

fn sort_change_events(events: &mut [ChangeEvent]) {
    events.sort_by(compare_change_events);
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChangeType {
    Protocol,
    Cipher,
    Certificate,
    Vulnerability,
    Rating,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangeSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub change_type: ChangeType,
    pub severity: ChangeSeverity,
    pub description: String,
    pub previous_value: Option<String>,
    pub current_value: Option<String>,
    pub timestamp: DateTime<Utc>,
}

pub struct ChangeTracker {
    db: Arc<CipherRunDatabase>,
}

impl ChangeTracker {
    pub fn new(db: Arc<CipherRunDatabase>) -> Self {
        Self { db }
    }

    /// Detect changes for a hostname across the last N scans
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "change_tracker.detect")
    )]
    pub async fn detect_changes(
        &self,
        hostname: &str,
        port: u16,
        limit: i64,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let scans = self.db.get_scan_history(hostname, port, limit).await?;
        self.detect_changes_across(&scans).await
    }

    /// Detect changes first observed by a scan in the last `days` days.
    ///
    /// The newest scan before the window is kept as the baseline, so a change
    /// seen by the first scan inside the window is reported, while changes
    /// recorded before the window are not.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "change_tracker.detect_days"
        )
    )]
    pub async fn detect_changes_in_last_days(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let since = super::trend_analyzer::cutoff_days_ago(days)?;
        let in_window = self
            .db
            .get_scan_history_since(hostname, port, since)
            .await?;
        let with_baseline = in_window.len() as i64 + 1;
        let scans = self
            .db
            .get_scan_history(hostname, port, with_baseline)
            .await?;
        self.detect_changes_across(&scans).await
    }

    /// Compare consecutive scans of a newest-first history.
    async fn detect_changes_across(&self, scans: &[ScanRecord]) -> crate::Result<Vec<ChangeEvent>> {
        // Need at least 2 scans to compare
        if scans.len() < 2 {
            return Ok(Vec::new());
        }

        // Compare consecutive scans
        let mut all_changes = Vec::new();
        for scan_pair in scans.windows(2) {
            let newer_scan = &scan_pair[0];
            let older_scan = &scan_pair[1];

            if let (Some(newer_id), Some(older_id)) = (newer_scan.scan_id, older_scan.scan_id) {
                let mut changes = self.detect_changes_between(older_id, newer_id).await?;
                all_changes.append(&mut changes);
            }
        }

        sort_change_events(&mut all_changes);
        Ok(all_changes)
    }

    /// Detect changes between two specific scans
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "change_tracker.compare"
        )
    )]
    pub async fn detect_changes_between(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let mut changes = Vec::new();

        // Get scan records
        let scan1_opt = self.get_scan_by_id(scan_id_1).await?;
        let scan2_opt = self.get_scan_by_id(scan_id_2).await?;

        let (scan1, scan2) = match (scan1_opt, scan2_opt) {
            (Some(s1), Some(s2)) => (s1, s2),
            _ => {
                return Err(crate::TlsError::DatabaseError(
                    "One or both scans not found".to_string(),
                ));
            }
        };

        let timestamp = scan2.scan_timestamp;

        // Detect protocol changes
        changes.append(
            &mut self
                .detect_protocol_changes(scan_id_1, scan_id_2, timestamp)
                .await?,
        );

        // Detect cipher changes
        changes.append(
            &mut self
                .detect_cipher_changes(scan_id_1, scan_id_2, timestamp)
                .await?,
        );

        // Detect certificate changes
        changes.append(
            &mut self
                .detect_certificate_changes(scan_id_1, scan_id_2, timestamp)
                .await?,
        );

        changes.extend(certificates::detect_revocation_change(
            &scan1, &scan2, timestamp,
        )?);

        // Detect vulnerability changes
        changes.append(
            &mut self
                .detect_vulnerability_changes(
                    scan_id_1,
                    scan_id_2,
                    &ComparableVulnerabilityChecks::between(&scan1, &scan2)?,
                    timestamp,
                )
                .await?,
        );

        // Detect rating changes
        changes.append(
            &mut self
                .detect_rating_changes(&scan1, &scan2, timestamp)
                .await?,
        );

        sort_change_events(&mut changes);
        Ok(changes)
    }

    /// Generate a human-readable change report
    pub fn generate_change_report(&self, changes: &[ChangeEvent]) -> String {
        if changes.is_empty() {
            return "No changes detected.".to_string();
        }

        let mut report = String::new();
        report.push_str(&format!(
            "Change Report - {} changes detected\n",
            changes.len()
        ));
        report.push_str("═══════════════════════════════════════════════════════\n\n");

        // Group by change type
        let mut by_type: BTreeMap<usize, (&'static str, Vec<&ChangeEvent>)> = BTreeMap::new();
        for change in changes {
            let type_rank = change_type_rank(&change.change_type);
            let type_label = change_type_label(&change.change_type);
            by_type
                .entry(type_rank)
                .or_insert_with(|| (type_label, Vec::new()))
                .1
                .push(change);
        }

        for (_, (change_type, mut events)) in by_type {
            events.sort_by(|a, b| compare_change_events(a, b));
            report.push_str(&format!("{} Changes ({})\n", change_type, events.len()));
            report.push_str("───────────────────────────────────────────────────────\n");

            for event in events {
                let severity_marker = match event.severity {
                    ChangeSeverity::Critical => "[CRITICAL]",
                    ChangeSeverity::High => "[HIGH]    ",
                    ChangeSeverity::Medium => "[MEDIUM]  ",
                    ChangeSeverity::Low => "[LOW]     ",
                    ChangeSeverity::Info => "[INFO]    ",
                };

                report.push_str(&format!("{} {}\n", severity_marker, event.description));

                if let Some(prev) = &event.previous_value {
                    report.push_str(&format!("  Previous: {}\n", prev));
                }
                if let Some(curr) = &event.current_value {
                    report.push_str(&format!("  Current:  {}\n", curr));
                }
                report.push_str(&format!(
                    "  Time:     {}\n",
                    event.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
                ));
                report.push('\n');
            }
        }

        report
    }

    // Helper methods

    async fn get_scan_by_id(&self, scan_id: i64) -> crate::Result<Option<ScanRecord>> {
        Ok(dual_query_fetch_optional!(
            self,
            "SELECT scan_id, target_hostname, target_port, scan_timestamp, overall_grade, overall_score, scan_duration_ms, revocation_json, scanner_version, principal_id, tenant_id, created_by_key_id, conclusive_vulnerability_checks FROM scans WHERE scan_id = $1",
            "SELECT scan_id, target_hostname, target_port, scan_timestamp, overall_grade, overall_score, scan_duration_ms, revocation_json, scanner_version, principal_id, tenant_id, created_by_key_id, conclusive_vulnerability_checks FROM scans WHERE scan_id = ?",
            "Failed to fetch scan",
            scan_id
        )?)
    }

    async fn get_protocols(&self, scan_id: i64) -> crate::Result<Vec<ProtocolRecord>> {
        Ok(dual_query_fetch_all!(
            self,
            "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete FROM protocols WHERE scan_id = $1",
            "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete FROM protocols WHERE scan_id = ?",
            "Failed to fetch protocols",
            scan_id
        )?)
    }

    async fn get_ciphers(&self, scan_id: i64) -> crate::Result<Vec<CipherRecord>> {
        Ok(dual_query_fetch_all!(
            self,
            "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength FROM cipher_suites WHERE scan_id = $1",
            "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength FROM cipher_suites WHERE scan_id = ?",
            "Failed to fetch ciphers",
            scan_id
        )?)
    }

    async fn get_ratings(&self, scan_id: i64) -> crate::Result<Vec<RatingRecord>> {
        Ok(dual_query_fetch_all!(
            self,
            "SELECT rating_id, scan_id, category, score, grade, rationale FROM ratings WHERE scan_id = $1 ORDER BY category ASC, rating_id ASC",
            "SELECT rating_id, scan_id, category, score, grade, rationale FROM ratings WHERE scan_id = ? ORDER BY category ASC, rating_id ASC",
            "Failed to fetch ratings",
            scan_id
        )?)
    }

    async fn get_vulnerabilities(&self, scan_id: i64) -> crate::Result<Vec<VulnerabilityRecord>> {
        Ok(dual_query_fetch_all!(
            self,
            "SELECT vuln_id, scan_id, vulnerability_type, severity, description, cve_id, affected_component FROM vulnerabilities WHERE scan_id = $1",
            "SELECT vuln_id, scan_id, vulnerability_type, severity, description, cve_id, affected_component FROM vulnerabilities WHERE scan_id = ?",
            "Failed to fetch vulnerabilities",
            scan_id
        )?)
    }

    async fn get_leaf_certificate(
        &self,
        scan_id: i64,
    ) -> crate::Result<Option<crate::db::CertificateRecord>> {
        use crate::db::CertificateRecord;
        use sqlx::Row;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let cert = sqlx::query_as::<_, crate::db::models::certificate::StoredCertificateRow>(
                    r#"
                    SELECT c.cert_id, c.fingerprint_sha256, c.subject, c.issuer, c.serial_number,
                           c.not_before, c.not_after, c.signature_algorithm, c.public_key_algorithm,
                           c.public_key_size, c.san_domains, c.is_ca, c.key_usage, c.extended_key_usage,
                           c.der_bytes, c.created_at
                    FROM certificates c
                    JOIN scan_certificates sc ON c.cert_id = sc.cert_id
                    WHERE sc.scan_id = $1 AND sc.chain_position = 0
                    "#
                )
                .bind(scan_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch certificate: {}", e)))?;
                cert.map(|row| row.into_record()).transpose()
            }
            DatabasePool::Sqlite(pool) => {
                let row = sqlx::query(
                    r#"
                    SELECT c.cert_id, c.fingerprint_sha256, c.subject, c.issuer, c.serial_number,
                           c.not_before, c.not_after, c.signature_algorithm, c.public_key_algorithm,
                           c.public_key_size, c.san_domains, c.is_ca, c.key_usage, c.extended_key_usage,
                           c.der_bytes, c.created_at
                    FROM certificates c
                    JOIN scan_certificates sc ON c.cert_id = sc.cert_id
                    WHERE sc.scan_id = ? AND sc.chain_position = 0
                    "#
                )
                .bind(scan_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch certificate: {}", e)))?;

                if let Some(row) = row {
                    let fingerprint_sha256 = row.try_get("fingerprint_sha256").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field fingerprint_sha256: {}",
                            e
                        ))
                    })?;
                    let subject = row.try_get("subject").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field subject: {}",
                            e
                        ))
                    })?;
                    let issuer = row.try_get("issuer").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field issuer: {}",
                            e
                        ))
                    })?;
                    let not_before = row.try_get("not_before").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field not_before: {}",
                            e
                        ))
                    })?;
                    let not_after = row.try_get("not_after").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field not_after: {}",
                            e
                        ))
                    })?;
                    let is_ca = row.try_get("is_ca").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field is_ca: {}",
                            e
                        ))
                    })?;
                    let created_at = row.try_get("created_at").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field created_at: {}",
                            e
                        ))
                    })?;

                    let san_json: Option<String> = row.try_get("san_domains").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field san_domains: {}",
                            e
                        ))
                    })?;
                    let san_domains = CertificateRecord::parse_json_text_array(
                        san_json.as_deref(),
                        "san_domains",
                    )?;

                    let key_usage_json: Option<String> = row.try_get("key_usage").map_err(|e| {
                        crate::TlsError::DatabaseError(format!(
                            "Invalid certificate field key_usage: {}",
                            e
                        ))
                    })?;
                    let key_usage = CertificateRecord::parse_json_text_array(
                        key_usage_json.as_deref(),
                        "key_usage",
                    )?;

                    let extended_key_usage_json: Option<String> =
                        row.try_get("extended_key_usage").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field extended_key_usage: {}",
                                e
                            ))
                        })?;
                    let extended_key_usage = CertificateRecord::parse_json_text_array(
                        extended_key_usage_json.as_deref(),
                        "extended_key_usage",
                    )?;

                    Ok(Some(CertificateRecord {
                        cert_id: row.try_get("cert_id").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field cert_id: {}",
                                e
                            ))
                        })?,
                        fingerprint_sha256,
                        subject,
                        issuer,
                        serial_number: row.try_get("serial_number").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field serial_number: {}",
                                e
                            ))
                        })?,
                        not_before,
                        not_after,
                        signature_algorithm: row.try_get("signature_algorithm").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field signature_algorithm: {}",
                                e
                            ))
                        })?,
                        public_key_algorithm: row.try_get("public_key_algorithm").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field public_key_algorithm: {}",
                                e
                            ))
                        })?,
                        public_key_size: row.try_get("public_key_size").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field public_key_size: {}",
                                e
                            ))
                        })?,
                        san_domains,
                        is_ca,
                        key_usage,
                        extended_key_usage,
                        der_bytes: row.try_get("der_bytes").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid certificate field der_bytes: {}",
                                e
                            ))
                        })?,
                        created_at,
                    }))
                } else {
                    Ok(None)
                }
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::analytics::test_support::{
        insert_cipher, insert_protocol, insert_scan, setup_db,
    };

    #[test]
    fn test_change_severity_ordering() {
        assert!(ChangeSeverity::Critical > ChangeSeverity::High);
        assert!(ChangeSeverity::High > ChangeSeverity::Medium);
        assert!(ChangeSeverity::Medium > ChangeSeverity::Low);
        assert!(ChangeSeverity::Low > ChangeSeverity::Info);
    }

    #[test]
    fn test_tls_version_matching_is_exact_after_normalization() {
        assert!(is_tls_version("TLS 1.3", "1.3"));
        assert!(is_tls_version("TLSv1.3", "1.3"));
        assert!(!is_tls_version("TLS 1.30", "1.3"));
        assert!(!is_tls_version("TLS 1.20", "1.2"));
    }

    #[test]
    fn test_ssl_protocol_matching_is_exact_after_normalization() {
        assert!(is_ssl_protocol("SSLv3"));
        assert!(is_ssl_protocol("SSL 3.0"));
        assert!(!is_ssl_protocol("SSLv300"));
        assert!(!is_ssl_protocol("not-SSLv3"));
    }

    #[tokio::test]
    async fn test_generate_change_report_empty() {
        let db = Arc::new(
            CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(
                std::path::PathBuf::from(":memory:"),
            ))
            .await
            .unwrap(),
        );
        let tracker = ChangeTracker::new(db);
        let report = tracker.generate_change_report(&[]);
        assert!(report.contains("No changes detected"));
    }

    #[tokio::test]
    async fn test_generate_change_report_groups_and_sorts_all_event_kinds() {
        let db = Arc::new(
            CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(
                std::path::PathBuf::from(":memory:"),
            ))
            .await
            .unwrap(),
        );
        let tracker = ChangeTracker::new(db);
        let timestamp = Utc::now();
        let event = |change_type: ChangeType,
                     severity: ChangeSeverity,
                     description: &str,
                     previous_value: Option<&str>,
                     current_value: Option<&str>| ChangeEvent {
            change_type,
            severity,
            description: description.to_string(),
            previous_value: previous_value.map(str::to_string),
            current_value: current_value.map(str::to_string),
            timestamp,
        };
        let changes = vec![
            event(
                ChangeType::Rating,
                ChangeSeverity::Info,
                "z-last",
                Some("old-z"),
                Some("new-z"),
            ),
            event(
                ChangeType::Vulnerability,
                ChangeSeverity::Low,
                "vulnerability",
                None,
                None,
            ),
            event(
                ChangeType::Certificate,
                ChangeSeverity::Medium,
                "certificate",
                Some("old-cert"),
                None,
            ),
            event(
                ChangeType::Cipher,
                ChangeSeverity::High,
                "cipher",
                None,
                Some("new-cipher"),
            ),
            event(
                ChangeType::Protocol,
                ChangeSeverity::Critical,
                "protocol",
                Some("disabled"),
                Some("enabled"),
            ),
            event(
                ChangeType::Rating,
                ChangeSeverity::Info,
                "a-first",
                Some("old-a"),
                Some("new-a"),
            ),
        ];

        let report = tracker.generate_change_report(&changes);
        let headings: Vec<_> = report
            .lines()
            .filter(|line| line.ends_with("Changes (1)") || line.ends_with("Changes (2)"))
            .collect();
        assert_eq!(
            headings,
            [
                "Protocol Changes (1)",
                "Cipher Changes (1)",
                "Certificate Changes (1)",
                "Vulnerability Changes (1)",
                "Rating Changes (2)",
            ]
        );
        assert!(report.contains("[CRITICAL] protocol"));
        assert!(report.contains("[HIGH]     cipher"));
        assert!(report.contains("Previous: disabled"));
        assert!(report.contains("Current:  new-cipher"));
        assert!(report.find("a-first").unwrap() < report.find("z-last").unwrap());
    }

    #[test]
    fn change_event_sorting_uses_severity_and_optional_value_tie_breakers() {
        let timestamp = Utc::now();
        let event = |severity, previous_value, current_value| ChangeEvent {
            change_type: ChangeType::Rating,
            severity,
            description: "same event".to_string(),
            previous_value,
            current_value,
            timestamp,
        };

        assert_eq!(
            compare_change_events(
                &event(ChangeSeverity::Critical, None, None),
                &event(ChangeSeverity::High, None, None)
            ),
            Ordering::Less
        );

        assert_eq!(
            compare_change_events(
                &event(ChangeSeverity::Info, Some("a".to_string()), None),
                &event(ChangeSeverity::Info, Some("b".to_string()), None)
            ),
            Ordering::Less
        );
        assert_eq!(
            compare_change_events(
                &event(
                    ChangeSeverity::Info,
                    Some("same".to_string()),
                    Some("a".to_string())
                ),
                &event(
                    ChangeSeverity::Info,
                    Some("same".to_string()),
                    Some("b".to_string())
                )
            ),
            Ordering::Less
        );
    }

    #[tokio::test]
    async fn history_entries_without_a_scan_id_are_skipped() {
        let db = Arc::new(
            CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(
                std::path::PathBuf::from(":memory:"),
            ))
            .await
            .unwrap(),
        );
        let tracker = ChangeTracker::new(db);
        let unsaved = [
            ScanRecord::new("unsaved.example".to_string(), 443),
            ScanRecord::new("unsaved.example".to_string(), 443),
        ];
        assert!(unsaved.iter().all(|scan| scan.scan_id.is_none()));
        let changes = tracker.detect_changes_across(&unsaved).await.unwrap();
        assert!(changes.is_empty());
    }

    #[tokio::test]
    async fn scans_without_cipher_or_protocol_data_are_not_diffed_against() {
        let db = setup_db("change-tracker-unmeasured").await;
        let tracker = ChangeTracker::new(db.clone());
        let now = Utc::now();
        // Full scan, protocol-only scan (`-p`), and a scan that tested neither.
        let full = insert_scan(
            &db,
            "phases.example",
            443,
            now - chrono::Duration::hours(3),
            None,
            None,
        )
        .await;
        let protocols_only = insert_scan(
            &db,
            "phases.example",
            443,
            now - chrono::Duration::hours(2),
            None,
            None,
        )
        .await;
        let neither = insert_scan(
            &db,
            "phases.example",
            443,
            now - chrono::Duration::hours(1),
            None,
            None,
        )
        .await;
        insert_protocol(&db, full, "TLS 1.2", true, true).await;
        insert_protocol(&db, protocols_only, "TLS 1.2", true, true).await;
        insert_cipher(&db, full, "TLS 1.2", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "low").await;

        for (older, newer) in [
            (full, protocols_only),
            (protocols_only, full),
            (protocols_only, neither),
            (neither, protocols_only),
        ] {
            let changes = tracker
                .detect_changes_between(older, newer)
                .await
                .expect("scans should compare");
            assert!(
                changes
                    .iter()
                    .all(|change| change.change_type != ChangeType::Cipher
                        && change.change_type != ChangeType::Protocol),
                "{changes:?}"
            );
        }
    }

    #[tokio::test]
    async fn detect_changes_in_last_days_reports_only_changes_inside_the_window() {
        let db = setup_db("change-tracker-days").await;
        let tracker = ChangeTracker::new(db.clone());
        let now = Utc::now();
        let ancient = insert_scan(
            &db,
            "days.example",
            443,
            now - chrono::Duration::days(10),
            None,
            None,
        )
        .await;
        let older = insert_scan(
            &db,
            "days.example",
            443,
            now - chrono::Duration::days(5),
            None,
            None,
        )
        .await;
        let recent = insert_scan(
            &db,
            "days.example",
            443,
            now - chrono::Duration::hours(1),
            None,
            None,
        )
        .await;
        insert_protocol(&db, ancient, "TLS 1.0", true, true).await;
        insert_protocol(&db, older, "TLS 1.2", true, true).await;
        insert_protocol(&db, recent, "TLS 1.3", true, true).await;
        let descriptions = |changes: Vec<ChangeEvent>| {
            changes
                .into_iter()
                .map(|change| change.description)
                .filter(|description| description.starts_with("Protocol "))
                .collect::<BTreeSet<_>>()
        };

        // Three days back only the change seen by the newest scan is in range;
        // the scan count (3) must not be read as a scan limit.
        let last_three_days = tracker
            .detect_changes_in_last_days("days.example", 443, 3)
            .await
            .expect("window history should compare");
        assert_eq!(
            descriptions(last_three_days),
            BTreeSet::from([
                "Protocol added: TLS 1.3".to_string(),
                "Protocol removed: TLS 1.2".to_string()
            ])
        );

        // Seven days back the pre-window scan is the baseline of the first change.
        let last_week = tracker
            .detect_changes_in_last_days("days.example", 443, 7)
            .await
            .expect("window history should compare");
        assert_eq!(descriptions(last_week).len(), 4);

        assert!(
            tracker
                .detect_changes_in_last_days("days.example", 443, 0)
                .await
                .is_err()
        );
        assert!(
            tracker
                .detect_changes_in_last_days("quiet.example", 443, 3)
                .await
                .expect("no history is a valid result")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn detect_changes_compares_scan_history_and_reports_protocol_transitions() {
        let db = setup_db("change-tracker-history").await;
        let tracker = ChangeTracker::new(db.clone());
        assert!(
            tracker
                .detect_changes("history.example", 443, 10)
                .await
                .expect("empty history should be a valid result")
                .is_empty()
        );

        let older = insert_scan(
            &db,
            "history.example",
            443,
            Utc::now() - chrono::Duration::seconds(60),
            None,
            None,
        )
        .await;
        assert!(
            tracker
                .detect_changes("history.example", 443, 10)
                .await
                .expect("single-scan history should be a valid result")
                .is_empty()
        );

        let newer = insert_scan(&db, "history.example", 443, Utc::now(), None, None).await;
        insert_protocol(&db, older, "TLS 1.2", true, true).await;
        insert_protocol(&db, newer, "TLS 1.3", true, true).await;

        let changes = tracker
            .detect_changes("history.example", 443, 10)
            .await
            .expect("two scans should be compared");
        assert!(changes.iter().any(|change| {
            change.description == "Protocol removed: TLS 1.2"
                && change.severity == ChangeSeverity::Medium
        }));
        assert!(changes.iter().any(|change| {
            change.description == "Protocol added: TLS 1.3"
                && change.severity == ChangeSeverity::Info
        }));
        assert!(
            changes
                .iter()
                .any(|change| change.description == "Preferred protocol changed")
        );

        let error = tracker
            .detect_changes_between(older, newer + 1)
            .await
            .expect_err("comparison with a missing scan should fail");
        assert!(error.to_string().contains("One or both scans not found"));
    }

    #[tokio::test]
    async fn database_change_sources_preserve_sqlite_query_failures() {
        let sqlite = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        for table in [
            "scans",
            "protocols",
            "cipher_suites",
            "ratings",
            "vulnerabilities",
            "certificates",
            "scan_certificates",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TABLE {table} (scan_id INTEGER)"
            )))
            .execute(&sqlite)
            .await
            .expect("minimal test table should be created");
        }
        let db = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(sqlite)));
        let tracker = ChangeTracker::new(Arc::clone(&db));

        macro_rules! assert_query_failure {
            ($table:literal, $query:expr) => {{
                db.pool()
                    .execute(concat!("DROP TABLE ", $table), Vec::new())
                    .await
                    .expect("test should remove a change-source table");
                let error = $query.await.unwrap_err();
                assert!(error.to_string().contains("Failed to fetch"));
            }};
        }
        assert_query_failure!("protocols", tracker.get_protocols(1));
        assert_query_failure!("cipher_suites", tracker.get_ciphers(1));
        assert_query_failure!("ratings", tracker.get_ratings(1));
        assert_query_failure!("vulnerabilities", tracker.get_vulnerabilities(1));

        db.pool()
            .execute("DROP TABLE certificates", Vec::new())
            .await
            .expect("test should remove the certificates table");
        let error = tracker
            .get_leaf_certificate(1)
            .await
            .expect_err("missing certificates table should fail the lookup");
        assert!(error.to_string().contains("Failed to fetch certificate"));

        db.pool()
            .execute("DROP TABLE scans", Vec::new())
            .await
            .expect("test should remove the scans table");
        let error = tracker
            .get_scan_by_id(1)
            .await
            .expect_err("missing scans table should fail the scan lookup");
        assert!(error.to_string().contains("Failed to fetch scan"));
    }

    #[tokio::test]
    async fn sqlite_leaf_certificate_decode_errors_name_the_invalid_field() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        sqlx::query(
            "CREATE TABLE certificates (cert_id, fingerprint_sha256, subject, issuer, serial_number, not_before, not_after, signature_algorithm, public_key_algorithm, public_key_size, san_domains, is_ca, key_usage, extended_key_usage, der_bytes, created_at)",
        )
        .execute(&pool)
        .await
        .expect("test certificates table should be created");
        sqlx::query("CREATE TABLE scan_certificates (scan_id, cert_id, chain_position)")
            .execute(&pool)
            .await
            .expect("test scan-certificate table should be created");
        sqlx::query(
            "INSERT INTO certificates VALUES (1, 'fingerprint', 'subject', 'issuer', 'serial', '2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z', 'signature', 'key', 2048, '[]', 0, '[]', '[]', X'3000', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .expect("valid test certificate should be inserted");
        sqlx::query("INSERT INTO scan_certificates VALUES (1, 1, 0)")
            .execute(&pool)
            .await
            .expect("test certificate should be linked to the scan");
        let db = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(
            pool.clone(),
        )));
        let tracker = ChangeTracker::new(db);

        let certificate = tracker
            .get_leaf_certificate(1)
            .await
            .expect("valid SQLite certificate should decode")
            .expect("linked leaf certificate should be returned");
        assert_eq!(certificate.cert_id, Some(1));
        assert_eq!(
            certificate.created_at,
            DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .expect("fixture timestamp should parse")
                .with_timezone(&Utc)
        );

        for (field, invalid_sql) in [
            ("fingerprint_sha256", "X'00'"),
            ("subject", "X'00'"),
            ("issuer", "X'00'"),
            ("not_before", "'not-a-date'"),
            ("not_after", "'not-a-date'"),
            ("is_ca", "'not-a-boolean'"),
            ("created_at", "'not-a-date'"),
            ("san_domains", "X'00'"),
            ("san_domains", "'not-json'"),
            ("key_usage", "X'00'"),
            ("key_usage", "'not-json'"),
            ("extended_key_usage", "X'00'"),
            ("extended_key_usage", "'not-json'"),
            ("serial_number", "X'00'"),
            ("signature_algorithm", "X'00'"),
            ("public_key_algorithm", "X'00'"),
            ("public_key_size", "'not-an-integer'"),
            ("der_bytes", "1"),
        ] {
            sqlx::query(
                "UPDATE certificates SET cert_id = 1, fingerprint_sha256 = 'fingerprint', subject = 'subject', issuer = 'issuer', serial_number = 'serial', not_before = '2026-01-01T00:00:00Z', not_after = '2027-01-01T00:00:00Z', signature_algorithm = 'signature', public_key_algorithm = 'key', public_key_size = 2048, san_domains = '[]', is_ca = 0, key_usage = '[]', extended_key_usage = '[]', der_bytes = X'3000', created_at = '2026-01-01T00:00:00Z'",
            )
            .execute(&pool)
            .await
            .expect("certificate should be reset before each decode case");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE certificates SET {field} = {invalid_sql}"
            )))
            .execute(&pool)
            .await
            .expect("malformed field should be stored for the decode test");
            let error = tracker
                .get_leaf_certificate(1)
                .await
                .expect_err(&format!("malformed {field} should fail decoding"));
            assert!(error.to_string().contains(field), "{field}: {error}");
        }

        sqlx::query("UPDATE certificates SET cert_id = 'not-an-integer'")
            .execute(&pool)
            .await
            .expect("malformed certificate id should be stored");
        sqlx::query("UPDATE scan_certificates SET cert_id = 'not-an-integer'")
            .execute(&pool)
            .await
            .expect("malformed certificate id should still join to its scan");
        let error = tracker
            .get_leaf_certificate(1)
            .await
            .expect_err("malformed certificate id should fail decoding");
        assert!(error.to_string().contains("cert_id"), "{error}");
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn detect_changes_between_reads_all_postgres_change_sources() {
        detect_changes_between_reads_all_postgres_change_sources_with_url(
            std::env::var("CIPHERRUN_TEST_POSTGRES_URL").ok(),
        )
        .await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_change_source_test_skips_without_database_url() {
        detect_changes_between_reads_all_postgres_change_sources_with_url(None).await;
    }

    #[cfg(feature = "db-postgres")]
    async fn detect_changes_between_reads_all_postgres_change_sources_with_url(
        url: Option<String>,
    ) {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Some(url) = url else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_change_tracker_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");

        let options = PgConnectOptions::from_str(&url)
            .expect("test URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .connect_with(options)
            .await
            .expect("test PostgreSQL schema should accept connections");
        for ddl in [
            "CREATE TABLE scans (scan_id BIGINT PRIMARY KEY, target_hostname TEXT NOT NULL, target_port INTEGER NOT NULL, scan_timestamp TIMESTAMPTZ NOT NULL, overall_grade TEXT, overall_score INTEGER, scan_duration_ms BIGINT, revocation_json TEXT, scanner_version TEXT, principal_id TEXT, tenant_id TEXT, created_by_key_id TEXT, conclusive_vulnerability_checks TEXT)",
            "CREATE TABLE protocols (protocol_id BIGINT PRIMARY KEY, scan_id BIGINT NOT NULL, protocol_name TEXT NOT NULL, enabled BOOLEAN NOT NULL, preferred BOOLEAN NOT NULL, inconclusive BOOLEAN NOT NULL DEFAULT FALSE, cipher_list_incomplete BOOLEAN NOT NULL DEFAULT FALSE)",
            "CREATE TABLE cipher_suites (cipher_id BIGINT PRIMARY KEY, scan_id BIGINT NOT NULL, protocol_name TEXT NOT NULL, cipher_name TEXT NOT NULL, key_exchange TEXT, authentication TEXT, encryption TEXT, mac TEXT, bits INTEGER, forward_secrecy BOOLEAN NOT NULL, strength TEXT NOT NULL)",
            "CREATE TABLE certificates (cert_id BIGINT PRIMARY KEY, fingerprint_sha256 TEXT NOT NULL, subject TEXT NOT NULL, issuer TEXT NOT NULL, serial_number TEXT, not_before TIMESTAMPTZ NOT NULL, not_after TIMESTAMPTZ NOT NULL, signature_algorithm TEXT, public_key_algorithm TEXT, public_key_size INTEGER, san_domains TEXT, is_ca BOOLEAN NOT NULL, key_usage TEXT, extended_key_usage TEXT, der_bytes BYTEA, created_at TIMESTAMPTZ NOT NULL)",
            "CREATE TABLE scan_certificates (id BIGINT PRIMARY KEY, scan_id BIGINT NOT NULL, cert_id BIGINT NOT NULL, chain_position INTEGER NOT NULL)",
            "CREATE TABLE vulnerabilities (vuln_id BIGINT PRIMARY KEY, scan_id BIGINT NOT NULL, vulnerability_type TEXT NOT NULL, severity TEXT NOT NULL, description TEXT, cve_id TEXT, affected_component TEXT)",
            "CREATE TABLE ratings (rating_id BIGINT PRIMARY KEY, scan_id BIGINT NOT NULL, category TEXT NOT NULL, score INTEGER NOT NULL, grade TEXT, rationale TEXT)",
        ] {
            sqlx::query(ddl)
                .execute(&pool)
                .await
                .expect("change-tracker table should be created");
        }
        for scan_id in [1_i64, 2] {
            sqlx::query(
                "INSERT INTO scans (scan_id, target_hostname, target_port, scan_timestamp) \
                 VALUES ($1, 'example.test', 443, $2)",
            )
            .bind(scan_id)
            .bind(Utc::now())
            .execute(&pool)
            .await
            .expect("scan should be inserted");
        }

        let database = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Postgres(
            pool.clone(),
        )));
        let tracker = ChangeTracker::new(database);
        assert!(
            tracker
                .get_leaf_certificate(1)
                .await
                .expect("missing leaf certificate should be a successful empty lookup")
                .is_none()
        );

        let now = Utc::now();
        sqlx::query(
            "INSERT INTO certificates \
             (cert_id, fingerprint_sha256, subject, issuer, not_before, not_after, san_domains, \
              is_ca, key_usage, extended_key_usage, der_bytes, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(101_i64)
        .bind("leaf-fingerprint")
        .bind("CN=example.test")
        .bind("CN=Example CA")
        .bind(now)
        .bind(now + chrono::Duration::days(1))
        .bind(r#"["example.test"]"#)
        .bind(false)
        .bind(r#"["digitalSignature"]"#)
        .bind(r#"["serverAuth"]"#)
        .bind(vec![0x30_u8, 0x00])
        .bind(now)
        .execute(&pool)
        .await
        .expect("leaf certificate should be inserted");
        sqlx::query(
            "INSERT INTO scan_certificates (id, scan_id, cert_id, chain_position) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(1_i64)
        .bind(1_i64)
        .bind(101_i64)
        .bind(0_i32)
        .execute(&pool)
        .await
        .expect("leaf certificate should be linked to its scan");
        sqlx::query(
            "INSERT INTO scan_certificates (id, scan_id, cert_id, chain_position) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(2_i64)
        .bind(2_i64)
        .bind(101_i64)
        .bind(0_i32)
        .execute(&pool)
        .await
        .expect("same certificate should be linked to the comparison scan");

        let certificate = tracker
            .get_leaf_certificate(1)
            .await
            .expect("leaf certificate should be readable")
            .expect("linked leaf certificate should be found");
        assert_eq!(certificate.cert_id, Some(101));
        assert_eq!(certificate.fingerprint_sha256, "leaf-fingerprint");
        assert_eq!(certificate.san_domains, ["example.test"]);
        assert_eq!(certificate.key_usage, ["digitalSignature"]);
        assert_eq!(certificate.extended_key_usage, ["serverAuth"]);

        let changes = tracker
            .detect_changes_between(1, 2)
            .await
            .expect("all PostgreSQL change sources should be readable");
        assert!(changes.is_empty());

        sqlx::query("DROP TABLE protocols")
            .execute(&pool)
            .await
            .expect("test should remove the protocols table");
        let error = tracker
            .get_protocols(1)
            .await
            .expect_err("missing PostgreSQL protocols table should fail lookup");
        assert!(error.to_string().contains("Failed to fetch protocols"));

        sqlx::query("DROP TABLE certificates")
            .execute(&pool)
            .await
            .expect("test should remove the certificates table");
        let error = tracker
            .get_leaf_certificate(1)
            .await
            .expect_err("missing PostgreSQL certificates table should fail lookup");
        assert!(error.to_string().contains("Failed to fetch certificate"));

        sqlx::query("DROP TABLE scans")
            .execute(&pool)
            .await
            .expect("test should remove the scans table");
        let error = tracker
            .get_scan_by_id(1)
            .await
            .expect_err("missing PostgreSQL scans table should fail lookup");
        assert!(error.to_string().contains("Failed to fetch scan"));

        drop(pool);
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }

    fn stored_protocol(
        name: &str,
        enabled: bool,
        preferred: bool,
        inconclusive: bool,
        cipher_list_incomplete: bool,
    ) -> crate::application::persistence::PersistedProtocol {
        crate::application::persistence::PersistedProtocol {
            protocol_name: name.to_string(),
            enabled,
            preferred,
            inconclusive,
            cipher_list_incomplete,
        }
    }

    fn stored_cipher(
        protocol: &str,
        name: &str,
    ) -> crate::application::persistence::PersistedCipher {
        crate::application::persistence::PersistedCipher {
            protocol_name: protocol.to_string(),
            cipher_name: name.to_string(),
            key_exchange: Some("ECDHE".to_string()),
            authentication: Some("RSA".to_string()),
            encryption: Some("AESGCM".to_string()),
            mac: Some("AEAD".to_string()),
            bits: Some(128),
            forward_secrecy: true,
            strength: "high".to_string(),
        }
    }

    async fn store_results(
        db: &CipherRunDatabase,
        protocols: Vec<crate::application::persistence::PersistedProtocol>,
        ciphers: Vec<crate::application::persistence::PersistedCipher>,
    ) -> i64 {
        let scan = crate::application::PersistedScan {
            target_hostname: "uncertain.example".to_string(),
            target_port: 443,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade: None,
            overall_score: None,
            scan_duration_ms: 0,
            revocation: None,
            protocols,
            ciphers,
            vulnerabilities: Vec::new(),
            conclusive_vulnerability_checks: Default::default(),
            ratings: Vec::new(),
            certificates: Vec::new(),
        };
        db.store_scan(&scan).await.expect("scan should be stored")
    }

    #[tokio::test]
    async fn inconclusive_protocols_and_incomplete_cipher_lists_are_not_reported_as_changes() {
        assert_uncertain_protocols_are_not_changes(setup_db("change-tracker-uncertain").await)
            .await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_keeps_inconclusive_protocols_and_incomplete_cipher_lists_out_of_changes() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_uncertain_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(
                PgConnectOptions::from_str(&url)
                    .expect("test URL should be valid")
                    .options([("search_path", schema.as_str())]),
            )
            .await
            .expect("test PostgreSQL schema should accept connections");
        let pool = DatabasePool::Postgres(pool);
        crate::db::run_migrations(&pool)
            .await
            .expect("PostgreSQL migrations should apply");
        assert_uncertain_protocols_are_not_changes(Arc::new(CipherRunDatabase::from_pool(pool)))
            .await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }

    async fn assert_uncertain_protocols_are_not_changes(db: Arc<CipherRunDatabase>) {
        let baseline = store_results(
            &db,
            vec![
                stored_protocol("TLS 1.3", true, true, false, false),
                stored_protocol("TLS 1.2", true, false, false, false),
                stored_protocol("TLS 1.0", true, false, false, false),
            ],
            vec![
                stored_cipher("TLS 1.3", "TLS_AES_128_GCM_SHA256"),
                stored_cipher("TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
                stored_cipher("TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
                stored_cipher("TLS 1.0", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
            ],
        )
        .await;
        // Rate limited: the TLS 1.3 test is inconclusive and a TLS 1.2 probe
        // failed; only the TLS 1.0 refusal is an established change.
        let rate_limited = store_results(
            &db,
            vec![
                stored_protocol("TLS 1.3", false, false, true, false),
                stored_protocol("TLS 1.2", true, true, false, true),
                stored_protocol("TLS 1.0", false, false, false, false),
            ],
            vec![stored_cipher(
                "TLS 1.2",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            )],
        )
        .await;

        let tracker = ChangeTracker::new(db.clone());
        let comparator = crate::db::analytics::ScanComparator::new(db.clone());
        for (older, newer) in [(baseline, rate_limited), (rate_limited, baseline)] {
            let descriptions: Vec<String> = tracker
                .detect_changes_between(older, newer)
                .await
                .expect("scans should compare")
                .into_iter()
                .filter(|change| {
                    matches!(
                        change.change_type,
                        ChangeType::Protocol | ChangeType::Cipher
                    )
                })
                .map(|change| change.description)
                .collect();
            let tls10 = if older == baseline {
                "removed"
            } else {
                "added"
            };
            assert_eq!(
                descriptions,
                [
                    format!("Protocol {tls10}: TLS 1.0"),
                    format!("Cipher {tls10}: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA [TLS 1.0]"),
                ],
            );

            let comparison = comparator
                .compare_scans(older, newer)
                .await
                .expect("scans should compare");
            let (protocols, ciphers) = if older == baseline {
                (
                    &comparison.protocol_diff.removed,
                    &comparison.cipher_diff.removed,
                )
            } else {
                (
                    &comparison.protocol_diff.added,
                    &comparison.cipher_diff.added,
                )
            };
            assert_eq!(protocols, &["TLS 1.0".to_string()]);
            assert_eq!(
                ciphers
                    .iter()
                    .map(|cipher| cipher.name.as_str())
                    .collect::<Vec<_>>(),
                ["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
            );
            assert_eq!(
                comparison.protocol_diff.added.len() + comparison.protocol_diff.removed.len(),
                1
            );
            assert_eq!(
                comparison.cipher_diff.added.len() + comparison.cipher_diff.removed.len(),
                1
            );
            assert_eq!(comparison.protocol_diff.preferred_change, None);
        }
    }

    async fn store_findings(db: &CipherRunDatabase, confirmed: &[&str], settled: &[&str]) -> i64 {
        let scan = crate::application::PersistedScan {
            target_hostname: "findings.example".to_string(),
            target_port: 443,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade: None,
            overall_score: None,
            scan_duration_ms: 0,
            revocation: None,
            protocols: Vec::new(),
            ciphers: Vec::new(),
            vulnerabilities: confirmed
                .iter()
                .map(
                    |vuln_type| crate::application::persistence::PersistedVulnerability {
                        vulnerability_type: (*vuln_type).to_string(),
                        severity: "high".to_string(),
                        description: Some(format!("{vuln_type} confirmed")),
                        cve_id: None,
                    },
                )
                .collect(),
            conclusive_vulnerability_checks: settled.iter().map(|t| (*t).to_string()).collect(),
            ratings: Vec::new(),
            certificates: Vec::new(),
        };
        db.store_scan(&scan).await.expect("scan should be stored")
    }

    async fn assert_unsettled_checks_are_not_changes(db: Arc<CipherRunDatabase>) {
        let baseline = store_findings(
            &db,
            &["Heartbleed", "ROBOT"],
            &["Heartbleed", "ROBOT", "POODLE"],
        )
        .await;
        // A default scan runs no vulnerability check.
        let no_checks = store_findings(&db, &[], &[]).await;
        // Heartbleed fixed, POODLE new, ROBOT inconclusive.
        let later = store_findings(&db, &["POODLE"], &["Heartbleed", "POODLE"]).await;

        let tracker = ChangeTracker::new(db.clone());
        let comparator = crate::db::analytics::ScanComparator::new(db.clone());
        let vulnerability_changes = |changes: Vec<ChangeEvent>| -> Vec<String> {
            changes
                .into_iter()
                .filter(|change| change.change_type == ChangeType::Vulnerability)
                .map(|change| change.description)
                .collect()
        };
        for (older, newer) in [(baseline, no_checks), (no_checks, baseline)] {
            let changes = tracker.detect_changes_between(older, newer).await.unwrap();
            assert_eq!(vulnerability_changes(changes), Vec::<String>::new());
            let diff = comparator.compare_scans(older, newer).await.unwrap();
            assert!(diff.vulnerability_diff.resolved.is_empty());
            assert!(diff.vulnerability_diff.new.is_empty());
        }

        let changes = tracker
            .detect_changes_between(baseline, later)
            .await
            .unwrap();
        assert_eq!(
            vulnerability_changes(changes),
            [
                "New vulnerability detected: POODLE",
                "Vulnerability resolved: Heartbleed"
            ]
        );
        let diff = comparator.compare_scans(baseline, later).await.unwrap();
        let types = |infos: &[crate::db::analytics::scan_comparator::VulnInfo]| {
            infos
                .iter()
                .map(|info| info.vuln_type.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(types(&diff.vulnerability_diff.resolved), ["Heartbleed"]);
        assert_eq!(types(&diff.vulnerability_diff.new), ["POODLE"]);
        assert!(diff.vulnerability_diff.unchanged.is_empty());
    }

    #[tokio::test]
    async fn vulnerability_checks_a_scan_did_not_settle_are_not_reported_as_changes() {
        assert_unsettled_checks_are_not_changes(setup_db("change-tracker-unsettled").await).await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_keeps_unsettled_vulnerability_checks_out_of_changes() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_unsettled_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(
                PgConnectOptions::from_str(&url)
                    .expect("test URL should be valid")
                    .options([("search_path", schema.as_str())]),
            )
            .await
            .expect("test PostgreSQL schema should accept connections");
        let pool = DatabasePool::Postgres(pool);
        crate::db::run_migrations(&pool)
            .await
            .expect("PostgreSQL migrations should apply");
        assert_unsettled_checks_are_not_changes(Arc::new(CipherRunDatabase::from_pool(pool))).await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }

    #[tokio::test]
    async fn invalid_stored_vulnerability_checks_fail_the_comparison() {
        let db = setup_db("change-tracker-bad-checks").await;
        let older = store_findings(&db, &[], &[]).await;
        let newer = store_findings(&db, &[], &[]).await;
        let DatabasePool::Sqlite(pool) = db.pool() else {
            panic!("expected sqlite pool");
        };
        sqlx::query(
            "UPDATE scans SET conclusive_vulnerability_checks = 'not json' WHERE scan_id = ?",
        )
        .bind(newer)
        .execute(pool)
        .await
        .expect("fixture should corrupt the stored checks");
        let error = ChangeTracker::new(db.clone())
            .detect_changes_between(older, newer)
            .await
            .expect_err("unreadable checks should fail");
        assert!(
            error
                .to_string()
                .contains("Invalid scan field conclusive_vulnerability_checks")
        );
    }
}
