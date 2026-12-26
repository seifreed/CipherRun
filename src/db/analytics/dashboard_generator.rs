// Dashboard Generator
// Generate visualization-ready data (JSON for frontend charting)

use crate::db::analytics::cipher_strength::cipher_strength_category;
use crate::db::analytics::severity_label::{normalized_severity_label, severity_label_rank};
use crate::db::connection::DatabasePool;
use crate::db::{CipherRunDatabase, ScanRecord};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardData {
    pub rating_timeseries: Vec<TimeSeriesPoint>,
    pub vulnerability_distribution: Vec<DistributionPoint>,
    pub protocol_distribution: Vec<DistributionPoint>,
    pub cipher_strength: Vec<DistributionPoint>,
    pub top_issues: Vec<IssueItem>,
    pub summary: DashboardSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeriesPoint {
    pub timestamp: DateTime<Utc>,
    pub value: f64,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributionPoint {
    pub label: String,
    pub value: usize,
    pub percentage: f64,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueItem {
    pub title: String,
    pub severity: String,
    pub count: usize,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSummary {
    pub hostname: String,
    pub port: u16,
    pub period_days: i64,
    pub total_scans: usize,
    /// Grade and score of the newest rated scan of the period; an unrated
    /// scan (`-p`, `--disable-rating`) stored after it does not clear them.
    pub latest_grade: Option<String>,
    pub latest_score: Option<i32>,
    /// Which scan `latest_grade`/`latest_score` come from, and when it ran.
    pub latest_rated_scan_id: Option<i64>,
    pub latest_rated_at: Option<DateTime<Utc>>,
    pub avg_score: f64,
    pub total_vulnerabilities: usize,
    pub critical_vulnerabilities: usize,
    pub generated_at: DateTime<Utc>,
}

pub struct DashboardGenerator {
    db: Arc<CipherRunDatabase>,
}

impl DashboardGenerator {
    pub fn new(db: Arc<CipherRunDatabase>) -> Self {
        Self { db }
    }

    /// Generate complete dashboard data
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "dashboard.generate")
    )]
    pub async fn generate_dashboard(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<DashboardData> {
        let cutoff = super::trend_analyzer::cutoff_days_ago(days)?;
        let scans = self
            .db
            .get_scan_history_since(hostname, port, cutoff)
            .await?;

        if scans.is_empty() {
            return Err(crate::TlsError::DatabaseError(
                "No scans found in the specified time range".to_string(),
            ));
        }

        let filtered_scans: Vec<&ScanRecord> = scans.iter().collect();

        // Generate rating timeseries
        let rating_timeseries = self.generate_rating_timeseries(&filtered_scans).await?;

        // Generate vulnerability distribution
        let vulnerability_distribution = self
            .generate_vulnerability_distribution(&filtered_scans)
            .await?;

        // Generate protocol distribution
        let protocol_distribution = self.generate_protocol_distribution(&filtered_scans).await?;

        // Generate cipher strength distribution
        let cipher_strength = self
            .generate_cipher_strength_distribution(&filtered_scans)
            .await?;

        // Generate top issues
        let all_issues = self.generate_top_issues(&filtered_scans).await?;

        // Generate summary
        let summary = self
            .generate_summary(hostname, port, days, &filtered_scans, &all_issues)
            .await?;

        let top_issues = all_issues.into_iter().take(10).collect();

        Ok(DashboardData {
            rating_timeseries,
            vulnerability_distribution,
            protocol_distribution,
            cipher_strength,
            top_issues,
            summary,
        })
    }

    /// Convert dashboard data to JSON
    pub fn to_json(&self, dashboard: &DashboardData, pretty: bool) -> crate::Result<String> {
        Self::to_json_value(dashboard, pretty)
    }

    fn to_json_value<T: serde::Serialize>(dashboard: &T, pretty: bool) -> crate::Result<String> {
        let json = if pretty {
            serde_json::to_string_pretty(dashboard)?
        } else {
            serde_json::to_string(dashboard)?
        };
        Ok(json)
    }

    // Helper methods

    async fn generate_rating_timeseries(
        &self,
        scans: &[&ScanRecord],
    ) -> crate::Result<Vec<TimeSeriesPoint>> {
        let mut timeseries = Vec::new();

        for scan in scans {
            if let Some(score) = dashboard_score(scan)? {
                timeseries.push(TimeSeriesPoint {
                    timestamp: scan.scan_timestamp,
                    value: score as f64,
                    label: scan
                        .overall_grade
                        .clone()
                        .unwrap_or_else(|| "N/A".to_string()),
                });
            }
        }

        // Sort by timestamp
        timeseries.sort_by_key(|a| a.timestamp);

        Ok(timeseries)
    }

    async fn generate_vulnerability_distribution(
        &self,
        scans: &[&ScanRecord],
    ) -> crate::Result<Vec<DistributionPoint>> {
        let mut severity_counts: HashMap<String, usize> = HashMap::new();

        for scan in scans {
            if let Some(scan_id) = scan.scan_id {
                let vulns = self.get_vulnerabilities(scan_id).await?;
                for vuln in vulns {
                    let severity = normalized_severity_label(&vuln.severity);
                    *severity_counts.entry(severity.to_string()).or_insert(0) += 1;
                }
            }
        }

        let total: usize = severity_counts.values().sum();
        let mut distribution = Vec::new();

        let severity_order = ["critical", "high", "medium", "low", "info", "unknown"];
        let severity_colors = [
            "#dc3545", "#fd7e14", "#ffc107", "#28a745", "#17a2b8", "#6c757d",
        ];

        for (severity, color) in severity_order.iter().zip(severity_colors.iter()) {
            if let Some(&count) = severity_counts.get(*severity) {
                let percentage = (count as f64 / total as f64) * 100.0;

                distribution.push(DistributionPoint {
                    label: severity.to_string(),
                    value: count,
                    percentage,
                    color: Some(color.to_string()),
                });
            }
        }

        Ok(distribution)
    }

    async fn generate_protocol_distribution(
        &self,
        scans: &[&ScanRecord],
    ) -> crate::Result<Vec<DistributionPoint>> {
        let mut protocol_counts: HashMap<String, usize> = HashMap::new();

        for scan in scans {
            if let Some(scan_id) = scan.scan_id {
                let protocols = self.get_protocols(scan_id).await?;
                for protocol in protocols {
                    if protocol.enabled {
                        *protocol_counts
                            .entry(canonical_protocol_label(&protocol.protocol_name))
                            .or_insert(0) += 1;
                    }
                }
            }
        }

        let total: usize = protocol_counts.values().sum();
        let mut distribution: Vec<DistributionPoint> = protocol_counts
            .into_iter()
            .map(|(label, value)| {
                let percentage = (value as f64 / total as f64) * 100.0;

                let color = if label.contains("TLS 1.3") {
                    Some("#28a745".to_string())
                } else if label.contains("TLS 1.2") {
                    Some("#17a2b8".to_string())
                } else if label.contains("SSLv") {
                    Some("#dc3545".to_string())
                } else {
                    Some("#ffc107".to_string())
                };

                DistributionPoint {
                    label,
                    value,
                    percentage,
                    color,
                }
            })
            .collect();

        // Sort by value descending with a stable label tie-breaker
        distribution.sort_by(|a, b| b.value.cmp(&a.value).then_with(|| a.label.cmp(&b.label)));

        Ok(distribution)
    }

    async fn generate_cipher_strength_distribution(
        &self,
        scans: &[&ScanRecord],
    ) -> crate::Result<Vec<DistributionPoint>> {
        let mut strength_counts: HashMap<String, usize> = HashMap::new();

        for scan in scans {
            if let Some(scan_id) = scan.scan_id {
                let ciphers = self.get_ciphers(scan_id).await?;
                for cipher in ciphers {
                    let strength_category = cipher_strength_category(&cipher.strength);
                    *strength_counts
                        .entry(strength_category.to_string())
                        .or_insert(0) += 1;
                }
            }
        }

        let total: usize = strength_counts.values().sum();
        let mut distribution = Vec::new();

        let strength_order = ["strong", "medium", "weak", "unknown"];
        let strength_colors = ["#28a745", "#ffc107", "#dc3545", "#6c757d"];

        for (strength, color) in strength_order.iter().zip(strength_colors.iter()) {
            if let Some(&count) = strength_counts.get(*strength) {
                let percentage = (count as f64 / total as f64) * 100.0;

                distribution.push(DistributionPoint {
                    label: strength.to_string(),
                    value: count,
                    percentage,
                    color: Some(color.to_string()),
                });
            }
        }

        Ok(distribution)
    }

    async fn generate_top_issues(&self, scans: &[&ScanRecord]) -> crate::Result<Vec<IssueItem>> {
        let mut issue_tracker: HashMap<String, (String, Vec<DateTime<Utc>>)> = HashMap::new();

        for scan in scans {
            if let Some(scan_id) = scan.scan_id {
                let vulns = self.get_vulnerabilities(scan_id).await?;
                for vuln in vulns {
                    let normalized_severity = normalized_severity_label(&vuln.severity);
                    let entry = issue_tracker
                        .entry(vuln.vulnerability_type.clone())
                        .or_insert_with(|| (normalized_severity.to_string(), Vec::new()));
                    if severity_priority(normalized_severity) < severity_priority(&entry.0) {
                        entry.0 = normalized_severity.to_string();
                    }
                    entry.1.push(scan.scan_timestamp);
                }
            }
        }

        let mut issues: Vec<IssueItem> = issue_tracker
            .into_iter()
            .map(|(title, (severity, timestamps))| {
                let first_seen = timestamps.iter().min().copied().unwrap_or_else(Utc::now);
                let last_seen = timestamps.iter().max().copied().unwrap_or_else(Utc::now);
                IssueItem {
                    title,
                    severity,
                    count: timestamps.len(),
                    first_seen,
                    last_seen,
                }
            })
            .collect();

        // Sort by severity, count, and label to keep output deterministic
        issues.sort_by(|a, b| {
            severity_priority(&a.severity)
                .cmp(&severity_priority(&b.severity))
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.title.cmp(&b.title))
        });

        Ok(issues)
    }

    async fn generate_summary(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
        scans: &[&ScanRecord],
        top_issues: &[IssueItem],
    ) -> crate::Result<DashboardSummary> {
        let latest = scans
            .iter()
            .rev()
            .find(|scan| super::rating_category::rated(scan, &[]));

        let latest_grade = latest.and_then(|s| s.overall_grade.clone());
        let latest_score = latest
            .map(|scan| dashboard_score(scan))
            .transpose()?
            .flatten();

        let scores: Vec<i32> = scans
            .iter()
            .filter_map(|scan| dashboard_score(scan).transpose())
            .collect::<crate::Result<Vec<_>>>()?;

        let avg_score = average_dashboard_score(&scores);

        let total_vulnerabilities = top_issues.iter().map(|i| i.count).sum();
        let critical_vulnerabilities = top_issues
            .iter()
            .filter(|i| i.severity == "critical")
            .map(|i| i.count)
            .sum();

        Ok(DashboardSummary {
            hostname: hostname.to_string(),
            port,
            period_days: days,
            total_scans: scans.len(),
            latest_grade,
            latest_score,
            latest_rated_scan_id: latest.and_then(|scan| scan.scan_id),
            latest_rated_at: latest.map(|scan| scan.scan_timestamp),
            avg_score,
            total_vulnerabilities,
            critical_vulnerabilities,
            generated_at: Utc::now(),
        })
    }

    // Database helper methods

    async fn get_vulnerabilities(
        &self,
        scan_id: i64,
    ) -> crate::Result<Vec<crate::db::VulnerabilityRecord>> {
        use crate::db::VulnerabilityRecord;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let vulns = sqlx::query_as::<_, VulnerabilityRecord>(
                    "SELECT vuln_id, scan_id, vulnerability_type, severity, description, cve_id, affected_component FROM vulnerabilities WHERE scan_id = $1"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch vulnerabilities: {}", e)))?;
                Ok(vulns)
            }
            DatabasePool::Sqlite(pool) => {
                let vulns = sqlx::query_as::<_, VulnerabilityRecord>(
                    "SELECT vuln_id, scan_id, vulnerability_type, severity, description, cve_id, affected_component FROM vulnerabilities WHERE scan_id = ?"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch vulnerabilities: {}", e)))?;
                Ok(vulns)
            }
        }
    }

    async fn get_protocols(&self, scan_id: i64) -> crate::Result<Vec<crate::db::ProtocolRecord>> {
        use crate::db::ProtocolRecord;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let protocols = sqlx::query_as::<_, ProtocolRecord>(
                    "SELECT protocol_id, scan_id, protocol_name, enabled, preferred FROM protocols WHERE scan_id = $1 AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch protocols: {}", e)))?;
                Ok(protocols)
            }
            DatabasePool::Sqlite(pool) => {
                let protocols = sqlx::query_as::<_, ProtocolRecord>(
                    "SELECT protocol_id, scan_id, protocol_name, enabled, preferred FROM protocols WHERE scan_id = ? AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch protocols: {}", e)))?;
                Ok(protocols)
            }
        }
    }

    async fn get_ciphers(&self, scan_id: i64) -> crate::Result<Vec<crate::db::CipherRecord>> {
        use crate::db::CipherRecord;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let ciphers = sqlx::query_as::<_, CipherRecord>(
                    "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength FROM cipher_suites WHERE scan_id = $1 AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch ciphers: {}", e)))?;
                Ok(ciphers)
            }
            DatabasePool::Sqlite(pool) => {
                let ciphers = sqlx::query_as::<_, CipherRecord>(
                    "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength FROM cipher_suites WHERE scan_id = ? AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch ciphers: {}", e)))?;
                Ok(ciphers)
            }
        }
    }
}

fn severity_priority(severity: &str) -> usize {
    severity_label_rank(severity)
}

/// The scan's overall score for the charts and averages; `None` for a scan
/// that was not rated, including one graded Unverified (its 0 rests on
/// missing data).
fn dashboard_score(scan: &ScanRecord) -> crate::Result<Option<i32>> {
    if !super::rating_category::rated(scan, &[]) {
        return Ok(None);
    }
    match scan.overall_score {
        Some(score) if (0..=100).contains(&score) => Ok(Some(score)),
        Some(score) => Err(crate::TlsError::DatabaseError(format!(
            "Invalid dashboard overall_score for scan {:?}: {score}",
            scan.scan_id
        ))),
        None => Ok(None),
    }
}

fn average_dashboard_score(scores: &[i32]) -> f64 {
    if scores.is_empty() {
        return 0.0;
    }

    scores.iter().map(|&score| f64::from(score)).sum::<f64>() / scores.len() as f64
}

fn canonical_protocol_label(protocol: &str) -> String {
    crate::protocols::Protocol::from_str(protocol)
        .map(|protocol| protocol.name().to_string())
        .unwrap_or_else(|_| protocol.to_string())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_distribution_point_creation() {
        let point = DistributionPoint {
            label: "critical".to_string(),
            value: 5,
            percentage: 25.0,
            color: Some("#dc3545".to_string()),
        };

        assert_eq!(point.label, "critical");
        assert_eq!(point.value, 5);
        assert_eq!(point.percentage, 25.0);
    }

    #[test]
    fn test_issue_item_creation() {
        let now = Utc::now();
        let issue = IssueItem {
            title: "Heartbleed".to_string(),
            severity: "critical".to_string(),
            count: 3,
            first_seen: now,
            last_seen: now,
        };

        assert_eq!(issue.title, "Heartbleed");
        assert_eq!(issue.severity, "critical");
        assert_eq!(issue.count, 3);
    }

    #[test]
    fn test_dashboard_score_rejects_invalid_overall_score() {
        let mut scan = ScanRecord::new("example.com".to_string(), 443);
        scan.scan_id = Some(7);
        scan.overall_score = Some(101);

        let err = dashboard_score(&scan).expect_err("invalid score should fail");

        assert!(err.to_string().contains("overall_score"));
    }

    #[test]
    fn test_dashboard_score_accepts_valid_and_missing_scores() {
        let mut scan = ScanRecord::new("example.com".to_string(), 443);
        assert_eq!(
            dashboard_score(&scan).expect("missing score is valid"),
            None
        );

        scan.overall_score = Some(100);
        assert_eq!(
            dashboard_score(&scan).expect("valid score should pass"),
            Some(100)
        );
    }

    #[test]
    fn test_average_dashboard_score_does_not_overflow_i32_sum() {
        let scores = vec![100; 22_000_000];

        assert_eq!(average_dashboard_score(&scores), 100.0);
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod coverage_tests {
    use super::*;

    struct FailingSerialize;

    impl serde::Serialize for FailingSerialize {
        fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("injected serialization failure"))
        }
    }

    #[test]
    fn dashboard_json_propagates_serializer_errors() {
        let error = DashboardGenerator::to_json_value(&FailingSerialize, false)
            .expect_err("serializer errors should propagate");

        assert!(error.to_string().contains("injected serialization failure"));
    }

    #[tokio::test]
    async fn dashboard_details_skip_scans_without_persisted_ids() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        let database = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(pool)));
        let generator = DashboardGenerator::new(database);
        let scan = ScanRecord::new("example.com".to_string(), 443);
        let scans = [&scan];

        assert!(
            generator
                .generate_vulnerability_distribution(&scans)
                .await
                .expect("unpersisted scans have no vulnerability rows")
                .is_empty()
        );
        assert!(
            generator
                .generate_protocol_distribution(&scans)
                .await
                .expect("unpersisted scans have no protocol rows")
                .is_empty()
        );
        assert!(
            generator
                .generate_cipher_strength_distribution(&scans)
                .await
                .expect("unpersisted scans have no cipher rows")
                .is_empty()
        );
        assert!(
            generator
                .generate_top_issues(&scans)
                .await
                .expect("unpersisted scans have no issue rows")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn dashboard_rating_timeseries_propagates_invalid_scores() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        let database = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(pool)));
        let generator = DashboardGenerator::new(database);
        let mut scan = ScanRecord::new("example.com".to_string(), 443);
        scan.overall_score = Some(101);

        let error = generator
            .generate_rating_timeseries(&[&scan])
            .await
            .expect_err("invalid historical scores should fail the rating timeseries");

        assert!(error.to_string().contains("overall_score"));
    }

    #[tokio::test]
    async fn dashboard_top_issues_propagates_vulnerability_query_failures() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        let database = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(pool)));
        let generator = DashboardGenerator::new(database);
        let mut scan = ScanRecord::new("example.com".to_string(), 443);
        scan.scan_id = Some(1);

        let error = generator
            .generate_top_issues(&[&scan])
            .await
            .expect_err("missing vulnerability storage should fail issue generation");

        assert!(
            error
                .to_string()
                .contains("Failed to fetch vulnerabilities")
        );
    }

    #[tokio::test]
    async fn dashboard_detail_queries_preserve_sqlite_errors() {
        let directory = tempfile::tempdir().expect("temporary database directory should exist");
        let database = CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(
            directory.path().join("dashboard-errors.db"),
        ))
        .await
        .expect("SQLite database should initialize");
        let database = Arc::new(database);
        let DatabasePool::Sqlite(pool) = database.pool() else {
            unreachable!("SQLite configuration should create a SQLite pool");
        };
        let generator = DashboardGenerator::new(Arc::clone(&database));

        sqlx::query("DROP TABLE vulnerabilities")
            .execute(pool)
            .await
            .expect("vulnerability table should be dropped");
        let error = generator
            .get_vulnerabilities(1)
            .await
            .expect_err("missing vulnerability table should fail the query");
        assert!(
            error
                .to_string()
                .contains("Failed to fetch vulnerabilities")
        );

        sqlx::query("DROP TABLE protocols")
            .execute(pool)
            .await
            .expect("protocol table should be dropped");
        let error = generator
            .get_protocols(1)
            .await
            .expect_err("missing protocol table should fail the query");
        assert!(error.to_string().contains("Failed to fetch protocols"));

        sqlx::query("DROP TABLE cipher_suites")
            .execute(pool)
            .await
            .expect("cipher table should be dropped");
        let error = generator
            .get_ciphers(1)
            .await
            .expect_err("missing cipher table should fail the query");
        assert!(error.to_string().contains("Failed to fetch ciphers"));
    }

    #[tokio::test]
    async fn dashboard_generation_aggregates_sqlite_scan_details() {
        let directory = tempfile::tempdir().expect("temporary database directory should exist");
        let database = CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(
            directory.path().join("dashboard.db"),
        ))
        .await
        .expect("in-memory SQLite database should initialize");
        let DatabasePool::Sqlite(pool) = database.pool() else {
            unreachable!("SQLite configuration should create a SQLite pool");
        };
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO scans (target_hostname, target_port, scan_timestamp, overall_grade, overall_score) VALUES (?, ?, ?, ?, ?)",
        )
        .bind("example.com")
        .bind(443_i32)
        .bind(now)
        .bind("A")
        .bind(95_i32)
        .execute(pool)
        .await
        .expect("dashboard scan fixture should be inserted");
        sqlx::query(
            "INSERT INTO vulnerabilities (scan_id, vulnerability_type, severity) VALUES (1, 'ROBOT', 'low'), (1, 'ROBOT', 'HIGH'), (1, 'HEARTBLEED', 'critical')",
        )
        .execute(pool)
        .await
        .expect("dashboard vulnerability fixtures should be inserted");
        sqlx::query(
            // The SSLv3 and weak rows are one address's own (per-address
            // rows of a multi-IP scan), not the scan's aggregate.
            "INSERT INTO protocols (scan_id, protocol_name, enabled, preferred, endpoint) VALUES (1, 'TLS 1.3', TRUE, TRUE, NULL), (1, 'TLS 1.2', FALSE, FALSE, NULL), (1, 'SSLv3', TRUE, FALSE, '192.0.2.1')",
        )
        .execute(pool)
        .await
        .expect("dashboard protocol fixtures should be inserted");
        sqlx::query(
            "INSERT INTO cipher_suites (scan_id, protocol_name, cipher_name, forward_secrecy, strength, endpoint) VALUES (1, 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', TRUE, 'strong', NULL), (1, 'SSLv3', 'RC4-MD5', FALSE, 'weak', '192.0.2.1')",
        )
        .execute(pool)
        .await
        .expect("dashboard cipher fixture should be inserted");

        let generator = DashboardGenerator::new(Arc::new(database));
        let dashboard = generator
            .generate_dashboard("example.com", 443, 30)
            .await
            .expect("dashboard should aggregate SQLite scan details");

        assert_eq!(dashboard.rating_timeseries.len(), 1);
        assert_eq!(dashboard.rating_timeseries[0].value, 95.0);
        assert_eq!(dashboard.vulnerability_distribution.len(), 3);
        let total_percentage = dashboard
            .vulnerability_distribution
            .iter()
            .map(|point| point.percentage)
            .sum::<f64>();
        assert!(
            (total_percentage - 100.0).abs() < 1e-9,
            "{total_percentage}"
        );
        assert_eq!(dashboard.protocol_distribution.len(), 1);
        assert_eq!(dashboard.protocol_distribution[0].label, "TLS 1.3");
        assert_eq!(dashboard.protocol_distribution[0].percentage, 100.0);
        assert_eq!(dashboard.cipher_strength[0].label, "strong");
        assert_eq!(dashboard.cipher_strength[0].percentage, 100.0);
        assert_eq!(dashboard.top_issues.len(), 2);
        // A later, more severe finding of the same type upgrades the issue.
        let robot = dashboard
            .top_issues
            .iter()
            .find(|issue| issue.title == "ROBOT")
            .expect("ROBOT should be a top issue");
        assert_eq!(robot.severity, "high");
        assert_eq!(robot.count, 2);
        assert_eq!(dashboard.summary.total_scans, 1);
        assert_eq!(dashboard.summary.critical_vulnerabilities, 1);

        let compact = generator
            .to_json(&dashboard, false)
            .expect("dashboard should serialize as compact JSON");
        let pretty = generator
            .to_json(&dashboard, true)
            .expect("dashboard should serialize as pretty JSON");
        assert_eq!(
            serde_json::from_str::<DashboardData>(&compact)
                .unwrap()
                .summary
                .total_scans,
            1
        );
        assert!(pretty.contains('\n'));
    }

    #[tokio::test]
    async fn an_unverified_scan_is_left_out_of_the_dashboard_ratings() {
        // Regression: a scan graded Unverified (score 0, rating not
        // assessed) became the latest grade, halved the average and was
        // charted as a drop to 0.
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        let generator = DashboardGenerator::new(Arc::new(CipherRunDatabase::from_pool(
            DatabasePool::Sqlite(pool),
        )));
        let rated = ScanRecord::new("example.com".into(), 443).with_rating("A".into(), 90);
        let unverified =
            ScanRecord::new("example.com".into(), 443).with_rating("Unverified".into(), 0);
        let summary = generator
            .generate_summary("example.com", 443, 30, &[&rated, &unverified], &[])
            .await
            .expect("summary generates");
        assert_eq!(summary.latest_grade.as_deref(), Some("A"));
        assert_eq!(summary.latest_score, Some(90));
        assert_eq!(summary.avg_score, 90.0);
        let timeseries = generator
            .generate_rating_timeseries(&[&rated, &unverified])
            .await
            .expect("timeseries generates");
        assert_eq!(timeseries.len(), 1);
        assert_eq!(timeseries[0].label, "A");

        // A graded scan stored without a score adds nothing to the average.
        let mut unscored = ScanRecord::new("example.com".into(), 443);
        unscored.overall_grade = Some("B".into());
        let summary = generator
            .generate_summary("example.com", 443, 30, &[&rated, &unscored], &[])
            .await
            .expect("summary generates");
        assert_eq!(summary.avg_score, 90.0);
    }

    #[tokio::test]
    async fn dashboard_summary_propagates_invalid_historical_scores() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        let db = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(pool)));
        let generator = DashboardGenerator::new(db);
        let mut invalid = ScanRecord::new("example.com".to_string(), 443);
        invalid.overall_score = Some(101);
        let latest = ScanRecord::new("example.com".into(), 443).with_rating("A".into(), 95);

        let error = generator
            .generate_summary("example.com", 443, 30, &[&invalid, &latest], &[])
            .await
            .expect_err("historical invalid scores must fail summary generation");

        assert!(error.to_string().contains("overall_score"));

        let mut invalid_latest = ScanRecord::new("example.com".to_string(), 443);
        invalid_latest.overall_score = Some(101);
        let error = generator
            .generate_summary("example.com", 443, 30, &[&invalid_latest], &[])
            .await
            .expect_err("an invalid latest score must fail summary generation");

        assert!(error.to_string().contains("overall_score"));
    }

    #[tokio::test]
    async fn dashboard_labels_ungraded_scores_and_colors_legacy_and_unknown_protocols() {
        let directory = tempfile::tempdir().expect("temporary database directory should exist");
        let database = CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(
            directory.path().join("dashboard-labels.db"),
        ))
        .await
        .expect("SQLite database should initialize");
        let DatabasePool::Sqlite(pool) = database.pool() else {
            unreachable!("SQLite configuration should create a SQLite pool");
        };
        sqlx::query(
            "INSERT INTO scans (target_hostname, target_port, scan_timestamp) VALUES ('legacy.example', 443, ?)",
        )
        .bind(Utc::now())
        .execute(pool)
        .await
        .expect("dashboard scan fixture should be inserted");
        sqlx::query(
            "INSERT INTO protocols (scan_id, protocol_name, enabled, preferred) VALUES \
             (1, 'sslv3', TRUE, FALSE), (1, 'SSLv3', TRUE, FALSE), \
             (1, 'TLSv1.0', TRUE, FALSE), (1, 'Custom Protocol', TRUE, TRUE)",
        )
        .execute(pool)
        .await
        .expect("dashboard protocol fixtures should be inserted");
        let generator = DashboardGenerator::new(Arc::new(database));

        let mut ungraded = ScanRecord::new("legacy.example".to_string(), 443);
        ungraded.scan_id = Some(1);
        ungraded.overall_score = Some(70);
        let timeseries = generator
            .generate_rating_timeseries(&[&ungraded])
            .await
            .expect("valid scores without a grade should be charted");
        assert_eq!(timeseries.len(), 1);
        assert_eq!(timeseries[0].label, "N/A");
        assert_eq!(timeseries[0].value, 70.0);

        let distribution = generator
            .generate_protocol_distribution(&[&ungraded])
            .await
            .expect("protocol distribution should be generated");
        let colors = distribution
            .iter()
            .map(|point| (point.label.as_str(), point.value, point.color.as_deref()))
            .collect::<Vec<_>>();
        assert_eq!(
            colors,
            [
                ("SSLv3", 2, Some("#dc3545")),
                ("Custom Protocol", 1, Some("#ffc107")),
                ("TLS 1.0", 1, Some("#ffc107")),
            ]
        );
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn dashboard_detail_queries_read_postgres_and_preserve_errors() {
        dashboard_postgres_detail_queries_with_url(
            std::env::var("CIPHERRUN_TEST_POSTGRES_URL").ok(),
        )
        .await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn dashboard_postgres_test_skips_without_database_url() {
        dashboard_postgres_detail_queries_with_url(None).await;
    }

    #[cfg(feature = "db-postgres")]
    async fn dashboard_postgres_detail_queries_with_url(url: Option<String>) {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

        let Some(url) = url else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_dashboard_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("test schema should accept connections");
        for statement in [
            "CREATE TABLE vulnerabilities (vuln_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, vulnerability_type TEXT NOT NULL, severity TEXT NOT NULL, description TEXT, cve_id TEXT, affected_component TEXT)",
            "CREATE TABLE protocols (protocol_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, protocol_name TEXT NOT NULL, enabled BOOLEAN NOT NULL, preferred BOOLEAN NOT NULL, endpoint TEXT)",
            "CREATE TABLE cipher_suites (cipher_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, protocol_name TEXT NOT NULL, cipher_name TEXT NOT NULL, key_exchange TEXT, authentication TEXT, encryption TEXT, mac TEXT, bits INTEGER, forward_secrecy BOOLEAN NOT NULL, strength TEXT NOT NULL, endpoint TEXT)",
            "INSERT INTO vulnerabilities (scan_id, vulnerability_type, severity) VALUES (3, 'ROBOT', 'high')",
            "INSERT INTO protocols (scan_id, protocol_name, enabled, preferred) VALUES (3, 'TLS 1.3', TRUE, TRUE)",
            "INSERT INTO cipher_suites (scan_id, protocol_name, cipher_name, forward_secrecy, strength) VALUES (3, 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', TRUE, 'strong')",
        ] {
            sqlx::query(statement)
                .execute(&pool)
                .await
                .expect("dashboard PostgreSQL fixture should be created");
        }

        let generator = DashboardGenerator::new(Arc::new(CipherRunDatabase::from_pool(
            DatabasePool::Postgres(pool.clone()),
        )));
        let vulnerabilities = generator
            .get_vulnerabilities(3)
            .await
            .expect("PostgreSQL vulnerabilities should be readable");
        assert_eq!(vulnerabilities.len(), 1);
        assert_eq!(vulnerabilities[0].vulnerability_type, "ROBOT");
        let protocols = generator
            .get_protocols(3)
            .await
            .expect("PostgreSQL protocols should be readable");
        assert_eq!(protocols.len(), 1);
        assert_eq!(protocols[0].protocol_name, "TLS 1.3");
        let ciphers = generator
            .get_ciphers(3)
            .await
            .expect("PostgreSQL ciphers should be readable");
        assert_eq!(ciphers.len(), 1);
        assert_eq!(ciphers[0].strength, "strong");

        for (table, expected) in [
            ("vulnerabilities", "Failed to fetch vulnerabilities"),
            ("protocols", "Failed to fetch protocols"),
            ("cipher_suites", "Failed to fetch ciphers"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
                .execute(&pool)
                .await
                .expect("dashboard PostgreSQL table should be dropped");
            let error = match table {
                "vulnerabilities" => generator.get_vulnerabilities(3).await.map(|_| ()),
                "protocols" => generator.get_protocols(3).await.map(|_| ()),
                _ => generator.get_ciphers(3).await.map(|_| ()),
            }
            .expect_err("missing PostgreSQL table should fail the query");
            assert!(
                matches!(&error, crate::TlsError::DatabaseError(message) if message.contains(expected)),
                "PostgreSQL error should keep its operation context: {error}"
            );
        }

        drop(generator);
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }
}
