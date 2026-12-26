// Scan Comparator
// Generates detailed side-by-side comparison of two scans

mod certificates;
mod ciphers;
mod formatter;
mod protocols;
mod ratings;
mod vulnerabilities;

use crate::certificates::revocation::RevocationStatus;
use crate::db::analytics::revocation_change::{
    settled_revocation_change, stored_revocation_status,
};
use crate::db::analytics::vulnerability_matching::ComparableVulnerabilityChecks;
use crate::db::connection::DatabasePool;
use crate::db::{CipherRunDatabase, ScanRecord};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanComparison {
    pub scan_1: ScanRecord,
    pub scan_2: ScanRecord,
    pub protocol_diff: ProtocolDiff,
    pub cipher_diff: CipherDiff,
    pub certificate_diff: CertificateDiff,
    pub vulnerability_diff: VulnerabilityDiff,
    pub rating_diff: RatingDiff,
    /// Addresses of a multi-IP target, reached by both scans, whose
    /// protocols, cipher suites or grade changed in a way the worst-case
    /// aggregate above does not show (the rule of the JSON `diff`
    /// `endpoint_changes`); empty when either scan stored no per-address
    /// rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_changes: Vec<crate::scanner::diff::EndpointChange>,
    pub summary: ComparisonSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: Vec<String>,
    pub preferred_change: Option<(Option<String>, Option<String>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherDiff {
    pub added: Vec<CipherInfo>,
    pub removed: Vec<CipherInfo>,
    pub unchanged: Vec<CipherInfo>,
    pub changed: Vec<CipherChangeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherInfo {
    pub name: String,
    pub protocol: String,
    pub strength: String,
    pub forward_secrecy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherDetailInfo {
    pub name: String,
    pub protocol: String,
    pub key_exchange: Option<String>,
    pub authentication: Option<String>,
    pub encryption: Option<String>,
    pub mac: Option<String>,
    pub bits: Option<i32>,
    pub forward_secrecy: bool,
    pub strength: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherChangeInfo {
    pub previous: CipherDetailInfo,
    pub current: CipherDetailInfo,
    pub changed_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateDiff {
    pub fingerprint_changed: bool,
    pub subject_changed: bool,
    pub issuer_changed: bool,
    pub key_size_changed: bool,
    pub expiry_changed: bool,
    pub scan_1_cert: Option<CertSummary>,
    pub scan_2_cert: Option<CertSummary>,
    /// Endpoints of a multi-IP or `--mx` target whose leaf changed apart
    /// from the representative leaf above, in endpoint order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_changes: Vec<EndpointCertificateChange>,
    /// Both scans settled a revocation status (Good or Revoked) and it differs.
    pub revocation_changed: bool,
    /// Stored leaf revocation status of each scan; `None` when not checked.
    pub scan_1_revocation: Option<RevocationStatus>,
    pub scan_2_revocation: Option<RevocationStatus>,
}

/// The leaf one endpoint served in each scan, when it changed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointCertificateChange {
    /// The address (multi-IP) or MX host (`--mx`) that served the leaf.
    pub endpoint: String,
    /// `None` when the older scan did not reach this endpoint.
    pub scan_1_cert: Option<CertSummary>,
    /// `None` for a chain served for another key type (`RSA`,
    /// `<address> RSA`) that the newer scan no longer serves.
    pub scan_2_cert: Option<CertSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub key_size: Option<i32>,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityDiff {
    pub resolved: Vec<VulnInfo>,
    pub new: Vec<VulnInfo>,
    pub changed: Vec<VulnInfo>,
    pub unchanged: Vec<VulnInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnInfo {
    pub vuln_type: String,
    pub severity: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatingDiff {
    pub overall_changed: bool,
    pub scan_1_grade: Option<String>,
    pub scan_1_score: Option<i32>,
    pub scan_2_grade: Option<String>,
    pub scan_2_score: Option<i32>,
    pub component_diffs: Vec<ComponentRatingDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentRatingDiff {
    pub category: String,
    pub scan_1_score: Option<i32>,
    pub scan_1_grade: Option<String>,
    pub scan_1_rationale: Option<String>,
    pub scan_2_score: Option<i32>,
    pub scan_2_grade: Option<String>,
    pub scan_2_rationale: Option<String>,
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComparisonSummary {
    pub total_changes: usize,
    pub protocol_changes: usize,
    pub cipher_changes: usize,
    pub certificate_changes: usize,
    pub vulnerability_changes: usize,
    pub rating_changes: usize,
    pub time_between_scans: i64, // seconds
}

pub struct ScanComparator {
    db: Arc<CipherRunDatabase>,
}

impl ScanComparator {
    pub fn new(db: Arc<CipherRunDatabase>) -> Self {
        Self { db }
    }

    fn validate_scan_record(scan: &ScanRecord) -> crate::Result<()> {
        u16::try_from(scan.target_port).map_err(|_| {
            crate::TlsError::DatabaseError(format!(
                "Invalid scan field target_port for scan {:?}: {}",
                scan.scan_id, scan.target_port
            ))
        })?;
        Ok(())
    }

    /// Compare two specific scans
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "scan_comparison.compare"
        )
    )]
    pub async fn compare_scans(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
    ) -> crate::Result<ScanComparison> {
        // Get scan records
        let scan_1 = self.get_scan_by_id(scan_id_1).await?.ok_or_else(|| {
            crate::TlsError::DatabaseError(format!("Scan {} not found", scan_id_1))
        })?;
        let scan_2 = self.get_scan_by_id(scan_id_2).await?.ok_or_else(|| {
            crate::TlsError::DatabaseError(format!("Scan {} not found", scan_id_2))
        })?;
        Self::validate_scan_record(&scan_1)?;
        Self::validate_scan_record(&scan_2)?;

        // Compare protocols
        let protocol_diff = self.compare_protocols(scan_id_1, scan_id_2).await?;

        // Compare ciphers
        let cipher_diff = self.compare_ciphers(scan_id_1, scan_id_2).await?;

        // Compare certificates
        let mut certificate_diff = self.compare_certificates(scan_id_1, scan_id_2).await?;
        certificate_diff.scan_1_revocation = stored_revocation_status(&scan_1)?;
        certificate_diff.scan_2_revocation = stored_revocation_status(&scan_2)?;
        certificate_diff.revocation_changed = settled_revocation_change(
            certificate_diff.scan_1_revocation,
            certificate_diff.scan_2_revocation,
        )
        .is_some();

        // Compare vulnerabilities
        let checks = ComparableVulnerabilityChecks::between(&scan_1, &scan_2)?;
        let vulnerability_diff = self
            .compare_vulnerabilities(scan_id_1, scan_id_2, &checks)
            .await?;

        // Compare ratings
        let rating_diff = self
            .compare_ratings(&scan_1, &scan_2, scan_id_1, scan_id_2)
            .await?;

        let endpoint_changes = self
            .db
            .stored_endpoint_changes(&scan_1, &scan_2, scan_id_1, scan_id_2)
            .await?
            .changes;

        // Generate summary
        let summary = Self::generate_summary(
            (&scan_1, &scan_2),
            &protocol_diff,
            &cipher_diff,
            &certificate_diff,
            &vulnerability_diff,
            &rating_diff,
            &endpoint_changes,
        );

        Ok(ScanComparison {
            scan_1,
            scan_2,
            protocol_diff,
            cipher_diff,
            certificate_diff,
            vulnerability_diff,
            rating_diff,
            endpoint_changes,
            summary,
        })
    }

    /// Compare the two latest scans for a hostname
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "scan_comparison.compare_latest"
        )
    )]
    pub async fn compare_latest(&self, hostname: &str, port: u16) -> crate::Result<ScanComparison> {
        // Fetch up to 365 recent scans to find the 2 most recent regardless
        // of when they occurred, then take only the latest 2
        let scans = self.db.get_scan_history(hostname, port, 365).await?;

        if scans.len() < 2 {
            return Err(crate::TlsError::DatabaseError(
                "Not enough scans found for comparison".to_string(),
            ));
        }

        let [latest_scan, previous_scan, ..] = scans.as_slice() else {
            return Err(crate::TlsError::DatabaseError(
                "Not enough scans found for comparison".to_string(),
            ));
        };

        let scan_id_1 = previous_scan
            .scan_id
            .ok_or_else(|| crate::TlsError::DatabaseError("Scan ID missing".to_string()))?;
        let scan_id_2 = latest_scan
            .scan_id
            .ok_or_else(|| crate::TlsError::DatabaseError("Scan ID missing".to_string()))?;

        self.compare_scans(scan_id_1, scan_id_2).await
    }

    async fn get_scan_by_id(&self, scan_id: i64) -> crate::Result<Option<ScanRecord>> {
        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let result = sqlx::query_as::<_, ScanRecord>(
                    "SELECT scan_id, target_hostname, target_port, scan_timestamp, overall_grade, overall_score, scan_duration_ms, revocation_json, scanner_version, principal_id, tenant_id, created_by_key_id, conclusive_vulnerability_checks FROM scans WHERE scan_id = $1"
                )
                .bind(scan_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch scan: {}", e)))?;
                Ok(result)
            }
            DatabasePool::Sqlite(pool) => {
                let result = sqlx::query_as::<_, ScanRecord>(
                    "SELECT scan_id, target_hostname, target_port, scan_timestamp, overall_grade, overall_score, scan_duration_ms, revocation_json, scanner_version, principal_id, tenant_id, created_by_key_id, conclusive_vulnerability_checks FROM scans WHERE scan_id = ?"
                )
                .bind(scan_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch scan: {}", e)))?;
                Ok(result)
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DatabaseConfig;
    use crate::db::analytics::test_support::{
        insert_cipher, insert_protocol, insert_scan, setup_db,
    };
    use std::path::PathBuf;

    #[test]
    fn test_cipher_info_creation() {
        let cipher = CipherInfo {
            name: "TLS_AES_256_GCM_SHA384".to_string(),
            protocol: "TLS 1.3".to_string(),
            strength: "strong".to_string(),
            forward_secrecy: true,
        };

        assert_eq!(cipher.name, "TLS_AES_256_GCM_SHA384");
        assert!(cipher.forward_secrecy);
    }

    #[tokio::test]
    async fn compare_latest_requires_two_scans_then_compares_the_latest_pair() {
        let db = setup_db("scan-comparator-latest").await;
        let comparator = ScanComparator::new(db.clone());

        assert!(
            comparator
                .compare_latest("latest.example", 443)
                .await
                .unwrap_err()
                .to_string()
                .contains("Not enough scans")
        );

        let older = insert_scan(
            &db,
            "latest.example",
            443,
            Utc::now() - chrono::Duration::seconds(60),
            Some("A"),
            Some(95),
        )
        .await;
        assert!(
            comparator
                .compare_latest("latest.example", 443)
                .await
                .unwrap_err()
                .to_string()
                .contains("Not enough scans")
        );

        let newer = insert_scan(&db, "latest.example", 443, Utc::now(), Some("A"), Some(95)).await;
        let comparison = comparator
            .compare_latest("latest.example", 443)
            .await
            .expect("the latest two scans should compare");

        assert_eq!(comparison.scan_1.scan_id, Some(older));
        assert_eq!(comparison.scan_2.scan_id, Some(newer));
        assert_eq!(comparison.summary.total_changes, 0);
        assert!(comparison.protocol_diff.added.is_empty());
        assert!(comparison.cipher_diff.changed.is_empty());
        assert!(comparison.certificate_diff.scan_1_cert.is_none());
        assert!(comparison.vulnerability_diff.unchanged.is_empty());
        assert!(!comparison.rating_diff.overall_changed);
        assert_eq!(comparison.summary.time_between_scans, 60);
    }

    #[tokio::test]
    async fn compare_scans_does_not_diff_against_scans_without_that_data() {
        let db = setup_db("scan-comparator-unmeasured").await;
        let comparator = ScanComparator::new(db.clone());
        let now = Utc::now();
        let full = insert_scan(
            &db,
            "phases.example",
            443,
            now - chrono::Duration::hours(2),
            None,
            None,
        )
        .await;
        let protocols_only = insert_scan(
            &db,
            "phases.example",
            443,
            now - chrono::Duration::hours(1),
            None,
            None,
        )
        .await;
        let neither = insert_scan(&db, "phases.example", 443, now, None, None).await;
        insert_protocol(&db, full, "TLS 1.2", true, true).await;
        insert_protocol(&db, protocols_only, "TLS 1.2", true, true).await;
        insert_cipher(&db, full, "TLS 1.2", "TLS_AES_128_GCM_SHA256", "high").await;

        for (left, right) in [
            (full, protocols_only),
            (protocols_only, full),
            (protocols_only, neither),
            (neither, protocols_only),
        ] {
            let comparison = comparator
                .compare_scans(left, right)
                .await
                .expect("scans should compare");
            assert!(comparison.cipher_diff.added.is_empty());
            assert!(comparison.cipher_diff.removed.is_empty());
            assert!(comparison.protocol_diff.added.is_empty());
            assert!(comparison.protocol_diff.removed.is_empty());
            assert!(comparison.protocol_diff.preferred_change.is_none());
            assert_eq!(comparison.summary.cipher_changes, 0);
            assert_eq!(comparison.summary.protocol_changes, 0);
        }
    }

    #[tokio::test]
    async fn compare_scans_rejects_missing_records_and_invalid_ports() {
        let db = setup_db("scan-comparator-invalid").await;
        let comparator = ScanComparator::new(db.clone());
        let missing = comparator
            .compare_scans(1, 2)
            .await
            .expect_err("missing scan should fail comparison");
        assert!(missing.to_string().contains("Scan 1 not found"));

        let scan_id = insert_scan(&db, "invalid-port.example", 443, Utc::now(), None, None).await;
        let missing = comparator
            .compare_scans(scan_id, scan_id + 1)
            .await
            .expect_err("missing second scan should fail comparison");
        assert!(missing.to_string().contains("Scan 2 not found"));

        db.pool()
            .execute(
                "INSERT INTO scans (target_hostname, target_port, scan_timestamp) VALUES (?, ?, ?)",
                vec![
                    crate::db::BindValue::String("invalid-port.example".to_string()),
                    crate::db::BindValue::Int32(70_000),
                    crate::db::BindValue::DateTime(Utc::now()),
                ],
            )
            .await
            .expect("SQLite should accept an invalid stored port for validation coverage");
        let invalid = comparator
            .compare_scans(scan_id, scan_id + 1)
            .await
            .expect_err("out-of-range stored port should fail comparison");
        assert!(
            invalid
                .to_string()
                .contains("Invalid scan field target_port")
        );
    }

    #[tokio::test]
    async fn compare_latest_rejects_missing_ids_on_either_history_row() {
        let sqlite = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite should connect");
        sqlx::query(
            "CREATE TABLE scans (scan_id INTEGER, target_hostname TEXT, target_port INTEGER, scan_timestamp TEXT, overall_grade TEXT, overall_score INTEGER, scan_duration_ms INTEGER, revocation_json TEXT, scanner_version TEXT, principal_id TEXT, tenant_id TEXT, created_by_key_id TEXT, conclusive_vulnerability_checks TEXT)",
        )
        .execute(&sqlite)
        .await
        .expect("test scan history table should be created");

        let now = Utc::now();
        for (hostname, scan_id, timestamp) in [
            (
                "missing-older-id.example",
                None,
                now - chrono::Duration::seconds(60),
            ),
            ("missing-older-id.example", Some(1_i64), now),
            (
                "missing-newer-id.example",
                Some(1_i64),
                now - chrono::Duration::seconds(60),
            ),
            ("missing-newer-id.example", None, now),
        ] {
            sqlx::query(
                "INSERT INTO scans (scan_id, target_hostname, target_port, scan_timestamp) VALUES (?, ?, ?, ?)",
            )
            .bind(scan_id)
            .bind(hostname)
            .bind(443_i32)
            .bind(timestamp)
            .execute(&sqlite)
            .await
            .expect("test scan should be inserted");
        }

        let db = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Sqlite(sqlite)));
        let comparator = ScanComparator::new(db);
        for hostname in ["missing-older-id.example", "missing-newer-id.example"] {
            let error = comparator
                .compare_latest(hostname, 443)
                .await
                .expect_err("comparison should reject scan history without IDs");
            assert!(error.to_string().contains("Scan ID missing"));
        }
    }

    #[tokio::test]
    async fn get_scan_by_id_preserves_sqlite_query_errors() {
        let database = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .expect("in-memory SQLite database should initialize");
        database
            .pool()
            .execute("DROP TABLE scans", Vec::new())
            .await
            .expect("test should remove the scans table");

        let error = ScanComparator::new(Arc::new(database))
            .get_scan_by_id(1)
            .await
            .expect_err("a missing SQLite scans table should fail lookup");

        assert!(error.to_string().contains("Failed to fetch scan"));
    }

    #[tokio::test]
    async fn compare_vulnerabilities_preserves_sqlite_query_errors() {
        let database = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .expect("in-memory SQLite database should initialize");
        database
            .pool()
            .execute("DROP TABLE vulnerabilities", Vec::new())
            .await
            .expect("test should remove the vulnerabilities table");

        let error = ScanComparator::new(Arc::new(database))
            .compare_vulnerabilities(1, 2, &ComparableVulnerabilityChecks::default())
            .await
            .expect_err("missing vulnerabilities table should fail the comparison");
        assert!(
            error
                .to_string()
                .contains("Failed to fetch vulnerabilities")
        );
    }

    #[cfg(feature = "db-postgres")]
    #[test]
    fn postgres_scan_lookup_test_skips_without_database_configuration() {
        let status = std::process::Command::new(
            std::env::current_exe().expect("test executable path should be available"),
        )
        .args([
            "--exact",
            "db::analytics::scan_comparator::tests::get_scan_by_id_reads_postgres_and_preserves_query_errors",
        ])
        .env_remove("CIPHERRUN_TEST_POSTGRES_URL")
        .status()
        .expect("test subprocess should start");

        assert!(
            status.success(),
            "PostgreSQL scan lookup test should skip without its URL"
        );
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn get_scan_by_id_reads_postgres_and_preserves_query_errors() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_scan_lookup_{}", uuid::Uuid::new_v4().simple());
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
        sqlx::query(
            "CREATE TABLE scans (
                scan_id BIGINT PRIMARY KEY,
                target_hostname TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                scan_timestamp TIMESTAMPTZ NOT NULL,
                overall_grade TEXT,
                overall_score INTEGER,
                scan_duration_ms BIGINT,
                revocation_json TEXT,
                scanner_version TEXT,
                principal_id TEXT,
                tenant_id TEXT,
                created_by_key_id TEXT,
                conclusive_vulnerability_checks TEXT
            )",
        )
        .execute(&pool)
        .await
        .expect("test scans table should be created");
        sqlx::query(
            "INSERT INTO scans (scan_id, target_hostname, target_port, scan_timestamp) \
             VALUES (1, 'scan.example', 443, NOW())",
        )
        .execute(&pool)
        .await
        .expect("test scan should be inserted");

        let database = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Postgres(
            pool.clone(),
        )));
        let comparator = ScanComparator::new(database);
        let scan = comparator
            .get_scan_by_id(1)
            .await
            .expect("PostgreSQL scan lookup should succeed")
            .expect("inserted scan should be present");
        assert_eq!(scan.target_hostname, "scan.example");

        sqlx::query("DROP TABLE scans")
            .execute(&pool)
            .await
            .expect("test should remove the scans table");
        let error = comparator
            .get_scan_by_id(1)
            .await
            .expect_err("a missing PostgreSQL scans table should fail lookup");
        assert!(error.to_string().contains("Failed to fetch scan"));

        drop(comparator);
        drop(pool);
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }

    #[cfg(feature = "db-postgres")]
    #[test]
    fn postgres_vulnerability_comparison_skips_without_database_configuration() {
        let status = std::process::Command::new(
            std::env::current_exe().expect("test executable path should be available"),
        )
        .args([
            "--exact",
            "db::analytics::scan_comparator::tests::compare_vulnerabilities_reads_postgres_and_preserves_query_errors",
        ])
        .env_remove("CIPHERRUN_TEST_POSTGRES_URL")
        .status()
        .expect("test subprocess should start");

        assert!(
            status.success(),
            "PostgreSQL vulnerability comparison test should skip without its URL"
        );
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn compare_vulnerabilities_reads_postgres_and_preserves_query_errors() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_vuln_compare_{}", uuid::Uuid::new_v4().simple());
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
        sqlx::query(
            "CREATE TABLE vulnerabilities (
                vuln_id BIGSERIAL PRIMARY KEY,
                scan_id BIGINT NOT NULL,
                vulnerability_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                cve_id TEXT,
                affected_component TEXT
            )",
        )
        .execute(&pool)
        .await
        .expect("test vulnerabilities table should be created");
        sqlx::query(
            "INSERT INTO vulnerabilities (scan_id, vulnerability_type, severity) \
             VALUES (1, 'TLS downgrade', 'high')",
        )
        .execute(&pool)
        .await
        .expect("test vulnerability should be inserted");

        let database = Arc::new(CipherRunDatabase::from_pool(DatabasePool::Postgres(
            pool.clone(),
        )));
        let comparator = ScanComparator::new(database);
        let diff = comparator
            .compare_vulnerabilities(1, 2, &ComparableVulnerabilityChecks::default())
            .await
            .expect("PostgreSQL vulnerability comparison should succeed");
        assert_eq!(diff.resolved.len(), 1);
        assert!(diff.new.is_empty());

        sqlx::query("DROP TABLE vulnerabilities")
            .execute(&pool)
            .await
            .expect("test should remove the vulnerabilities table");
        let error = comparator
            .compare_vulnerabilities(1, 2, &ComparableVulnerabilityChecks::default())
            .await
            .expect_err("a missing PostgreSQL vulnerabilities table should fail lookup");
        assert!(
            error
                .to_string()
                .contains("Failed to fetch vulnerabilities")
        );

        drop(comparator);
        drop(pool);
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }
}
