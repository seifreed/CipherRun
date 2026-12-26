// Leaf certificates of a stored scan, per endpoint

use crate::certificates::endpoint_leaves::{EndpointLeafFingerprints, changed_endpoints};
use crate::db::connection::DatabasePool;
use crate::db::models::certificate::StoredCertificateRow;
use crate::db::{CertificateRecord, CipherRunDatabase};
use sqlx::{FromRow, Row};
use std::collections::BTreeMap;

/// Every leaf (chain position 0) a scan stored, with the endpoint that
/// served it.
macro_rules! leaf_query {
    ($placeholder:literal) => {
        concat!(
            "SELECT c.cert_id, c.fingerprint_sha256, c.subject, c.issuer, c.serial_number, ",
            "c.not_before, c.not_after, c.signature_algorithm, c.public_key_algorithm, ",
            "c.public_key_size, c.san_domains, c.is_ca, c.key_usage, c.extended_key_usage, ",
            "c.der_bytes, c.created_at, sc.endpoint FROM certificates c ",
            "JOIN scan_certificates sc ON c.cert_id = sc.cert_id ",
            "WHERE sc.scan_id = ",
            $placeholder,
            " AND sc.chain_position = 0"
        )
    };
}

/// The leaf certificates a stored scan recorded.
#[derive(Debug, Default)]
pub(crate) struct ScanLeafCertificates {
    /// Leaf of the scan's representative chain (`endpoint IS NULL`), the
    /// one every scan with certificate data stores.
    pub representative: Option<CertificateRecord>,
    /// Leaf each endpoint of a multi-IP or `--mx` scan served, by endpoint;
    /// empty for a single-address scan and for scans stored before
    /// endpoints were recorded.
    pub endpoints: BTreeMap<String, CertificateRecord>,
    /// Chains of another key type the scan could not ask for (its probe
    /// failed), labelled as `endpoints` are; empty for scans stored before
    /// this was recorded.
    pub unprobed: std::collections::BTreeSet<String>,
}

/// An endpoint whose leaf changed between two scans.
pub(crate) struct EndpointLeafChange<'a> {
    pub endpoint: &'a str,
    /// The endpoint's leaf in the older scan; `None` when the older scan did
    /// not reach that endpoint.
    pub previous: Option<&'a CertificateRecord>,
    /// `None` for a chain served for another key type that the newer scan
    /// no longer serves.
    pub current: Option<&'a CertificateRecord>,
}

/// A stored certificate column that does not decode, named as
/// "Invalid certificate field <column>".
fn row_error(error: sqlx::Error) -> crate::TlsError {
    let field = match &error {
        sqlx::Error::ColumnDecode { index, .. } => index.trim_matches('"').to_string(),
        _ => "row".to_string(),
    };
    crate::TlsError::DatabaseError(format!("Invalid certificate field {field}: {error}"))
}

fn fetch_error(error: sqlx::Error) -> crate::TlsError {
    crate::TlsError::DatabaseError(format!("Failed to fetch certificate: {error}"))
}

fn unprobed_fetch_error(error: sqlx::Error) -> crate::TlsError {
    crate::TlsError::DatabaseError(format!(
        "Failed to fetch unprobed certificate chains: {error}"
    ))
}

/// Read every leaf certificate (chain position 0) stored for `scan_id`.
pub(crate) async fn scan_leaf_certificates(
    db: &CipherRunDatabase,
    scan_id: i64,
) -> crate::Result<ScanLeafCertificates> {
    let rows: Vec<(Option<String>, StoredCertificateRow)> = match db.pool() {
        DatabasePool::Postgres(pool) => sqlx::query(leaf_query!("$1"))
            .bind(scan_id)
            .fetch_all(pool)
            .await
            .map_err(fetch_error)?
            .iter()
            .map(|row| {
                let endpoint = row.try_get("endpoint").map_err(row_error)?;
                Ok((
                    endpoint,
                    StoredCertificateRow::from_row(row).map_err(row_error)?,
                ))
            })
            .collect::<crate::Result<_>>()?,
        DatabasePool::Sqlite(pool) => sqlx::query(leaf_query!("?"))
            .bind(scan_id)
            .fetch_all(pool)
            .await
            .map_err(fetch_error)?
            .iter()
            .map(|row| {
                let endpoint = row.try_get("endpoint").map_err(row_error)?;
                Ok((
                    endpoint,
                    StoredCertificateRow::from_row(row).map_err(row_error)?,
                ))
            })
            .collect::<crate::Result<_>>()?,
    };

    let mut leaves = ScanLeafCertificates::default();
    for (endpoint, row) in rows {
        let record = row.into_record()?;
        match endpoint {
            Some(endpoint) => {
                leaves.endpoints.insert(endpoint, record);
            }
            None => leaves.representative = Some(record),
        }
    }
    let unprobed: Vec<String> = match db.pool() {
        DatabasePool::Postgres(pool) => sqlx::query_scalar(
            "SELECT endpoint FROM scan_unprobed_certificate_chains WHERE scan_id = $1",
        )
        .bind(scan_id)
        .fetch_all(pool)
        .await
        .map_err(unprobed_fetch_error)?,
        DatabasePool::Sqlite(pool) => sqlx::query_scalar(
            "SELECT endpoint FROM scan_unprobed_certificate_chains WHERE scan_id = ?",
        )
        .bind(scan_id)
        .fetch_all(pool)
        .await
        .map_err(unprobed_fetch_error)?,
    };

    leaves.unprobed = unprobed.into_iter().collect();
    Ok(leaves)
}

/// The leaf fingerprints of `leaves`, for the shared endpoint rule.
fn fingerprints(leaves: &ScanLeafCertificates) -> EndpointLeafFingerprints<'_> {
    EndpointLeafFingerprints {
        representative: leaves
            .representative
            .as_ref()
            .map(|leaf| leaf.fingerprint_sha256.as_str()),
        endpoints: leaves
            .endpoints
            .iter()
            .map(|(endpoint, leaf)| (endpoint.as_str(), leaf.fingerprint_sha256.as_str()))
            .collect(),
        unprobed: leaves.unprobed.iter().map(String::as_str).collect(),
    }
}

/// Whether the representative leaf moved to another chain the target
/// already served, which is no certificate change
/// ([`crate::certificates::endpoint_leaves::representative_switched`]).
pub(crate) fn representative_leaf_switched(
    old: &ScanLeafCertificates,
    new: &ScanLeafCertificates,
) -> bool {
    crate::certificates::endpoint_leaves::representative_switched(
        &fingerprints(old),
        &fingerprints(new),
    )
}

/// Endpoints whose leaf changed in a way the representative leaf does not
/// show, in endpoint order, then the other key types' chains no longer
/// served, by the rule `diff` applies too ([`changed_endpoints`]).
pub(crate) fn changed_endpoint_leaves<'a>(
    old: &'a ScanLeafCertificates,
    new: &'a ScanLeafCertificates,
) -> Vec<EndpointLeafChange<'a>> {
    let changes = changed_endpoints(&fingerprints(old), &fingerprints(new));
    changes
        .changed
        .into_iter()
        .chain(changes.removed)
        .map(|endpoint| EndpointLeafChange {
            endpoint,
            previous: old.endpoints.get(endpoint),
            current: new.endpoints.get(endpoint),
        })
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn leaf(fingerprint: &str) -> CertificateRecord {
        CertificateRecord::new(
            fingerprint.to_string(),
            format!("CN={fingerprint}"),
            "CN=Example CA".to_string(),
            Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            false,
        )
    }

    fn leaves(representative: Option<&str>, endpoints: &[(&str, &str)]) -> ScanLeafCertificates {
        ScanLeafCertificates {
            representative: representative.map(leaf),
            endpoints: endpoints
                .iter()
                .map(|(endpoint, fingerprint)| (endpoint.to_string(), leaf(fingerprint)))
                .collect(),
            unprobed: Default::default(),
        }
    }

    fn changed(old: &ScanLeafCertificates, new: &ScanLeafCertificates) -> Vec<String> {
        changed_endpoint_leaves(old, new)
            .iter()
            .map(|change| {
                format!(
                    "{}:{}->{}",
                    change.endpoint,
                    change
                        .previous
                        .map_or("-", |leaf| leaf.fingerprint_sha256.as_str()),
                    change
                        .current
                        .map_or("-", |leaf| leaf.fingerprint_sha256.as_str())
                )
            })
            .collect()
    }

    #[test]
    fn row_errors_name_the_column_that_did_not_decode() {
        let decode = sqlx::Error::ColumnDecode {
            index: "\"not_after\"".to_string(),
            source: "bad timestamp".into(),
        };
        assert!(
            row_error(decode)
                .to_string()
                .contains("Invalid certificate field not_after: ")
        );
        assert!(
            row_error(sqlx::Error::RowNotFound)
                .to_string()
                .contains("Invalid certificate field row: ")
        );
    }

    #[test]
    fn a_renewal_on_every_endpoint_is_left_to_the_representative_leaf() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        let new = leaves(Some("b"), &[("192.0.2.1", "b"), ("192.0.2.2", "b")]);
        assert!(changed(&old, &new).is_empty());
    }

    #[test]
    fn an_endpoint_that_changed_on_its_own_is_reported() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        let new = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "weak")]);
        assert_eq!(changed(&old, &new), ["192.0.2.2:a->weak"]);
    }

    #[test]
    fn a_new_endpoint_is_reported_only_with_an_unknown_leaf_and_endpoint_history() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "b")]);
        let new = leaves(
            Some("a"),
            &[("192.0.2.1", "a"), ("192.0.2.3", "b"), ("192.0.2.4", "c")],
        );
        assert_eq!(changed(&old, &new), ["192.0.2.4:-->c"]);

        // A scan stored without endpoints says nothing about other backends.
        let legacy = leaves(Some("a"), &[]);
        assert!(changed(&legacy, &new).is_empty());
    }

    fn persisted_scan(
        chains: &[(Option<&str>, &str, chrono::DateTime<Utc>)],
    ) -> crate::application::PersistedScan {
        crate::application::PersistedScan {
            target_hostname: "example.test".to_string(),
            target_port: 443,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade: None,
            overall_score: None,
            scan_duration_ms: 1,
            revocation: None,
            protocols: Vec::new(),
            ciphers: Vec::new(),
            vulnerabilities: Vec::new(),
            conclusive_vulnerability_checks: Default::default(),
            unprobed_certificate_chains: Vec::new(),
            ratings: Vec::new(),
            certificates: chains
                .iter()
                .map(|(endpoint, fingerprint, not_after)| {
                    crate::application::persistence::PersistedCertificate {
                        fingerprint_sha256: fingerprint.to_string(),
                        subject: format!("CN={fingerprint}"),
                        issuer: "CN=Example CA".to_string(),
                        serial_number: None,
                        not_before: Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap(),
                        not_after: *not_after,
                        signature_algorithm: None,
                        public_key_algorithm: None,
                        public_key_size: Some(2048),
                        san_domains: vec!["example.test".to_string()],
                        is_ca: false,
                        key_usage: Vec::new(),
                        extended_key_usage: Vec::new(),
                        der_bytes: None,
                        chain_position: 0,
                        endpoint: endpoint.map(str::to_string),
                    }
                })
                .collect(),
        }
    }

    /// A multi-IP target whose `::1` backend moved to an expired leaf while
    /// the representative (127.0.0.1) kept a good one.
    async fn assert_backend_certificates_are_stored_and_compared(
        db: std::sync::Arc<CipherRunDatabase>,
    ) {
        use crate::application::{CertificateInventoryQuery, CertificateInventorySort};
        use crate::db::analytics::{ChangeTracker, ScanComparator};

        let good = Utc::now() + chrono::Duration::days(300);
        let expired = Utc::now() - chrono::Duration::days(1);
        let older = db
            .store_scan(&persisted_scan(&[
                (None, "good", good),
                (Some("127.0.0.1"), "good", good),
                (Some("::1"), "good", good),
            ]))
            .await
            .expect("older scan stores");
        let newer = db
            .store_scan(&persisted_scan(&[
                (None, "good", good),
                (Some("127.0.0.1"), "good", good),
                (Some("::1"), "expired", expired),
            ]))
            .await
            .expect("newer scan stores");

        let query = |expiring_within_days| CertificateInventoryQuery {
            limit: 10,
            offset: 0,
            sort: CertificateInventorySort::ExpiryAsc,
            hostname: Some("example.test".to_string()),
            expiring_within_days,
            principal_id: None,
            tenant_id: None,
        };
        let page = crate::db::list_certificate_inventory(db.pool(), &query(None))
            .await
            .expect("inventory lists");
        // One record per certificate, with the endpoints that served it.
        assert_eq!(page.total, 2);
        let records: Vec<_> = page
            .certificates
            .iter()
            .map(|record| {
                (
                    record.fingerprint.as_str(),
                    record.hostnames.clone(),
                    record.endpoints.clone(),
                )
            })
            .collect();
        assert_eq!(
            records,
            [
                (
                    "expired",
                    vec!["example.test".to_string()],
                    vec!["::1".to_string()]
                ),
                (
                    "good",
                    vec!["example.test".to_string()],
                    vec!["127.0.0.1".to_string(), "::1".to_string()]
                ),
            ]
        );
        let expiring = crate::db::list_certificate_inventory(db.pool(), &query(Some(0)))
            .await
            .expect("expiry query lists");
        assert_eq!(expiring.total, 1);
        assert_eq!(expiring.certificates[0].fingerprint, "expired");

        let comparison = ScanComparator::new(db.clone())
            .compare_scans(older, newer)
            .await
            .expect("scans compare");
        let diff = &comparison.certificate_diff;
        assert!(!diff.fingerprint_changed);
        assert_eq!(diff.endpoint_changes.len(), 1);
        assert_eq!(diff.endpoint_changes[0].endpoint, "::1");
        assert_eq!(
            diff.endpoint_changes[0]
                .scan_1_cert
                .as_ref()
                .map(|cert| cert.fingerprint.as_str()),
            Some("good")
        );
        assert_eq!(
            diff.endpoint_changes[0]
                .scan_2_cert
                .as_ref()
                .map(|cert| cert.fingerprint.as_str()),
            Some("expired")
        );
        assert_eq!(comparison.summary.certificate_changes, 1);

        let changes = ChangeTracker::new(db.clone())
            .detect_changes_between(older, newer)
            .await
            .expect("changes are detected");
        let descriptions: Vec<_> = changes
            .iter()
            .map(|change| change.description.as_str())
            .collect();
        assert!(descriptions.contains(&"Certificate renewed or replaced on ::1"));
        assert!(descriptions.contains(&"Certificate validity shortened on ::1"));
        assert!(!descriptions.contains(&"Certificate renewed or replaced"));

        // A new endpoint with a leaf no earlier scan recorded is a change.
        let with_new_endpoint = db
            .store_scan(&persisted_scan(&[
                (None, "good", good),
                (Some("127.0.0.1"), "good", good),
                (Some("::1"), "expired", expired),
                (Some("127.0.0.2"), "other", good),
            ]))
            .await
            .expect("third scan stores");
        let changes = ChangeTracker::new(db.clone())
            .detect_changes_between(newer, with_new_endpoint)
            .await
            .expect("changes are detected");
        let event = changes
            .iter()
            .find(|change| {
                change.description == "New endpoint 127.0.0.2 serves another certificate"
            })
            .expect("the new endpoint is reported");
        assert_eq!(event.previous_value, None);
        assert_eq!(event.current_value.as_deref(), Some("CN=other"));

        // A non-admin caller sees only the endpoints of its own scans.
        let mut owned =
            persisted_scan(&[(None, "good", good), (Some("198.51.100.7"), "good", good)]);
        owned.principal_id = Some("bob".to_string());
        db.store_scan(&owned).await.expect("owned scan stores");
        let page = crate::db::list_certificate_inventory(
            db.pool(),
            &CertificateInventoryQuery {
                principal_id: Some("bob".to_string()),
                ..query(None)
            },
        )
        .await
        .expect("owner inventory lists");
        assert_eq!(page.total, 1);
        assert_eq!(page.certificates[0].endpoints, ["198.51.100.7"]);
    }

    /// A dual RSA+ECDSA server that drops its RSA chain, then serves it
    /// again: both are certificate changes for `--compare` and `--changes`.
    async fn assert_key_type_chain_changes_are_compared(db: std::sync::Arc<CipherRunDatabase>) {
        use crate::db::analytics::{ChangeTracker, ScanComparator};

        let good = Utc::now() + chrono::Duration::days(300);
        let dual = persisted_scan(&[(None, "ecdsa", good), (Some("RSA"), "rsa", good)]);
        let first = db.store_scan(&dual).await.expect("dual scan stores");
        let ecdsa_only = db
            .store_scan(&persisted_scan(&[(None, "ecdsa", good)]))
            .await
            .expect("ECDSA-only scan stores");
        let again = db.store_scan(&dual).await.expect("dual scan stores again");

        let comparison = ScanComparator::new(db.clone())
            .compare_scans(first, ecdsa_only)
            .await
            .expect("scans compare");
        let [change] = comparison.certificate_diff.endpoint_changes.as_slice() else {
            panic!("{:?}", comparison.certificate_diff.endpoint_changes);
        };
        assert_eq!(change.endpoint, "RSA");
        assert_eq!(
            change
                .scan_1_cert
                .as_ref()
                .map(|cert| cert.fingerprint.as_str()),
            Some("rsa")
        );
        assert!(change.scan_2_cert.is_none());
        assert_eq!(comparison.summary.certificate_changes, 1);
        let comparator = ScanComparator::new(db.clone());
        let terminal = comparator
            .format_comparison(&comparison, "terminal")
            .expect("comparison formats");
        assert!(terminal.contains("  RSA: CN=rsa"), "{terminal}");
        assert!(terminal.contains("(no longer served)"), "{terminal}");

        let tracker = ChangeTracker::new(db.clone());
        let removed = tracker
            .detect_changes_between(first, ecdsa_only)
            .await
            .expect("changes are detected");
        let event = removed
            .iter()
            .find(|change| change.description == "RSA certificate chain no longer served")
            .unwrap_or_else(|| panic!("{removed:?}"));
        assert_eq!(event.previous_value.as_deref(), Some("CN=rsa"));
        assert_eq!(event.current_value, None);
        let added = tracker
            .detect_changes_between(ecdsa_only, again)
            .await
            .expect("changes are detected");
        let event = added
            .iter()
            .find(|change| change.description == "RSA certificate chain now served")
            .unwrap_or_else(|| panic!("{added:?}"));
        assert_eq!(event.current_value.as_deref(), Some("CN=rsa"));
        let comparison = comparator
            .compare_scans(ecdsa_only, again)
            .await
            .expect("scans compare");
        let terminal = comparator
            .format_comparison(&comparison, "terminal")
            .expect("comparison formats");
        assert!(
            terminal.contains("  RSA: (not served) → CN=rsa"),
            "{terminal}"
        );

        // Regression: a scan whose RSA probe failed (reset, silence) stores
        // no RSA chain, which read as "RSA certificate chain no longer
        // served" and then "now served" again.
        let mut unprobed = persisted_scan(&[(None, "ecdsa", good)]);
        unprobed.unprobed_certificate_chains = vec!["RSA".to_string()];
        let unprobed = db.store_scan(&unprobed).await.expect("scan stores");
        for (older, newer) in [(again, unprobed), (unprobed, again)] {
            let comparison = comparator
                .compare_scans(older, newer)
                .await
                .expect("scans compare");
            assert!(
                comparison.certificate_diff.endpoint_changes.is_empty(),
                "{:?}",
                comparison.certificate_diff.endpoint_changes
            );
            let changes = tracker
                .detect_changes_between(older, newer)
                .await
                .expect("changes are detected");
            assert!(
                changes
                    .iter()
                    .all(|change| change.change_type
                        != crate::db::analytics::ChangeType::Certificate),
                "{changes:?}"
            );
        }
    }

    /// A multi-IP scan whose representative moved to the chain of the
    /// address that was still reached (`::1` was not): no certificate change.
    async fn assert_a_switched_representative_is_no_change(db: std::sync::Arc<CipherRunDatabase>) {
        use crate::db::analytics::{ChangeTracker, ScanComparator};

        let good = Utc::now() + chrono::Duration::days(300);
        let both = db
            .store_scan(&persisted_scan(&[
                (None, "b", good),
                (Some("127.0.0.1"), "a", good),
                (Some("::1"), "b", good),
            ]))
            .await
            .expect("scan stores");
        let one_unreached = db
            .store_scan(&persisted_scan(&[
                (None, "a", good),
                (Some("127.0.0.1"), "a", good),
            ]))
            .await
            .expect("scan stores");

        let comparison = ScanComparator::new(db.clone())
            .compare_scans(both, one_unreached)
            .await
            .expect("scans compare");
        let diff = &comparison.certificate_diff;
        assert!(
            !diff.fingerprint_changed && !diff.subject_changed,
            "{diff:?}"
        );
        assert!(diff.endpoint_changes.is_empty(), "{diff:?}");
        assert_eq!(comparison.summary.certificate_changes, 0);
        let changes = ChangeTracker::new(db.clone())
            .detect_changes_between(both, one_unreached)
            .await
            .expect("changes are detected");
        assert!(
            changes
                .iter()
                .all(|change| change.change_type != crate::db::analytics::ChangeType::Certificate),
            "{changes:?}"
        );
    }

    #[tokio::test]
    async fn sqlite_does_not_report_a_switched_representative() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let config = crate::db::DatabaseConfig::sqlite(directory.path().join("switch.db"));
        let db = CipherRunDatabase::new(&config)
            .await
            .expect("test database should initialize");
        assert_a_switched_representative_is_no_change(std::sync::Arc::new(db)).await;
    }

    #[tokio::test]
    async fn a_failed_unprobed_chain_query_is_an_error() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let config = crate::db::DatabaseConfig::sqlite(directory.path().join("unprobed.db"));
        let db = CipherRunDatabase::new(&config)
            .await
            .expect("test database should initialize");
        let scan = db
            .store_scan(&persisted_scan(&[(None, "ecdsa", Utc::now())]))
            .await
            .expect("scan stores");
        db.pool()
            .execute("DROP TABLE scan_unprobed_certificate_chains", Vec::new())
            .await
            .expect("table drops");
        let error = scan_leaf_certificates(&db, scan)
            .await
            .expect_err("the missing table is an error");
        assert!(
            error
                .to_string()
                .contains("Failed to fetch unprobed certificate chains"),
            "{error}"
        );
        let mut unprobed = persisted_scan(&[(None, "ecdsa", Utc::now())]);
        unprobed.unprobed_certificate_chains = vec!["RSA".to_string()];
        let error = db
            .store_scan(&unprobed)
            .await
            .expect_err("the missing table fails the store");
        assert!(
            error
                .to_string()
                .contains("Failed to insert unprobed certificate chain"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn sqlite_compares_another_key_types_chain_that_was_added_or_removed() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let config = crate::db::DatabaseConfig::sqlite(directory.path().join("key-types.db"));
        let db = CipherRunDatabase::new(&config)
            .await
            .expect("test database should initialize");
        assert_key_type_chain_changes_are_compared(std::sync::Arc::new(db)).await;
    }

    #[tokio::test]
    async fn sqlite_stores_and_compares_every_backend_certificate() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let config = crate::db::DatabaseConfig::sqlite(directory.path().join("leaves.db"));
        let db = CipherRunDatabase::new(&config)
            .await
            .expect("test database should initialize");
        assert_backend_certificates_are_stored_and_compared(std::sync::Arc::new(db)).await;
    }

    /// A migrated database in a fresh PostgreSQL schema, with the admin pool
    /// and schema name to drop it; `None` without a test server.
    #[cfg(feature = "db-postgres")]
    async fn postgres_test_db() -> Option<(sqlx::PgPool, String, CipherRunDatabase)> {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let url = std::env::var("CIPHERRUN_TEST_POSTGRES_URL").ok()?;
        let admin = PgPoolOptions::new()
            .connect(&url)
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_leaves_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let options = PgConnectOptions::from_str(&url)
            .expect("test URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = DatabasePool::Postgres(
            PgPoolOptions::new()
                .connect_with(options)
                .await
                .expect("test schema should accept connections"),
        );
        crate::db::run_migrations(&pool)
            .await
            .expect("migrations should run");
        Some((admin, schema, CipherRunDatabase::from_pool(pool)))
    }

    #[cfg(feature = "db-postgres")]
    async fn drop_postgres_schema(admin: &sqlx::PgPool, schema: &str) {
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(admin)
            .await
            .expect("test schema should be removed");
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_stores_and_compares_every_backend_certificate() {
        let Some((admin, schema, db)) = postgres_test_db().await else {
            return;
        };
        assert_backend_certificates_are_stored_and_compared(std::sync::Arc::new(db)).await;
        drop_postgres_schema(&admin, &schema).await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_compares_another_key_types_chain_that_was_added_or_removed() {
        let Some((admin, schema, db)) = postgres_test_db().await else {
            return;
        };
        assert_key_type_chain_changes_are_compared(std::sync::Arc::new(db)).await;
        drop_postgres_schema(&admin, &schema).await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_does_not_report_a_switched_representative() {
        let Some((admin, schema, db)) = postgres_test_db().await else {
            return;
        };
        assert_a_switched_representative_is_no_change(std::sync::Arc::new(db)).await;
        drop_postgres_schema(&admin, &schema).await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_leaf_rows_that_do_not_decode_name_the_column() {
        let Some((admin, schema, db)) = postgres_test_db().await else {
            return;
        };
        let good = Utc::now() + chrono::Duration::days(300);
        let scan_id = db
            .store_scan(&persisted_scan(&[(None, "good", good)]))
            .await
            .expect("scan stores");
        let DatabasePool::Postgres(pool) = db.pool() else {
            panic!("test database should use PostgreSQL");
        };
        sqlx::query("ALTER TABLE certificates ALTER COLUMN not_after TYPE TEXT")
            .execute(pool)
            .await
            .expect("not_after should become a text column");

        let error = scan_leaf_certificates(&db, scan_id)
            .await
            .expect_err("a TEXT not_after cannot be decoded as a timestamp");
        assert!(
            error
                .to_string()
                .contains("Invalid certificate field not_after: "),
            "unexpected error: {error}"
        );
        drop_postgres_schema(&admin, &schema).await;
    }
}
