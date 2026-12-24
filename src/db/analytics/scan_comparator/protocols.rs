// Protocol comparison methods for ScanComparator

use super::{ProtocolDiff, ScanComparator};
use crate::db::ProtocolRecord;
use crate::db::analytics::protocol_identity::{protocol_identity, uncertain_protocols};
use crate::db::connection::DatabasePool;
use std::collections::{BTreeMap, BTreeSet};

fn sort_protocol_names(protocols: &mut [String]) {
    protocols.sort();
}

/// Enabled protocols by identity, leaving out those in `uncertain`.
fn enabled_protocol_names_by_identity(
    protocols: &[ProtocolRecord],
    uncertain: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    protocols
        .iter()
        .filter(|p| p.enabled)
        .map(|p| (protocol_identity(&p.protocol_name), p.protocol_name.clone()))
        .filter(|(identity, _)| !uncertain.contains(identity))
        .collect()
}

impl ScanComparator {
    pub(crate) async fn compare_protocols(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
    ) -> crate::Result<ProtocolDiff> {
        let protocols1 = self.get_protocols(scan_id_1).await?;
        let protocols2 = self.get_protocols(scan_id_2).await?;
        // A scan that did not test protocols stores no protocol rows; diffing
        // against it would report every protocol as added or removed.
        if protocols1.is_empty() || protocols2.is_empty() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "database.scan_comparison.protocols_not_compared", outcome = "protocol_data_missing", "A scan has no protocol data; protocols not compared");
            return Ok(ProtocolDiff {
                added: Vec::new(),
                removed: Vec::new(),
                unchanged: Vec::new(),
                preferred_change: None,
            });
        }

        // A protocol test that ended inconclusive in either scan says nothing
        // about whether the server supports it.
        let uncertain = uncertain_protocols(&protocols1, &protocols2).protocols;
        let protocol_names1 = enabled_protocol_names_by_identity(&protocols1, &uncertain);
        let protocol_names2 = enabled_protocol_names_by_identity(&protocols2, &uncertain);
        let set1: BTreeSet<String> = protocol_names1.keys().cloned().collect();
        let set2: BTreeSet<String> = protocol_names2.keys().cloned().collect();

        let mut added: Vec<String> = set2
            .difference(&set1)
            .map(|identity| protocol_names2[identity].clone())
            .collect();
        let mut removed: Vec<String> = set1
            .difference(&set2)
            .map(|identity| protocol_names1[identity].clone())
            .collect();
        let mut unchanged: Vec<String> = set1
            .intersection(&set2)
            .map(|identity| protocol_names2[identity].clone())
            .collect();

        sort_protocol_names(&mut added);
        sort_protocol_names(&mut removed);
        sort_protocol_names(&mut unchanged);

        let pref1 = protocols1
            .iter()
            .find(|p| p.preferred)
            .map(|p| p.protocol_name.clone()); // Necessary: for return value
        let pref2 = protocols2
            .iter()
            .find(|p| p.preferred)
            .map(|p| p.protocol_name.clone()); // Necessary: for return value

        let pref1_identity = pref1.as_deref().map(protocol_identity);
        let pref2_identity = pref2.as_deref().map(protocol_identity);

        // Another protocol takes the preferred place while the preferred one
        // is inconclusive; that is not a preference change.
        let preferred_uncertain = [&pref1_identity, &pref2_identity]
            .into_iter()
            .flatten()
            .any(|identity| uncertain.contains(identity));
        let preferred_change = if pref1_identity != pref2_identity && !preferred_uncertain {
            Some((pref1, pref2))
        } else {
            None
        };

        Ok(ProtocolDiff {
            added,
            removed,
            unchanged,
            preferred_change,
        })
    }

    pub(super) async fn get_protocols(&self, scan_id: i64) -> crate::Result<Vec<ProtocolRecord>> {
        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let protocols = sqlx::query_as::<_, ProtocolRecord>(
                    "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete FROM protocols WHERE scan_id = $1 AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch protocols: {}", e)))?;
                Ok(protocols)
            }
            DatabasePool::Sqlite(pool) => {
                let protocols = sqlx::query_as::<_, ProtocolRecord>(
                    "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete FROM protocols WHERE scan_id = ? AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch protocols: {}", e)))?;
                Ok(protocols)
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::BindValue;
    use crate::db::analytics::test_support::{insert_scan, setup_db};
    use chrono::Utc;

    async fn insert_protocol(
        db: &crate::db::CipherRunDatabase,
        scan_id: i64,
        name: &str,
        enabled: bool,
        preferred: bool,
    ) {
        let mut query_builder = db.pool().query_builder();
        let query = query_builder.insert_query(
            "protocols",
            &["scan_id", "protocol_name", "enabled", "preferred"],
        );
        db.pool()
            .execute(
                sqlx::AssertSqlSafe(query),
                vec![
                    BindValue::Int64(scan_id),
                    BindValue::String(name.to_string()),
                    BindValue::Bool(enabled),
                    BindValue::Bool(preferred),
                ],
            )
            .await
            .expect("protocol record should insert");
    }

    #[tokio::test]
    async fn compares_enabled_protocols_by_identity_and_preference() {
        let db = setup_db("scan-comparator-protocols").await;
        let first = insert_scan(&db, "example.test", 443, Utc::now(), None, None).await;
        let second = insert_scan(&db, "example.test", 443, Utc::now(), None, None).await;

        insert_protocol(&db, first, "TLS 1.2", true, true).await;
        insert_protocol(&db, first, "TLS 1.0", true, false).await;
        insert_protocol(&db, first, "SSLv3", false, false).await;
        insert_protocol(&db, second, "TLSv1.2", true, false).await;
        insert_protocol(&db, second, "TLS 1.3", true, true).await;
        insert_protocol(&db, second, "TLS 1.1", true, false).await;
        insert_protocol(&db, second, "TLS 1.0", false, false).await;

        let diff = ScanComparator::new(db)
            .compare_protocols(first, second)
            .await
            .expect("protocols should compare");

        assert_eq!(diff.added, ["TLS 1.1", "TLS 1.3"]);
        assert_eq!(diff.removed, ["TLS 1.0"]);
        assert_eq!(diff.unchanged, ["TLSv1.2"]);
        assert_eq!(
            diff.preferred_change,
            Some((Some("TLS 1.2".to_string()), Some("TLS 1.3".to_string())))
        );
    }

    #[tokio::test]
    async fn reports_protocol_query_failures_with_context() {
        let db = setup_db("scan-comparator-protocol-query-error").await;
        db.pool()
            .execute("DROP TABLE protocols", Vec::new())
            .await
            .expect("test should remove the protocols table");

        let error = ScanComparator::new(db)
            .compare_protocols(1, 2)
            .await
            .expect_err("missing protocol table should fail the comparison");

        assert!(error.to_string().contains("Failed to fetch protocols"));
    }

    #[cfg(feature = "db-postgres")]
    #[test]
    fn postgres_protocol_comparison_skips_without_database_configuration() {
        let status = std::process::Command::new(
            std::env::current_exe().expect("test executable path should be available"),
        )
        .args([
            "--exact",
            "db::analytics::scan_comparator::protocols::tests::compares_protocols_from_postgres",
        ])
        .env_remove("CIPHERRUN_TEST_POSTGRES_URL")
        .status()
        .expect("test subprocess should start");

        assert!(
            status.success(),
            "PostgreSQL protocol test should skip without its URL"
        );
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn compares_protocols_from_postgres() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_protocol_test_{}", uuid::Uuid::new_v4().simple());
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
            "CREATE TABLE protocols (
                protocol_id BIGSERIAL PRIMARY KEY,
                scan_id BIGINT NOT NULL,
                protocol_name TEXT NOT NULL,
                enabled BOOLEAN NOT NULL,
                preferred BOOLEAN NOT NULL,
                inconclusive BOOLEAN NOT NULL DEFAULT FALSE,
                cipher_list_incomplete BOOLEAN NOT NULL DEFAULT FALSE, endpoint TEXT
            )",
        )
        .execute(&pool)
        .await
        .expect("protocol table should be created");
        for (scan_id, name, enabled, preferred) in [
            (1_i64, "TLS 1.2", true, true),
            (1, "TLS 1.0", true, false),
            (2, "TLSv1.2", true, false),
            (2, "TLS 1.3", true, true),
            (2, "TLS 1.0", false, false),
        ] {
            sqlx::query(
                "INSERT INTO protocols (scan_id, protocol_name, enabled, preferred) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(scan_id)
            .bind(name)
            .bind(enabled)
            .bind(preferred)
            .execute(&pool)
            .await
            .expect("protocol should insert");
        }

        let database = std::sync::Arc::new(crate::db::CipherRunDatabase::from_pool(
            DatabasePool::Postgres(pool.clone()),
        ));
        let diff = ScanComparator::new(database.clone())
            .compare_protocols(1, 2)
            .await
            .expect("PostgreSQL protocols should compare");
        assert_eq!(diff.added, ["TLS 1.3"]);
        assert_eq!(diff.removed, ["TLS 1.0"]);
        assert_eq!(diff.unchanged, ["TLSv1.2"]);
        assert_eq!(
            diff.preferred_change,
            Some((Some("TLS 1.2".to_string()), Some("TLS 1.3".to_string())))
        );

        sqlx::query("DROP TABLE protocols")
            .execute(&pool)
            .await
            .expect("test should remove the protocols table");
        let error = ScanComparator::new(database)
            .compare_protocols(1, 2)
            .await
            .expect_err("a missing PostgreSQL protocols table should fail comparison");
        assert!(error.to_string().contains("Failed to fetch protocols"));

        drop(pool);
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }
}
