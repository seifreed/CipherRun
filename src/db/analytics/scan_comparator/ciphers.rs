// Cipher comparison methods for ScanComparator

use super::{CipherChangeInfo, CipherDetailInfo, CipherDiff, CipherInfo, ScanComparator};
use crate::db::CipherRecord;
use crate::db::analytics::protocol_identity::{protocol_identity, uncertain_protocols};
use crate::db::connection::DatabasePool;
use std::collections::{BTreeMap, BTreeSet};

fn sort_cipher_infos(ciphers: &mut [CipherInfo]) {
    ciphers.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.strength.cmp(&b.strength))
            .then_with(|| a.forward_secrecy.cmp(&b.forward_secrecy))
    });
}

fn sort_cipher_changes(changes: &mut [CipherChangeInfo]) {
    changes.sort_by(|a, b| {
        a.current
            .protocol
            .cmp(&b.current.protocol)
            .then_with(|| a.current.name.cmp(&b.current.name))
            .then_with(|| a.changed_fields.cmp(&b.changed_fields))
            .then_with(|| a.previous.strength.cmp(&b.previous.strength))
            .then_with(|| a.current.strength.cmp(&b.current.strength))
    });
}

impl ScanComparator {
    pub(crate) async fn compare_ciphers(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
    ) -> crate::Result<CipherDiff> {
        let ciphers1 = self.get_ciphers(scan_id_1).await?;
        let ciphers2 = self.get_ciphers(scan_id_2).await?;
        let uncertain = uncertain_protocols(
            &self.get_protocols(scan_id_1).await?,
            &self.get_protocols(scan_id_2).await?,
        )
        .cipher_lists;

        Ok(compare_cipher_records(&ciphers1, &ciphers2, &uncertain))
    }

    async fn get_ciphers(&self, scan_id: i64) -> crate::Result<Vec<CipherRecord>> {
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

fn cipher_identity(cipher: &CipherRecord) -> (String, String) {
    (
        protocol_identity(&cipher.protocol_name),
        cipher.cipher_name.clone(),
    )
}

fn to_cipher_info(cipher: &CipherRecord) -> CipherInfo {
    CipherInfo {
        name: cipher.cipher_name.clone(),
        protocol: cipher.protocol_name.clone(),
        strength: cipher.strength.clone(),
        forward_secrecy: cipher.forward_secrecy,
    }
}

fn to_cipher_detail_info(cipher: &CipherRecord) -> CipherDetailInfo {
    CipherDetailInfo {
        name: cipher.cipher_name.clone(),
        protocol: cipher.protocol_name.clone(),
        key_exchange: cipher.key_exchange.clone(),
        authentication: cipher.authentication.clone(),
        encryption: cipher.encryption.clone(),
        mac: cipher.mac.clone(),
        bits: cipher.bits,
        forward_secrecy: cipher.forward_secrecy,
        strength: cipher.strength.clone(),
    }
}

fn to_cipher_change_info(previous: &CipherRecord, current: &CipherRecord) -> CipherChangeInfo {
    CipherChangeInfo {
        previous: to_cipher_detail_info(previous),
        current: to_cipher_detail_info(current),
        changed_fields: previous
            .changed_fields(current)
            .into_iter()
            .map(|field| field.to_string())
            .collect(),
    }
}

/// Diff two scans' cipher rows, leaving out the protocols in
/// `uncertain_lists`: a cipher list left incomplete by failed probes, or of
/// an inconclusive protocol, may miss suites the server still accepts.
fn compare_cipher_records(
    ciphers1: &[CipherRecord],
    ciphers2: &[CipherRecord],
    uncertain_lists: &BTreeSet<String>,
) -> CipherDiff {
    // A scan without cipher enumeration (for example `-p`) stores no cipher
    // rows. It says nothing about the server's ciphers, so diffing against it
    // would report every cipher of the other scan as added or removed.
    if ciphers1.is_empty() || ciphers2.is_empty() {
        #[rustfmt::skip]
        tracing::debug!(event_name = "database.scan_comparison.ciphers_not_compared", outcome = "cipher_data_missing", "A scan has no cipher data; ciphers not compared");
        return CipherDiff {
            added: Vec::new(),
            removed: Vec::new(),
            unchanged: Vec::new(),
            changed: Vec::new(),
        };
    }

    let comparable = |ciphers: &[CipherRecord]| {
        ciphers
            .iter()
            .map(|cipher| (cipher_identity(cipher), cipher.clone()))
            .filter(|((protocol, _), _)| !uncertain_lists.contains(protocol))
            .collect::<BTreeMap<(String, String), CipherRecord>>()
    };
    let set1 = comparable(ciphers1);
    let set2 = comparable(ciphers2);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged = Vec::new();
    let mut changed = Vec::new();

    for (identity, cipher) in &set2 {
        if let Some(previous) = set1.get(identity) {
            if previous.same_attributes(cipher) {
                unchanged.push(to_cipher_info(cipher));
            } else {
                changed.push(to_cipher_change_info(previous, cipher));
            }
        } else {
            added.push(to_cipher_info(cipher));
        }
    }

    for (identity, cipher) in &set1 {
        if !set2.contains_key(identity) {
            removed.push(to_cipher_info(cipher));
        }
    }

    sort_cipher_infos(&mut added);
    sort_cipher_infos(&mut removed);
    sort_cipher_infos(&mut unchanged);
    sort_cipher_changes(&mut changed);

    CipherDiff {
        added,
        removed,
        unchanged,
        changed,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::analytics::test_support::{insert_cipher, insert_scan, setup_db};
    use chrono::Utc;

    fn make_cipher_record(protocol: &str, name: &str, strength: &str) -> CipherRecord {
        CipherRecord::new(
            1,
            protocol.to_string(),
            name.to_string(),
            strength.to_string(),
            true,
        )
    }

    #[test]
    fn test_compare_cipher_records_distinguishes_protocol_identity() {
        let scan1 = vec![make_cipher_record(
            "TLS 1.2",
            "TLS_AES_128_GCM_SHA256",
            "strong",
        )];
        let scan2 = vec![make_cipher_record(
            "TLS 1.3",
            "TLS_AES_128_GCM_SHA256",
            "strong",
        )];

        let diff = compare_cipher_records(&scan1, &scan2, &BTreeSet::new());

        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert!(diff.unchanged.is_empty());
        assert!(diff.changed.is_empty());
        assert_eq!(diff.added[0].protocol, "TLS 1.3");
        assert_eq!(diff.removed[0].protocol, "TLS 1.2");
    }

    #[test]
    fn test_compare_cipher_records_treats_protocol_format_variants_as_same_identity() {
        let scan1 = vec![make_cipher_record(
            "TLS 1.2",
            "TLS_AES_128_GCM_SHA256",
            "strong",
        )];
        let scan2 = vec![make_cipher_record(
            "TLSv1.2",
            "TLS_AES_128_GCM_SHA256",
            "strong",
        )];

        let diff = compare_cipher_records(&scan1, &scan2, &BTreeSet::new());

        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert!(diff.changed.is_empty());
        assert_eq!(diff.unchanged.len(), 1);
        assert_eq!(diff.unchanged[0].protocol, "TLSv1.2");
    }

    #[test]
    fn test_compare_cipher_records_marks_attribute_changes() {
        let scan1 = vec![
            CipherRecord::new(
                1,
                "TLS 1.2".to_string(),
                "TLS_AES_128_GCM_SHA256".to_string(),
                "strong".to_string(),
                true,
            )
            .with_details(
                "ECDHE".to_string(),
                "RSA".to_string(),
                "AES_128_GCM".to_string(),
                "AEAD".to_string(),
                128,
            ),
        ];
        let scan2 = vec![
            CipherRecord::new(
                2,
                "TLS 1.2".to_string(),
                "TLS_AES_128_GCM_SHA256".to_string(),
                "weak".to_string(),
                false,
            )
            .with_details(
                "RSA".to_string(),
                "ECDSA".to_string(),
                "AES_128_CBC".to_string(),
                "HMAC-SHA256".to_string(),
                112,
            ),
        ];

        let diff = compare_cipher_records(&scan1, &scan2, &BTreeSet::new());

        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert!(diff.unchanged.is_empty());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].current.name, "TLS_AES_128_GCM_SHA256");
        assert_eq!(
            diff.changed[0].changed_fields,
            vec![
                "key_exchange".to_string(),
                "authentication".to_string(),
                "encryption".to_string(),
                "mac".to_string(),
                "bits".to_string(),
                "forward_secrecy".to_string(),
                "strength".to_string(),
            ]
        );
    }

    #[test]
    fn cipher_sorting_uses_all_stable_tiebreakers() {
        let mut infos = vec![
            CipherInfo {
                name: "same".into(),
                protocol: "TLS 1.2".into(),
                strength: "strong".into(),
                forward_secrecy: true,
            },
            CipherInfo {
                name: "same".into(),
                protocol: "TLS 1.2".into(),
                strength: "strong".into(),
                forward_secrecy: false,
            },
            CipherInfo {
                name: "same".into(),
                protocol: "TLS 1.2".into(),
                strength: "weak".into(),
                forward_secrecy: true,
            },
            CipherInfo {
                name: "same".into(),
                protocol: "TLS 1.3".into(),
                strength: "strong".into(),
                forward_secrecy: true,
            },
        ];
        sort_cipher_infos(&mut infos);
        let keys = infos
            .iter()
            .map(|info| {
                (
                    info.name.as_str(),
                    info.protocol.as_str(),
                    info.strength.as_str(),
                    info.forward_secrecy,
                )
            })
            .collect::<Vec<_>>();
        assert!(keys.windows(2).all(|pair| pair[0] <= pair[1]));

        let detail = |protocol: &str, name: &str, strength: &str| CipherDetailInfo {
            name: name.into(),
            protocol: protocol.into(),
            key_exchange: None,
            authentication: None,
            encryption: None,
            mac: None,
            bits: None,
            forward_secrecy: false,
            strength: strength.into(),
        };
        let change = |protocol: &str,
                      name: &str,
                      fields: &[&str],
                      previous_strength: &str,
                      current_strength: &str| {
            CipherChangeInfo {
                previous: detail(protocol, name, previous_strength),
                current: detail(protocol, name, current_strength),
                changed_fields: fields.iter().map(|field| (*field).into()).collect(),
            }
        };
        let mut changes = vec![
            change("TLS 1.3", "b", &["strength"], "strong", "weak"),
            change("TLS 1.2", "a", &["strength"], "strong", "weak"),
            change("TLS 1.2", "b", &["strength"], "strong", "weak"),
            change("TLS 1.2", "b", &["bits"], "strong", "weak"),
            change("TLS 1.2", "b", &["strength"], "weak", "weak"),
            change("TLS 1.2", "b", &["strength"], "strong", "strong"),
        ];
        sort_cipher_changes(&mut changes);
        let keys = changes
            .iter()
            .map(|change| {
                (
                    change.current.protocol.as_str(),
                    change.current.name.as_str(),
                    change.changed_fields.as_slice(),
                    change.previous.strength.as_str(),
                    change.current.strength.as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert!(keys.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[tokio::test]
    async fn compare_ciphers_loads_sqlite_rows_and_reports_query_errors() {
        let db = setup_db("scan-comparator-ciphers").await;
        let first = insert_scan(&db, "ciphers.example", 443, Utc::now(), None, None).await;
        let second = insert_scan(&db, "ciphers.example", 443, Utc::now(), None, None).await;
        insert_cipher(&db, first, "TLS 1.2", "AES128-SHA", "strong").await;
        insert_cipher(&db, second, "TLSv1.2", "AES128-SHA", "strong").await;

        let diff = ScanComparator::new(db.clone())
            .compare_ciphers(first, second)
            .await
            .expect("cipher rows should compare");
        assert_eq!(diff.unchanged.len(), 1);
        assert_eq!(diff.unchanged[0].name, "AES128-SHA");

        db.pool()
            .execute("DROP TABLE cipher_suites", Vec::new())
            .await
            .expect("test should remove the cipher table");
        let error = ScanComparator::new(db)
            .compare_ciphers(first, second)
            .await
            .expect_err("missing cipher table should fail the comparison");
        assert!(error.to_string().contains("Failed to fetch ciphers"));
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn compare_ciphers_loads_postgres_rows_and_reports_query_errors() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_ciphers_test_{}", uuid::Uuid::new_v4().simple());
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
        sqlx::query(
            "CREATE TABLE cipher_suites (
                cipher_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL,
                protocol_name TEXT NOT NULL, cipher_name TEXT NOT NULL,
                key_exchange TEXT, authentication TEXT, encryption TEXT, mac TEXT,
                bits INTEGER, forward_secrecy BOOLEAN NOT NULL, strength TEXT NOT NULL, endpoint TEXT
            )",
        )
        .execute(&pool)
        .await
        .expect("cipher table should be created");
        sqlx::query(
            "CREATE TABLE protocols (
                protocol_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL,
                protocol_name TEXT NOT NULL, enabled BOOLEAN NOT NULL,
                preferred BOOLEAN NOT NULL, inconclusive BOOLEAN NOT NULL,
                cipher_list_incomplete BOOLEAN NOT NULL, endpoint TEXT
            )",
        )
        .execute(&pool)
        .await
        .expect("protocol table should be created");
        for (scan_id, protocol) in [(1_i64, "TLS 1.2"), (2, "TLSv1.2")] {
            sqlx::query(
                "INSERT INTO cipher_suites
                 (scan_id, protocol_name, cipher_name, forward_secrecy, strength)
                 VALUES ($1, $2, 'AES128-SHA', TRUE, 'strong')",
            )
            .bind(scan_id)
            .bind(protocol)
            .execute(&pool)
            .await
            .expect("cipher row should insert");
        }
        let database = std::sync::Arc::new(crate::db::CipherRunDatabase::from_pool(
            DatabasePool::Postgres(pool.clone()),
        ));
        let diff = ScanComparator::new(database.clone())
            .compare_ciphers(1, 2)
            .await
            .expect("PostgreSQL ciphers should compare");
        assert_eq!(diff.unchanged.len(), 1);

        sqlx::query("DROP TABLE cipher_suites")
            .execute(&pool)
            .await
            .expect("test should remove the cipher table");
        let error = ScanComparator::new(database)
            .compare_ciphers(1, 2)
            .await
            .expect_err("missing PostgreSQL cipher table should fail comparison");
        assert!(error.to_string().contains("Failed to fetch ciphers"));

        drop(pool);
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }
}
