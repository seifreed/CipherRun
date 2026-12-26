// Revocation status comparison shared by `--compare` and `--changes`

use crate::certificates::revocation::RevocationStatus;
use crate::db::ScanRecord;
use serde::Deserialize;

#[derive(Deserialize)]
struct StoredRevocation {
    status: RevocationStatus,
}

/// Revocation status a scan stored for its leaf, or `None` when the scan
/// stored no revocation data (revocation checking off, no certificate).
pub(crate) fn stored_revocation_status(
    scan: &ScanRecord,
) -> crate::Result<Option<RevocationStatus>> {
    let Some(json) = &scan.revocation_json else {
        return Ok(None);
    };
    let stored: StoredRevocation = serde_json::from_str(json).map_err(|error| {
        crate::TlsError::DatabaseError(format!(
            "Invalid revocation_json for scan {:?}: {error}",
            scan.scan_id
        ))
    })?;
    Ok(Some(stored.status))
}

/// The revocation statuses of two scans when both settled one (Good or
/// Revoked) and they differ. Unknown, Error, NotChecked or missing data on
/// either side says nothing about a change, so that pair is not compared.
pub(crate) fn settled_revocation_change(
    old: Option<RevocationStatus>,
    new: Option<RevocationStatus>,
) -> Option<(RevocationStatus, RevocationStatus)> {
    let settled = |status: RevocationStatus| {
        matches!(status, RevocationStatus::Good | RevocationStatus::Revoked)
    };
    match (old, new) {
        (Some(old), Some(new)) if settled(old) && settled(new) => {
            (old != new).then_some((old, new))
        }
        (old, new) if old != new => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "database.history.revocation_not_compared", outcome = "revocation_not_settled", "A scan settled no revocation status; revocation not compared");
            None
        }
        _ => None,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn scan(revocation_json: Option<&str>) -> ScanRecord {
        ScanRecord::new("example.com".to_string(), 443)
            .with_revocation_json(revocation_json.map(str::to_string))
    }

    #[test]
    fn stored_status_reads_the_status_and_rejects_corrupt_rows() {
        assert_eq!(stored_revocation_status(&scan(None)).unwrap(), None);
        assert_eq!(
            stored_revocation_status(&scan(Some(r#"{"status":"Revoked","method":"OCSP"}"#)))
                .unwrap(),
            Some(RevocationStatus::Revoked)
        );
        let error = stored_revocation_status(&scan(Some("{")))
            .expect_err("corrupt revocation data must not read as unchecked");
        assert!(error.to_string().contains("Invalid revocation_json"));
    }

    #[test]
    fn only_settled_statuses_that_differ_are_a_change() {
        use RevocationStatus::*;
        assert_eq!(
            settled_revocation_change(Some(Good), Some(Revoked)),
            Some((Good, Revoked))
        );
        assert_eq!(
            settled_revocation_change(Some(Revoked), Some(Good)),
            Some((Revoked, Good))
        );
        assert_eq!(settled_revocation_change(Some(Good), Some(Good)), None);
        assert_eq!(settled_revocation_change(Some(Good), Some(Error)), None);
        assert_eq!(
            settled_revocation_change(Some(Unknown), Some(Revoked)),
            None
        );
        assert_eq!(settled_revocation_change(None, Some(Revoked)), None);
        assert_eq!(
            settled_revocation_change(Some(NotChecked), Some(NotChecked)),
            None
        );
        assert_eq!(settled_revocation_change(None, None), None);
    }

    fn persisted(status: Option<RevocationStatus>) -> crate::application::PersistedScan {
        use crate::certificates::revocation::{RevocationMethod, RevocationResult};
        crate::application::PersistedScan {
            target_hostname: "revoked.example".to_string(),
            target_port: 443,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade: None,
            overall_score: None,
            scan_duration_ms: 1,
            revocation: status.map(|status| RevocationResult {
                status,
                method: RevocationMethod::OCSP,
                details: "OCSP".to_string(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple: false,
            }),
            protocols: Vec::new(),
            ciphers: Vec::new(),
            vulnerabilities: Vec::new(),
            conclusive_vulnerability_checks: Default::default(),
            unprobed_certificate_chains: Vec::new(),
            ratings: Vec::new(),
            certificates: Vec::new(),
        }
    }

    /// Stores Good, Revoked, Error, Revoked, then no data, and checks that
    /// `--compare` and `--changes` report only the settled Good -> Revoked.
    async fn revocation_changes_round_trip(db: std::sync::Arc<crate::db::CipherRunDatabase>) {
        use crate::db::analytics::{ChangeSeverity, ChangeTracker, ScanComparator};
        use RevocationStatus::*;

        let mut ids = Vec::new();
        for status in [Some(Good), Some(Revoked), Some(Error), Some(Revoked), None] {
            ids.push(
                db.store_scan(&persisted(status))
                    .await
                    .expect("scan stores"),
            );
        }

        let comparator = ScanComparator::new(db.clone());
        let revoked = comparator.compare_scans(ids[0], ids[1]).await.unwrap();
        assert!(revoked.certificate_diff.revocation_changed);
        assert_eq!(revoked.certificate_diff.scan_1_revocation, Some(Good));
        assert_eq!(revoked.certificate_diff.scan_2_revocation, Some(Revoked));
        assert_eq!(revoked.summary.certificate_changes, 1);
        let rendered = comparator.format_comparison(&revoked, "text").unwrap();
        assert!(rendered.contains("CERTIFICATE REVOCATION"), "{rendered}");
        assert!(rendered.contains("Good → Revoked"), "{rendered}");
        for (old, new) in [(1, 2), (2, 3), (3, 4)] {
            let unsettled = comparator.compare_scans(ids[old], ids[new]).await.unwrap();
            assert!(!unsettled.certificate_diff.revocation_changed);
            assert_eq!(unsettled.summary.certificate_changes, 0);
        }

        let changes = ChangeTracker::new(db.clone())
            .detect_changes("revoked.example", 443, 10)
            .await
            .unwrap();
        let revocation: Vec<_> = changes
            .iter()
            .filter(|change| change.description.contains("revoked"))
            .collect();
        assert_eq!(revocation.len(), 1, "{changes:?}");
        assert_eq!(revocation[0].severity, ChangeSeverity::Critical);
        assert_eq!(revocation[0].description, "Certificate revoked");
        assert_eq!(revocation[0].previous_value.as_deref(), Some("Good"));
        assert_eq!(revocation[0].current_value.as_deref(), Some("Revoked"));

        let restored = ChangeTracker::new(db.clone())
            .detect_changes_between(ids[1], ids[0])
            .await
            .unwrap();
        assert_eq!(restored.len(), 1, "{restored:?}");
        assert_eq!(restored[0].severity, ChangeSeverity::Info);
        assert_eq!(restored[0].description, "Certificate no longer revoked");
    }

    #[tokio::test]
    async fn sqlite_compare_and_changes_report_a_revoked_certificate() {
        let db = crate::db::analytics::test_support::setup_db("revocation-change").await;
        revocation_changes_round_trip(db).await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_compare_and_changes_report_a_revoked_certificate() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect(&url)
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_revocation_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let options = PgConnectOptions::from_str(&url)
            .expect("test URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = crate::db::DatabasePool::Postgres(
            PgPoolOptions::new()
                .connect_with(options)
                .await
                .expect("test schema should accept connections"),
        );
        crate::db::run_migrations(&pool)
            .await
            .expect("migrations should run");
        let db = std::sync::Arc::new(crate::db::CipherRunDatabase::from_pool(pool));
        revocation_changes_round_trip(db.clone()).await;
        db.pool().close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be dropped");
    }
}
