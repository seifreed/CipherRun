use crate::application::PersistedScan;
use crate::db::{BindValue, CipherRunDatabase};

impl CipherRunDatabase {
    pub(crate) async fn store_vulnerabilities(
        &self,
        scan_id: i64,
        results: &PersistedScan,
    ) -> crate::Result<()> {
        let mut qb = self.pool.query_builder();
        let query = qb.insert_query(
            "vulnerabilities",
            &[
                "scan_id",
                "vulnerability_type",
                "severity",
                "description",
                "cve_id",
                "affected_component",
            ],
        );

        for vuln_result in &results.vulnerabilities {
            self.pool
                .execute(
                    sqlx::AssertSqlSafe(query.clone()),
                    vec![
                        BindValue::Int64(scan_id),
                        BindValue::String(vuln_result.vulnerability_type.clone()),
                        BindValue::String(vuln_result.severity.clone()),
                        BindValue::OptString(vuln_result.description.clone()),
                        BindValue::OptString(vuln_result.cve_id.clone()),
                        BindValue::OptString(None),
                    ],
                )
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Failed to insert vulnerability: {}", e))
                })?;
        }

        Ok(())
    }

    /// One row per chain of another key type the scan could not ask for
    /// (its probe failed), so comparisons do not read it as no longer
    /// served.
    pub(crate) async fn store_unprobed_certificate_chains(
        &self,
        scan_id: i64,
        results: &PersistedScan,
    ) -> crate::Result<()> {
        let mut qb = self.pool.query_builder();
        let query = qb.insert_query("scan_unprobed_certificate_chains", &["scan_id", "endpoint"]);
        for endpoint in &results.unprobed_certificate_chains {
            self.pool
                .execute(
                    sqlx::AssertSqlSafe(query.clone()),
                    vec![
                        BindValue::Int64(scan_id),
                        BindValue::String(endpoint.clone()),
                    ],
                )
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!(
                        "Failed to insert unprobed certificate chain: {}",
                        e
                    ))
                })?;
        }
        Ok(())
    }

    pub(crate) async fn store_ratings(
        &self,
        scan_id: i64,
        results: &PersistedScan,
    ) -> crate::Result<()> {
        let mut qb = self.pool.query_builder();
        let query = qb.insert_query(
            "ratings",
            &[
                "scan_id",
                "category",
                "score",
                "grade",
                "rationale",
                "endpoint",
            ],
        );

        for rating_record in &results.ratings {
            self.pool
                .execute(
                    sqlx::AssertSqlSafe(query.clone()),
                    vec![
                        BindValue::Int64(scan_id),
                        BindValue::String(rating_record.category.clone()),
                        BindValue::Int32(rating_record.score),
                        BindValue::OptString(rating_record.grade.clone()),
                        BindValue::OptString(rating_record.rationale.clone()),
                        BindValue::OptString(rating_record.endpoint.clone()),
                    ],
                )
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Failed to insert rating: {}", e))
                })?;
        }

        Ok(())
    }
}
