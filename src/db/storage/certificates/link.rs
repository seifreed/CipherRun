use crate::db::{BindValue, CipherRunDatabase};

impl CipherRunDatabase {
    fn build_scan_certificate_columns() -> [&'static str; 4] {
        ["scan_id", "cert_id", "chain_position", "endpoint"]
    }

    pub(crate) async fn link_certificate(
        &self,
        scan_id: i64,
        cert_id: i64,
        position: i32,
        endpoint: Option<&str>,
    ) -> crate::Result<()> {
        let mut qb = self.pool.query_builder();
        let query = qb.insert_query("scan_certificates", &Self::build_scan_certificate_columns());

        self.pool
            .execute(
                sqlx::AssertSqlSafe(query),
                Self::build_scan_certificate_bindings(scan_id, cert_id, position, endpoint),
            )
            .await
            .map_err(|e| {
                crate::TlsError::DatabaseError(format!("Failed to link certificate: {}", e))
            })
    }

    fn build_scan_certificate_bindings(
        scan_id: i64,
        cert_id: i64,
        position: i32,
        endpoint: Option<&str>,
    ) -> Vec<BindValue> {
        vec![
            BindValue::Int64(scan_id),
            BindValue::Int64(cert_id),
            BindValue::Int32(position),
            BindValue::OptString(endpoint.map(String::from)),
        ]
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn link_certificate_preserves_database_failures() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let config = crate::db::DatabaseConfig::sqlite(directory.path().join("test.db"));
        let database = CipherRunDatabase::new(&config)
            .await
            .expect("test database should initialize");

        let error = database
            .link_certificate(-1, -1, 0, None)
            .await
            .expect_err("missing scan and certificate IDs should violate foreign keys");

        assert!(matches!(error, crate::TlsError::DatabaseError(_)));
    }
}
