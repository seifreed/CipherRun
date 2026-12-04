use crate::db::{BindValue, CipherRunDatabase};

/// Grouped parameters for inserting a certificate into the database.
#[derive(Debug)]
pub(crate) struct CertificateInsertParams<'a> {
    pub fingerprint: &'a str,
    pub subject: &'a str,
    pub issuer: &'a str,
    pub serial_number: Option<&'a str>,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub not_after: chrono::DateTime<chrono::Utc>,
    pub signature_algorithm: Option<&'a str>,
    pub public_key_algorithm: Option<&'a str>,
    pub public_key_size: Option<i32>,
    pub san_domains: &'a [String],
    pub is_ca: bool,
    pub key_usage: &'a [String],
    pub extended_key_usage: &'a [String],
    pub der_bytes: Option<&'a [u8]>,
}

impl CipherRunDatabase {
    fn serialize_certificate_list(values: &[String]) -> String {
        serde_json::to_string(values).expect("String values are always serializable")
    }

    fn build_certificate_insert_columns() -> [&'static str; 14] {
        [
            "fingerprint_sha256",
            "subject",
            "issuer",
            "serial_number",
            "not_before",
            "not_after",
            "signature_algorithm",
            "public_key_algorithm",
            "public_key_size",
            "san_domains",
            "is_ca",
            "key_usage",
            "extended_key_usage",
            "der_bytes",
        ]
    }

    fn build_certificate_insert_bindings(params: &CertificateInsertParams<'_>) -> Vec<BindValue> {
        let san_json = Self::serialize_certificate_list(params.san_domains);
        let key_usage_json = Self::serialize_certificate_list(params.key_usage);
        let extended_key_usage_json = Self::serialize_certificate_list(params.extended_key_usage);

        vec![
            BindValue::String(params.fingerprint.to_string()),
            BindValue::String(params.subject.to_string()),
            BindValue::String(params.issuer.to_string()),
            BindValue::OptString(params.serial_number.map(String::from)),
            BindValue::DateTime(params.not_before),
            BindValue::DateTime(params.not_after),
            BindValue::OptString(params.signature_algorithm.map(String::from)),
            BindValue::OptString(params.public_key_algorithm.map(String::from)),
            BindValue::OptInt32(params.public_key_size),
            BindValue::String(san_json),
            BindValue::Bool(params.is_ca),
            BindValue::String(key_usage_json),
            BindValue::String(extended_key_usage_json),
            BindValue::OptBytes(params.der_bytes.map(Vec::from)),
        ]
    }

    pub(crate) async fn insert_or_get_certificate_direct(
        &self,
        params: &CertificateInsertParams<'_>,
    ) -> crate::Result<i64> {
        // Fast path: check if certificate already exists
        if let Some(existing_id) = self
            .find_existing_certificate_id(params.fingerprint)
            .await?
        {
            return Ok(existing_id);
        }

        // Attempt insert using ON CONFLICT DO NOTHING to handle concurrent inserts
        // atomically instead of relying on error string matching.
        let mut qb = self.pool.query_builder();
        let upsert_query = qb.insert_on_conflict_do_nothing_query(
            "certificates",
            &Self::build_certificate_insert_columns(),
            "fingerprint_sha256",
            "cert_id",
        );

        let bindings = Self::build_certificate_insert_bindings(params);

        match self
            .pool
            .execute_insert_on_conflict_returning(sqlx::AssertSqlSafe(upsert_query), bindings)
            .await?
        {
            Some(id) => Ok(id),
            None => {
                // ON CONFLICT DO NOTHING inserted no row (concurrent insert won
                // the race). Look up the existing certificate by fingerprint.
                self.find_existing_certificate_id(params.fingerprint)
                    .await?
                    .ok_or_else(|| {
                        crate::TlsError::DatabaseError(format!(
                            "Certificate with fingerprint {} not found after conflict",
                            params.fingerprint
                        ))
                    })
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{CertificateInsertParams, CipherRunDatabase};
    use crate::db::DatabaseConfig;

    async fn test_database() -> (CipherRunDatabase, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let config = DatabaseConfig::sqlite(directory.path().join("certificates.db"));
        let database = CipherRunDatabase::new(&config)
            .await
            .expect("test database should initialize");
        (database, directory)
    }

    fn certificate_params(fingerprint: &str) -> CertificateInsertParams<'_> {
        CertificateInsertParams {
            fingerprint,
            subject: "CN=racing.test",
            issuer: "CN=Example CA",
            serial_number: None,
            not_before: chrono::Utc::now(),
            not_after: chrono::Utc::now() + chrono::Duration::days(1),
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_size: None,
            san_domains: &[],
            is_ca: false,
            key_usage: &[],
            extended_key_usage: &[],
            der_bytes: None,
        }
    }

    #[test]
    fn certificate_lists_are_json_encoded() {
        let values = ["CN=Example, Inc.".to_string(), "*.example.test".to_string()];

        assert_eq!(
            CipherRunDatabase::serialize_certificate_list(&values),
            r#"["CN=Example, Inc.","*.example.test"]"#
        );
    }

    #[tokio::test]
    async fn successful_insert_returns_the_existing_id_on_repeat() {
        let (database, _directory) = test_database().await;
        let params = certificate_params("reused-fingerprint");

        let inserted_id = database
            .insert_or_get_certificate_direct(&params)
            .await
            .expect("certificate should be inserted");
        let existing_id = database
            .insert_or_get_certificate_direct(&params)
            .await
            .expect("repeat insert should return the existing certificate");

        assert!(inserted_id > 0);
        assert_eq!(existing_id, inserted_id);
    }

    #[tokio::test]
    async fn insert_conflict_recovers_the_row_created_before_upsert() {
        let (database, _directory) = test_database().await;
        database
            .pool
            .execute(
                "CREATE TRIGGER simulate_concurrent_certificate_insert BEFORE INSERT ON certificates
                 BEGIN
                    INSERT INTO certificates (fingerprint_sha256, subject, issuer, not_before, not_after)
                    VALUES ('racing-fingerprint', 'CN=racing.test', 'CN=Example CA', '2025-01-01', '2026-01-01');
                    SELECT RAISE(IGNORE);
                 END",
                vec![],
            )
            .await
            .expect("race fixture trigger should be created");
        let params = certificate_params("racing-fingerprint");

        let cert_id = database
            .insert_or_get_certificate_direct(&params)
            .await
            .expect("conflict should resolve to the row inserted by the competing writer");

        assert!(cert_id > 0);
    }

    #[tokio::test]
    async fn insert_conflict_without_a_winning_row_returns_a_diagnostic_error() {
        let (database, _directory) = test_database().await;
        database
            .pool
            .execute(
                "CREATE TRIGGER suppress_certificate_insert BEFORE INSERT ON certificates
                 BEGIN
                    SELECT RAISE(IGNORE);
                 END",
                vec![],
            )
            .await
            .expect("conflict fixture trigger should be created");

        let error = database
            .insert_or_get_certificate_direct(&certificate_params("missing-racing-fingerprint"))
            .await
            .expect_err("missing conflict winner should produce a database error");

        assert!(error.to_string().contains("missing-racing-fingerprint"));
        assert!(error.to_string().contains("not found after conflict"));
    }
}
