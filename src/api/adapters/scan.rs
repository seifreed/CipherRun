use crate::api::jobs::{JobQueue, ScanJob};
use crate::api::models::error::ApiError;

/// Enqueue a scan job, mapping errors to ApiError.
pub async fn enqueue_scan(queue: &dyn JobQueue, job: ScanJob) -> Result<String, ApiError> {
    queue.enqueue(job).await.map_err(|error| match error {
        crate::TlsError::InvalidInput { message } => ApiError::Conflict(message),
        other => ApiError::service_unavailable_with_diagnostic(
            "enqueue_scan",
            other.observability_code(),
        ),
    })
}

/// Retrieve a scan job by ID, mapping errors to ApiError.
///
/// A missing scan answers exactly like another owner's scan (see
/// `authorize_scan`), so the 404 never tells a caller whether an ID exists.
pub async fn get_scan(queue: &dyn JobQueue, id: &str) -> Result<ScanJob, ApiError> {
    queue
        .get_job(id)
        .await
        .map_err(|error| {
            ApiError::internal_with_diagnostic("get_scan_job", error.observability_code())
        })?
        .ok_or_else(|| ApiError::NotFound("Scan not found".to_string()))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{enqueue_scan, get_scan};
    use crate::api::{
        jobs::{InMemoryJobQueue, JobQueue, ScanJob},
        models::{error::ApiError, request::ScanOptions},
    };

    #[tokio::test]
    async fn enqueue_backend_failure_maps_to_service_unavailable() {
        let queue = InMemoryJobQueue::new(0);
        let job = ScanJob::new("example.com".to_string(), ScanOptions::default(), None);

        let error = enqueue_scan(&queue, job)
            .await
            .expect_err("full queue should fail");

        assert!(matches!(error, ApiError::ServiceUnavailable(_)));
    }

    #[tokio::test]
    async fn enqueue_idempotency_conflict_maps_to_conflict() {
        let queue = InMemoryJobQueue::new(2);
        let mut original = ScanJob::new("example.com".to_string(), ScanOptions::default(), None);
        original.idempotency_key = Some("request-1".to_string());
        original.request_fingerprint = Some("fingerprint-1".to_string());
        queue
            .enqueue(original)
            .await
            .expect("first enqueue succeeds");

        let mut conflicting = ScanJob::new("example.org".to_string(), ScanOptions::default(), None);
        conflicting.idempotency_key = Some("request-1".to_string());
        conflicting.request_fingerprint = Some("fingerprint-2".to_string());

        let error = enqueue_scan(&queue, conflicting)
            .await
            .expect_err("reusing the key with another request conflicts");

        assert!(matches!(error, ApiError::Conflict(_)));
    }

    /// A stored job that cannot be decoded answers 500 with the stable error
    /// body, never the stored record or the decoder's message.
    #[tokio::test]
    async fn unreadable_stored_job_maps_to_internal_error_response() {
        use crate::api::jobs::DatabaseJobQueue;
        use crate::db::{DatabaseConfig, DatabasePool};
        use axum::response::IntoResponse;

        let directory = tempfile::tempdir().unwrap();
        let pool = std::sync::Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool.clone(), 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "example.com".to_string(),
                ScanOptions::default(),
                None,
            ))
            .await
            .unwrap();
        let DatabasePool::Sqlite(sqlite) = pool.as_ref() else {
            unreachable!("test config creates a SQLite pool")
        };
        sqlx::query(
            "UPDATE cipherrun_jobs SET job_json = '\"private payload detail\"' WHERE id = ?",
        )
        .bind(&id)
        .execute(sqlite)
        .await
        .unwrap();

        let error = get_scan(queue.as_ref(), &id)
            .await
            .expect_err("an unreadable job is a server error");
        assert!(matches!(error, ApiError::Internal(_)));
        let response = error.into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "INTERNAL_ERROR");
        assert_eq!(body["message"], "Internal server error");
        assert!(!body.to_string().contains("private payload detail"));
    }
}
