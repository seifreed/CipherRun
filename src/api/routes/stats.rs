// Statistics Routes

use crate::api::{
    config::Permission,
    jobs::JobOwner,
    middleware::AuthExtension,
    models::error::{ApiError, ApiErrorResponse},
    models::response::{ApiUsageStats, DomainStats, StatsResponse},
    presenters::stats::{StatsParams, present_stats_response},
    state::AppState,
};
use axum::{Json, extract::State};
use std::sync::Arc;

/// Get API statistics
///
/// Returns overall API usage and scan statistics
#[utoipa::path(
    get,
    path = "/api/v1/stats",
    tag = "stats",
    responses(
        (status = 200, description = "API statistics", body = StatsResponse),
        (status = 403, description = "The API key lacks User permission", body = ApiErrorResponse),
        (status = 500, description = "Failed to load statistics from configured dependencies (error code `INTERNAL_ERROR`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
pub async fn get_stats(
    State(state): State<Arc<AppState>>,
) -> Result<Json<StatsResponse>, ApiError> {
    get_stats_for_auth(
        State(state),
        axum::Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: String::new(),
            principal_id: String::new(),
            tenant_id: None,
        }),
    )
    .await
}

pub async fn get_stats_for_auth(
    State(state): State<Arc<AppState>>,
    axum::Extension(auth): axum::Extension<AuthExtension>,
) -> Result<Json<StatsResponse>, ApiError> {
    let is_admin = auth.permission == Permission::Admin;
    let stats = if is_admin {
        state.get_stats().await
    } else {
        state
            .get_stats_for_owner(&auth.principal_id, auth.tenant_id.as_deref())
            .await
    };

    // Scan figures come from the shared job store, so they include scans
    // that workers or other API nodes ran and survive restarts.
    let owner = (!is_admin).then_some(JobOwner {
        principal_id: &auth.principal_id,
        tenant_id: auth.tenant_id.as_deref(),
    });
    let totals = state.job_queue.job_totals(owner).await.map_err(|error| {
        ApiError::internal_with_diagnostic("query_job_totals", error.observability_code())
    })?;

    // Get top domains from database if available
    let top_domains = if let Some(db) = &state.db_pool {
        // Query top 10 domains from database
        get_top_domains_from_db(
            db,
            10,
            (!is_admin).then_some(auth.principal_id.as_str()),
            (!is_admin).then_some(auth.tenant_id.as_deref()).flatten(),
        )
        .await
        .map_err(|error| {
            ApiError::internal_with_diagnostic("query_top_domains", error.observability_code())
        })?
    } else {
        vec![] // No database configured
    };

    // Calculate API usage stats
    let requests_last_hour = stats.requests_in_last_hour();
    let avg_response_time = stats.avg_response_time_ms();

    let api_usage = ApiUsageStats {
        requests_last_hour,
        requests_last_day: stats.requests_in_last_day(),
        avg_response_time_ms: avg_response_time,
    };

    Ok(Json(present_stats_response(StatsParams {
        total_scans: totals.total,
        completed_scans: totals.completed,
        failed_scans: totals.failed,
        avg_scan_duration_seconds: totals.avg_duration_ms() / 1000.0,
        scans_last_24h: totals.queued_last_24h,
        scans_last_7d: totals.queued_last_7d,
        top_domains,
        api_usage,
    })))
}

/// Query top domains from database
async fn get_top_domains_from_db(
    db: &crate::db::connection::DatabasePool,
    limit: i64,
    principal_id: Option<&str>,
    tenant_id: Option<&str>,
) -> crate::Result<Vec<DomainStats>> {
    let rows = match principal_id {
        Some(principal_id) => {
            db.get_top_domains_for_owner(limit, principal_id, tenant_id)
                .await?
        }
        None => db.get_top_domains(limit).await?,
    };
    rows.into_iter()
        .map(|(domain, count, last_scan)| top_domain_row_to_stats(domain, count, last_scan))
        .collect::<crate::Result<Vec<_>>>()
}

fn top_domain_row_to_stats(
    domain: String,
    count: i64,
    last_scan: chrono::DateTime<chrono::Utc>,
) -> crate::Result<DomainStats> {
    let scan_count = u64::try_from(count).map_err(|_| {
        crate::TlsError::DatabaseError(format!(
            "Invalid top domain field scan_count: negative value {}",
            count
        ))
    })?;

    Ok(DomainStats {
        domain,
        scan_count,
        last_scan,
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::ApiConfig;
    use crate::api::config::Permission;
    use crate::api::middleware::AuthExtension;
    use crate::api::models::response::ScanStatus;
    use crate::api::state::AppState;
    use crate::api::test_support::build_test_state;
    use crate::db::{
        BindValue, DatabaseConfig, DatabasePool, create_unique_test_db_path, run_migrations,
    };
    use axum::{extract::State, response::IntoResponse};
    use chrono::Utc;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tracing::{Instrument, instrument::WithSubscriber};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn captured_writer_flushes_successfully() {
        let mut writer = CapturedWriter(Arc::new(Mutex::new(Vec::new())));

        writer
            .flush()
            .expect("captured writer flush should succeed");
    }

    async fn build_state_with_db() -> Arc<AppState> {
        let config = DatabaseConfig::sqlite(create_unique_test_db_path("stats"));
        let pool = DatabasePool::new(&config)
            .await
            .expect("test assertion should succeed");
        run_migrations(&pool)
            .await
            .expect("test assertion should succeed");

        let mut state = AppState::new(ApiConfig::default()).expect("test assertion should succeed");
        state.db_pool = Some(Arc::new(pool));
        Arc::new(state)
    }

    async fn insert_scan(pool: &DatabasePool, hostname: &str, principal: Option<&str>) {
        let now = Utc::now();
        if let Some(principal) = principal {
            pool.execute(
                "INSERT INTO scans (target_hostname, target_port, scan_timestamp, principal_id) VALUES ($1, $2, $3, $4)",
                vec![
                    BindValue::String(hostname.to_string()),
                    BindValue::Int32(443),
                    BindValue::DateTime(now),
                    BindValue::String(principal.to_string()),
                ],
            )
            .await
            .expect("test assertion should succeed");
        } else {
            pool.execute(
                "INSERT INTO scans (target_hostname, target_port, scan_timestamp) VALUES ($1, $2, $3)",
                vec![
                    BindValue::String(hostname.to_string()),
                    BindValue::Int32(443),
                    BindValue::DateTime(now),
                ],
            )
            .await
            .expect("test assertion should succeed");
        }
    }

    /// Store a job of `principal_id` that finished `status`, as an
    /// executor in any process would.
    async fn store_finished_job(state: &AppState, principal_id: &str, status: ScanStatus) {
        let mut job = crate::api::jobs::ScanJob::new_owned(
            "example.com:443".to_string(),
            Default::default(),
            None,
            principal_id.to_string(),
            format!("{principal_id}-key"),
            None,
        );
        state.job_queue.enqueue(job.clone()).await.unwrap();
        let completed = Utc::now();
        job.status = status;
        job.started_at = Some(completed - chrono::Duration::milliseconds(1500));
        job.completed_at = Some(completed);
        state.job_queue.update_job(&job).await.unwrap();
    }

    /// The scan figures used to be counters of the API process, so scans
    /// that a separate worker ran (or that ran before a restart) read 0.
    #[tokio::test]
    async fn test_get_stats_counts_scans_in_the_job_store() {
        let state = build_test_state();
        state.stats.write().await.increment_requests();
        store_finished_job(&state, "alice", ScanStatus::Completed).await;
        store_finished_job(&state, "bob", ScanStatus::Failed).await;

        let response = get_stats(State(state)).await.unwrap().0;
        assert_eq!(response.total_scans, 2);
        assert_eq!(response.completed_scans, 1);
        assert_eq!(response.failed_scans, 1);
        assert!((response.avg_scan_duration_seconds - 1.5).abs() < f64::EPSILON);
        assert_eq!((response.scans_last_24h, response.scans_last_7d), (2, 2));
        assert_eq!(response.api_usage.requests_last_day, 1);
        assert!(response.top_domains.is_empty());
    }

    #[tokio::test]
    async fn test_get_stats_maps_job_store_failure_to_internal_error() {
        let state = build_state_with_db().await;
        let mut state = Arc::into_inner(state).expect("the state is not shared");
        let pool = state.db_pool.clone().unwrap();
        state.job_queue = crate::api::jobs::DatabaseJobQueue::new(pool.clone(), 10, None);
        pool.close().await;

        let error = get_stats(State(Arc::new(state)))
            .await
            .expect_err("a closed job store should fail the statistics");
        assert!(matches!(error, ApiError::Internal(_)));
    }

    #[tokio::test]
    async fn test_get_stats_with_db_top_domains() {
        let state = build_state_with_db().await;
        let pool = state.db_pool.as_ref().unwrap().clone();

        insert_scan(&pool, "alpha.example", None).await;
        insert_scan(&pool, "alpha.example", None).await;
        insert_scan(&pool, "beta.example", None).await;

        let response = get_stats(State(state)).await.unwrap().0;
        assert!(response.top_domains.len() >= 2);
        assert_eq!(response.top_domains[0].domain, "alpha.example");
        assert_eq!(response.top_domains[0].scan_count, 2);
    }

    #[tokio::test]
    async fn test_user_stats_scope_top_domains_and_counters() {
        let state = build_state_with_db().await;
        let pool = state.db_pool.as_ref().unwrap().clone();
        for (domain, principal) in [("owned.example", "alice"), ("other.example", "bob")] {
            insert_scan(&pool, domain, Some(principal)).await;
        }
        store_finished_job(&state, "alice", ScanStatus::Completed).await;
        store_finished_job(&state, "bob", ScanStatus::Completed).await;

        let response = get_stats_for_auth(
            State(state),
            axum::Extension(AuthExtension {
                permission: Permission::User,
                key_id: "alice-key".to_string(),
                principal_id: "alice".to_string(),
                tenant_id: None,
            }),
        )
        .await
        .expect("user stats should load")
        .0;
        assert_eq!(response.total_scans, 1);
        assert_eq!(response.completed_scans, 1);
        assert_eq!(response.top_domains.len(), 1);
        assert_eq!(response.top_domains[0].domain, "owned.example");
    }

    #[tokio::test]
    async fn test_user_stats_maps_scoped_database_failure_to_internal_error() {
        let state = build_state_with_db().await;
        state.db_pool.as_ref().unwrap().close().await;

        let error = get_stats_for_auth(
            State(state),
            axum::Extension(AuthExtension {
                permission: Permission::User,
                key_id: "alice-key".to_string(),
                principal_id: "alice".to_string(),
                tenant_id: Some("tenant-a".to_string()),
            }),
        )
        .await
        .expect_err("a closed database should fail the scoped domain query");

        assert!(matches!(error, ApiError::Internal(_)));
    }

    #[tokio::test]
    async fn test_get_stats_redacts_configured_db_failure() {
        let state = build_state_with_db().await;
        let pool = state.db_pool.as_ref().unwrap().clone();
        pool.close().await;

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let span = crate::test_tracing::with_dispatch(&dispatch, || {
            tracing::info_span!(
                "http.request",
                request_id = "stats-db-failure",
                http.route = "/api/v1/stats",
                error_operation = tracing::field::Empty,
                error_cause_code = tracing::field::Empty
            )
        });
        let response = async {
            let err = get_stats(State(state))
                .await
                .expect_err("configured db failure should bubble up");
            assert!(matches!(err, ApiError::Internal(_)));
            err.into_response()
        }
        .instrument(span)
        .with_subscriber(dispatch)
        .await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("response body should be readable");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("response should be JSON");
        assert_eq!(body["message"], "Internal server error");
        assert!(!body.to_string().contains("closed pool"));

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["level"], "ERROR");
        assert_eq!(events[0]["fields"]["event_name"], "api.error.response");
        assert_eq!(events[0]["fields"]["error_code"], "INTERNAL_ERROR");
        assert_eq!(events[0]["spans"][0]["request_id"], "stats-db-failure");
        assert_eq!(
            events[0]["spans"][0]["error_operation"],
            "query_top_domains"
        );
        assert_eq!(events[0]["spans"][0]["error_cause_code"], "database_error");
    }

    #[test]
    fn test_top_domain_row_to_stats_rejects_negative_count() {
        let err = top_domain_row_to_stats("example.com".to_string(), -1, Utc::now())
            .expect_err("negative scan count should fail");

        assert!(err.to_string().contains("negative value -1"));
    }
}
