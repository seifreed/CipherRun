use crate::api::state::{AppState, HTTP_RESPONSE_DURATION_BUCKETS_MS, SCAN_DURATION_BUCKETS_MS};
use axum::{extract::State, http::header, response::IntoResponse};
use std::fmt::Write as _;
use std::sync::Arc;
use tracing::warn;

/// Export bounded process and scan counters in Prometheus text format.
pub async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let stats = state.get_stats().await;
    let active = match state.active_scans().await {
        Ok(active) => Some(active),
        Err(error) => {
            let event_name = "api.metrics.scan_state_collection_failed";
            let operation = "active_scans";
            let error_type = "queue";
            let error_code = error.observability_code();
            let message = "Failed to collect active scan metric";
            warn!(event_name, operation, error_type, error_code, message);
            None
        }
    };
    let queued = match state.queued_scans().await {
        Ok(queued) => Some(queued),
        Err(error) => {
            let event_name = "api.metrics.scan_state_collection_failed";
            let operation = "queued_scans";
            let error_type = "queue";
            let error_code = error.observability_code();
            let message = "Failed to collect queued scan metric";
            warn!(event_name, operation, error_type, error_code, message);
            None
        }
    };
    let scan_queue_metrics_available = active.is_some() && queued.is_some();
    let mut body = format!(
        "# HELP cipherrun_requests_total Total HTTP requests received.\n\
# TYPE cipherrun_requests_total counter\n\
cipherrun_requests_total {}\n\
# HELP cipherrun_responses_total Total HTTP responses produced.\n\
# TYPE cipherrun_responses_total counter\n\
cipherrun_responses_total {}\n\
# HELP cipherrun_http_responses_4xx_total Total HTTP responses with 4xx status.\n\
# TYPE cipherrun_http_responses_4xx_total counter\n\
cipherrun_http_responses_4xx_total {}\n\
# HELP cipherrun_http_responses_5xx_total Total HTTP responses with 5xx status.\n\
# TYPE cipherrun_http_responses_5xx_total counter\n\
cipherrun_http_responses_5xx_total {}\n\
# HELP cipherrun_auth_failures_total Total HTTP authentication or authorization failures (401 and 403).\n\
# TYPE cipherrun_auth_failures_total counter\n\
cipherrun_auth_failures_total {}\n\
# HELP cipherrun_scans_total Total scans accepted.\n\
# TYPE cipherrun_scans_total counter\n\
cipherrun_scans_total {}\n\
# HELP cipherrun_scans_completed_total Total scans completed successfully.\n\
# TYPE cipherrun_scans_completed_total counter\n\
cipherrun_scans_completed_total {}\n\
# HELP cipherrun_scans_failed_total Total scans that failed.\n\
# TYPE cipherrun_scans_failed_total counter\n\
cipherrun_scans_failed_total {}\n\
# HELP cipherrun_scans_active Current running scans.\n\
# TYPE cipherrun_scans_active gauge\n\
# HELP cipherrun_scans_queued Current queued scans.\n\
# TYPE cipherrun_scans_queued gauge\n",
        stats.total_requests,
        stats.total_responses,
        stats.http_responses_4xx,
        stats.http_responses_5xx,
        stats.http_auth_failures,
        stats.total_scans,
        stats.completed_scans,
        stats.failed_scans,
    );
    if let (Some(active), Some(queued)) = (active, queued) {
        writeln!(
            body,
            "cipherrun_scans_active {active}\ncipherrun_scans_queued {queued}"
        )
        .expect("writing Prometheus metrics to a String cannot fail");
    }
    writeln!(
        body,
        "# HELP cipherrun_scan_queue_metrics_available Whether active and queued scan gauges were collected.\n\
# TYPE cipherrun_scan_queue_metrics_available gauge\n\
cipherrun_scan_queue_metrics_available {}",
        u8::from(scan_queue_metrics_available)
    )
    .expect("writing Prometheus metrics to a String cannot fail");
    body.push_str(
        "# HELP cipherrun_http_response_duration_milliseconds HTTP response duration in milliseconds.\n\
# TYPE cipherrun_http_response_duration_milliseconds histogram\n",
    );
    let mut cumulative_bucket_count = 0u64;
    for (upper_bound, count) in HTTP_RESPONSE_DURATION_BUCKETS_MS
        .iter()
        .zip(stats.http_response_duration_buckets)
    {
        cumulative_bucket_count = cumulative_bucket_count.saturating_add(count);
        writeln!(
            body,
            "cipherrun_http_response_duration_milliseconds_bucket{{le=\"{upper_bound}\"}} {cumulative_bucket_count}"
        )
        .expect("writing Prometheus metrics to a String cannot fail");
    }
    writeln!(
        body,
        "cipherrun_http_response_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\ncipherrun_http_response_duration_milliseconds_sum {}\ncipherrun_http_response_duration_milliseconds_count {}",
        stats.total_responses, stats.total_response_time_ms, stats.total_responses
    )
    .expect("writing Prometheus metrics to a String cannot fail");
    body.push_str(
        "# HELP cipherrun_scan_duration_milliseconds Successful scan execution duration in milliseconds.\n\
# TYPE cipherrun_scan_duration_milliseconds histogram\n",
    );
    let mut cumulative_scan_count = 0u64;
    for (upper_bound, count) in SCAN_DURATION_BUCKETS_MS
        .iter()
        .zip(stats.scan_duration_buckets)
    {
        cumulative_scan_count = cumulative_scan_count.saturating_add(count);
        writeln!(
            body,
            "cipherrun_scan_duration_milliseconds_bucket{{le=\"{upper_bound}\"}} {cumulative_scan_count}"
        )
        .expect("writing Prometheus metrics to a String cannot fail");
    }
    writeln!(
        body,
        "cipherrun_scan_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\ncipherrun_scan_duration_milliseconds_sum {}\ncipherrun_scan_duration_milliseconds_count {}",
        stats.completed_scans, stats.total_scan_duration_ms, stats.completed_scans
    )
    .expect("writing Prometheus metrics to a String cannot fail");
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::ApiConfig;
    use std::io::Write;
    use std::sync::Mutex;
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

    struct FailingQueue;

    #[async_trait::async_trait]
    impl crate::api::jobs::JobQueue for FailingQueue {
        async fn enqueue(&self, _job: crate::api::jobs::ScanJob) -> crate::Result<String> {
            unreachable!()
        }

        async fn dequeue(&self) -> crate::Result<Option<crate::api::jobs::ScanJob>> {
            unreachable!()
        }

        async fn get_job(&self, _id: &str) -> crate::Result<Option<crate::api::jobs::ScanJob>> {
            unreachable!()
        }

        async fn update_job(&self, _job: &crate::api::jobs::ScanJob) -> crate::Result<()> {
            unreachable!()
        }

        async fn update_job_preserving_cancelled(
            &self,
            _job: &crate::api::jobs::ScanJob,
        ) -> crate::Result<crate::api::jobs::JobUpdate> {
            unreachable!()
        }

        async fn cancel_job(&self, _id: &str) -> crate::Result<bool> {
            unreachable!()
        }

        async fn queue_length(&self) -> crate::Result<usize> {
            Err(crate::TlsError::Other("queue unavailable".to_string()))
        }

        async fn list_jobs(&self) -> crate::Result<Vec<crate::api::jobs::ScanJob>> {
            unreachable!()
        }

        async fn active_jobs_count(&self) -> crate::Result<usize> {
            Err(crate::TlsError::Other("queue unavailable".to_string()))
        }
    }

    #[tokio::test]
    async fn metrics_export_uses_prometheus_text_format() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        {
            let mut stats = state.stats.write().await;
            stats.increment_requests();
            stats.record_http_response(5, 404);
            stats.record_http_response(6, 200);
            stats.record_http_response(6_000, 503);
            stats.http_auth_failures = 2;
            stats.record_completed_scan(500);
            stats.record_completed_scan(6_000);
        }
        let response = metrics(State(state)).await.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("cipherrun_http_responses_4xx_total 1\n"));
        assert!(body.contains("cipherrun_http_responses_5xx_total 1\n"));
        assert!(body.contains("cipherrun_auth_failures_total 2\n"));
        assert!(
            body.contains("cipherrun_http_response_duration_milliseconds_bucket{le=\"5\"} 1\n")
        );
        assert!(
            body.contains("cipherrun_http_response_duration_milliseconds_bucket{le=\"10\"} 2\n")
        );
        assert!(
            body.contains("cipherrun_http_response_duration_milliseconds_bucket{le=\"+Inf\"} 3\n")
        );
        assert!(body.contains("cipherrun_http_response_duration_milliseconds_sum 6011\n"));
        assert!(body.contains("cipherrun_http_response_duration_milliseconds_count 3\n"));
        assert!(body.contains("cipherrun_scan_duration_milliseconds_bucket{le=\"1000\"} 1\n"));
        assert!(body.contains("cipherrun_scan_duration_milliseconds_bucket{le=\"10000\"} 2\n"));
        assert!(body.contains("cipherrun_scan_duration_milliseconds_bucket{le=\"+Inf\"} 2\n"));
        assert!(body.contains("cipherrun_scan_duration_milliseconds_sum 6500\n"));
        assert!(body.contains("cipherrun_scan_duration_milliseconds_count 2\n"));
        assert!(body.contains("cipherrun_scan_queue_metrics_available 1\n"));
        assert!(body.contains("cipherrun_scans_active 0\n"));
        assert!(body.contains("cipherrun_scans_queued 0\n"));
    }

    #[tokio::test]
    async fn queue_counter_failures_are_not_exported_as_zero() {
        use tracing::instrument::WithSubscriber;

        let mut state = AppState::new(ApiConfig::default()).unwrap();
        state.replace_job_queue(Arc::new(FailingQueue));
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let response = async { metrics(State(Arc::new(state))).await.into_response() }
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await;
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();

        assert!(body.contains("cipherrun_scan_queue_metrics_available 0\n"));
        assert!(!body.contains("cipherrun_scans_active 0\n"));
        assert!(!body.contains("cipherrun_scans_queued 0\n"));

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2, "{output}");
        for event in &events {
            assert_eq!(
                event["fields"]["event_name"],
                "api.metrics.scan_state_collection_failed"
            );
            assert_eq!(event["fields"]["error_type"], "queue");
            assert_eq!(event["fields"]["error_code"], "other");
            assert!(!event.to_string().contains("queue unavailable"));
        }
        let mut operations: Vec<_> = events
            .iter()
            .map(|event| event["fields"]["operation"].as_str().unwrap())
            .collect();
        operations.sort_unstable();
        assert_eq!(operations, ["active_scans", "queued_scans"]);
    }
}
