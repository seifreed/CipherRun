// Scan Routes

use crate::api::config::Permission;
use crate::api::extract::Path;
use crate::api::field_validation::{FieldValidationQuery, ValidatedJson};
use crate::api::middleware::AuthExtension;
use crate::api::{
    adapters::scan as scan_adapter,
    jobs::{JobQueue, ScanJob},
    models::{
        error::{ApiError, ApiErrorResponse},
        request::ScanRequest,
        response::{
            CancelScanResponse, ProgressMessage, ScanResponse, ScanStatus, ScanStatusResponse,
            StreamTicketResponse,
        },
    },
    presenters::scans::{present_queued_scan, present_scan_status},
    presenters::target_input::{
        admit_resolved_target, scan_request_from_target, scan_request_from_target_and_options,
    },
    state::AppState,
    ws::progress::scan_websocket_stream,
};
use crate::security::webhook::validate_webhook_url;
use axum::{
    Extension, Json,
    extract::{RawQuery, State, WebSocketUpgrade, ws::rejection::WebSocketUpgradeRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use tracing::{Instrument, Span, info};

fn authorize_scan(job: &ScanJob, auth: &AuthExtension) -> Result<(), ApiError> {
    if auth.permission == Permission::Admin
        || (job.principal_id == auth.principal_id && job.tenant_id == auth.tenant_id)
    {
        Ok(())
    } else {
        Err(ApiError::NotFound("Scan not found".to_string()))
    }
}

/// The terminal progress message of a finished scan, as the executor broadcast it.
fn finished_scan_progress(job: &ScanJob) -> Option<ProgressMessage> {
    match job.status {
        ScanStatus::Completed => Some(ProgressMessage::completed_with(
            &job.id,
            job.completeness.as_ref(),
        )),
        ScanStatus::Failed => Some(ProgressMessage::failed(
            &job.id,
            job.error.clone().unwrap_or_default(),
        )),
        ScanStatus::Cancelled => Some(ProgressMessage::cancelled(&job.id, job.progress)),
        ScanStatus::Queued | ScanStatus::Running => None,
    }
}

fn replay_progress(message: ProgressMessage) -> tokio::sync::broadcast::Receiver<ProgressMessage> {
    let (tx, rx) = tokio::sync::broadcast::channel(1);
    tx.send(message)
        .expect("the replay receiver is alive while its message is queued");
    rx
}

/// How often a stream served without a local executor re-reads its job.
const QUEUE_PROGRESS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Feed a scan stream from the job queue: used when external workers run the
/// scans, whose progress never reaches this process's broadcast channel.
fn relay_queue_progress(
    queue: Arc<dyn JobQueue>,
    scan_id: String,
) -> tokio::sync::broadcast::Receiver<ProgressMessage> {
    let (tx, rx) = tokio::sync::broadcast::channel(16);
    crate::utils::task::spawn_with_current_span(follow_queued_scan(
        queue,
        scan_id,
        tx,
        QUEUE_PROGRESS_POLL_INTERVAL,
    ));
    rx
}

/// Publish each change of the job's progress until it finishes, disappears
/// or nobody listens any more.
async fn follow_queued_scan(
    queue: Arc<dyn JobQueue>,
    scan_id: String,
    tx: tokio::sync::broadcast::Sender<ProgressMessage>,
    poll_interval: std::time::Duration,
) {
    let mut ticker = tokio::time::interval(poll_interval);
    let mut last_sent: Option<ProgressMessage> = None;
    let mut lookup_failure_reported = false;
    while tx.receiver_count() > 0 {
        ticker.tick().await;
        let job = match queue.get_job(&scan_id).await {
            Ok(job) => job,
            Err(error) => {
                if !lookup_failure_reported {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "websocket.scan.status_poll.failed", scan_id = %scan_id, error_type = "queue", error_code = error.observability_code(), outcome = "retrying", "Failed to read scan status for its progress stream");
                }
                lookup_failure_reported = true;
                continue;
            }
        };
        lookup_failure_reported = false;
        let Some(job) = job else {
            send_progress(
                &tx,
                ProgressMessage::failed(&scan_id, "Scan no longer exists"),
            );
            break;
        };
        if let Some(terminal) = finished_scan_progress(&job) {
            send_progress(&tx, terminal);
            break;
        }
        let message = queued_scan_progress(&job);
        if last_sent
            .as_ref()
            .is_none_or(|sent| !same_progress(sent, &message))
        {
            send_progress(&tx, message.clone());
            last_sent = Some(message);
        }
    }
}

/// The progress message of an unfinished job: a job waiting out its retry
/// backoff says when its next attempt may start, as the executor's does.
fn queued_scan_progress(job: &ScanJob) -> ProgressMessage {
    match (job.status, job.retry_at) {
        (ScanStatus::Queued, Some(retry_at)) => {
            ProgressMessage::retrying(&job.id, job.error.clone().unwrap_or_default(), retry_at)
        }
        _ => ProgressMessage::new(
            &job.id,
            job.progress,
            job.current_stage
                .clone()
                .unwrap_or_else(|| "queued".to_string()),
        ),
    }
}

/// Whether two messages report the same state (timestamps aside).
fn same_progress(a: &ProgressMessage, b: &ProgressMessage) -> bool {
    (a.progress, &a.stage, &a.details, a.retry_at) == (b.progress, &b.stage, &b.details, b.retry_at)
}

/// Queue a message for the stream; a closed stream is noticed by the poll loop.
fn send_progress(tx: &tokio::sync::broadcast::Sender<ProgressMessage>, message: ProgressMessage) {
    if tx.send(message).is_err() {
        #[rustfmt::skip]
        tracing::debug!(event_name = "websocket.scan.status_poll.stream_closed", "Scan stream closed before its progress was delivered");
    }
}

fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all("Idempotency-Key").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::BadRequest(
            "Duplicate Idempotency-Key header".to_string(),
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| ApiError::BadRequest("Invalid Idempotency-Key header".to_string()))?;
    if value.is_empty() || value.len() > 128 {
        return Err(ApiError::BadRequest(
            "Idempotency-Key must contain 1 to 128 visible ASCII characters".to_string(),
        ));
    }
    Ok(Some(value.to_string()))
}

fn scan_request_fingerprint(
    target: &str,
    options: &crate::api::models::request::ScanOptions,
    webhook_url: Option<&str>,
) -> Result<String, ApiError> {
    let encoded = serialize_scan_request_fingerprint(&(target, options, webhook_url))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &encoded);
    Ok(hex::encode(digest.as_ref()))
}

fn serialize_scan_request_fingerprint<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|_| {
        ApiError::internal_with_diagnostic("fingerprint_scan_request", "serialization_error")
    })
}

#[cfg_attr(coverage_nightly, inline(never))]
fn serialize_scan_results<T: serde::Serialize>(results: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(results).map_err(|_| {
        ApiError::internal_with_diagnostic("serialize_scan_results", "serialization_error")
    })
}

fn normalize_scan_options(
    options: Option<crate::api::models::request::ScanOptions>,
) -> Result<crate::api::models::request::ScanOptions, ApiError> {
    match options {
        None => Ok(crate::api::models::request::ScanOptions::full()),
        Some(options) if options.has_requested_scan_work() => Ok(options),
        Some(_) => Err(ApiError::BadRequest(
            "Scan options must enable at least one scan phase".to_string(),
        )),
    }
}

/// Create a new scan
///
/// Queues a new scan job and returns the scan ID
#[utoipa::path(
    post,
    path = "/api/v1/scan",
    tag = "scans",
    params(
        FieldValidationQuery,
        ("Idempotency-Key" = Option<String>, Header, description = "1 to 128 visible ASCII characters. Repeating a request with the same key returns the scan it created instead of queueing another")
    ),
    request_body = ScanRequest,
    responses(
        (status = 201, description = "Scan queued successfully", body = ScanResponse),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks User permission", body = ApiErrorResponse),
        (status = 409, description = "Idempotency-Key was already used with a different scan request", body = ApiErrorResponse),
        (status = 503, description = "Queue is full, or `webhook_url` was given and the server has no `webhook_signing_secret_file` configured", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn create_scan(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthExtension>,
    headers: HeaderMap,
    ValidatedJson(request): ValidatedJson<ScanRequest>,
) -> Result<(StatusCode, Json<ScanResponse>), ApiError> {
    let enqueue_started = std::time::Instant::now();

    // Basic empty check
    if request.target.is_empty() {
        return Err(ApiError::BadRequest("Target cannot be empty".to_string()));
    }

    // Validate the public target first so malformed/blocked targets are rejected
    // before evaluating scan options.
    let allowed_cidrs = &state.config.worker_allowed_cidrs;
    scan_request_from_target(&request.target, allowed_cidrs)?;

    let options = normalize_scan_options(request.options)?;
    let validated_request =
        scan_request_from_target_and_options(&request.target, &options, allowed_cidrs)?;
    admit_resolved_target(&validated_request).await?;
    let final_target = validated_request
        .target
        .expect("validated scan requests always contain a target");

    if let Some(webhook_url) = request.webhook_url.as_deref() {
        validate_webhook_url(webhook_url, state.executor.allow_loopback_webhooks())
            .await
            .map_err(|error| ApiError::BadRequest(format!("Invalid webhook_url: {}", error)))?;
        if !state.executor.has_webhook_signing_secret() {
            return Err(ApiError::service_unavailable_with_diagnostic(
                "enqueue_scan_with_webhook",
                "webhook_signing_secret_not_configured",
            ));
        }
    }

    // Create scan job with validated target
    let idempotency_key = idempotency_key(&headers)?;
    let request_fingerprint = match idempotency_key.as_ref() {
        Some(_) => Some(scan_request_fingerprint(
            &final_target,
            &options,
            request.webhook_url.as_deref(),
        )?),
        None => None,
    };
    let tenant_id = auth.tenant_id.clone();
    let mut job = ScanJob::new_owned(
        final_target.clone(),
        options,
        request.webhook_url,
        auth.principal_id.clone(),
        auth.key_id,
        tenant_id.clone(),
    );
    job.idempotency_key = idempotency_key;
    job.request_fingerprint = request_fingerprint;
    #[cfg(feature = "otel")]
    {
        job.traceparent = crate::telemetry::current_traceparent();
    }

    // Enqueue via adapter
    let scan_id = scan_adapter::enqueue_scan(state.job_queue.as_ref(), job).await?;
    #[rustfmt::skip]
    info!(event_name = "scan.request.queued", job_id = %scan_id, duration_ms = u64::try_from(enqueue_started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "queued", "Scan request queued");
    state.record_scan().await;
    let queued_job = scan_adapter::get_scan(state.job_queue.as_ref(), &scan_id).await?;

    Ok((
        StatusCode::CREATED,
        Json(present_queued_scan(&queued_job, final_target)),
    ))
}

/// Get scan status
///
/// Returns the current status and progress of a scan
#[utoipa::path(
    get,
    path = "/api/v1/scan/{id}",
    tag = "scans",
    params(
        ("id" = String, Path, description = "Scan ID")
    ),
    responses(
        (status = 200, description = "Scan status", body = ScanStatusResponse),
        (status = 404, description = "Scan not found", body = ApiErrorResponse),
        (status = 500, description = "The stored scan job could not be read (error code `INTERNAL_ERROR`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
pub async fn get_scan_status(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<String>,
) -> Result<Json<ScanStatusResponse>, ApiError> {
    // Get job via adapter
    let job = scan_adapter::get_scan(state.job_queue.as_ref(), &id).await?;
    authorize_scan(&job, &auth)?;

    Ok(Json(present_scan_status(job)))
}

/// Get scan results
///
/// Returns the complete scan results for a completed scan
#[utoipa::path(
    get,
    path = "/api/v1/scan/{id}/results",
    tag = "scans",
    params(
        ("id" = String, Path, description = "Scan ID")
    ),
    responses(
        (status = 200, description = "Scan results", body = serde_json::Value),
        (status = 404, description = "Scan not found", body = ApiErrorResponse),
        (status = 409, description = "The scan has no results in its current state: queued or running (error code `SCAN_NOT_COMPLETED`), failed (`SCAN_FAILED`) or cancelled (`SCAN_CANCELLED`)", body = ApiErrorResponse),
        (status = 500, description = "The stored scan job or its results could not be read (error code `INTERNAL_ERROR`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn get_scan_results(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Get job via adapter
    let job = scan_adapter::get_scan(state.job_queue.as_ref(), &id).await?;
    authorize_scan(&job, &auth)?;

    let results = match job.status {
        ScanStatus::Queued | ScanStatus::Running => {
            return Err(ApiError::StateConflict {
                code: "SCAN_NOT_COMPLETED",
                message: format!("Scan is not completed yet (status: {:?})", job.status),
            });
        }
        ScanStatus::Failed => {
            return Err(ApiError::StateConflict {
                code: "SCAN_FAILED",
                message: "Scan failed, no results available".to_string(),
            });
        }
        ScanStatus::Cancelled => {
            return Err(ApiError::StateConflict {
                code: "SCAN_CANCELLED",
                message: "Scan was cancelled".to_string(),
            });
        }
        ScanStatus::Completed => job.results.ok_or_else(|| {
            ApiError::internal_with_diagnostic("get_scan_results", "completed_results_missing")
        })?,
    };

    // Convert to JSON, with each finding's endpoint as in `--json`
    let mut json = serialize_scan_results(&results)?;
    crate::output::json::attach_finding_endpoints(&mut json, &results);

    Ok(Json(json))
}

/// Cancel a scan
///
/// Cancels a queued or running scan
#[utoipa::path(
    delete,
    path = "/api/v1/scan/{id}",
    tag = "scans",
    params(
        ("id" = String, Path, description = "Scan ID")
    ),
    responses(
        (status = 200, description = "Scan cancelled", body = CancelScanResponse),
        (status = 403, description = "The API key lacks User permission", body = ApiErrorResponse),
        (status = 404, description = "Scan not found", body = ApiErrorResponse),
        (status = 409, description = "The scan already finished (completed, failed or cancelled) and cannot be cancelled (error code `SCAN_ALREADY_FINISHED`)", body = ApiErrorResponse),
        (status = 500, description = "The stored scan job could not be read or cancelled (error code `INTERNAL_ERROR`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
pub async fn cancel_scan(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthExtension>,
    Path(id): Path<String>,
) -> Result<Json<CancelScanResponse>, ApiError> {
    let job = scan_adapter::get_scan(state.job_queue.as_ref(), &id).await?;
    authorize_scan(&job, &auth)?;

    if !matches!(job.status, ScanStatus::Queued | ScanStatus::Running) {
        return Err(scan_already_finished());
    }

    let cancelled = state.job_queue.cancel_job(&id).await.map_err(|error| {
        ApiError::internal_with_diagnostic("cancel_scan", error.observability_code())
    })?;

    if cancelled {
        #[rustfmt::skip]
        info!(event_name = "scan.request.cancelled", job_id = %id, outcome = "cancelled", "Scan cancellation requested");
        Ok(Json(CancelScanResponse {
            message: "Scan cancelled successfully".to_string(),
            scan_id: id,
        }))
    } else {
        Err(scan_already_finished())
    }
}

fn scan_already_finished() -> ApiError {
    ApiError::StateConflict {
        code: "SCAN_ALREADY_FINISHED",
        message: "Scan cannot be cancelled (already completed, failed, or cancelled)".to_string(),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/scan/{id}/stream-ticket",
    tag = "scans",
    params(("id" = String, Path, description = "Scan ID")),
    responses(
        (status = 200, description = "One-use WebSocket ticket", body = StreamTicketResponse),
        (status = 404, description = "Scan not found", body = ApiErrorResponse),
        (status = 500, description = "The stored scan job could not be read (error code `INTERNAL_ERROR`)", body = ApiErrorResponse)
    ),
    security(("api_key" = []))
)]
pub async fn create_stream_ticket(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthExtension>,
    Path(scan_id): Path<String>,
) -> Result<Json<StreamTicketResponse>, ApiError> {
    let job = scan_adapter::get_scan(state.job_queue.as_ref(), &scan_id).await?;
    authorize_scan(&job, &auth)?;
    let (ticket, expires_at) = state.stream_tickets.issue(&scan_id, &auth).await?;
    Ok(Json(StreamTicketResponse {
        websocket_url: format!("/api/v1/scan/{scan_id}/stream?ticket={ticket}"),
        ticket,
        expires_at,
    }))
}

/// WebSocket endpoint for scan progress
///
/// Streams real-time progress updates for a specific scan
#[utoipa::path(
    get,
    path = "/api/v1/scan/{id}/stream",
    tag = "scans",
    params(
        ("id" = String, Path, description = "Scan ID")
    ),
    responses(
        (status = 101, description = "WebSocket connection established"),
        (status = 400, description = "Not a WebSocket upgrade request (error code `INVALID_WEBSOCKET_UPGRADE`)", body = ApiErrorResponse),
        (status = 404, description = "Scan not found", body = ApiErrorResponse),
        (status = 500, description = "The stored scan job could not be read (error code `INTERNAL_ERROR`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = []),
        ("stream_ticket" = [])
    )
)]
pub async fn websocket_handler(
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    Path(scan_id): Path<String>,
    State(state): State<Arc<AppState>>,
    auth: Option<Extension<AuthExtension>>,
    RawQuery(query): RawQuery,
) -> Response {
    let ws = match ws {
        Ok(ws) => ws,
        Err(rejection) => return ApiError::from(rejection).into_response(),
    };
    let auth = match auth {
        Some(Extension(auth)) => auth,
        None => {
            let ticket = query
                .as_deref()
                .and_then(|query| {
                    url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "ticket")
                })
                .map(|(_, value)| value.into_owned());
            let Some(ticket) = ticket else {
                return ApiError::Unauthorized("Missing stream ticket".to_string()).into_response();
            };
            let auth = match state.stream_tickets.consume(&ticket, &scan_id).await {
                Ok(auth) => auth,
                Err(error) => return error.into_response(),
            };
            // A ticket outlives neither the revocation nor the expiry of the
            // credential that requested it.
            if !state.credential_store.is_key_usable(&auth.key_id).await {
                #[rustfmt::skip]
                tracing::warn!(event_name = "security.stream_ticket.rejected", reason = "credential_unusable", outcome = "denied", "Stream ticket refused: its credential was revoked or expired");
                return ApiError::Unauthorized(
                    "Stream ticket credential is no longer valid".to_string(),
                )
                .into_response();
            }
            auth
        }
    };
    // Subscribe before reading the job: a terminal update published between
    // the lookup and the upgrade must still reach the stream.
    let progress_rx = state.progress_tx.subscribe();
    match scan_adapter::get_scan(state.job_queue.as_ref(), &scan_id).await {
        Ok(job) if authorize_scan(&job, &auth).is_ok() => {
            let progress_rx = match finished_scan_progress(&job) {
                // A scan that already finished will never broadcast again;
                // replay its outcome so the stream reports it and closes.
                Some(message) => replay_progress(message),
                None if state.config.local_executor => progress_rx,
                // External workers run the scan, so this process never
                // broadcasts its progress: follow the job in the queue.
                None => relay_queue_progress(Arc::clone(&state.job_queue), scan_id.clone()),
            };
            let ping_interval_seconds = state.config.ws_ping_interval_seconds;

            let span = Span::current();
            ws.on_upgrade(move |socket| {
                scan_websocket_stream(socket, scan_id, progress_rx, ping_interval_seconds)
                    .instrument(span)
            })
        }
        Ok(_) => ApiError::NotFound("Scan not found".to_string()).into_response(),
        Err(error) => error.into_response(),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::ApiConfig;
    use crate::api::jobs::{InMemoryJobQueue, JobQueue, ScanExecutor};
    use crate::api::middleware::rate_limit::PerKeyRateLimiter;
    use crate::api::models::request::ScanOptions;
    use crate::api::state::ApiStats;
    use async_trait::async_trait;
    use axum::{Router, http::StatusCode, middleware as axum_middleware, routing::get};
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio::sync::{RwLock, oneshot};
    use tokio_tungstenite::{connect_async, tungstenite::Error as WsError};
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

    fn build_state() -> Arc<AppState> {
        build_state_with_queue(Arc::new(InMemoryJobQueue::new(1000)))
    }

    fn build_state_with_queue(job_queue: Arc<dyn JobQueue>) -> Arc<AppState> {
        build_state_with_queue_and_webhook_secret(job_queue, Some(vec![b'x'; 32]), false)
    }

    fn build_state_with_queue_and_webhook_secret(
        job_queue: Arc<dyn JobQueue>,
        webhook_secret: Option<Vec<u8>>,
        allow_loopback_webhooks: bool,
    ) -> Arc<AppState> {
        let config = Arc::new(ApiConfig::default());
        let executor = Arc::new(
            ScanExecutor::new(job_queue.clone(), 1)
                .with_webhook_signing_secret(webhook_secret)
                .with_allow_loopback_webhooks(allow_loopback_webhooks),
        );

        Arc::new(AppState {
            credential_store: crate::api::config::ApiCredentialStore::new(&config),
            config,
            job_queue,
            progress_tx: executor.progress_broadcaster(),
            executor,
            start_time: Instant::now(),
            stats: Arc::new(RwLock::new(ApiStats::default())),
            rate_limiter: Arc::new(PerKeyRateLimiter::new(100)),
            auth_throttle: Arc::new(crate::api::middleware::AuthFailureThrottle::new(10, 300)),
            db_pool: None,
            policy_dir: None,
            stream_tickets: Arc::new(crate::api::ws::tickets::StreamTicketManager::new().unwrap()),
            results_store: None,
        })
    }

    fn test_auth() -> Extension<AuthExtension> {
        Extension(AuthExtension {
            permission: Permission::User,
            key_id: "test-key".to_string(),
            principal_id: "test-principal".to_string(),
            tenant_id: None,
        })
    }

    #[test]
    fn scan_request_fingerprint_serialization_failure_is_safely_mapped() {
        struct FailingSerialize;

        impl serde::Serialize for FailingSerialize {
            fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom("private serialization detail"))
            }
        }

        let error = serialize_scan_request_fingerprint(&FailingSerialize)
            .expect_err("failed serialization should become an internal diagnostic");

        assert!(matches!(error, ApiError::Internal(_)));
        assert!(!error.to_string().contains("private serialization detail"));
    }

    #[test]
    fn scan_results_serialization_failure_is_safely_mapped() {
        struct FailingSerialize;

        impl serde::Serialize for FailingSerialize {
            fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom("private result detail"))
            }
        }

        let error = serialize_scan_results(&FailingSerialize)
            .expect_err("failed result serialization should map to an internal diagnostic");

        assert!(matches!(error, ApiError::Internal(_)));
        assert!(!error.to_string().contains("private result detail"));
    }

    #[test]
    fn scan_ownership_requires_matching_tenant() {
        let job = ScanJob::new_owned(
            "example.com:443".to_string(),
            ScanOptions::full(),
            None,
            "principal".to_string(),
            "key".to_string(),
            Some("tenant-a".to_string()),
        );
        let same_tenant = AuthExtension {
            permission: Permission::User,
            key_id: "key-2".to_string(),
            principal_id: "principal".to_string(),
            tenant_id: Some("tenant-a".to_string()),
        };
        assert!(authorize_scan(&job, &same_tenant).is_ok());

        let admin = AuthExtension {
            permission: Permission::Admin,
            principal_id: "administrator".to_string(),
            tenant_id: Some("different-tenant".to_string()),
            ..same_tenant.clone()
        };
        assert!(authorize_scan(&job, &admin).is_ok());

        let other_tenant = AuthExtension {
            tenant_id: Some("tenant-b".to_string()),
            ..same_tenant
        };
        assert!(matches!(
            authorize_scan(&job, &other_tenant),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn idempotency_key_validates_header_count_and_value() {
        assert_eq!(idempotency_key(&HeaderMap::new()).unwrap(), None);

        let mut headers = HeaderMap::new();
        headers.insert("Idempotency-Key", "request-123".parse().unwrap());
        assert_eq!(
            idempotency_key(&headers).unwrap(),
            Some("request-123".to_string())
        );

        headers.append("Idempotency-Key", "second".parse().unwrap());
        assert!(matches!(
            idempotency_key(&headers),
            Err(ApiError::BadRequest(message)) if message == "Duplicate Idempotency-Key header"
        ));

        let mut headers = HeaderMap::new();
        headers.insert("Idempotency-Key", "".parse().unwrap());
        assert!(matches!(
            idempotency_key(&headers),
            Err(ApiError::BadRequest(message)) if message.starts_with("Idempotency-Key must contain")
        ));

        let mut headers = HeaderMap::new();
        headers.insert("Idempotency-Key", "k".repeat(129).parse().unwrap());
        assert!(matches!(
            idempotency_key(&headers),
            Err(ApiError::BadRequest(message)) if message.starts_with("Idempotency-Key must contain")
        ));

        let mut headers = HeaderMap::new();
        headers.insert(
            "Idempotency-Key",
            axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert!(matches!(
            idempotency_key(&headers),
            Err(ApiError::BadRequest(message)) if message == "Invalid Idempotency-Key header"
        ));
    }

    fn valid_hostname_253() -> String {
        format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        )
    }

    fn scan_request(target: impl Into<String>, options: Option<ScanOptions>) -> ScanRequest {
        ScanRequest {
            target: target.into(),
            options,
            webhook_url: None,
        }
    }

    #[tokio::test]
    async fn test_create_scan_empty_target() {
        let state = build_state();
        let request = scan_request("", Some(ScanOptions::default()));

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("empty target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_target_too_long() {
        let state = build_state();
        let request = scan_request("a".repeat(256), Some(ScanOptions::default()));

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("too long target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_allows_max_hostname_with_port() {
        let state = build_state();
        let request = scan_request(
            format!("{}:443", valid_hostname_253()),
            Some(ScanOptions::full()),
        );

        let (_, Json(response)) = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect("max hostname with port should succeed");
        assert!(response.target.ends_with(":443"));
    }

    #[tokio::test]
    async fn test_create_scan_canonicalizes_ipv6_target_without_port() {
        let state = build_state();
        let request = scan_request("2001:4860:4860::8888", Some(ScanOptions::full()));

        let (_, Json(response)) = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect("public IPv6 target without port should succeed");

        assert_eq!(response.target, "[2001:4860:4860::8888]:443");
    }

    #[tokio::test]
    async fn test_create_scan_admits_private_ip_inside_worker_allowed_cidrs() {
        let base =
            Arc::try_unwrap(build_state()).unwrap_or_else(|_| panic!("fresh state has one owner"));
        let state = Arc::new(AppState {
            config: Arc::new(ApiConfig {
                worker_allowed_cidrs: vec!["10.20.0.0/16".parse().unwrap()],
                ..ApiConfig::default()
            }),
            ..base
        });

        let (_, Json(response)) = create_scan(
            State(state.clone()),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(scan_request("10.20.1.5:8443", Some(ScanOptions::full()))),
        )
        .await
        .expect("an IP literal inside worker_allowed_cidrs should be queued");
        assert_eq!(response.target, "10.20.1.5:8443");

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(scan_request("10.30.0.1", Some(ScanOptions::full()))),
        )
        .await
        .expect_err("an IP literal outside worker_allowed_cidrs should be refused");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_judges_hostnames_on_their_resolved_addresses() {
        let base =
            Arc::try_unwrap(build_state()).unwrap_or_else(|_| panic!("fresh state has one owner"));
        let state = Arc::new(AppState {
            config: Arc::new(ApiConfig {
                worker_allowed_cidrs: vec!["10.20.0.0/16".parse().unwrap()],
                ..ApiConfig::default()
            }),
            ..base
        });

        // `localhost` resolves to loopback, outside the scope, so it gets the
        // 400 the IP literal 127.0.0.1 gets instead of a queued job.
        for target in ["localhost:8443", "127.0.0.1:8443"] {
            let err = create_scan(
                State(state.clone()),
                test_auth(),
                HeaderMap::new(),
                ValidatedJson(scan_request(target, Some(ScanOptions::full()))),
            )
            .await
            .expect_err("a target resolving outside the scope should be refused");
            assert!(matches!(err, ApiError::BadRequest(_)), "{target}: {err:?}");
        }
    }

    #[tokio::test]
    async fn test_get_scan_status_not_found() {
        let state = build_state();
        let err = get_scan_status(State(state), test_auth(), Path("missing".to_string()))
            .await
            .expect_err("missing job should fail");
        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_get_scan_results_not_completed() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let err = get_scan_results(State(state), test_auth(), Path(id))
            .await
            .expect_err("not completed should fail");
        assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(err.error_code(), "SCAN_NOT_COMPLETED");
    }

    #[tokio::test]
    async fn test_get_scan_results_reports_failed_and_cancelled_outcomes() {
        for (outcome, expected_code, expected_message) in [
            (
                "running",
                "SCAN_NOT_COMPLETED",
                "Scan is not completed yet (status: Running)",
            ),
            ("failed", "SCAN_FAILED", "Scan failed, no results available"),
            ("cancelled", "SCAN_CANCELLED", "Scan was cancelled"),
        ] {
            let state = build_state();
            let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
            job.principal_id = "test-principal".to_string();
            match outcome {
                "running" => job.mark_started(),
                "failed" => job.mark_failed("private diagnostic details"),
                "cancelled" => job.mark_cancelled(),
                _ => unreachable!("test case must define a known terminal outcome"),
            }
            let id = job.id.clone();
            state
                .job_queue
                .enqueue(job)
                .await
                .expect("enqueue should succeed");

            let error = get_scan_results(State(state), test_auth(), Path(id))
                .await
                .expect_err("terminal scan outcomes do not have results");
            assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
            assert_eq!(error.error_code(), expected_code);
            assert_eq!(error.to_string(), expected_message);
        }
    }

    #[tokio::test]
    async fn test_get_scan_results_returns_completed_results() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        job.mark_completed(crate::scanner::ScanResults::default());
        let expected = serde_json::to_value(crate::scanner::ScanResults::default()).unwrap();
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let Json(results) = get_scan_results(State(state), test_auth(), Path(id))
            .await
            .expect("completed scan results should be returned");

        assert_eq!(results, expected);
    }

    #[tokio::test]
    async fn get_scan_results_findings_name_their_endpoint_like_cli_json() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let scan = crate::scanner::ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "no memory leak".to_string(),
                cve: None,
                cwe: None,
                severity: crate::vulnerabilities::Severity::Info,
            }],
            scan_metadata: crate::scanner::ScanMetadata {
                scanned_ip: Some("192.0.2.9".parse().unwrap()),
                ..Default::default()
            },
            ..Default::default()
        };
        let expected: serde_json::Value =
            serde_json::from_str(&crate::output::json::generate_json(&scan, false).unwrap())
                .unwrap();
        job.mark_completed(scan);
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let Json(results) = get_scan_results(State(state), test_auth(), Path(id))
            .await
            .expect("completed scan results should be returned");

        assert_eq!(results, expected);
        let evidence = &results["vulnerabilities"][0]["evidence"];
        assert_eq!(evidence["affected_ip"], "192.0.2.9");
        assert_eq!(evidence["port"], 443);
        assert_eq!(evidence["sni"], "example.com");
    }

    #[tokio::test]
    async fn test_get_scan_results_reports_missing_completed_payload() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        job.mark_completed(crate::scanner::ScanResults::default());
        job.results = None;
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let error = get_scan_results(State(state), test_auth(), Path(id))
            .await
            .expect_err("completed jobs without payloads are internal errors");

        assert!(matches!(&error, ApiError::Internal(_)));
        assert!(!error.to_string().contains("example.com"));
    }

    #[tokio::test]
    async fn test_cancel_scan_returns_not_found_for_missing_job() {
        let state = build_state();

        let err = cancel_scan(State(state), test_auth(), Path("missing".to_string()))
            .await
            .expect_err("missing scan should fail");
        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_cancel_scan_returns_conflict_for_completed_job() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        job.mark_completed(crate::scanner::ScanResults::default());
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let err = cancel_scan(State(state), test_auth(), Path(id))
            .await
            .expect_err("completed scan should not be cancellable");
        assert_eq!(err.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(err.error_code(), "SCAN_ALREADY_FINISHED");
    }

    #[tokio::test]
    async fn test_cancel_scan_cancels_queued_job() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let Json(response) = cancel_scan(State(state.clone()), test_auth(), Path(id.clone()))
            .await
            .expect("queued scan should be cancelled");

        assert_eq!(response.message, "Scan cancelled successfully");
        assert_eq!(response.scan_id, id);
        assert_eq!(
            state
                .job_queue
                .get_job(&id)
                .await
                .expect("job lookup should succeed")
                .expect("job should remain available")
                .status,
            ScanStatus::Cancelled
        );
    }

    #[tokio::test]
    async fn cancel_scan_maps_queue_failures_to_safe_internal_errors() {
        let queue = InMemoryJobQueue::new(1000);
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        queue.enqueue(job).await.unwrap();
        let state = build_state_with_queue(Arc::new(FailingCancelJobQueue(queue)));

        let error = cancel_scan(State(state), test_auth(), Path(id))
            .await
            .expect_err("queue cancellation errors should be mapped");

        assert!(matches!(error, ApiError::Internal(_)));
        assert!(!error.to_string().contains("secret backend failure"));
    }

    #[tokio::test]
    async fn cancel_scan_logs_safe_cancellation_event() {
        use tracing::instrument::WithSubscriber;

        let state = build_state();
        let mut job = ScanJob::new("private.example:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(output.clone())
            .finish();

        async {
            let Json(response) = cancel_scan(State(state), test_auth(), Path(id))
                .await
                .expect("queued scan should be cancelled");
            assert_eq!(response.message, "Scan cancelled successfully");
        }
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await;

        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("scan.request.cancelled"), "{logs}");
        assert!(logs.contains("\"outcome\":\"cancelled\""), "{logs}");
        assert!(!logs.contains("private.example"), "{logs}");
    }

    struct CancellationRaceQueue(ScanJob);

    #[async_trait]
    impl JobQueue for CancellationRaceQueue {
        async fn enqueue(&self, _job: ScanJob) -> crate::Result<String> {
            unreachable!()
        }

        async fn dequeue(&self) -> crate::Result<Option<ScanJob>> {
            unreachable!()
        }

        async fn get_job(&self, _id: &str) -> crate::Result<Option<ScanJob>> {
            Ok(Some(self.0.clone()))
        }

        async fn update_job(&self, _job: &ScanJob) -> crate::Result<()> {
            unreachable!()
        }

        async fn update_job_preserving_cancelled(
            &self,
            _job: &ScanJob,
        ) -> crate::Result<crate::api::jobs::JobUpdate> {
            unreachable!()
        }

        async fn cancel_job(&self, _id: &str) -> crate::Result<bool> {
            Ok(false)
        }

        async fn queue_length(&self) -> crate::Result<usize> {
            unreachable!()
        }

        async fn list_jobs(&self) -> crate::Result<Vec<ScanJob>> {
            unreachable!()
        }

        async fn active_jobs_count(&self) -> crate::Result<usize> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn test_cancel_scan_reports_race_when_job_cannot_be_cancelled() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        let state = build_state_with_queue(Arc::new(CancellationRaceQueue(job)));

        let error = cancel_scan(State(state), test_auth(), Path(id))
            .await
            .expect_err("queue cancellation race should be reported");

        assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
        assert_eq!(error.error_code(), "SCAN_ALREADY_FINISHED");
    }

    #[tokio::test]
    async fn test_create_stream_ticket_returns_scan_scoped_ticket() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let Json(response) =
            create_stream_ticket(State(state.clone()), test_auth(), Path(id.clone()))
                .await
                .expect("owner should receive a stream ticket");

        assert!(
            response
                .websocket_url
                .starts_with(&format!("/api/v1/scan/{id}/stream?ticket="))
        );
        assert!(
            state
                .stream_tickets
                .consume(&response.ticket, &id)
                .await
                .is_ok()
        );
        assert!(
            state
                .stream_tickets
                .consume(&response.ticket, &id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn stream_routes_hide_scans_owned_by_another_principal() {
        let state = build_state();
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "different-principal".to_string();
        let id = job.id.clone();
        state
            .job_queue
            .enqueue(job)
            .await
            .expect("enqueue should succeed");

        let ticket_error =
            create_stream_ticket(State(state.clone()), test_auth(), Path(id.clone()))
                .await
                .expect_err("another principal must not obtain a stream ticket");
        assert!(matches!(ticket_error, ApiError::NotFound(_)));

        let (base_url, shutdown) = start_ws_test_server(state, true).await;
        let websocket_error = connect_async(format!("{base_url}/{id}/stream"))
            .await
            .expect_err("another principal must not attach to scan progress");
        match websocket_error {
            WsError::Http(response) => assert_eq!(response.status(), StatusCode::NOT_FOUND),
            other => panic!("unexpected websocket error: {other}"),
        }
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_create_scan_defaults_missing_options_to_full_scan() {
        let state = build_state();
        let request = scan_request("example.com", None);

        let (_, Json(response)) = create_scan(
            State(state.clone()),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect("request should succeed");
        let job = state
            .job_queue
            .get_job(&response.scan_id)
            .await
            .expect("job lookup should succeed")
            .expect("job should exist");

        assert!(job.options.full_scan);
        assert!(job.options.analyze_certificates);
    }

    #[cfg(feature = "otel")]
    #[tokio::test]
    async fn create_scan_propagates_active_trace_context_into_background_job() {
        use tracing::instrument::{Instrument, WithSubscriber};
        use tracing_subscriber::prelude::*;

        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(crate::test_tracing::otel_tracer()));
        let state = build_state();
        let request = scan_request("example.com", Some(ScanOptions::full()));
        let (_, Json(response)) = async {
            create_scan(
                State(state.clone()),
                test_auth(),
                HeaderMap::new(),
                ValidatedJson(request),
            )
            .instrument(tracing::info_span!("http.request"))
            .await
        }
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await
        .expect("valid scan should be queued");
        let job = state
            .job_queue
            .get_job(&response.scan_id)
            .await
            .expect("job lookup should succeed")
            .expect("queued job should exist");

        let traceparent = job
            .traceparent
            .as_deref()
            .expect("active request context should be propagated");
        assert!(crate::telemetry::context_from_traceparent(traceparent).is_some());
    }

    #[tokio::test]
    async fn create_scan_logs_safe_queued_event() {
        use tracing::instrument::WithSubscriber;

        let state = build_state();
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let request = scan_request("example.com", Some(ScanOptions::full()));
        let mut headers = HeaderMap::new();
        headers.insert("Idempotency-Key", "scan-request-123".parse().unwrap());

        let (_, Json(response)) = async {
            create_scan(State(state), test_auth(), headers, ValidatedJson(request))
                .await
                .expect("valid scan should be queued")
        }
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await;

        assert_eq!(response.status, ScanStatus::Queued);
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("scan.request.queued"), "{logs}");
        assert!(logs.contains("\"outcome\":\"queued\""), "{logs}");
        assert!(logs.contains("\"duration_ms\":"), "{logs}");
        assert!(!logs.contains("example.com"), "{logs}");
        assert!(!logs.contains("scan-request-123"), "{logs}");
    }

    #[tokio::test]
    async fn test_create_scan_rejects_explicit_empty_options() {
        let state = build_state();
        let request = scan_request("example.com", Some(ScanOptions::default()));

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("empty options should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_rejects_conflicting_ip_family_options() {
        let state = build_state();
        let request = scan_request(
            "example.com",
            Some(ScanOptions {
                test_protocols: true,
                ipv4_only: true,
                ipv6_only: true,
                ..Default::default()
            }),
        );

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("conflicting IP family options should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_rejects_zero_timeout() {
        let state = build_state();
        let request = scan_request(
            "example.com",
            Some(ScanOptions {
                test_protocols: true,
                timeout_seconds: 0,
                ..Default::default()
            }),
        );

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("zero timeout should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_rejects_private_ip_override() {
        let state = build_state();
        let request = scan_request(
            "example.com",
            Some(ScanOptions {
                test_protocols: true,
                ip: Some("127.0.0.1".to_string()),
                ..Default::default()
            }),
        );

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("private IP override should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_rejects_malformed_ip_override() {
        let state = build_state();
        let request = scan_request(
            "example.com",
            Some(ScanOptions {
                test_protocols: true,
                ip: Some("not-an-ip".to_string()),
                ..Default::default()
            }),
        );

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("malformed IP override should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_scan_rejects_invalid_webhook_url() {
        let state = build_state();
        let request = ScanRequest {
            target: "example.com".to_string(),
            options: Some(ScanOptions {
                test_protocols: true,
                ..Default::default()
            }),
            webhook_url: Some("https://localhost/callback".to_string()),
        };

        let err = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("private webhook target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    fn loopback_webhook_request(webhook_url: &str) -> ScanRequest {
        ScanRequest {
            target: "example.com".to_string(),
            options: Some(ScanOptions {
                test_protocols: true,
                ..Default::default()
            }),
            webhook_url: Some(webhook_url.to_string()),
        }
    }

    #[tokio::test]
    async fn create_scan_rejects_loopback_webhooks_unless_the_server_opts_in() {
        // A User key must not be able to aim signed webhook POSTs at loopback
        // services (SSRF) on a server that has a signing secret configured.
        for url in ["http://127.0.0.1:6379/", "http://[::1]:8080/hook"] {
            let err = create_scan(
                State(build_state()),
                test_auth(),
                HeaderMap::new(),
                ValidatedJson(loopback_webhook_request(url)),
            )
            .await
            .expect_err("loopback webhooks are rejected by default");
            assert!(matches!(err, ApiError::BadRequest(_)), "{url}");
        }

        let opted_in = build_state_with_queue_and_webhook_secret(
            Arc::new(InMemoryJobQueue::new(1000)),
            Some(vec![b'x'; 32]),
            true,
        );
        let (status, _) = create_scan(
            State(opted_in),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(loopback_webhook_request("http://127.0.0.1:8080/hook")),
        )
        .await
        .expect("allow_loopback_webhooks accepts loopback literals");
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn test_create_scan_requires_signing_secret_for_valid_webhook() {
        let state = build_state_with_queue_and_webhook_secret(
            Arc::new(InMemoryJobQueue::new(1000)),
            None,
            false,
        );
        let request = ScanRequest {
            target: "example.com".to_string(),
            options: Some(ScanOptions {
                test_protocols: true,
                ..Default::default()
            }),
            webhook_url: Some("https://8.8.8.8/callback".to_string()),
        };

        let error = create_scan(
            State(state),
            test_auth(),
            HeaderMap::new(),
            ValidatedJson(request),
        )
        .await
        .expect_err("webhooks require a configured signing secret");

        assert!(matches!(error, ApiError::ServiceUnavailable(_)));
    }

    #[tokio::test]
    async fn create_scan_accepts_signed_webhook_and_idempotency_key() {
        let state = build_state();
        let request = ScanRequest {
            target: "example.com".to_string(),
            options: Some(ScanOptions {
                test_protocols: true,
                ..Default::default()
            }),
            webhook_url: Some("https://8.8.8.8/callback".to_string()),
        };
        let mut headers = HeaderMap::new();
        headers.insert("Idempotency-Key", "scan-with-webhook".parse().unwrap());

        let (status, Json(response)) = create_scan(
            State(state.clone()),
            test_auth(),
            headers,
            ValidatedJson(request),
        )
        .await
        .expect("a valid signed webhook scan should be queued");
        let job = state
            .job_queue
            .get_job(&response.scan_id)
            .await
            .expect("job lookup should succeed")
            .expect("queued scan should exist");

        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(job.idempotency_key.as_deref(), Some("scan-with-webhook"));
        assert!(job.request_fingerprint.is_some());
        assert_eq!(job.webhook_url.as_deref(), Some("https://8.8.8.8/callback"));
    }

    struct FailingGetJobQueue;

    #[async_trait]
    impl JobQueue for FailingGetJobQueue {
        async fn enqueue(&self, _job: ScanJob) -> crate::Result<String> {
            panic!("enqueue should not be called")
        }

        async fn dequeue(&self) -> crate::Result<Option<ScanJob>> {
            panic!("dequeue should not be called")
        }

        async fn get_job(&self, _id: &str) -> crate::Result<Option<ScanJob>> {
            Err(crate::TlsError::Other("queue backend failed".to_string()))
        }

        async fn update_job(&self, _job: &ScanJob) -> crate::Result<()> {
            panic!("update_job should not be called")
        }

        async fn update_job_preserving_cancelled(
            &self,
            _job: &ScanJob,
        ) -> crate::Result<crate::api::jobs::JobUpdate> {
            panic!("update_job_preserving_cancelled should not be called")
        }

        async fn cancel_job(&self, _id: &str) -> crate::Result<bool> {
            panic!("cancel_job should not be called")
        }

        async fn queue_length(&self) -> crate::Result<usize> {
            panic!("queue_length should not be called")
        }

        async fn list_jobs(&self) -> crate::Result<Vec<ScanJob>> {
            panic!("list_jobs should not be called")
        }

        async fn active_jobs_count(&self) -> crate::Result<usize> {
            panic!("active_jobs_count should not be called")
        }
    }

    struct FailingCancelJobQueue(InMemoryJobQueue);

    #[async_trait]
    impl JobQueue for FailingCancelJobQueue {
        async fn enqueue(&self, job: ScanJob) -> crate::Result<String> {
            self.0.enqueue(job).await
        }

        async fn dequeue(&self) -> crate::Result<Option<ScanJob>> {
            self.0.dequeue().await
        }

        async fn get_job(&self, id: &str) -> crate::Result<Option<ScanJob>> {
            self.0.get_job(id).await
        }

        async fn update_job(&self, job: &ScanJob) -> crate::Result<()> {
            self.0.update_job(job).await
        }

        async fn update_job_preserving_cancelled(
            &self,
            job: &ScanJob,
        ) -> crate::Result<crate::api::jobs::JobUpdate> {
            self.0.update_job_preserving_cancelled(job).await
        }

        async fn cancel_job(&self, _id: &str) -> crate::Result<bool> {
            Err(crate::TlsError::Other("secret backend failure".to_string()))
        }

        async fn queue_length(&self) -> crate::Result<usize> {
            self.0.queue_length().await
        }

        async fn list_jobs(&self) -> crate::Result<Vec<ScanJob>> {
            self.0.list_jobs().await
        }

        async fn active_jobs_count(&self) -> crate::Result<usize> {
            self.0.active_jobs_count().await
        }
    }

    async fn start_ws_test_server(
        state: Arc<AppState>,
        with_auth: bool,
    ) -> (String, oneshot::Sender<()>) {
        let app = Router::new()
            .route("/api/v1/scan/{id}/stream", get(websocket_handler))
            .with_state(state);
        let app = if with_auth {
            app.layer(Extension(test_auth().0))
        } else {
            app
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("address should resolve");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let server = axum::serve(listener, app).with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        });

        tokio::spawn(async move {
            let _ = server.await;
        });

        (format!("ws://{}/api/v1/scan", addr), shutdown_tx)
    }

    async fn start_ticket_ws_test_server(state: Arc<AppState>) -> (String, oneshot::Sender<()>) {
        let app = Router::new()
            .route("/api/v1/scan/{id}/stream", get(websocket_handler))
            .layer(axum_middleware::from_fn_with_state(
                state.credential_store.clone(),
                crate::api::middleware::authenticate,
            ))
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("address should resolve");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server = axum::serve(listener, app).with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        });
        tokio::spawn(async move {
            let _ = server.await;
        });

        (format!("ws://{}/api/v1/scan", addr), shutdown_tx)
    }

    async fn register_ticket_credential(state: &AppState, key_id: &str, permission: Permission) {
        state
            .credential_store
            .insert(crate::api::config::ApiCredential::from_secret(
                key_id.to_string(),
                &format!("{key_id}-secret-value"),
                format!("{key_id}-principal"),
                None,
                permission,
            ))
            .await
            .expect("test credential should register");
    }

    #[tokio::test]
    async fn test_websocket_ticket_of_a_revoked_credential_is_refused() {
        let state = build_state();
        register_ticket_credential(&state, "test-key", Permission::User).await;
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let scan_id = job.id.clone();
        state.job_queue.enqueue(job).await.unwrap();
        let (ticket, _) = state
            .stream_tickets
            .issue(&scan_id, &test_auth().0)
            .await
            .unwrap();
        state.credential_store.revoke("test-key").await.unwrap();
        let (base_url, shutdown) = start_ticket_ws_test_server(state).await;

        let error = connect_async(format!("{base_url}/{scan_id}/stream?ticket={ticket}"))
            .await
            .expect_err("a ticket must not outlive its revoked credential");
        match error {
            WsError::Http(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
            other => panic!("unexpected websocket error: {other}"),
        }

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_ticket_is_accepted_once() {
        let state = build_state();
        register_ticket_credential(&state, "test-key", Permission::User).await;
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let scan_id = job.id.clone();
        state.job_queue.enqueue(job).await.unwrap();
        let (ticket, _) = state
            .stream_tickets
            .issue(&scan_id, &test_auth().0)
            .await
            .unwrap();
        let (base_url, shutdown) = start_ticket_ws_test_server(state).await;
        let url = format!("{base_url}/{scan_id}/stream?ticket={ticket}");

        let (mut websocket, _) = connect_async(&url).await.expect("ticket should connect");
        websocket.close(None).await.unwrap();
        let replay = connect_async(&url)
            .await
            .expect_err("used ticket should be rejected");
        match replay {
            WsError::Http(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
            other => panic!("unexpected websocket error: {other}"),
        }

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_admin_ticket_streams_another_principals_scan() {
        let state = build_state();
        register_ticket_credential(&state, "admin-key", Permission::Admin).await;
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "scan-owner".to_string();
        let scan_id = job.id.clone();
        state.job_queue.enqueue(job).await.unwrap();
        let admin = AuthExtension {
            permission: Permission::Admin,
            key_id: "admin-key".to_string(),
            principal_id: "admin-principal".to_string(),
            tenant_id: None,
        };
        let (ticket, _) = state.stream_tickets.issue(&scan_id, &admin).await.unwrap();
        let (base_url, shutdown) = start_ticket_ws_test_server(state).await;
        let url = format!("{base_url}/{scan_id}/stream?ticket={ticket}");

        let (mut websocket, _) = connect_async(&url)
            .await
            .expect("an administrator ticket should stream any scan");
        websocket.close(None).await.unwrap();

        let _ = shutdown.send(());
    }

    /// A stream opened after the scan already finished (or finishing between
    /// the lookup and the subscription) used to stay open forever with only
    /// pings: the terminal broadcast had already gone out. The stream must
    /// replay the terminal state and close.
    #[tokio::test]
    async fn test_websocket_for_a_finished_scan_reports_the_outcome_and_closes() {
        let state = build_state();
        let (base_url, shutdown) = start_ws_test_server(state.clone(), true).await;
        let mut completed = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        completed.mark_completed(crate::scanner::ScanResults::default());
        let mut failed = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        failed.mark_failed("handshake refused");
        let mut cancelled = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        cancelled.update_progress(40, "Scanning".to_string());
        cancelled.mark_cancelled();
        for (mut job, msg_type, progress, details) in [
            (completed, "completed", 100, None),
            (failed, "failed", 0, Some("handshake refused")),
            (cancelled, "cancelled", 40, None),
        ] {
            job.principal_id = "test-principal".to_string();
            let scan_id = job.id.clone();
            state.job_queue.enqueue(job).await.unwrap();
            let (mut websocket, _) = connect_async(format!("{base_url}/{scan_id}/stream"))
                .await
                .expect("finished scan should still stream");
            let mut texts = Vec::new();
            let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while let Some(message) = futures::StreamExt::next(&mut websocket).await {
                    match message.expect("frame should decode") {
                        tokio_tungstenite::tungstenite::Message::Text(text) => {
                            texts.push(serde_json::from_str::<serde_json::Value>(&text).unwrap())
                        }
                        tokio_tungstenite::tungstenite::Message::Close(_) => return true,
                        _ => {}
                    }
                }
                false
            })
            .await
            .expect("a finished scan's stream must close instead of idling");
            assert!(closed, "{msg_type}: server should send a close frame");
            assert_eq!(texts.len(), 2, "{msg_type}: {texts:?}");
            assert_eq!(texts[0]["type"], "connected");
            assert_eq!(texts[1]["msg_type"], msg_type);
            assert_eq!(texts[1]["scan_id"], scan_id.as_str());
            assert_eq!(texts[1]["progress"], progress);
            assert_eq!(texts[1]["details"].as_str(), details);
            // The replayed completion says whether the scan is incomplete.
            assert_eq!(
                texts[1]["incomplete"].as_bool(),
                (msg_type == "completed").then_some(false),
                "{msg_type}"
            );
        }

        let _ = shutdown.send(());
    }

    /// With `local_executor = false` external workers run the scans, so this
    /// process never broadcasts their progress: the stream used to show only
    /// `connected` and pings forever. It now follows the job in the queue.
    #[tokio::test]
    async fn test_websocket_without_local_executor_follows_the_job_in_the_queue() {
        let queue: Arc<dyn JobQueue> = Arc::new(InMemoryJobQueue::new(10));
        let mut state = build_state_with_queue(queue.clone());
        let config = ApiConfig {
            local_executor: false,
            ..ApiConfig::default()
        };
        Arc::get_mut(&mut state).unwrap().config = Arc::new(config);
        let (base_url, shutdown) = start_ws_test_server(state, true).await;
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        job.principal_id = "test-principal".to_string();
        let scan_id = job.id.clone();
        queue.enqueue(job.clone()).await.unwrap();

        let (mut websocket, _) = connect_async(format!("{base_url}/{scan_id}/stream"))
            .await
            .expect("queued scan should stream");
        let mut next_text = async || loop {
            let frame = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                futures::StreamExt::next(&mut websocket),
            )
            .await
            .expect("the stream must keep reporting the worker's progress")
            .expect("stream should stay open")
            .expect("frame should decode");
            match frame {
                tokio_tungstenite::tungstenite::Message::Text(text) => {
                    break Some(serde_json::from_str::<serde_json::Value>(&text).unwrap());
                }
                tokio_tungstenite::tungstenite::Message::Close(_) => break None,
                _ => {}
            }
        };
        assert_eq!(next_text().await.unwrap()["type"], "connected");
        let queued = next_text().await.unwrap();
        assert_eq!(queued["msg_type"], "progress");
        assert_eq!(queued["stage"], "queued");

        job.mark_started();
        job.update_progress(40, "Scanning".to_string());
        queue.update_job(&job).await.unwrap();
        let running = next_text().await.unwrap();
        assert_eq!(running["progress"], 40);
        assert_eq!(running["stage"], "Scanning");

        // A failed attempt waiting out its backoff says when the next starts,
        // as `GET /api/v1/scan/{id}` does.
        let retry_at = chrono::Utc::now() + chrono::Duration::seconds(10);
        job.schedule_retry("connection refused", retry_at);
        queue.update_job(&job).await.unwrap();
        let retrying = next_text().await.unwrap();
        assert_eq!(retrying["stage"], "retrying");
        assert_eq!(retrying["details"], "connection refused");
        assert_eq!(retrying["retry_at"], serde_json::json!(retry_at));

        job.mark_started();
        job.update_progress(40, "Scanning".to_string());
        queue.update_job(&job).await.unwrap();
        let resumed = next_text().await.unwrap();
        assert_eq!(resumed["stage"], "Scanning");
        assert!(resumed.get("retry_at").is_none(), "{resumed}");

        job.mark_completed(crate::scanner::ScanResults::default());
        queue.update_job(&job).await.unwrap();
        assert_eq!(next_text().await.unwrap()["msg_type"], "completed");
        assert!(
            next_text().await.is_none(),
            "the stream closes after the outcome"
        );

        let _ = shutdown.send(());
    }

    struct ScriptedGetJobQueue(Mutex<std::collections::VecDeque<crate::Result<Option<ScanJob>>>>);

    #[async_trait]
    impl JobQueue for ScriptedGetJobQueue {
        async fn enqueue(&self, _job: ScanJob) -> crate::Result<String> {
            unreachable!()
        }

        async fn dequeue(&self) -> crate::Result<Option<ScanJob>> {
            unreachable!()
        }

        async fn get_job(&self, _id: &str) -> crate::Result<Option<ScanJob>> {
            self.0.lock().unwrap().pop_front().expect("scripted lookup")
        }

        async fn update_job(&self, _job: &ScanJob) -> crate::Result<()> {
            unreachable!()
        }

        async fn update_job_preserving_cancelled(
            &self,
            _job: &ScanJob,
        ) -> crate::Result<crate::api::jobs::JobUpdate> {
            unreachable!()
        }

        async fn cancel_job(&self, _id: &str) -> crate::Result<bool> {
            unreachable!()
        }

        async fn queue_length(&self) -> crate::Result<usize> {
            unreachable!()
        }

        async fn list_jobs(&self) -> crate::Result<Vec<ScanJob>> {
            unreachable!()
        }

        async fn active_jobs_count(&self) -> crate::Result<usize> {
            unreachable!()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn queue_progress_relay_skips_repeats_survives_lookup_errors_and_reports_a_vanished_job()
    {
        use tracing::instrument::WithSubscriber;

        let mut running = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
        running.mark_started();
        running.update_progress(10, "Resolving".to_string());
        let scan_id = running.id.clone();
        let failure = || Err(crate::TlsError::Other("secret-dsn".to_string()));
        let queue: Arc<dyn JobQueue> = Arc::new(ScriptedGetJobQueue(Mutex::new(
            [
                failure(),
                failure(),
                Ok(Some(running.clone())),
                Ok(Some(running.clone())),
                failure(),
                Ok(Some(running)),
                Ok(None),
            ]
            .into(),
        )));
        let (tx, mut rx) = tokio::sync::broadcast::channel(16);
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(output.clone())
            .finish();

        follow_queued_scan(
            queue,
            scan_id.clone(),
            tx,
            std::time::Duration::from_secs(1),
        )
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await;

        let progress = rx.try_recv().unwrap();
        assert_eq!(
            (progress.progress, progress.stage.as_str()),
            (10, "Resolving")
        );
        let vanished = rx.try_recv().unwrap();
        assert_eq!(vanished.msg_type, "failed");
        assert_eq!(vanished.scan_id, scan_id);
        assert_eq!(vanished.details.as_deref(), Some("Scan no longer exists"));
        assert!(rx.try_recv().is_err(), "a repeated state is not resent");
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let failures = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event_name"] == "websocket.scan.status_poll.failed")
            .collect::<Vec<_>>();
        assert_eq!(failures.len(), 2, "logged once per run of failures: {logs}");
        assert_eq!(failures[0]["level"], "WARN");
        assert_eq!(failures[0]["fields"]["error_code"], "other");
        assert!(!logs.contains("secret-dsn"));
    }

    #[tokio::test]
    async fn queue_progress_relay_stops_once_the_stream_is_gone() {
        let queue: Arc<dyn JobQueue> =
            Arc::new(ScriptedGetJobQueue(Mutex::new(Default::default())));
        let (tx, rx) = tokio::sync::broadcast::channel(1);
        drop(rx);
        follow_queued_scan(
            queue,
            "gone".to_string(),
            tx.clone(),
            std::time::Duration::from_secs(1),
        )
        .await;
        // A message for a stream that closed meanwhile is dropped, not an error.
        send_progress(&tx, ProgressMessage::completed("gone"));
    }

    #[tokio::test]
    async fn test_websocket_handler_requires_ticket_when_api_key_is_absent() {
        let state = build_state();
        let (base_url, shutdown) = start_ws_test_server(state, false).await;
        let error = connect_async(format!("{base_url}/missing/stream"))
            .await
            .expect_err("a stream without an API key or ticket must be rejected");

        match error {
            WsError::Http(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
            other => panic!("unexpected websocket error: {other}"),
        }

        let _ = shutdown.send(());
    }

    /// A plain GET (no `Connection: upgrade`) to the stream route is answered
    /// with the API's JSON error body, not axum's plain-text rejection.
    #[tokio::test]
    async fn test_websocket_handler_rejects_a_plain_http_request() {
        let state = build_state();
        let (base_url, shutdown) = start_ws_test_server(state, true).await;
        let url = format!("{base_url}/missing/stream").replacen("ws://", "http://", 1);
        let response = reqwest::get(url).await.expect("request should complete");

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = response.json().await.expect("JSON error body");
        assert_eq!(body["status"], 400);
        assert_eq!(
            body["error"],
            crate::api::extract::INVALID_WEBSOCKET_UPGRADE
        );

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_handler_returns_not_found_for_missing_scan() {
        let state = build_state();
        let (base_url, shutdown) = start_ws_test_server(state, true).await;
        let err = connect_async(format!("{}/missing/stream", base_url))
            .await
            .expect_err("missing scan should reject websocket upgrade");

        match err {
            WsError::Http(response) => assert_eq!(response.status(), StatusCode::NOT_FOUND),
            other => panic!("unexpected websocket error: {}", other),
        }

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_handler_returns_internal_error_on_queue_failure() {
        let queue: Arc<dyn JobQueue> = Arc::new(FailingGetJobQueue);
        let state = build_state_with_queue(queue);
        let (base_url, shutdown) = start_ws_test_server(state, true).await;
        let err = connect_async(format!("{}/broken/stream", base_url))
            .await
            .expect_err("queue failure should reject websocket upgrade");

        match err {
            WsError::Http(response) => {
                assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR)
            }
            other => panic!("unexpected websocket error: {}", other),
        }

        let _ = shutdown.send(());
    }
}
