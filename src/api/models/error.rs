// API Error Models

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// API Error Response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorResponse {
    /// HTTP status code
    pub status: u16,

    /// Error code
    pub error: String,

    /// Error message
    pub message: String,

    /// Optional details
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Rate Limit Error Response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RateLimitErrorResponse {
    /// Error message
    pub error: String,

    /// Requests allowed per window, or failed authentications allowed per
    /// window when the client address is throttled
    pub limit: u32,

    /// Window duration in seconds
    pub window_seconds: u64,

    /// Seconds until the client may retry (the window ends or the address
    /// block lifts)
    pub retry_after: u64,
}

/// API Error Types
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("Internal server error: {0}")]
    Internal(String),

    #[error("Service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("Scanner error: {0}")]
    Scanner(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Timeout: {0}")]
    Timeout(String),

    /// The scan target, the upstream server the API acts on behalf of,
    /// failed: 502 Bad Gateway when it refused the connection, could not be
    /// resolved or broke the handshake (RFC 9110 §15.6.3), 504 Gateway
    /// Timeout when it never answered (§15.6.5).
    #[error("{message}")]
    Target {
        status: StatusCode,
        code: &'static str,
        message: String,
    },

    /// A well-formed request that conflicts with the resource's current
    /// state (RFC 9110 §15.5.10): 409 with a stable code naming the state.
    #[error("{message}")]
    StateConflict { code: &'static str, message: String },

    /// An axum extractor rejected the request (query string, path, JSON body
    /// or WebSocket upgrade); keeps the extractor's status and a stable code.
    #[error("{message}")]
    Rejected {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
}

impl ApiError {
    fn metadata(&self) -> (StatusCode, &'static str) {
        match self {
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, "BAD_REQUEST"),
            ApiError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            ApiError::Forbidden(_) => (StatusCode::FORBIDDEN, "FORBIDDEN"),
            ApiError::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, "CONFLICT"),
            ApiError::StateConflict { code, .. } => (StatusCode::CONFLICT, *code),
            ApiError::RateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR"),
            ApiError::ServiceUnavailable(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE")
            }
            ApiError::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
            ApiError::Scanner(_) => (StatusCode::INTERNAL_SERVER_ERROR, "SCANNER_ERROR"),
            ApiError::Validation(_) => (StatusCode::BAD_REQUEST, "VALIDATION_ERROR"),
            // RFC 9110 §15.5.9 reserves 408 for the server giving up on the
            // client's request; a handler that runs too long is a temporary
            // server-side condition, so it is a 503 with Retry-After.
            ApiError::Timeout(_) => (StatusCode::SERVICE_UNAVAILABLE, "TIMEOUT"),
            ApiError::Rejected { status, code, .. } | ApiError::Target { status, code, .. } => {
                (*status, *code)
            }
        }
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        self.metadata().0
    }

    /// Get error code string
    pub fn error_code(&self) -> &str {
        self.metadata().1
    }

    pub(crate) fn internal_with_diagnostic(
        operation: &'static str,
        cause_code: &'static str,
    ) -> Self {
        Self::record_diagnostic(operation, cause_code);
        Self::Internal("internal operation failed".to_string())
    }

    pub(crate) fn service_unavailable_with_diagnostic(
        operation: &'static str,
        cause_code: &'static str,
    ) -> Self {
        Self::record_diagnostic(operation, cause_code);
        Self::ServiceUnavailable("service unavailable".to_string())
    }

    /// A failure of the scanned target; `message` must name only the
    /// target and the failure kind, never raw server data.
    pub(crate) fn target_failure(
        operation: &'static str,
        cause_code: &'static str,
        status: StatusCode,
        code: &'static str,
        message: String,
    ) -> Self {
        Self::record_diagnostic(operation, cause_code);
        Self::Target {
            status,
            code,
            message,
        }
    }

    fn record_diagnostic(operation: &'static str, cause_code: &'static str) {
        let span = tracing::Span::current();
        span.record("error_operation", operation);
        span.record("error_cause_code", cause_code);
    }

    fn response_message(&self) -> String {
        match self {
            Self::Internal(_) | Self::Database(_) | Self::Scanner(_) => {
                "Internal server error".to_string()
            }
            Self::ServiceUnavailable(_) => "Service unavailable".to_string(),
            _ => self.to_string(),
        }
    }
}

impl ApiErrorResponse {
    /// Create new error response
    pub fn new(status: StatusCode, error: &str, message: String) -> Self {
        Self {
            status: status.as_u16(),
            error: error.to_string(),
            message,
            details: None,
        }
    }

    /// Create with details
    pub fn with_details(mut self, details: String) -> Self {
        self.details = Some(details);
        self
    }

    /// Unauthorized error
    pub fn unauthorized(message: &str) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            message.to_string(),
        )
    }

    /// Bad request error
    pub fn bad_request(message: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", message.to_string())
    }

    /// Not found error
    pub fn not_found(message: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", message.to_string())
    }

    /// Rate limited error
    pub fn rate_limited(message: &str) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            message.to_string(),
        )
    }

    /// Internal error
    pub fn internal(message: &str) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            message.to_string(),
        )
    }
}

/// Challenge sent with every 401: the API accepts `Authorization: Bearer`
/// (RFC 6750) as well as the equivalent `X-API-Key` header.
pub const WWW_AUTHENTICATE_CHALLENGE: &str = "Bearer realm=\"cipherrun\"";

/// `Retry-After` (seconds) sent when a request exceeds the request timeout.
pub const TIMEOUT_RETRY_AFTER_SECONDS: u64 = 30;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let error_code = self.error_code();
        let is_timeout = matches!(self, Self::Timeout(_));
        if status.is_server_error() {
            let error_type = match &self {
                Self::Database(_) => "database",
                Self::Scanner(_) => "scanner",
                Self::ServiceUnavailable(_) => "dependency",
                Self::Timeout(_) => "timeout",
                Self::Target { .. } => "target",
                _ => "internal",
            };
            // An unavailable dependency or a dead scan target is an expected
            // condition, not a server fault.
            if status == StatusCode::SERVICE_UNAVAILABLE || error_type == "target" {
                let event_name = "api.error.response";
                let outcome = "error";
                #[rustfmt::skip]
                tracing::warn!(event_name, status_code = status.as_u16(), error_code, error_type, outcome, "API request failed");
            } else {
                let event_name = "api.error.response";
                let outcome = "error";
                #[rustfmt::skip]
                tracing::error!(event_name, status_code = status.as_u16(), error_code, error_type, outcome, "API request failed");
            }
        }
        let message = self.response_message();

        let body = ApiErrorResponse::new(status, error_code, message);

        let mut response = (status, Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            // RFC 9110 §15.5.2: a 401 response MUST carry a challenge.
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static(WWW_AUTHENTICATE_CHALLENGE),
            );
        }
        if is_timeout {
            // RFC 9110 §10.2.3: tell the client when the request is worth retrying.
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(TIMEOUT_RETRY_AFTER_SECONDS),
            );
        }
        response
    }
}

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self)).into_response()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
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
    fn test_api_error_status_and_code() {
        let err = ApiError::NotFound("missing".to_string());
        assert_eq!(err.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(err.error_code(), "NOT_FOUND");

        let err = ApiError::RateLimited("slow".to_string());
        assert_eq!(err.status_code(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(err.error_code(), "RATE_LIMITED");
    }

    #[test]
    fn every_api_error_maps_to_its_documented_status_and_code() {
        let errors = [
            (
                ApiError::BadRequest(String::new()),
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
            ),
            (
                ApiError::Unauthorized(String::new()),
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
            ),
            (
                ApiError::Forbidden(String::new()),
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
            ),
            (
                ApiError::NotFound(String::new()),
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
            ),
            (
                ApiError::Conflict(String::new()),
                StatusCode::CONFLICT,
                "CONFLICT",
            ),
            (
                ApiError::StateConflict {
                    code: "SCAN_NOT_COMPLETED",
                    message: String::new(),
                },
                StatusCode::CONFLICT,
                "SCAN_NOT_COMPLETED",
            ),
            (
                ApiError::RateLimited(String::new()),
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
            ),
            (
                ApiError::Internal(String::new()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
            ),
            (
                ApiError::ServiceUnavailable(String::new()),
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
            ),
            (
                ApiError::Database(sqlx::Error::Protocol(String::new())),
                StatusCode::INTERNAL_SERVER_ERROR,
                "DATABASE_ERROR",
            ),
            (
                ApiError::Scanner(String::new()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "SCANNER_ERROR",
            ),
            (
                ApiError::Validation(String::new()),
                StatusCode::BAD_REQUEST,
                "VALIDATION_ERROR",
            ),
            (
                ApiError::Timeout(String::new()),
                StatusCode::SERVICE_UNAVAILABLE,
                "TIMEOUT",
            ),
            (
                ApiError::Target {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    code: "TARGET_TIMEOUT",
                    message: String::new(),
                },
                StatusCode::GATEWAY_TIMEOUT,
                "TARGET_TIMEOUT",
            ),
        ];

        for (error, status, code) in errors {
            assert_eq!(error.status_code(), status);
            assert_eq!(error.error_code(), code);
        }
    }

    #[tokio::test]
    async fn invalid_error_response_status_falls_back_to_internal_server_error() {
        let response = ApiErrorResponse::new(StatusCode::OK, "BROKEN", "bad status".to_string());
        let response = ApiErrorResponse {
            status: u16::MAX,
            ..response
        }
        .into_response();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn unauthorized_responses_carry_a_bearer_challenge() {
        let response = ApiError::Unauthorized("Missing API key".to_string()).into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::WWW_AUTHENTICATE],
            "Bearer realm=\"cipherrun\""
        );

        let forbidden = ApiError::Forbidden("Insufficient permissions".to_string()).into_response();
        assert!(
            !forbidden
                .headers()
                .contains_key(axum::http::header::WWW_AUTHENTICATE)
        );
    }

    #[test]
    fn test_api_error_response_builders() {
        let resp = ApiErrorResponse::bad_request("oops");
        assert_eq!(resp.status, 400);
        assert_eq!(resp.error, "BAD_REQUEST");
        assert_eq!(resp.message, "oops");

        let resp = ApiErrorResponse::not_found("missing");
        assert_eq!(resp.status, 404);
        assert_eq!(resp.error, "NOT_FOUND");
        assert_eq!(resp.message, "missing");

        let resp = ApiErrorResponse::unauthorized("nope").with_details("detail".to_string());
        assert_eq!(resp.status, 401);
        assert_eq!(resp.error, "UNAUTHORIZED");
        assert_eq!(resp.details.as_deref(), Some("detail"));
    }

    #[test]
    fn test_api_error_timeout_mapping() {
        let err = ApiError::Timeout("slow".to_string());
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "TIMEOUT");

        let resp = ApiErrorResponse::internal("oops");
        assert_eq!(resp.status, 500);
        assert_eq!(resp.error, "INTERNAL_ERROR");
    }

    #[test]
    fn test_rate_limited_builder() {
        let resp = ApiErrorResponse::rate_limited("slow down");
        assert_eq!(resp.status, 429);
        assert_eq!(resp.error, "RATE_LIMITED");
        assert_eq!(resp.message, "slow down");
    }

    #[tokio::test]
    async fn internal_error_responses_hide_diagnostic_details() {
        let errors = [
            ApiError::Internal("private database path".to_string()),
            ApiError::Database(sqlx::Error::Protocol("private SQL details".to_string())),
            ApiError::Scanner("private target details".to_string()),
            ApiError::ServiceUnavailable("private queue path".to_string()),
        ];

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let responses = crate::test_tracing::with_subscriber(subscriber, || {
            errors
                .into_iter()
                .chain([ApiError::BadRequest("invalid input".to_string())])
                .enumerate()
                .map(|(index, error)| {
                    let request_span = tracing::info_span!(
                        "http.request",
                        request_id = "test-request-id",
                        http.route = "/api/v1/stats",
                        error_operation = tracing::field::Empty,
                        error_cause_code = tracing::field::Empty
                    );
                    let _entered = request_span.enter();
                    let error = match index {
                        0 => ApiError::internal_with_diagnostic(
                            "query_top_domains",
                            "database_error",
                        ),
                        3 => ApiError::service_unavailable_with_diagnostic(
                            "enqueue_scan",
                            "queue_unavailable",
                        ),
                        _ => error,
                    };
                    error.into_response()
                })
                .collect::<Vec<_>>()
        });
        CapturedWriter(output.0.clone())
            .flush()
            .expect("captured writer should flush");

        for (index, response) in responses.into_iter().enumerate() {
            let body = to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("response body should be readable");
            let body: serde_json::Value =
                serde_json::from_slice(&body).expect("response should be JSON");
            if index < 4 {
                let expected_message = if index == 3 {
                    "Service unavailable"
                } else {
                    "Internal server error"
                };
                assert_eq!(body["message"], expected_message);
                assert!(!body.to_string().contains("private"));
            } else {
                assert_eq!(body["message"], "Bad request: invalid input");
            }
        }

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["level"], "ERROR");
        assert_eq!(events[0]["fields"]["error_code"], "INTERNAL_ERROR");
        assert_eq!(events[0]["fields"]["error_type"], "internal");
        assert_eq!(events[0]["spans"][0]["request_id"], "test-request-id");
        assert_eq!(events[0]["spans"][0]["http.route"], "/api/v1/stats");
        assert_eq!(
            events[0]["spans"][0]["error_operation"],
            "query_top_domains"
        );
        assert_eq!(events[0]["spans"][0]["error_cause_code"], "database_error");
        assert_eq!(events[1]["fields"]["error_code"], "DATABASE_ERROR");
        assert_eq!(events[1]["fields"]["error_type"], "database");
        assert_eq!(events[2]["fields"]["error_code"], "SCANNER_ERROR");
        assert_eq!(events[2]["fields"]["error_type"], "scanner");
        assert_eq!(events[3]["level"], "WARN");
        assert_eq!(events[3]["fields"]["error_code"], "SERVICE_UNAVAILABLE");
        assert_eq!(events[3]["fields"]["error_type"], "dependency");
        assert_eq!(events[3]["spans"][0]["error_operation"], "enqueue_scan");
        assert_eq!(
            events[3]["spans"][0]["error_cause_code"],
            "queue_unavailable"
        );
        assert!(
            events
                .iter()
                .all(|event| event["fields"]["outcome"] == "error")
        );
        assert!(!output.contains("private"));
    }

    #[tokio::test]
    async fn timeout_responses_are_503_with_retry_after_and_a_warning() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let response = crate::test_tracing::with_subscriber(subscriber, || {
            ApiError::Timeout("Request timed out".to_string()).into_response()
        });
        CapturedWriter(output.0.clone())
            .flush()
            .expect("captured writer should flush");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers()[axum::http::header::RETRY_AFTER],
            TIMEOUT_RETRY_AFTER_SECONDS.to_string()
        );
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("response body should be readable");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("response should be JSON");
        assert_eq!(body["status"], 503);
        assert_eq!(body["error"], "TIMEOUT");

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().next().expect("one event")).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["error_code"], "TIMEOUT");
        assert_eq!(event["fields"]["error_type"], "timeout");

        let other = ApiError::ServiceUnavailable("queue".to_string()).into_response();
        assert!(
            !other
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
    }

    #[tokio::test]
    async fn target_failures_keep_their_message_and_log_a_warning() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let response = crate::test_tracing::with_subscriber(subscriber, || {
            ApiError::target_failure(
                "scan_for_test",
                "target_unreachable",
                StatusCode::BAD_GATEWAY,
                "TARGET_UNREACHABLE",
                "cannot connect to 192.0.2.1:443 (connection refused)".to_string(),
            )
            .into_response()
        });
        CapturedWriter(output.0.clone())
            .flush()
            .expect("captured writer should flush");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            !response
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("response body should be readable");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("response should be JSON");
        assert_eq!(body["status"], 502);
        assert_eq!(body["error"], "TARGET_UNREACHABLE");
        assert_eq!(
            body["message"],
            "cannot connect to 192.0.2.1:443 (connection refused)"
        );

        // A dead target is an expected outcome, not a server fault: WARN.
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().next().expect("one event")).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["event_name"], "api.error.response");
        assert_eq!(event["fields"]["error_code"], "TARGET_UNREACHABLE");
        assert_eq!(event["fields"]["error_type"], "target");
    }
}
