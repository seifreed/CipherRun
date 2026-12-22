// Request extractors whose rejections follow the API's JSON error contract.
//
// axum's own extractors reject a request with a text/plain body. Routes use
// these wrappers (and `ValidatedJson` for request bodies) so that a bad query
// string, path segment, JSON body or WebSocket upgrade is answered with an
// `ApiErrorResponse` JSON body and a stable error code, with the status axum
// chose, like every other API error.

use crate::api::models::error::ApiError;
use axum::extract::FromRequestParts;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::http::StatusCode;

/// Error code of a query string that does not deserialize.
pub const INVALID_QUERY: &str = "INVALID_QUERY";
/// Error code of a path segment that does not deserialize.
pub const INVALID_PATH: &str = "INVALID_PATH";
/// Error code of a request to a WebSocket route that is not a valid upgrade.
pub const INVALID_WEBSOCKET_UPGRADE: &str = "INVALID_WEBSOCKET_UPGRADE";
/// Error code of a request body that is not syntactically valid JSON.
pub const MALFORMED_JSON: &str = "MALFORMED_JSON";
/// Error code of a JSON body that does not match the operation's schema.
pub const INVALID_BODY: &str = "INVALID_BODY";
/// Error code of a request body larger than `max_body_size`.
pub const PAYLOAD_TOO_LARGE: &str = "PAYLOAD_TOO_LARGE";
/// Error code of a request body sent without `Content-Type: application/json`.
pub const UNSUPPORTED_MEDIA_TYPE: &str = "UNSUPPORTED_MEDIA_TYPE";

/// Query-string extractor that rejects with [`ApiError`].
#[derive(Debug, Clone, FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(ApiError))]
pub struct Query<T>(pub T);

/// Path-parameter extractor that rejects with [`ApiError`].
#[derive(Debug, Clone, FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(ApiError))]
pub struct Path<T>(pub T);

impl ApiError {
    /// An extractor rejection with its HTTP status and a stable error code.
    pub fn rejected(status: StatusCode, code: &'static str, message: String) -> Self {
        #[rustfmt::skip]
        tracing::debug!(event_name = "api.request.rejected", status_code = status.as_u16(), error_code = code, outcome = "rejected", "Request rejected before reaching its handler");
        Self::Rejected {
            status,
            code,
            message,
        }
    }
}

/// Stable error code of a JSON body rejection, chosen by its status.
pub fn body_rejection_code(status: StatusCode) -> &'static str {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => PAYLOAD_TOO_LARGE,
        StatusCode::UNSUPPORTED_MEDIA_TYPE => UNSUPPORTED_MEDIA_TYPE,
        StatusCode::UNPROCESSABLE_ENTITY => INVALID_BODY,
        _ => MALFORMED_JSON,
    }
}

impl From<QueryRejection> for ApiError {
    fn from(rejection: QueryRejection) -> Self {
        Self::rejected(rejection.status(), INVALID_QUERY, rejection.body_text())
    }
}

impl From<PathRejection> for ApiError {
    fn from(rejection: PathRejection) -> Self {
        Self::rejected(rejection.status(), INVALID_PATH, rejection.body_text())
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        let status = rejection.status();
        Self::rejected(status, body_rejection_code(status), rejection.body_text())
    }
}

impl From<WebSocketUpgradeRejection> for ApiError {
    fn from(rejection: WebSocketUpgradeRejection) -> Self {
        Self::rejected(
            rejection.status(),
            INVALID_WEBSOCKET_UPGRADE,
            rejection.body_text(),
        )
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_rejection_codes_follow_the_status() {
        assert_eq!(
            body_rejection_code(StatusCode::PAYLOAD_TOO_LARGE),
            PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            body_rejection_code(StatusCode::UNSUPPORTED_MEDIA_TYPE),
            UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            body_rejection_code(StatusCode::UNPROCESSABLE_ENTITY),
            INVALID_BODY
        );
        assert_eq!(body_rejection_code(StatusCode::BAD_REQUEST), MALFORMED_JSON);
    }

    #[test]
    fn rejected_keeps_status_and_code() {
        let error = ApiError::rejected(StatusCode::BAD_REQUEST, INVALID_QUERY, "bad".to_string());
        assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(error.error_code(), INVALID_QUERY);
        assert_eq!(error.to_string(), "bad");
    }
}
