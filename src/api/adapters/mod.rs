pub mod certificate_inventory;
pub mod compliance;
pub mod history;
pub mod history_query;
pub mod policy;
pub mod scan;

use crate::api::models::error::ApiError;

/// Map a synchronous scan failure.
///
/// A target the scanner refuses (for example one that resolves to a private
/// address) is the client's error. A target that cannot be resolved, refuses
/// the connection or breaks the handshake is a failure of the upstream server
/// the API acts for, 502 Bad Gateway (RFC 9110 §15.6.3); one that never
/// answers is 504 Gateway Timeout (§15.6.5). Anything else is an internal
/// failure reported without its details. Messages carry only the target, its
/// resolved addresses and the failure kind, never raw server data.
pub(crate) fn map_scan_error(operation: &'static str, error: crate::TlsError) -> ApiError {
    use crate::TlsError;
    use axum::http::StatusCode;

    let cause = error.observability_code();
    let (status, code, message) = match error {
        TlsError::InvalidInput { message } => return ApiError::BadRequest(message),
        // The resolver's own error text is left out: it can quote resolver
        // internals and adds nothing the client can act on.
        TlsError::DnsResolutionFailed { hostname, .. } => (
            StatusCode::BAD_GATEWAY,
            "TARGET_DNS_FAILED",
            format!("DNS resolution failed for {hostname}"),
        ),
        TlsError::NoSocketAddresses => (
            StatusCode::BAD_GATEWAY,
            "TARGET_DNS_FAILED",
            error.to_string(),
        ),
        // The reason can quote the server's reply, so it is left out.
        TlsError::TargetUnreachable {
            target,
            handshake_failed: true,
            ..
        } => (
            StatusCode::BAD_GATEWAY,
            "TARGET_HANDSHAKE_FAILED",
            format!("cannot connect to {target} (the target did not complete the TLS handshake)"),
        ),
        TlsError::TargetUnreachable {
            timed_out: true, ..
        }
        | TlsError::ConnectionTimeout { .. }
        | TlsError::Timeout { .. } => (
            StatusCode::GATEWAY_TIMEOUT,
            "TARGET_TIMEOUT",
            error.to_string(),
        ),
        TlsError::TargetUnreachable { .. } | TlsError::ConnectionRefused { .. } => (
            StatusCode::BAD_GATEWAY,
            "TARGET_UNREACHABLE",
            error.to_string(),
        ),
        // Fixed reasons only, built without raw server data.
        TlsError::ProbeFailed { .. } => (
            StatusCode::BAD_GATEWAY,
            "TARGET_HANDSHAKE_FAILED",
            error.to_string(),
        ),
        // These details can quote the server or the TLS library, so the
        // client gets a fixed message.
        TlsError::InvalidHandshake { .. }
        | TlsError::StarttlsError { .. }
        | TlsError::ConnectionClosed { .. }
        | TlsError::UnexpectedResponse { .. } => (
            StatusCode::BAD_GATEWAY,
            "TARGET_HANDSHAKE_FAILED",
            "the target did not complete the TLS handshake".to_string(),
        ),
        _ => return ApiError::internal_with_diagnostic(operation, cause),
    };
    ApiError::target_failure(operation, cause, status, code, message)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::TlsError;
    use axum::http::StatusCode;
    use std::time::Duration;

    fn mapped(error: TlsError) -> (StatusCode, String, String) {
        let error = map_scan_error("scan_for_test", error);
        (
            error.status_code(),
            error.error_code().to_string(),
            error.to_string(),
        )
    }

    #[test]
    fn target_failures_map_to_gateway_errors_with_stable_codes() {
        let addr = "192.0.2.1:443".parse().unwrap();
        let (status, code, message) = mapped(TlsError::DnsResolutionFailed {
            hostname: "nx.example".to_string(),
            source: std::io::Error::other("resolver internals"),
        });
        assert_eq!(
            (status, code.as_str(), message.as_str()),
            (
                StatusCode::BAD_GATEWAY,
                "TARGET_DNS_FAILED",
                "DNS resolution failed for nx.example"
            )
        );

        let cases = [
            (
                TlsError::NoSocketAddresses,
                StatusCode::BAD_GATEWAY,
                "TARGET_DNS_FAILED",
            ),
            (
                TlsError::TargetUnreachable {
                    target: "192.0.2.1:443".to_string(),
                    reason: "connection refused".to_string(),
                    timed_out: false,
                    handshake_failed: false,
                },
                StatusCode::BAD_GATEWAY,
                "TARGET_UNREACHABLE",
            ),
            (
                TlsError::ConnectionRefused { addr },
                StatusCode::BAD_GATEWAY,
                "TARGET_UNREACHABLE",
            ),
            (
                TlsError::TargetUnreachable {
                    target: "192.0.2.1:443".to_string(),
                    reason: "connection timed out".to_string(),
                    timed_out: true,
                    handshake_failed: false,
                },
                StatusCode::GATEWAY_TIMEOUT,
                "TARGET_TIMEOUT",
            ),
            (
                TlsError::ConnectionTimeout {
                    duration: Duration::from_secs(1),
                    addr,
                },
                StatusCode::GATEWAY_TIMEOUT,
                "TARGET_TIMEOUT",
            ),
            (
                TlsError::Timeout { duration: None },
                StatusCode::GATEWAY_TIMEOUT,
                "TARGET_TIMEOUT",
            ),
            (
                TlsError::ProbeFailed {
                    probe: "client_hello",
                    target: "192.0.2.1:443".to_string(),
                    reason: "handshake did not complete".to_string(),
                },
                StatusCode::BAD_GATEWAY,
                "TARGET_HANDSHAKE_FAILED",
            ),
        ];
        for (error, status, code) in cases {
            let message = error.to_string();
            assert_eq!(mapped(error), (status, code.to_string(), message));
        }
    }

    #[test]
    fn a_target_that_broke_the_handshake_is_reported_without_its_reply() {
        let (status, code, message) = mapped(TlsError::TargetUnreachable {
            target: "192.0.2.1:443".to_string(),
            reason: "the reply is not TLS/SSL (\"server-said-secret-banner\")".to_string(),
            timed_out: false,
            handshake_failed: true,
        });
        assert_eq!(
            (status, code.as_str(), message.as_str()),
            (
                StatusCode::BAD_GATEWAY,
                "TARGET_HANDSHAKE_FAILED",
                "cannot connect to 192.0.2.1:443 (the target did not complete the TLS handshake)"
            )
        );
    }

    #[test]
    fn handshake_failures_hide_server_and_library_details() {
        let secret = "server-said-secret-banner";
        let cases = [
            TlsError::InvalidHandshake {
                details: secret.to_string(),
            },
            TlsError::StarttlsError {
                protocol: "smtp".to_string(),
                details: secret.to_string(),
            },
            TlsError::ConnectionClosed {
                details: secret.to_string(),
            },
            TlsError::UnexpectedResponse {
                details: secret.to_string(),
            },
        ];
        for error in cases {
            let (status, code, message) = mapped(error);
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert_eq!(code, "TARGET_HANDSHAKE_FAILED");
            assert_eq!(message, "the target did not complete the TLS handshake");
        }
    }

    #[test]
    fn refused_targets_stay_client_errors_and_internal_failures_stay_500() {
        let (status, code, _) = mapped(TlsError::InvalidInput {
            message: "private address".to_string(),
        });
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::BAD_REQUEST, "BAD_REQUEST")
        );

        let (status, code, message) = mapped(TlsError::DatabaseError("disk".to_string()));
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")
        );
        assert!(!message.contains("disk"));
    }
}
