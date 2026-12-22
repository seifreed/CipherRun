pub mod certificate_inventory;
pub mod compliance;
pub mod history;
pub mod history_query;
pub mod policy;
pub mod scan;

use crate::api::models::error::ApiError;

/// Map a synchronous scan failure: a target the scanner refuses (for example
/// one that resolves to a private address) is the client's error, anything
/// else is an internal failure reported without its details.
pub(crate) fn map_scan_error(operation: &'static str, error: crate::TlsError) -> ApiError {
    match error {
        crate::TlsError::InvalidInput { message } => ApiError::BadRequest(message),
        other => ApiError::internal_with_diagnostic(operation, other.observability_code()),
    }
}
