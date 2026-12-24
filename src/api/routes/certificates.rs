// Certificate Routes

use crate::api::adapters::certificate_inventory::{
    inventory_service_from_state, load_inventory_page, load_inventory_record_for_owner,
};
use crate::api::config::Permission;
use crate::api::extract::{Path, Query};
use crate::api::middleware::AuthExtension;

use crate::api::{
    models::{
        error::{ApiError, ApiErrorResponse},
        request::CertificateQuery,
        response::{CertificateListResponse, CertificateSummary},
    },
    presenters::certificates::present_certificate_list,
    state::AppState,
};
use crate::application::{
    CertificateInventoryQuery, CertificateInventoryRecord, CertificateInventorySort,
};
use crate::security::validate_hostname;
use crate::utils::network::normalize_dns_hostname;
use axum::{Json, extract::State};
use std::sync::Arc;

const MAX_CERTIFICATE_LIMIT: usize = 1000;

fn inventory_query_from_api(
    query: &CertificateQuery,
) -> Result<CertificateInventoryQuery, ApiError> {
    let hostname = if let Some(hostname) = query.hostname.as_deref() {
        validate_hostname(hostname)
            .map_err(|err| ApiError::BadRequest(format!("Invalid hostname filter: {}", err)))?;
        Some(normalize_dns_hostname(hostname.to_string()).to_ascii_lowercase())
    } else {
        None
    };

    if query.limit == 0 || query.limit > MAX_CERTIFICATE_LIMIT {
        return Err(ApiError::BadRequest(format!(
            "Invalid limit: must be between 1 and {}.",
            MAX_CERTIFICATE_LIMIT
        )));
    }
    if i64::try_from(query.offset).is_err() {
        return Err(ApiError::BadRequest(
            "Invalid offset: value is too large.".to_string(),
        ));
    }

    let sort = match query.sort.as_str() {
        "expiry_desc" => CertificateInventorySort::ExpiryDesc,
        "issued_asc" => CertificateInventorySort::IssuedAsc,
        "issued_desc" => CertificateInventorySort::IssuedDesc,
        "expiry_asc" => CertificateInventorySort::ExpiryAsc,
        other => {
            return Err(ApiError::BadRequest(format!(
                "Invalid sort '{}'. Supported values: expiry_asc, expiry_desc, issued_asc, issued_desc",
                other
            )));
        }
    };

    Ok(CertificateInventoryQuery {
        limit: query.limit,
        offset: query.offset,
        sort,
        hostname,
        expiring_within_days: query.expiring_within_days,
        principal_id: None,
        tenant_id: None,
    })
}

fn present_inventory_record(
    record: CertificateInventoryRecord,
) -> Result<CertificateSummary, ApiError> {
    crate::api::presenters::certificates::present_certificate_summary(
        crate::api::presenters::certificates::CertificateView {
            fingerprint: record.fingerprint,
            subject: record.subject,
            issuer: record.issuer,
            not_before: record.not_before,
            not_after: record.not_after,
            san_json: record.san_json,
            hostnames: record.hostnames,
            endpoints: record.endpoints,
        },
    )
    .map_err(|_| {
        ApiError::internal_with_diagnostic("present_certificate", "certificate_presentation_error")
    })
}

fn present_inventory_records(
    records: Vec<CertificateInventoryRecord>,
) -> Result<Vec<CertificateSummary>, ApiError> {
    records.into_iter().map(present_inventory_record).collect()
}

fn validate_certificate_fingerprint(fingerprint: &str) -> Result<(), ApiError> {
    let is_plain_hex =
        fingerprint.len() == 64 && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit());
    let is_colon_hex = fingerprint.len() == 95
        && fingerprint
            .split(':')
            .all(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
        && fingerprint.split(':').count() == 32;

    if is_plain_hex || is_colon_hex {
        return Ok(());
    }

    Err(ApiError::BadRequest(
        "Invalid certificate fingerprint: expected SHA-256 hex fingerprint".to_string(),
    ))
}

/// List certificates
///
/// Returns a paginated list of certificates from the inventory
#[utoipa::path(
    get,
    path = "/api/v1/certificates",
    tag = "certificates",
    params(
        CertificateQuery
    ),
    responses(
        (status = 200, description = "Certificate list", body = CertificateListResponse),
        (status = 400, description = "Invalid query parameters", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks User permission", body = ApiErrorResponse),
        (status = 500, description = "The database query failed (error code `INTERNAL_ERROR`)", body = ApiErrorResponse),
        (status = 503, description = "The server has no database configured", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
pub async fn list_certificates(
    state: State<Arc<AppState>>,
    query: Query<CertificateQuery>,
) -> Result<Json<CertificateListResponse>, ApiError> {
    list_certificates_for_auth(
        state,
        axum::Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: String::new(),
            principal_id: String::new(),
            tenant_id: None,
        }),
        query,
    )
    .await
}

pub async fn list_certificates_for_auth(
    State(state): State<Arc<AppState>>,
    axum::Extension(auth): axum::Extension<AuthExtension>,
    Query(query): Query<CertificateQuery>,
) -> Result<Json<CertificateListResponse>, ApiError> {
    let inventory_service = inventory_service_from_state(&state)?;
    let mut inventory_query = inventory_query_from_api(&query)?;
    if auth.permission != Permission::Admin {
        inventory_query.principal_id = Some(auth.principal_id.clone());
        inventory_query.tenant_id = auth.tenant_id.clone();
    }
    let inventory_page = load_inventory_page(&inventory_service, &inventory_query).await?;

    Ok(Json(present_certificate_list(
        inventory_page.total,
        query.offset,
        query.limit,
        present_inventory_records(inventory_page.certificates)?,
    )))
}

/// Get certificate details
///
/// Returns detailed information about a specific certificate
#[utoipa::path(
    get,
    path = "/api/v1/certificates/{fingerprint}",
    tag = "certificates",
    params(
        ("fingerprint" = String, Path, description = "Certificate SHA-256 fingerprint")
    ),
    responses(
        (status = 200, description = "Certificate details", body = CertificateSummary),
        (status = 400, description = "Invalid fingerprint", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks User permission", body = ApiErrorResponse),
        (status = 404, description = "Certificate not found", body = ApiErrorResponse),
        (status = 500, description = "The database query failed (error code `INTERNAL_ERROR`)", body = ApiErrorResponse),
        (status = 503, description = "The server has no database configured", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
pub async fn get_certificate(
    state: State<Arc<AppState>>,
    path: Path<String>,
) -> Result<Json<CertificateSummary>, ApiError> {
    get_certificate_for_auth(
        state,
        axum::Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: String::new(),
            principal_id: String::new(),
            tenant_id: None,
        }),
        path,
    )
    .await
}

pub async fn get_certificate_for_auth(
    State(state): State<Arc<AppState>>,
    axum::Extension(auth): axum::Extension<AuthExtension>,
    Path(fingerprint): Path<String>,
) -> Result<Json<CertificateSummary>, ApiError> {
    validate_certificate_fingerprint(&fingerprint)?;

    let inventory_service = inventory_service_from_state(&state)?;
    let owner = (auth.permission != Permission::Admin).then_some(auth.principal_id.as_str());
    let tenant = (auth.permission != Permission::Admin)
        .then_some(auth.tenant_id.as_deref())
        .flatten();
    let cert = load_inventory_record_for_owner(&inventory_service, &fingerprint, owner, tenant)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Certificate {} not found", fingerprint)))?;

    Ok(Json(present_inventory_record(cert)?))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{
        MAX_CERTIFICATE_LIMIT, inventory_query_from_api, present_inventory_record,
        present_inventory_records, validate_certificate_fingerprint,
    };
    use crate::api::models::request::CertificateQuery;
    use crate::api::presenters::certificates::{CertificateView, present_certificate_summary};
    use crate::application::CertificateInventoryRecord;
    use crate::application::CertificateInventorySort;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use chrono::Utc;

    fn certificate_view(subject: &str) -> CertificateView {
        CertificateView {
            fingerprint: "fp".to_string(),
            subject: subject.to_string(),
            issuer: "issuer".to_string(),
            not_before: Utc::now(),
            not_after: Utc::now(),
            san_json: None,
            hostnames: Vec::new(),
            endpoints: Vec::new(),
        }
    }

    #[test]
    fn presenter_extracts_cn_with_cn() {
        let subject = "C=US, O=Example Org, CN=example.com";
        let summary = present_certificate_summary(certificate_view(subject))
            .expect("empty SAN should present");
        assert_eq!(summary.common_name, "example.com");
    }

    #[test]
    fn presenter_falls_back_to_subject_without_cn() {
        let subject = "O=Example Org, OU=Security";
        let summary = present_certificate_summary(certificate_view(subject))
            .expect("empty SAN should present");
        assert_eq!(summary.common_name, subject);
    }

    #[test]
    fn inventory_record_hides_presentation_errors_behind_internal_response() {
        let now = Utc::now();
        let record = CertificateInventoryRecord {
            fingerprint: "a".repeat(64),
            subject: "CN=example.com".to_string(),
            issuer: "Example CA".to_string(),
            not_before: now,
            not_after: now,
            san_json: Some("not valid JSON".to_string()),
            hostnames: Vec::new(),
            endpoints: Vec::new(),
        };

        let response = present_inventory_record(record)
            .expect_err("invalid SAN data must not be presented")
            .into_response();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn inventory_record_collection_propagates_presentation_errors() {
        let now = Utc::now();
        let record = CertificateInventoryRecord {
            fingerprint: "a".repeat(64),
            subject: "CN=example.com".to_string(),
            issuer: "Example CA".to_string(),
            not_before: now,
            not_after: now,
            san_json: Some("not valid JSON".to_string()),
            hostnames: Vec::new(),
            endpoints: Vec::new(),
        };

        let error = present_inventory_records(vec![record])
            .expect_err("one invalid record should fail the full certificate page")
            .into_response();

        assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn inventory_query_accepts_supported_sort_values() {
        for (sort, expected) in [
            ("expiry_desc", CertificateInventorySort::ExpiryDesc),
            ("issued_asc", CertificateInventorySort::IssuedAsc),
            ("issued_desc", CertificateInventorySort::IssuedDesc),
            ("expiry_asc", CertificateInventorySort::ExpiryAsc),
        ] {
            let query = CertificateQuery {
                sort: sort.to_string(),
                ..Default::default()
            };

            let inventory_query =
                inventory_query_from_api(&query).expect("sort should map successfully");

            assert_eq!(inventory_query.sort, expected, "sort: {sort}");
        }
    }

    #[test]
    fn inventory_query_rejects_invalid_sort_values() {
        let query = CertificateQuery {
            sort: "invalid".to_string(),
            ..Default::default()
        };

        assert!(inventory_query_from_api(&query).is_err());
    }

    #[test]
    fn inventory_query_accepts_contract_max_limit() {
        let query = CertificateQuery {
            limit: MAX_CERTIFICATE_LIMIT,
            ..Default::default()
        };

        let inventory_query =
            inventory_query_from_api(&query).expect("max limit should be accepted");

        assert_eq!(inventory_query.limit, MAX_CERTIFICATE_LIMIT);
    }

    #[test]
    fn inventory_query_rejects_zero_limit() {
        let query = CertificateQuery {
            limit: 0,
            ..Default::default()
        };

        assert!(inventory_query_from_api(&query).is_err());
    }

    #[test]
    fn inventory_query_rejects_limit_above_contract_max() {
        let query = CertificateQuery {
            limit: MAX_CERTIFICATE_LIMIT + 1,
            ..Default::default()
        };

        assert!(inventory_query_from_api(&query).is_err());
    }

    #[test]
    fn inventory_query_rejects_offset_too_large_for_database() {
        let query = CertificateQuery {
            offset: usize::MAX,
            ..Default::default()
        };

        assert!(inventory_query_from_api(&query).is_err());
    }

    #[test]
    fn inventory_query_rejects_hostname_with_port() {
        let query = CertificateQuery {
            hostname: Some("example.com:443".to_string()),
            ..Default::default()
        };

        assert!(inventory_query_from_api(&query).is_err());
    }

    #[test]
    fn inventory_query_accepts_rooted_fqdn_hostname_filter() {
        let query = CertificateQuery {
            hostname: Some("example.com.".to_string()),
            ..Default::default()
        };

        let inventory_query =
            inventory_query_from_api(&query).expect("rooted FQDN should be accepted");
        assert_eq!(inventory_query.hostname.as_deref(), Some("example.com"));
    }

    #[test]
    fn inventory_query_normalizes_hostname_filter_case() {
        let query = CertificateQuery {
            hostname: Some("EXAMPLE.COM".to_string()),
            ..Default::default()
        };

        let inventory_query =
            inventory_query_from_api(&query).expect("uppercase hostname should be valid");

        assert_eq!(inventory_query.hostname.as_deref(), Some("example.com"));
    }

    #[test]
    fn inventory_query_rejects_invalid_hostname_filter() {
        let query = CertificateQuery {
            hostname: Some("example..com".to_string()),
            ..Default::default()
        };

        assert!(inventory_query_from_api(&query).is_err());
    }

    #[test]
    fn certificate_fingerprint_accepts_sha256_hex_forms() {
        let plain = "a".repeat(64);
        let colon_separated = (0..32).map(|_| "aa").collect::<Vec<_>>().join(":");

        assert!(validate_certificate_fingerprint(&plain).is_ok());
        assert!(validate_certificate_fingerprint(&colon_separated).is_ok());
    }

    #[test]
    fn certificate_fingerprint_rejects_non_sha256_values() {
        assert!(validate_certificate_fingerprint("abc123").is_err());
        assert!(validate_certificate_fingerprint(&"g".repeat(64)).is_err());
        assert!(validate_certificate_fingerprint("").is_err());
    }

    #[test]
    fn certificate_fingerprint_rejects_misplaced_colons() {
        let malformed = format!("{}:", "a".repeat(64));

        assert!(validate_certificate_fingerprint(&malformed).is_err());
    }
}
