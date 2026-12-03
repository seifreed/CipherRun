// OpenAPI Documentation

use crate::api::{
    models::{
        error::ApiErrorResponse,
        request::{PolicyRequest, ScanOptions, ScanRequest},
        response::{
            CertificateListResponse, HealthResponse, ScanResponse, ScanStatusResponse,
            StatsResponse, StreamTicketResponse,
        },
    },
    routes,
};
use utoipa::{
    Modify, OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme},
};

/// OpenAPI documentation structure
#[derive(OpenApi)]
#[openapi(
    paths(
        routes::scans::create_scan,
        routes::scans::get_scan_status,
        routes::scans::get_scan_results,
        routes::scans::cancel_scan,
        routes::scans::websocket_handler,
        routes::scans::create_stream_ticket,
        routes::credentials::list_credentials,
        routes::credentials::create_credential,
        routes::credentials::rotate_credential,
        routes::credentials::revoke_credential,
        routes::certificates::list_certificates,
        routes::certificates::get_certificate,
        routes::compliance::check_compliance,
        routes::policies::create_policy,
        routes::policies::get_policy,
        routes::policies::evaluate_policy,
        routes::history::get_history,
        routes::stats::get_stats,
        routes::health::health_check,
    ),
    components(
        schemas(
            // Request models
            ScanRequest,
            ScanOptions,
            PolicyRequest,
            routes::credentials::CreateCredentialRequest,
            routes::credentials::RotateCredentialRequest,

            // Response models
            ScanResponse,
            ScanStatusResponse,
            HealthResponse,
            StatsResponse,
            CertificateListResponse,
            StreamTicketResponse,
            routes::credentials::CredentialView,
            routes::credentials::CredentialSecretResponse,

            // Error model
            ApiErrorResponse,
        )
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "scans", description = "Scan management endpoints"),
        (name = "credentials", description = "Administrator credential lifecycle"),
        (name = "certificates", description = "Certificate inventory management"),
        (name = "compliance", description = "Compliance checking"),
        (name = "policies", description = "Policy management and evaluation"),
        (name = "history", description = "Scan history queries"),
        (name = "stats", description = "API statistics"),
        (name = "health", description = "Health check"),
    ),
    info(
        title = "CipherRun API",
        version = "1.0.0",
        description = r#"
# CipherRun REST API

A production-ready REST API for CipherRun, a comprehensive TLS/SSL security scanner.

## Features

- **Asynchronous Scans**: Queue scans and poll for status or use WebSockets for real-time updates
- **Certificate Inventory**: Track and monitor SSL/TLS certificates
- **Compliance Checking**: Verify configurations against industry standards
- **Policy Enforcement**: Define and evaluate custom security policies
- **Scan History**: Query historical scan data

## Authentication

All endpoints (except `/health`) require authentication via API key.

Pass the API key in either the `X-API-Key` header or an HTTP Bearer header:

```
X-API-Key: your-api-key-here
Authorization: Bearer your-api-key-here
```

## Rate Limiting

API requests are rate limited to 100 requests per minute per API key.

## WebSocket Streaming

Request a 60-second, one-use ticket with `POST /api/v1/scan/{id}/stream-ticket`,
then connect to the returned `websocket_url`. API credentials are never accepted
in query parameters.

The WebSocket sends JSON progress messages:

```json
{
  "msg_type": "progress",
  "scan_id": "uuid",
  "progress": 45,
  "stage": "testing_ciphers",
  "timestamp": "2025-11-09T12:00:00Z"
}
```
"#,
        contact(
            name = "CipherRun",
            url = "https://github.com/seifreed/cipherrun",
            email = "security@cipherrun.io"
        ),
        license(
            name = "GPL-3.0-or-later",
            url = "https://www.gnu.org/licenses/gpl-3.0.en.html"
        )
    ),
    servers(
        (url = "http://localhost:8080", description = "Local development server"),
        (url = "https://api.cipherrun.io", description = "Production server")
    )
)]
pub struct ApiDoc;

/// Security scheme modifier
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "api_key",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-API-Key"))),
            );
            components.add_security_scheme(
                "bearer",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openapi_contains_security_scheme_and_title() {
        let doc = ApiDoc::openapi();
        assert_eq!(doc.info.title, "CipherRun API");

        let schemes = doc
            .components
            .as_ref()
            .map(|c| &c.security_schemes)
            .expect("security schemes should be present");

        assert!(schemes.contains_key("api_key"));
        assert!(schemes.contains_key("bearer"));
    }

    #[test]
    fn test_openapi_has_servers() {
        let doc = ApiDoc::openapi();
        assert!(doc.servers.is_some());
        let servers = doc.servers.unwrap();
        assert!(!servers.is_empty());
    }

    #[test]
    fn security_modifier_handles_missing_components() {
        let mut doc = ApiDoc::openapi();
        doc.components = None;

        SecurityAddon.modify(&mut doc);

        assert!(doc.components.is_none());
    }
}
