// OpenAPI Documentation

use crate::api::models::error::{TIMEOUT_RETRY_AFTER_SECONDS, WWW_AUTHENTICATE_CHALLENGE};
use crate::api::{
    models::{
        error::{ApiErrorResponse, RateLimitErrorResponse},
        request::{PolicyRequest, ScanOptions, ScanRequest},
        response::{
            CertificateListResponse, HealthResponse, ScanEndpointFailure, ScanPhaseFailure,
            ScanResponse, ScanStatusResponse, StatsResponse, StreamTicketResponse,
        },
    },
    routes,
};
use std::collections::{BTreeSet, btree_map::Entry};
use utoipa::{
    Modify, OpenApi,
    openapi::{
        ArrayBuilder, Content, ContentBuilder, Header, HeaderBuilder, Object, ObjectBuilder, Ref,
        RefOr, Response, ResponseBuilder, Responses, Schema, Type,
        path::ParameterIn,
        security::{
            ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityRequirement, SecurityScheme,
        },
    },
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
            ScanPhaseFailure,
            ScanEndpointFailure,
            HealthResponse,
            StatsResponse,
            CertificateListResponse,
            StreamTicketResponse,
            routes::credentials::CredentialView,
            routes::credentials::CredentialSecretResponse,

            // Error model
            ApiErrorResponse,
            RateLimitErrorResponse,
        )
    ),
    modifiers(&SecurityAddon, &RequestTimeoutAddon, &AccessErrorsAddon, &FieldWarningsAddon),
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

## Request Timeouts

A request that runs longer than the server's `request_timeout_seconds` is
answered with `503 Service Unavailable`, error code `TIMEOUT`, and a
`Retry-After` header (RFC 9110 §15.6.4). `408 Request Timeout` is not used:
RFC 9110 §15.5.9 reserves it for a client that is too slow to send its request.

## Rate Limiting

Requests are limited to the server's `rate_limit_per_minute` (default 100) per
minute, shared by the credentials of one tenant (per credential for tenant-less
ones); administrator credentials are not limited. A client address that fails
authentication `auth_failure_limit` times (default 10) within
`auth_failure_window_seconds` (default 300) is answered 429 for that many
seconds from the failure that reached the limit. Either 429 carries
`Retry-After` (seconds until the client may retry) and a
`RateLimitErrorResponse` body. Every response the per-credential limiter
counted, whatever its status, carries `X-RateLimit-Limit`,
`X-RateLimit-Remaining` and `X-RateLimit-Reset` (Unix time the window ends).
A 401 always carries `WWW-Authenticate: Bearer realm="cipherrun"`.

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

A failed attempt returned to the queue sends stage `retrying` with the failure
in `details` and `retry_at`, when the next attempt may start.

## Incomplete Scans

A scan that ran to its end is `completed` even when part of it could not be
covered: a phase that could not complete, or an address or MX host that could
not be scanned. `incomplete` (on `GET /api/v1/scan/{id}`, the `completed`
WebSocket message and the webhook) says so, with `failed_phases` and
`failed_endpoints` naming each gap; the CLI exits 1 for the same scan.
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
            components.add_security_scheme(
                "stream_ticket",
                SecurityScheme::ApiKey(ApiKey::Query(ApiKeyValue::with_description(
                    "ticket",
                    "One-use, 60-second ticket from `POST /api/v1/scan/{id}/stream-ticket`; only the scan's progress stream accepts it",
                ))),
            );
        }
        // The authentication layer takes the key from `X-API-Key` or from
        // `Authorization: Bearer`, so every operation secured by `api_key`
        // accepts `bearer` as the alternative requirement.
        let api_key = SecurityRequirement::new("api_key", Vec::<String>::new());
        let bearer = SecurityRequirement::new("bearer", Vec::<String>::new());
        for item in openapi.paths.paths.values_mut() {
            let operations = [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.delete,
                &mut item.patch,
            ];
            for operation in operations.into_iter().flatten() {
                if let Some(security) = operation.security.as_mut().filter(|s| s.contains(&api_key))
                {
                    security.push(bearer.clone());
                }
            }
        }
    }
}

const REQUEST_TIMEOUT_DESCRIPTION: &str =
    "Request exceeded the server's request timeout (error code `TIMEOUT`)";

/// Documents the request-timeout response on every operation: the timeout
/// layer wraps the whole router, so any endpoint can answer 503 `TIMEOUT`.
struct RequestTimeoutAddon;

impl Modify for RequestTimeoutAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        for item in openapi.paths.paths.values_mut() {
            let operations = [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.delete,
                &mut item.patch,
            ];
            for operation in operations.into_iter().flatten() {
                document_request_timeout(&mut operation.responses);
            }
        }
    }
}

/// `Retry-After` of a 503: only the request timeout sends it, always with the
/// same value. Each `Retry-After` header carries its own bounds because
/// OpenAPI Generator reuses the first description it saw for a header name
/// and schema, which put this description on every 429.
fn timeout_retry_after_header() -> Header {
    HeaderBuilder::new()
        .schema(Some(
            ObjectBuilder::new()
                .schema_type(Type::Integer)
                .minimum(Some(TIMEOUT_RETRY_AFTER_SECONDS))
                .maximum(Some(TIMEOUT_RETRY_AFTER_SECONDS))
                .build(),
        ))
        .description(Some(format!(
            "Sent only with error code `TIMEOUT`: seconds to wait before retrying (always {TIMEOUT_RETRY_AFTER_SECONDS}); other 503 answers carry no `Retry-After`"
        )))
        .build()
}

/// `Retry-After` of a 429, from the per-key rate limiter or the
/// failed-authentication throttle (both round up to at least one second).
fn rate_limit_retry_after_header() -> Header {
    HeaderBuilder::new()
        .schema(Some(
            ObjectBuilder::new()
                .schema_type(Type::Integer)
                .minimum(Some(1))
                .build(),
        ))
        .description(Some(
            "Seconds until the client may retry: the end of the rate-limit window, or of the block on a client address with too many failed authentications",
        ))
        .build()
}

fn document_request_timeout(responses: &mut Responses) {
    let retry_after = timeout_retry_after_header();
    match responses.responses.entry("503".to_string()) {
        Entry::Occupied(mut entry) => {
            if let RefOr::T(response) = entry.get_mut() {
                response.description =
                    format!("{}; or {REQUEST_TIMEOUT_DESCRIPTION}", response.description);
                response
                    .headers
                    .insert("Retry-After".to_string(), RefOr::T(retry_after));
            }
        }
        Entry::Vacant(entry) => {
            let body = ContentBuilder::new()
                .schema(Some(Ref::from_schema_name("ApiErrorResponse")))
                .build();
            entry.insert(RefOr::T(
                ResponseBuilder::new()
                    .description(REQUEST_TIMEOUT_DESCRIPTION)
                    .header("Retry-After", retry_after)
                    .content("application/json", body)
                    .build(),
            ));
        }
    }
}

/// Documents the responses every authenticated operation can return before
/// its handler runs: the authentication layer answers 401 and the per-key
/// rate limiter 429, the query and path extractors reject an unparsable
/// parameter with 400, and the JSON body extractor rejects a malformed (400),
/// oversized (413), untyped (415) or ill-typed (422) body. Every rejection is
/// an `ApiErrorResponse` JSON body.
struct AccessErrorsAddon;

impl Modify for AccessErrorsAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        for item in openapi.paths.paths.values_mut() {
            let operations = [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.delete,
                &mut item.patch,
            ];
            for operation in operations.into_iter().flatten() {
                if operation
                    .security
                    .as_ref()
                    .is_some_and(|requirements| !requirements.is_empty())
                {
                    document_access_errors(&mut operation.responses);
                }
                if operation.parameters.as_ref().is_some_and(|parameters| {
                    parameters.iter().any(|parameter| {
                        matches!(
                            parameter,
                            RefOr::T(parameter)
                                if matches!(parameter.parameter_in, ParameterIn::Query | ParameterIn::Path)
                        )
                    })
                }) {
                    document_parameter_rejections(&mut operation.responses);
                }
                if operation.request_body.is_some() {
                    document_body_rejections(&mut operation.responses);
                }
            }
        }
    }
}

fn json_response(description: &str, schema: &str) -> ResponseBuilder {
    ResponseBuilder::new().description(description).content(
        "application/json",
        ContentBuilder::new()
            .schema(Some(Ref::from_schema_name(schema)))
            .build(),
    )
}

fn integer_header(description: &str) -> Header {
    HeaderBuilder::new()
        .schema(Some(Object::with_type(Type::Integer)))
        .description(Some(description))
        .build()
}

fn document_access_errors(responses: &mut Responses) {
    let unauthorized = responses
        .responses
        .entry("401".to_string())
        .or_insert_with(|| {
            RefOr::T(
                json_response(
                    "Missing, invalid, expired or revoked API key (error code `UNAUTHORIZED`)",
                    "ApiErrorResponse",
                )
                .build(),
            )
        });
    // Every 401 carries the challenge (RFC 9110 §15.5.2), the stream's too.
    if let RefOr::T(response) = unauthorized {
        response.headers.insert(
            "WWW-Authenticate".to_string(),
            HeaderBuilder::new()
                .schema(Some(Object::with_type(Type::String)))
                .description(Some(format!(
                    "Always `{WWW_AUTHENTICATE_CHALLENGE}` (RFC 9110 §15.5.2, RFC 6750 §3)"
                )))
                .build()
                .into(),
        );
    }
    responses
        .responses
        .entry("429".to_string())
        .or_insert_with(|| {
            RefOr::T(
            json_response(
                "Per-key (or per-tenant) rate limit exceeded (administrator keys are not limited), or too many failed authentications from the client address",
                "RateLimitErrorResponse",
            )
            .header("Retry-After", rate_limit_retry_after_header())
            .header("X-RateLimit-Limit", integer_header("Requests allowed per window, or failed authentications allowed per window when the client address is throttled"))
            .header("X-RateLimit-Remaining", integer_header("Always 0 on this response"))
            .header("X-RateLimit-Reset", integer_header("Unix time the client may retry (the window ends or the address block lifts)"))
            .build(),
        )
        });
}

const MALFORMED_BODY_DESCRIPTION: &str =
    "Request body is not valid JSON (error code `MALFORMED_JSON`)";

const INVALID_PARAMETER_DESCRIPTION: &str = "Query string or path parameter is invalid (error code `INVALID_QUERY`, `INVALID_PATH` or `BAD_REQUEST`)";

/// Document a 400 `ApiErrorResponse`, or extend the description of the 400
/// the operation already documents.
fn document_bad_request(responses: &mut Responses, description: &str) {
    match responses.responses.entry("400".to_string()) {
        Entry::Occupied(mut entry) => {
            if let RefOr::T(response) = entry.get_mut() {
                response.description = format!("{}; or {description}", response.description);
                response
                    .content
                    .entry("application/json".to_string())
                    .or_insert_with(api_error_content);
            }
        }
        Entry::Vacant(entry) => {
            entry.insert(RefOr::T(
                json_response(description, "ApiErrorResponse").build(),
            ));
        }
    }
}

fn api_error_content() -> RefOr<Content> {
    RefOr::T(
        ContentBuilder::new()
            .schema(Some(Ref::from_schema_name("ApiErrorResponse")))
            .build(),
    )
}

/// Operations with query or path parameters answer 400 when one does not parse.
fn document_parameter_rejections(responses: &mut Responses) {
    document_bad_request(responses, INVALID_PARAMETER_DESCRIPTION);
}

/// Body rejections answer with `ApiErrorResponse` and the status axum chose.
fn document_body_rejections(responses: &mut Responses) {
    document_bad_request(responses, MALFORMED_BODY_DESCRIPTION);
    let rejections = [
        (
            "413",
            "Request body larger than the server's `max_body_size` (error code `PAYLOAD_TOO_LARGE`); sent with `Connection: close`, as the unread body ends the connection",
        ),
        (
            "415",
            "Missing `Content-Type: application/json` header (error code `UNSUPPORTED_MEDIA_TYPE`)",
        ),
        (
            "422",
            "Request body does not match the request schema, e.g. a missing field or wrong type (error code `INVALID_BODY`)",
        ),
    ];
    for (status, description) in rejections {
        responses
            .responses
            .entry(status.to_string())
            .or_insert_with(|| RefOr::T(json_response(description, "ApiErrorResponse").build()));
    }
}

/// Statuses answered before the handler parses the body, so they never
/// carry unknown-field warnings.
const PRE_PARSE_STATUSES: [&str; 5] = ["401", "413", "415", "422", "429"];

const WARNING_HEADER_DESCRIPTION: &str = "One `299 - \"unknown field \\\"<path>\\\"\"` value per unknown request field (`fieldValidation=Warn`)";

const WARNINGS_PROPERTY_DESCRIPTION: &str =
    "Unknown request fields ignored under `fieldValidation=Warn`; present only when there are any";

/// Documents what `fieldValidation=Warn` adds to the answers of operations
/// that take the parameter: a `Warning` header per unknown field and a
/// `warnings` array in the JSON object body.
struct FieldWarningsAddon;

impl Modify for FieldWarningsAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let mut schemas = BTreeSet::new();
        for item in openapi.paths.paths.values_mut() {
            let operations = [&mut item.put, &mut item.post, &mut item.patch];
            for operation in operations.into_iter().flatten().filter(|operation| {
                operation.parameters.iter().flatten().any(
                    |parameter| matches!(parameter, RefOr::T(parameter) if parameter.name == "fieldValidation"),
                )
            }) {
                schemas.extend(document_field_warnings(&mut operation.responses));
            }
        }
        let components = openapi.components.get_or_insert_with(Default::default);
        for name in schemas {
            if let Some(RefOr::T(Schema::Object(object))) = components.schemas.get_mut(&name) {
                object
                    .properties
                    .insert("warnings".to_string(), warnings_property());
            }
        }
    }
}

/// Add the `Warning` header to the responses a handler answers after parsing
/// the body, and return the component schemas of their JSON bodies.
fn document_field_warnings(responses: &mut Responses) -> Vec<String> {
    responses
        .responses
        .iter_mut()
        .filter(|(status, _)| !PRE_PARSE_STATUSES.contains(&status.as_str()))
        .filter_map(|(_, response)| match response {
            RefOr::T(response) => Some(response),
            RefOr::Ref(_) => None,
        })
        .filter_map(|response| {
            response.headers.insert(
                "Warning".to_string(),
                RefOr::T(
                    HeaderBuilder::new()
                        .schema(Some(Object::with_type(Type::String)))
                        .description(Some(WARNING_HEADER_DESCRIPTION))
                        .build(),
                ),
            );
            json_body_schema(response)
        })
        .collect()
}

fn json_body_schema(response: &Response) -> Option<String> {
    match response.content.get("application/json") {
        Some(RefOr::T(Content {
            schema: Some(RefOr::Ref(reference)),
            ..
        })) => Some(
            reference
                .ref_location
                .trim_start_matches("#/components/schemas/")
                .to_string(),
        ),
        _ => None,
    }
}

fn warnings_property() -> RefOr<Schema> {
    ArrayBuilder::new()
        .items(ObjectBuilder::new().schema_type(Type::String))
        .description(Some(WARNINGS_PROPERTY_DESCRIPTION))
        .into()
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
    fn secured_operations_accept_the_api_key_header_or_a_bearer_token() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let mut secured = 0;
        for item in doc["paths"].as_object().expect("paths").values() {
            for operation in item.as_object().expect("path item").values() {
                let Some(security) = operation["security"].as_array() else {
                    continue;
                };
                assert_eq!(security[0], serde_json::json!({ "api_key": [] }));
                assert_eq!(security.last(), Some(&serde_json::json!({ "bearer": [] })));
                secured += 1;
            }
        }
        assert!(secured > 10);
        assert!(
            doc["paths"]["/api/v1/health"]["get"]
                .get("security")
                .is_none()
        );
    }

    #[test]
    fn only_the_progress_stream_accepts_a_stream_ticket() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let scheme = &doc["components"]["securitySchemes"]["stream_ticket"];
        assert_eq!(scheme["type"], "apiKey");
        assert_eq!(scheme["in"], "query");
        assert_eq!(scheme["name"], "ticket");
        let ticket = serde_json::json!({ "stream_ticket": [] });
        for (path, item) in doc["paths"].as_object().expect("paths") {
            for operation in item.as_object().expect("path item").values() {
                let takes_ticket = operation["security"]
                    .as_array()
                    .is_some_and(|security| security.contains(&ticket));
                assert_eq!(takes_ticket, path == "/api/v1/scan/{id}/stream", "{path}");
            }
        }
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

    #[test]
    fn every_operation_documents_the_request_timeout_as_503() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let paths = doc["paths"].as_object().expect("paths");
        let mut operations = 0;
        for item in paths.values() {
            for (_, operation) in item.as_object().expect("path item") {
                let responses = &operation["responses"];
                assert!(responses.get("408").is_none());
                let unavailable = &responses["503"];
                assert!(
                    unavailable["description"]
                        .as_str()
                        .expect("503 description")
                        .contains("TIMEOUT")
                );
                assert_eq!(
                    unavailable["headers"]["Retry-After"]["schema"]["type"],
                    "integer"
                );
                operations += 1;
            }
        }
        assert!(operations > 10);

        let queue_full = &doc["paths"]["/api/v1/scan"]["post"]["responses"]["503"];
        let description = queue_full["description"].as_str().expect("description");
        assert!(description.starts_with("Queue is full, or "));
        // A webhook request on a server without a signing secret is refused
        // with 503 too; clients need to know it is not a full queue.
        assert!(description.contains("`webhook_signing_secret_file`"));
    }

    /// OpenAPI Generator keys header documentation on the header name and
    /// schema, so two `Retry-After` headers with the same schema get the first
    /// one's description everywhere (the SDK told 429 clients "30 on a request
    /// timeout"). Each source keeps its own schema and description.
    #[test]
    fn retry_after_headers_describe_their_own_source() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let stats = &doc["paths"]["/api/v1/stats"]["get"]["responses"];
        let limited = &stats["429"]["headers"]["Retry-After"];
        let timed_out = &stats["503"]["headers"]["Retry-After"];
        assert_eq!(limited["schema"]["minimum"], 1);
        assert!(limited["schema"].get("maximum").is_none());
        assert_eq!(timed_out["schema"]["minimum"], TIMEOUT_RETRY_AFTER_SECONDS);
        assert_eq!(timed_out["schema"]["maximum"], TIMEOUT_RETRY_AFTER_SECONDS);
        assert_ne!(limited["schema"], timed_out["schema"]);
        let limited = limited["description"].as_str().expect("429 description");
        assert!(limited.contains("failed authentications"), "{limited}");
        assert!(!limited.contains("timeout"), "{limited}");
        let timed_out = timed_out["description"].as_str().expect("503 description");
        assert!(timed_out.contains("`TIMEOUT`"), "{timed_out}");
        assert!(
            timed_out.contains("other 503 answers carry no"),
            "{timed_out}"
        );
    }

    #[test]
    fn request_timeout_addon_leaves_referenced_503_responses_alone() {
        let mut responses = Responses::new();
        responses
            .responses
            .insert("503".to_string(), RefOr::Ref(Ref::new("#/x")));
        document_request_timeout(&mut responses);
        assert!(matches!(responses.responses["503"], RefOr::Ref(_)));
    }

    #[test]
    fn authenticated_operations_document_401_and_429_but_health_does_not() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let health = &doc["paths"]["/api/v1/health"]["get"]["responses"];
        assert!(health.get("401").is_none() && health.get("429").is_none());

        let stats = &doc["paths"]["/api/v1/stats"]["get"]["responses"];
        assert_eq!(
            stats["401"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ApiErrorResponse"
        );
        assert_eq!(
            stats["429"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/RateLimitErrorResponse"
        );
        assert_eq!(
            stats["429"]["headers"]["Retry-After"]["schema"]["type"],
            "integer"
        );
        assert!(stats.get("422").is_none());
        // The challenge every 401 sends, on routes whose 401 the addon wrote
        // and on the stream, which documents its own.
        for unauthorized in [
            &stats["401"],
            &doc["paths"]["/api/v1/scan/{id}/stream"]["get"]["responses"]["401"],
        ] {
            let challenge = unauthorized["headers"]["WWW-Authenticate"]["description"]
                .as_str()
                .expect("401 documents WWW-Authenticate");
            assert!(
                challenge.contains(WWW_AUTHENTICATE_CHALLENGE),
                "{challenge}"
            );
        }

        let create = &doc["paths"]["/api/v1/scan"]["post"]["responses"];
        for status in ["400", "413", "415", "422"] {
            assert_eq!(
                create[status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/ApiErrorResponse"
            );
            assert!(create[status]["content"].get("text/plain").is_none());
        }

        let certificates = &doc["paths"]["/api/v1/certificates"]["get"]["responses"];
        assert!(
            certificates["400"]["description"]
                .as_str()
                .is_some_and(|description| description.contains("INVALID_QUERY"))
        );
        assert!(stats.get("400").is_none());
    }

    /// Handlers answer 502/504 `TARGET_*` when the target of a scan they run
    /// fails, 500 `INTERNAL_ERROR` when the scan fails otherwise or
    /// storage cannot be read, and 503 when the database or `policy_dir` they
    /// need is not configured; the spec must say so.
    #[test]
    fn server_side_failures_are_documented_as_api_errors() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let error_ref = "#/components/schemas/ApiErrorResponse";
        let failing = [
            (
                "/api/v1/compliance/{framework}",
                "get",
                "500",
                "scan of the target failed",
            ),
            (
                "/api/v1/policies/{id}/evaluate",
                "post",
                "500",
                "scan of the target failed",
            ),
            (
                "/api/v1/policies/{id}/evaluate",
                "post",
                "503",
                "policy_dir",
            ),
            ("/api/v1/policies", "post", "500", "policy file"),
            ("/api/v1/policies", "post", "503", "policy_dir"),
            ("/api/v1/policies/{id}", "get", "503", "policy_dir"),
            ("/api/v1/certificates", "get", "503", "no database"),
            (
                "/api/v1/certificates/{fingerprint}",
                "get",
                "500",
                "database query",
            ),
            ("/api/v1/history/{domain}", "get", "503", "no database"),
            ("/api/v1/stats", "get", "500", "INTERNAL_ERROR"),
            ("/api/v1/scan/{id}/stream", "get", "404", "Scan not found"),
        ];
        for (path, method, status, phrase) in failing {
            let response = &doc["paths"][path][method]["responses"][status];
            assert!(
                response["description"]
                    .as_str()
                    .is_some_and(|description| description.contains(phrase)),
                "{method} {path} {status}: {response}"
            );
            assert_eq!(
                response["content"]["application/json"]["schema"]["$ref"], error_ref,
                "{method} {path} {status}"
            );
        }

        let target_codes = [
            ("502", "TARGET_UNREACHABLE"),
            ("502", "TARGET_DNS_FAILED"),
            ("502", "TARGET_HANDSHAKE_FAILED"),
            ("504", "TARGET_TIMEOUT"),
        ];
        let scanning = [
            ("/api/v1/compliance/{framework}", "get"),
            ("/api/v1/policies/{id}/evaluate", "post"),
        ];
        for (path, method) in scanning {
            for (status, code) in target_codes {
                let response = &doc["paths"][path][method]["responses"][status];
                assert!(
                    response["description"]
                        .as_str()
                        .is_some_and(|description| description.contains(code)),
                    "{method} {path} {status}: {response}"
                );
                assert_eq!(
                    response["content"]["application/json"]["schema"]["$ref"], error_ref,
                    "{method} {path} {status}"
                );
            }
        }
    }

    #[test]
    fn field_validation_operations_document_warnings() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
        let create = &doc["paths"]["/api/v1/scan"]["post"]["responses"];
        assert_eq!(
            create["201"]["headers"]["Warning"]["schema"]["type"],
            "string"
        );
        assert_eq!(
            create["409"]["headers"]["Warning"]["schema"]["type"],
            "string"
        );
        for status in PRE_PARSE_STATUSES {
            assert!(
                create[status]["headers"].get("Warning").is_none(),
                "{status}"
            );
        }
        let status = &doc["paths"]["/api/v1/scan/{id}"]["get"]["responses"]["200"];
        assert!(status.get("headers").is_none());
        for schema in ["ScanResponse", "PolicyResponse", "ApiErrorResponse"] {
            let warnings = &doc["components"]["schemas"][schema]["properties"]["warnings"];
            assert_eq!(warnings["items"]["type"], "string", "{schema}");
            assert!(
                !doc["components"]["schemas"][schema]["required"]
                    .as_array()
                    .expect("required")
                    .iter()
                    .any(|name| name == "warnings")
            );
        }
        assert!(
            doc["components"]["schemas"]["ScanStatusResponse"]["properties"]
                .get("warnings")
                .is_none()
        );
    }

    #[test]
    fn field_warnings_skip_referenced_responses_and_bodies_without_a_schema_ref() {
        let mut responses = Responses::new();
        responses
            .responses
            .insert("200".to_string(), RefOr::Ref(Ref::new("#/x")));
        responses.responses.insert(
            "204".to_string(),
            RefOr::T(ResponseBuilder::new().description("No body").build()),
        );
        assert!(document_field_warnings(&mut responses).is_empty());
        assert!(matches!(responses.responses["200"], RefOr::Ref(_)));
        let RefOr::T(no_body) = &responses.responses["204"] else {
            panic!("204 should be an inline response");
        };
        assert!(no_body.headers.contains_key("Warning"));
    }

    #[test]
    fn body_rejections_add_a_json_400_when_none_is_documented() {
        let mut responses = Responses::new();
        document_body_rejections(&mut responses);
        let RefOr::T(bad_request) = &responses.responses["400"] else {
            panic!("400 should be an inline response");
        };
        assert_eq!(bad_request.description, MALFORMED_BODY_DESCRIPTION);
        assert!(bad_request.content.contains_key("application/json"));
    }

    #[test]
    fn bad_request_adds_json_content_to_a_documented_400_without_it() {
        let mut responses = Responses::new();
        responses.responses.insert(
            "400".to_string(),
            RefOr::T(ResponseBuilder::new().description("Bad target").build()),
        );
        document_parameter_rejections(&mut responses);
        let RefOr::T(bad_request) = &responses.responses["400"] else {
            panic!("400 should be an inline response");
        };
        assert_eq!(
            bad_request.description,
            format!("Bad target; or {INVALID_PARAMETER_DESCRIPTION}")
        );
        assert!(bad_request.content.contains_key("application/json"));
    }

    #[test]
    fn access_errors_leave_a_referenced_401_alone_and_still_add_429() {
        let mut responses = Responses::new();
        responses
            .responses
            .insert("401".to_string(), RefOr::Ref(Ref::new("#/x")));
        document_access_errors(&mut responses);
        assert!(matches!(responses.responses["401"], RefOr::Ref(_)));
        assert!(matches!(responses.responses["429"], RefOr::T(_)));
    }

    #[test]
    fn body_rejections_leave_a_referenced_400_alone() {
        let mut responses = Responses::new();
        responses
            .responses
            .insert("400".to_string(), RefOr::Ref(Ref::new("#/x")));
        document_body_rejections(&mut responses);
        assert!(matches!(responses.responses["400"], RefOr::Ref(_)));
    }

    #[test]
    fn field_warnings_leave_non_object_body_schemas_untouched() {
        // A Warn operation whose JSON body is an array, or names a schema the
        // document lacks, gets the Warning header but no `warnings` property
        // grafted onto a schema that is not an object.
        let mut doc: utoipa::openapi::OpenApi = serde_json::from_value(serde_json::json!({
            "openapi": "3.1.0",
            "info": { "title": "t", "version": "1" },
            "paths": { "/items": { "post": {
                "parameters": [{ "name": "fieldValidation", "in": "query", "required": false, "schema": { "type": "string" } }],
                "responses": {
                    "200": { "description": "list", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Listing" } } } },
                    "201": { "description": "gone", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Missing" } } } }
                }
            } } },
            "components": { "schemas": { "Listing": { "type": "array", "items": { "type": "string" } } } }
        }))
        .expect("spec deserializes");
        FieldWarningsAddon.modify(&mut doc);
        let spec = serde_json::to_value(&doc).expect("spec serializes");
        let responses = &spec["paths"]["/items"]["post"]["responses"];
        assert!(responses["200"]["headers"]["Warning"].is_object());
        assert!(responses["201"]["headers"]["Warning"].is_object());
        let schemas = &spec["components"]["schemas"];
        assert_eq!(
            schemas["Listing"],
            serde_json::json!({ "type": "array", "items": { "type": "string" } })
        );
        assert!(schemas.get("Missing").is_none());
    }
}
