//! Every status the API router answers must be documented for that
//! operation in the OpenAPI spec.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use cipherrun::api::openapi::ApiDoc;
use serde_json::Value;
use utoipa::OpenApi;

mod common;

fn operations() -> Vec<(String, String, Value)> {
    let spec = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
    let mut operations = Vec::new();
    for (path, item) in spec["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("path item") {
            operations.push((method.to_uppercase(), path.clone(), operation.clone()));
        }
    }
    operations
}

fn concrete(path: &str) -> String {
    path.replace("{id}", "00000000-0000-0000-0000-000000000000")
        .replace("{key_id}", "missing-key")
        .replace("{fingerprint}", "ab")
        .replace("{framework}", "pci-dss-v4")
        .replace("{domain}", "example.com")
}

/// The production router, with the test credentials of `common::api`.
fn production_router() -> axum::Router {
    cipherrun::api::ApiServer::new(common::api::test_api_config())
        .expect("server should build")
        .router()
        .expect("router should build")
}

async fn status_of(method: &str, path: &str, api_key: Option<&str>, body: &str) -> StatusCode {
    let app = production_router();
    let mut request = Request::builder().method(method).uri(concrete(path));
    if let Some(key) = api_key {
        request = request.header("X-API-Key", key);
    }
    if method == "POST" {
        request = request.header("Content-Type", "application/json");
    }
    let request = request
        .body(Body::from(body.to_string()))
        .expect("request should build");
    common::api::send(&app, request).await.status()
}

fn undocumented(
    method: &str,
    path: &str,
    operation: &Value,
    status: StatusCode,
    case: &str,
) -> Option<String> {
    let responses = operation["responses"].as_object().expect("responses");
    (!responses.contains_key(status.as_str())).then(|| {
        format!(
            "{method} {path} answered {status} {case}; documented: {:?}",
            responses.keys().collect::<Vec<_>>()
        )
    })
}

#[tokio::test]
async fn every_status_the_router_answers_is_documented() {
    let mut checked = 0;
    let mut failures = Vec::new();
    for (method, path, operation) in operations() {
        let secured = operation["security"]
            .as_array()
            .is_some_and(|requirements| !requirements.is_empty());
        if !secured {
            continue;
        }
        let cases: [(Option<&str>, &str, &str); 5] = [
            (None, "{}", "without an API key"),
            (Some("test-readonly-key"), "{}", "to a ReadOnly key"),
            (Some("test-user-key"), "{}", "to a User key"),
            (Some("test-admin-key"), "{", "to malformed JSON"),
            (Some("test-admin-key"), "{}", "to an empty object"),
        ];
        for (api_key, body, case) in cases {
            if method != "POST" && body == "{" {
                continue;
            }
            let status = status_of(&method, &path, api_key, body).await;
            failures.extend(undocumented(&method, &path, &operation, status, case));
            checked += 1;
        }
    }
    assert!(checked > 50, "only {checked} requests were checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
async fn idempotency_key_reuse_is_documented_as_a_conflict() {
    let app = production_router();
    let mut statuses = Vec::new();
    for target in ["93.184.215.14", "93.184.215.15"] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/scan")
            .header("X-API-Key", "test-user-key")
            .header("Idempotency-Key", "contract-test")
            .header("Content-Type", "application/json")
            .body(Body::from(format!(r#"{{"target":"{target}"}}"#)))
            .expect("request should build");
        statuses.push(common::api::send(&app, request).await.status());
    }
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);

    let spec = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
    let create = &spec["paths"]["/api/v1/scan"]["post"];
    assert!(create["responses"]["409"].is_object());
    assert!(
        create["parameters"]
            .as_array()
            .expect("parameters")
            .iter()
            .any(|parameter| parameter["name"] == "Idempotency-Key" && parameter["in"] == "header")
    );
}

/// Send `request` to a production router whose body limit is `max_body_size`
/// and return the status, `Content-Type` and parsed JSON body.
async fn rejection_of(
    request: Request<Body>,
    max_body_size: usize,
) -> (StatusCode, Option<String>, Value) {
    let mut config = common::api::test_api_config();
    config.max_body_size = max_body_size;
    let app = common::api::test_api_router_with_config(config);
    let response = common::api::send(&app, request).await;
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body should be readable");
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        panic!(
            "{status} body is not JSON ({error}): {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, content_type, body)
}

fn rejection_request(
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    body: impl Into<Body>,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("X-API-Key", "test-admin-key");
    if let Some(content_type) = content_type {
        request = request.header("Content-Type", content_type);
    }
    request.body(body.into()).expect("request should build")
}

#[tokio::test]
async fn extractor_rejections_are_documented_api_error_json() {
    let json = Some("application/json");
    let cases = [
        (
            "GET",
            "/api/v1/certificates",
            rejection_request("GET", "/api/v1/certificates?limit=abc", None, ""),
            StatusCode::BAD_REQUEST,
            "INVALID_QUERY",
        ),
        (
            "GET",
            "/api/v1/scan/{id}",
            rejection_request("GET", "/api/v1/scan/%FF", None, ""),
            StatusCode::BAD_REQUEST,
            "INVALID_PATH",
        ),
        (
            "GET",
            "/api/v1/scan/{id}/stream",
            rejection_request("GET", &concrete("/api/v1/scan/{id}/stream"), None, ""),
            StatusCode::BAD_REQUEST,
            "INVALID_WEBSOCKET_UPGRADE",
        ),
        (
            "POST",
            "/api/v1/scan",
            rejection_request("POST", "/api/v1/scan", json, "{"),
            StatusCode::BAD_REQUEST,
            "MALFORMED_JSON",
        ),
        (
            "POST",
            "/api/v1/scan",
            rejection_request("POST", "/api/v1/scan", None, r#"{"target":"a"}"#),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UNSUPPORTED_MEDIA_TYPE",
        ),
        (
            "POST",
            "/api/v1/scan",
            rejection_request("POST", "/api/v1/scan", json, "x".repeat(4096)),
            StatusCode::PAYLOAD_TOO_LARGE,
            "PAYLOAD_TOO_LARGE",
        ),
        (
            "POST",
            "/api/v1/scan",
            rejection_request("POST", "/api/v1/scan", json, r#"{"target":5}"#),
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_BODY",
        ),
        (
            "POST",
            "/api/v1/scan",
            rejection_request("POST", "/api/v1/scan", json, "[]"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "INVALID_BODY",
        ),
        (
            "POST",
            "/api/v1/scan",
            rejection_request(
                "POST",
                "/api/v1/scan?fieldValidation=Strict",
                json,
                r#"{"target":"example.com","typo":1}"#,
            ),
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
        ),
    ];
    let spec = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
    for (method, path, request, status, code) in cases {
        let (actual, content_type, body) = rejection_of(request, 1024).await;
        assert_eq!(actual, status, "{method} {path} ({code}): {body}");
        assert_eq!(content_type.as_deref(), Some("application/json"), "{code}");
        assert_eq!(body["error"], code, "{body}");
        assert_eq!(body["status"], status.as_u16(), "{body}");
        assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));
        let documented = &spec["paths"][path][method.to_lowercase()]["responses"][status.as_str()]
            ["content"]["application/json"]["schema"]["$ref"];
        assert_eq!(
            documented, "#/components/schemas/ApiErrorResponse",
            "{method} {path} {status} is not documented as ApiErrorResponse"
        );
    }
}

/// A path or method no route serves answers with the same `ApiErrorResponse`
/// JSON body as every other error, and a 405 keeps its `Allow` header.
#[tokio::test]
async fn unknown_paths_and_methods_are_api_error_json() {
    for (request, status, code) in [
        (
            rejection_request("GET", "/api/v1/no-such-route", None, ""),
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
        ),
        (
            rejection_request("GET", "/no-such-route", None, ""),
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
        ),
        (
            rejection_request("PUT", "/api/v1/stats", None, ""),
            StatusCode::METHOD_NOT_ALLOWED,
            "METHOD_NOT_ALLOWED",
        ),
        (
            rejection_request("PATCH", "/health", None, ""),
            StatusCode::METHOD_NOT_ALLOWED,
            "METHOD_NOT_ALLOWED",
        ),
    ] {
        let app = production_router();
        let response = common::api::send(&app, request).await;
        assert_eq!(response.status(), status);
        if status == StatusCode::METHOD_NOT_ALLOWED {
            assert!(
                response.headers().contains_key("allow"),
                "405 must keep Allow"
            );
        }
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body should be readable");
        let body: Value = serde_json::from_slice(&bytes).expect("error body is JSON");
        assert_eq!(body["error"], code, "{body}");
        assert_eq!(body["status"], status.as_u16(), "{body}");
    }
}

/// A stored scan job the database backend cannot decode answers 500
/// `INTERNAL_ERROR` on every route that reads the job; each must document it.
#[tokio::test]
async fn unreadable_stored_job_errors_are_documented() {
    use cipherrun::api::contract::JobBackend;
    use cipherrun::api::jobs::ScanJob;
    use cipherrun::db::{DatabaseConfig, DatabasePool};

    let directory = tempfile::tempdir().expect("temporary directory should exist");
    let pool = std::sync::Arc::new(
        DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
            .await
            .expect("SQLite database should open"),
    );
    let mut config = common::api::test_api_config();
    config.job_backend = JobBackend::Database;
    config.local_executor = false;
    let server = cipherrun::api::ApiServer::with_db_pool(config, Some(pool.clone()))
        .expect("database-backed server should build");
    let id = server
        .state()
        .job_queue
        .enqueue(ScanJob::new(
            "example.com:443".to_string(),
            Default::default(),
            None,
        ))
        .await
        .expect("job should enqueue");
    let DatabasePool::Sqlite(sqlite) = pool.as_ref() else {
        panic!("the test config opens a SQLite pool")
    };
    sqlx::query("UPDATE cipherrun_jobs SET job_json = '\"unreadable\"' WHERE id = ?")
        .bind(&id)
        .execute(sqlite)
        .await
        .expect("job record should be corrupted");
    let app = server.router().expect("router should build");

    let spec = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
    let routes = [
        ("GET", "/api/v1/scan/{id}"),
        ("DELETE", "/api/v1/scan/{id}"),
        ("GET", "/api/v1/scan/{id}/results"),
        ("POST", "/api/v1/scan/{id}/stream-ticket"),
    ];
    for (method, path) in routes {
        let request = Request::builder()
            .method(method)
            .uri(path.replace("{id}", &id))
            .header("X-API-Key", "test-admin-key")
            .body(Body::empty())
            .expect("request should build");
        let response = common::api::send(&app, request).await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body should be readable");
        let body: Value = serde_json::from_slice(&bytes).expect("error body is JSON");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{method} {path}");
        assert_eq!(body["error"], "INTERNAL_ERROR", "{method} {path}: {body}");
        let documented = &spec["paths"][path][method.to_lowercase()]["responses"]["500"];
        assert_eq!(
            documented["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ApiErrorResponse",
            "{method} {path} answers 500 but does not document it"
        );
    }
}

/// The keys of `body` must match the component schema the operation
/// documents for `status`: every key declared, every required key present.
fn assert_body_matches_documented_schema(
    spec: &Value,
    path: &str,
    method: &str,
    status: &str,
    body: &Value,
) {
    let reference = spec["paths"][path][method]["responses"][status]["content"]["application/json"]
        ["schema"]["$ref"]
        .as_str()
        .unwrap_or_else(|| panic!("{method} {path} {status} documents no JSON body"));
    let name = reference.trim_start_matches("#/components/schemas/");
    let schema = &spec["components"]["schemas"][name];
    let properties = schema["properties"].as_object().expect("schema properties");
    let object = body.as_object().expect("body is a JSON object");
    for key in object.keys() {
        assert!(
            properties.contains_key(key),
            "{name} does not declare `{key}`: {body}"
        );
    }
    for required in schema["required"].as_array().into_iter().flatten() {
        let required = required.as_str().expect("required name");
        assert!(
            object.contains_key(required),
            "{body} lacks required `{required}`"
        );
    }
}

#[tokio::test]
async fn cancel_scan_body_is_documented() {
    let app = production_router();
    let create = Request::builder()
        .method("POST")
        .uri("/api/v1/scan")
        .header("X-API-Key", "test-user-key")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"target":"93.184.215.14"}"#))
        .expect("request should build");
    let created = common::api::send(&app, create).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = serde_json::from_slice(
        &axum::body::to_bytes(created.into_body(), usize::MAX)
            .await
            .expect("body should be readable"),
    )
    .expect("scan response is JSON");
    let id = created["scan_id"].as_str().expect("scan_id");

    let cancel = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/scan/{id}"))
        .header("X-API-Key", "test-user-key")
        .body(Body::empty())
        .expect("request should build");
    let response = common::api::send(&app, cancel).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body should be readable"),
    )
    .expect("cancel response is JSON");
    assert_eq!(body["scan_id"], id);

    let spec = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
    assert_body_matches_documented_schema(&spec, "/api/v1/scan/{id}", "delete", "200", &body);

    // The scan is now cancelled: its results and a second cancel conflict
    // with that state (RFC 9110 §15.5.10), so both answer 409 with a code.
    for (method, uri, code, operation) in [
        (
            "GET",
            format!("/api/v1/scan/{id}/results"),
            "SCAN_CANCELLED",
            ("/api/v1/scan/{id}/results", "get"),
        ),
        (
            "DELETE",
            format!("/api/v1/scan/{id}"),
            "SCAN_ALREADY_FINISHED",
            ("/api/v1/scan/{id}", "delete"),
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-API-Key", "test-user-key")
            .body(Body::empty())
            .expect("request should build");
        let response = common::api::send(&app, request).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{method} {code}");
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body should be readable"),
        )
        .expect("error response is JSON");
        assert_eq!(body["error"], code);
        assert_eq!(body["status"], 409);
        assert_body_matches_documented_schema(&spec, operation.0, operation.1, "409", &body);
    }
}

/// `fieldValidation=Warn` adds a `warnings` array and `Warning` headers to
/// the answer; both must be part of the documented response.
#[tokio::test]
async fn field_validation_warnings_are_documented() {
    let app = production_router();
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/scan")
        .header("X-API-Key", "test-user-key")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"target":"93.184.215.14","typo":1}"#))
        .expect("request should build");
    let response = common::api::send(&app, request).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert!(response.headers().contains_key("warning"));
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body should be readable"),
    )
    .expect("scan response is JSON");
    assert_eq!(body["warnings"][0], "unknown field \"typo\"");

    let spec = serde_json::to_value(ApiDoc::openapi()).expect("spec serializes");
    assert_body_matches_documented_schema(&spec, "/api/v1/scan", "post", "201", &body);
    assert!(
        spec["paths"]["/api/v1/scan"]["post"]["responses"]["201"]["headers"]["Warning"].is_object()
    );
}

/// Every secured operation documents the Bearer alternative, and the router
/// accepts a Bearer token alone on each of them.
#[tokio::test]
async fn bearer_tokens_are_documented_and_accepted_on_every_secured_operation() {
    let mut checked = 0;
    for (method, path, operation) in operations() {
        let Some(security) = operation["security"].as_array() else {
            continue;
        };
        assert!(
            security.contains(&serde_json::json!({ "bearer": [] })),
            "{method} {path} does not document Bearer authentication"
        );
        let mut request = Request::builder()
            .method(method.as_str())
            .uri(concrete(&path))
            .header("Authorization", "Bearer test-admin-key");
        if method == "POST" {
            request = request.header("Content-Type", "application/json");
        }
        let request = request
            .body(Body::from("{}"))
            .expect("request should build");
        let status = common::api::send(&production_router(), request)
            .await
            .status();
        assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        checked += 1;
    }
    assert!(checked > 10);
}
