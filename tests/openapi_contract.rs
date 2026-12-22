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
