//! Kubernetes-style server-side field validation on JSON request bodies.

use axum::{
    body::Body,
    http::{Request, StatusCode, header::HeaderMap},
};
use serde_json::{Value, json};

mod common;

async fn post_scan(query: &str, payload: Value) -> (StatusCode, HeaderMap, Value) {
    let router = common::api::test_api_router();
    let response = common::api::send(
        &router,
        Request::builder()
            .method("POST")
            .uri(format!("/api/v1/scan{query}"))
            .header("X-API-Key", "test-user-key")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap(),
    )
    .await;
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, serde_json::from_slice(&body).unwrap())
}

fn warning_headers(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("warning")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect()
}

fn payload_with_typos() -> Value {
    json!({
        "target": "example.com:443",
        "webhok_url": "https://example.com/hook",
        "options": { "test_protocols": true, "ful_scan": true }
    })
}

#[tokio::test]
async fn unknown_fields_are_warned_by_default_including_nested_paths() {
    let (status, headers, body) = post_scan("", payload_with_typos()).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        warning_headers(&headers),
        vec![
            r#"299 - "unknown field \"options.ful_scan\"""#,
            r#"299 - "unknown field \"webhok_url\"""#,
        ]
    );
    assert_eq!(
        body["warnings"],
        json!([
            "unknown field \"options.ful_scan\"",
            "unknown field \"webhok_url\""
        ])
    );
    assert_eq!(body["status"], "queued");
}

#[tokio::test]
async fn explicit_warn_mode_matches_default() {
    let (status, headers, _) = post_scan("?fieldValidation=Warn", payload_with_typos()).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(warning_headers(&headers).len(), 2);
}

#[tokio::test]
async fn strict_mode_rejects_unknown_fields_with_400() {
    let (status, headers, body) = post_scan("?fieldValidation=Strict", payload_with_typos()).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "BAD_REQUEST");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("strict decoding error"));
    assert!(message.contains("unknown field \"webhok_url\""));
    assert!(message.contains("unknown field \"options.ful_scan\""));
    assert!(warning_headers(&headers).is_empty());
}

#[tokio::test]
async fn ignore_mode_drops_unknown_fields_silently() {
    let (status, headers, body) = post_scan("?fieldValidation=Ignore", payload_with_typos()).await;

    assert_eq!(status, StatusCode::CREATED);
    assert!(warning_headers(&headers).is_empty());
    assert!(body.get("warnings").is_none());
}

#[tokio::test]
async fn invalid_mode_is_rejected_with_400() {
    let (status, _, body) = post_scan("?fieldValidation=strict", payload_with_typos()).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("fieldValidation")
    );
}

#[tokio::test]
async fn valid_requests_are_unaffected_in_every_mode() {
    for query in ["", "?fieldValidation=Strict", "?fieldValidation=Ignore"] {
        let payload = json!({
            "target": "example.com:443",
            "options": { "test_protocols": true }
        });
        let (status, headers, body) = post_scan(query, payload).await;

        assert_eq!(status, StatusCode::CREATED, "query {query}");
        assert!(warning_headers(&headers).is_empty());
        assert!(body.get("warnings").is_none());
    }
}

#[tokio::test]
async fn warnings_ride_along_on_error_responses() {
    let payload = json!({ "target": "", "extra": 1 });
    let (status, headers, body) = post_scan("", payload).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(warning_headers(&headers).len(), 1);
    assert_eq!(body["warnings"], json!(["unknown field \"extra\""]));
}
