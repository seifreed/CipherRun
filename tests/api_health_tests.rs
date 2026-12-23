use axum::http::StatusCode;

mod common;

#[tokio::test]
async fn test_health_endpoint_returns_200() {
    let app = common::api::test_api_router();

    let (status, body) = common::api::send_get_json(&app, "/health", None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "healthy");
    assert!(body["version"].is_string());
    assert!(body["uptime_seconds"].is_number());
    // Unauthenticated, so no process-wide workload counts (those are on the
    // administrator-only /api/v1/metrics).
    assert!(body.get("active_scans").is_none(), "{body}");
    assert!(body.get("queued_scans").is_none(), "{body}");
}

#[tokio::test]
async fn test_api_v1_health_endpoint_returns_200() {
    let app = common::api::test_api_router();

    let (status, body) = common::api::send_get_json(&app, "/api/v1/health", None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "healthy");
    assert!(body.get("version").is_some());
}

#[tokio::test]
async fn test_stats_endpoint_returns_server_info() {
    let app = common::api::test_api_router();

    let (status, body) =
        common::api::send_get_json(&app, "/api/v1/stats", Some("test-user-key")).await;

    assert_eq!(status, StatusCode::OK);
    assert!(body.get("total_scans").is_some());
    assert!(body.get("completed_scans").is_some());
    assert!(body.get("failed_scans").is_some());
}

#[tokio::test]
async fn test_metrics_endpoint_refuses_non_admin_keys() {
    let app = common::api::test_api_router();
    let response = common::api::send(
        &app,
        common::api::authenticated_request("GET", "/api/v1/metrics", "test-user-key"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_metrics_endpoint_returns_prometheus_text() {
    let app = common::api::test_api_router();
    let response = common::api::send(
        &app,
        common::api::authenticated_request("GET", "/api/v1/metrics", "test-admin-key"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("x-request-id").is_some());
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(
        String::from_utf8(body.to_vec())
            .unwrap()
            .contains("cipherrun_requests_total")
    );
}
