//! Synchronous scans (compliance check, policy evaluation) of a target that
//! cannot be reached answer as a gateway: 502 when the target cannot be
//! resolved, refuses the connection or answers the ClientHello with something
//! that is not TLS, 504 when it never answers (RFC 9110 §15.6.3 and
//! §15.6.5), never an opaque 500 `INTERNAL_ERROR`.

mod common;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use cipherrun::api::adapters::policy::run_policy_check_with_defaults;
use cipherrun::api::presenters::target_input::full_scan_request_from_target;
use cipherrun::policy::parser::PolicyLoader;
use serde_json::{Value, json};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const UNRESOLVABLE: &str = "cipherrun-target-failure.invalid:443";

fn production_router(policy_dir: &std::path::Path) -> axum::Router {
    let mut config = common::api::test_api_config();
    config.policy_dir = Some(policy_dir.to_path_buf());
    common::api::test_api_router_with_config(config)
}

fn assert_gateway_error(status: StatusCode, body: &Value, expected: StatusCode, code: &str) {
    assert_eq!(status, expected, "{body}");
    assert_eq!(body["status"], expected.as_u16(), "{body}");
    assert_eq!(body["error"], code, "{body}");
}

#[tokio::test]
async fn compliance_and_policy_report_an_unresolvable_target_as_bad_gateway() {
    let policy_dir = tempfile::tempdir().expect("policy dir");
    let app = production_router(policy_dir.path());

    let (status, body) = common::api::send_get_json(
        &app,
        &format!("/api/v1/compliance/pci-dss-v4?target={UNRESOLVABLE}"),
        Some("test-user-key"),
    )
    .await;
    assert_gateway_error(status, &body, StatusCode::BAD_GATEWAY, "TARGET_DNS_FAILED");
    assert_eq!(
        body["message"],
        "DNS resolution failed for cipherrun-target-failure.invalid"
    );

    let (status, body) = common::api::send_json(
        &app,
        "POST",
        "/api/v1/policies",
        Some("test-user-key"),
        Some(json!({ "name": "gateway", "rules": "name: Gateway\nversion: \"1\"\n" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = common::api::send_json(
        &app,
        "POST",
        "/api/v1/policies/gateway/evaluate",
        Some("test-user-key"),
        Some(json!({ "target": UNRESOLVABLE })),
    )
    .await;
    assert_gateway_error(status, &body, StatusCode::BAD_GATEWAY, "TARGET_DNS_FAILED");
}

/// Run the real scanner on a loopback port the administrator allowed, the
/// way the policy route does, and render the API error it answers with.
async fn evaluate_loopback(port: u16) -> (StatusCode, Value) {
    let policy = PolicyLoader::load_from_string("name: Gateway\nversion: \"1\"\n")
        .expect("policy should parse");
    let mut request =
        full_scan_request_from_target("example.com", &[]).expect("public target should validate");
    request.target = Some(format!("127.0.0.1:{port}"));
    request.port = Some(port);
    request.network.allow_cidrs = vec!["127.0.0.0/8".parse().expect("loopback CIDR")];
    // Winsock retries a refused SYN for about two seconds before it reports
    // the refusal, which other kernels report at once.
    request.connection.connect_timeout = Some(if cfg!(windows) { 5 } else { 1 });
    request.connection.socket_timeout = Some(1);

    let error = run_policy_check_with_defaults(&policy, request)
        .await
        .expect_err("an unreachable target cannot be evaluated");
    let response = error.into_response();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("error body should be readable");
    (
        status,
        serde_json::from_slice(&body).expect("error body should be JSON"),
    )
}

#[tokio::test]
async fn a_closed_target_port_is_bad_gateway() {
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("bind probe port")
        .local_addr()
        .expect("probe port address")
        .port();

    let (status, body) = evaluate_loopback(port).await;

    assert_gateway_error(status, &body, StatusCode::BAD_GATEWAY, "TARGET_UNREACHABLE");
    assert_eq!(
        body["message"],
        format!("cannot connect to 127.0.0.1:{port} (connection refused)")
    );
}

#[tokio::test]
async fn a_target_that_never_answers_is_gateway_timeout() {
    // A listener that never accepts stops completing handshakes once its
    // backlog is full, so the scanner's next connect hangs until it times out.
    let listener = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        .expect("listener socket");
    listener
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .expect("bind listener");
    listener.listen(1).expect("listen");
    let addr = listener
        .local_addr()
        .expect("listener address")
        .as_socket()
        .expect("IPv4 listener address");
    let mut queued = Vec::new();
    while let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        queued.push(stream);
        assert!(queued.len() < 1024, "listener backlog should fill up");
    }

    let (status, body) = evaluate_loopback(addr.port()).await;

    assert_gateway_error(status, &body, StatusCode::GATEWAY_TIMEOUT, "TARGET_TIMEOUT");
    assert_eq!(
        body["message"],
        format!(
            "cannot connect to 127.0.0.1:{} (connection timed out)",
            addr.port()
        )
    );
    drop(queued);
}

#[tokio::test]
async fn a_connected_target_that_answers_non_tls_is_a_handshake_failure() {
    use std::io::{Read, Write};
    // A plain HTTP service on the port: it accepts the connection and answers
    // the ClientHello with an HTTP error, which is not a TLS record.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind HTTP listener");
    let port = listener.local_addr().expect("listener address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0u8; 1024];
            if stream.read(&mut request).is_ok() {
                stream
                    .write_all(b"HTTP/1.0 400 Bad Request\r\n\r\nsecret-banner")
                    .expect("HTTP reply should be written");
            }
        }
    });

    let (status, body) = evaluate_loopback(port).await;

    assert_gateway_error(
        status,
        &body,
        StatusCode::BAD_GATEWAY,
        "TARGET_HANDSHAKE_FAILED",
    );
    // The server's reply stays out of the message.
    assert_eq!(
        body["message"],
        format!(
            "cannot connect to 127.0.0.1:{port} (the target did not complete the TLS handshake)"
        )
    );
}

#[tokio::test]
async fn a_connected_target_that_never_answers_the_client_hello_is_gateway_timeout() {
    // The kernel accepts from the backlog; nobody ever reads or writes.
    let silent = TcpListener::bind("127.0.0.1:0").expect("bind silent listener");
    let port = silent.local_addr().expect("listener address").port();

    let (status, body) = evaluate_loopback(port).await;

    assert_gateway_error(status, &body, StatusCode::GATEWAY_TIMEOUT, "TARGET_TIMEOUT");
    drop(silent);
}
