#![cfg(all(feature = "api", feature = "otel"))]
//! Trace-context handling of the API metrics middleware as linked by the
//! production library build (not the unit-test build).

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    middleware::from_fn_with_state,
    routing::get,
};
use cipherrun::api::{ApiConfig, middleware, state::AppState};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;

#[derive(Clone)]
struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("log buffer lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
    type Writer = CapturedOutput;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn unattachable_trace_parent_is_rejected_without_logging_the_header() {
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let state = Arc::new(AppState::new(ApiConfig::default()).expect("default API state"));
    let app = Router::new()
        .route("/trace", get(|| async { StatusCode::OK }))
        .layer(from_fn_with_state(state, middleware::metrics));
    let output = Arc::new(Mutex::new(Vec::new()));
    // No OpenTelemetry layer is installed, so the remote parent cannot be
    // attached to the request span and the middleware must report it.
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(CapturedOutput(output.clone()))
        .finish();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/trace")
                .header("traceparent", traceparent)
                .body(Body::empty())
                .expect("request should build"),
        )
        .with_subscriber(tracing::Dispatch::new(subscriber))
        .await
        .expect("middleware should respond");

    assert_eq!(response.status(), StatusCode::OK);
    let output = String::from_utf8(output.lock().expect("log buffer lock").clone())
        .expect("log output is UTF-8");
    let events: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).expect("event is JSON"))
        .collect();
    let rejected = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "trace_context.rejected")
        .expect("rejected trace parent should be reported");
    assert_eq!(rejected["level"], "WARN");
    assert!(!output.contains("4bf92f3577b34da6a3ce929d0e0e4736"));
}
