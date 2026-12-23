use crate::api::middleware::{AuthExtension, proxy::client_ip};
use crate::api::state::AppState;
use axum::{
    extract::{MatchedPath, State},
    http::Request,
    middleware::Next,
    response::Response,
};
#[cfg(feature = "otel")]
use opentelemetry::{
    propagation::{Extractor, TextMapPropagator},
    trace::TraceContextExt,
};
#[cfg(feature = "otel")]
use opentelemetry_sdk::propagation::TraceContextPropagator;
use std::sync::Arc;
use std::time::Instant;
use tracing::Instrument;
#[cfg(feature = "otel")]
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

pub async fn metrics(
    State(state): State<Arc<AppState>>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let start = Instant::now();
    let request_id = Uuid::new_v4().to_string();
    let method = request.method().to_string();
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str())
        .unwrap_or("<unmatched>")
        .to_string();
    let client_ip = client_ip(&request, &state).map(|ip| ip.to_string());
    let client_ip = client_ip.as_deref();
    // Authentication runs inside this layer, so the owner is only known once
    // the response comes back (the auth middleware attaches it there).
    state.record_request_for_owner(None, None).await;
    let request_span = tracing::info_span!(
        "http.request",
        service = "cipherrun",
        component = "api",
        request_id = %request_id,
        http.method = %method,
        http.route = %path,
        error_operation = tracing::field::Empty,
        error_cause_code = tracing::field::Empty,
    );
    #[cfg(feature = "otel")]
    if let Some(parent) = remote_parent_context(request.headers())
        && request_span.set_parent(parent).is_err()
    {
        let event_name = "trace_context.rejected";
        let message = "Failed to apply trace parent";
        tracing::warn!(event_name, message);
    }
    let mut response = next.run(request).instrument(request_span).await;
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = response.status().as_u16();
    let owner = response
        .extensions()
        .get::<AuthExtension>()
        .map(|auth| (auth.principal_id.clone(), auth.tenant_id.clone()));
    if let Some((principal_id, tenant_id)) = owner.as_ref() {
        state
            .record_owner_request(principal_id, tenant_id.as_deref())
            .await;
    }
    state
        .record_http_response_for_owner(
            owner
                .as_ref()
                .map(|(principal_id, _)| principal_id.as_str()),
            owner
                .as_ref()
                .and_then(|(_, tenant_id)| tenant_id.as_deref()),
            duration_ms,
            status,
        )
        .await;
    let event_name = "api.request.completed";
    let message = "api request";
    tracing::info!(
        target: "audit",
        event_name,
        request_id,
        method,
        path,
        status,
        duration_ms,
        client_ip,
        message
    );
    set_request_id_header(response.headers_mut(), &request_id);
    response
}

fn set_request_id_header(headers: &mut axum::http::HeaderMap, request_id: &str) {
    if let Ok(value) = request_id.parse() {
        headers.insert("X-Request-ID", value);
    }
}

#[cfg(feature = "otel")]
fn remote_parent_context(headers: &axum::http::HeaderMap) -> Option<opentelemetry::Context> {
    let context = TraceContextPropagator::new().extract(&HeaderExtractor(headers));
    context.span().span_context().is_valid().then_some(context)
}

#[cfg(feature = "otel")]
struct HeaderExtractor<'a>(&'a axum::http::HeaderMap);

#[cfg(feature = "otel")]
impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.to_str().ok()
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|key| key.as_str()).collect()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{metrics, set_request_id_header};
    use crate::api::{ApiConfig, contract::Permission, middleware::AuthExtension, state::AppState};
    use axum::{Router, body::Body, middleware, routing::get};
    #[cfg(feature = "otel")]
    use opentelemetry::trace::TraceContextExt;
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::Mutex;
    use tower::ServiceExt;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    #[test]
    fn invalid_request_id_is_not_added_to_response_headers() {
        let mut headers = axum::http::HeaderMap::new();

        set_request_id_header(&mut headers, "invalid\nrequest-id");

        assert!(!headers.contains_key("X-Request-ID"));
    }

    async fn audit_event_for(
        app: Router,
        request: axum::http::Request<Body>,
    ) -> (axum::response::Response, serde_json::Value) {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let response = app
            .oneshot(request)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .unwrap();
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "api.request.completed")
            .unwrap();
        (response, event)
    }

    #[tokio::test]
    async fn request_id_matches_audit_event_and_path_is_route_template() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route(
                "/history/{domain}",
                get(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }),
            )
            .layer(middleware::from_fn_with_state(state.clone(), metrics));
        let mut request = axum::http::Request::builder()
            .uri("/history/private.example")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(crate::api::server::PeerAddr(
                "203.0.113.5:443".parse().unwrap(),
            )));
        let (response, event) = audit_event_for(app, request).await;

        let request_id = response
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(event["target"], "audit");
        assert_eq!(event["fields"]["request_id"], request_id);
        assert_eq!(event["fields"]["path"], "/history/{domain}");
        assert_eq!(event["fields"]["status"], 503);
        assert_eq!(event["fields"]["client_ip"], "203.0.113.5");
        assert!(!event.to_string().contains("private.example"));
        let stats = state.stats.read().await;
        assert_eq!(stats.http_responses_5xx, 1);
        assert_eq!(stats.total_responses, 1);
    }

    #[tokio::test]
    async fn audit_event_records_client_behind_trusted_proxy() {
        let config = ApiConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config).unwrap());
        let app = Router::new()
            .route("/known", get(|| async { axum::http::StatusCode::OK }))
            .layer(middleware::from_fn_with_state(state, metrics));
        let mut request = axum::http::Request::builder()
            .uri("/known")
            .header("x-forwarded-for", "203.0.113.66, 198.51.100.8")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(crate::api::server::PeerAddr(
                "192.0.2.10:443".parse().unwrap(),
            )));
        let (_, event) = audit_event_for(app, request).await;

        assert_eq!(event["fields"]["client_ip"], "198.51.100.8");
    }

    #[tokio::test]
    async fn completed_request_emits_structured_event_with_safe_route_context() {
        use tracing::instrument::WithSubscriber;

        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route(
                "/observable/{domain}",
                get(|| async { axum::http::StatusCode::OK }),
            )
            .layer(middleware::from_fn_with_state(state, metrics));
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/observable/private.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let request_id = response
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap();
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "api.request.completed");
        assert_eq!(event["fields"]["request_id"], request_id);
        assert_eq!(event["fields"]["method"], "GET");
        assert_eq!(event["fields"]["path"], "/observable/{domain}");
        assert_eq!(event["fields"]["status"], 200);
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("private.example"));
    }

    #[tokio::test]
    async fn unmatched_request_logs_no_raw_path() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route("/known", get(|| async { axum::http::StatusCode::OK }))
            .layer(middleware::from_fn_with_state(state.clone(), metrics));
        let request = axum::http::Request::builder()
            .uri("/private.example/api-key-like-value")
            .body(Body::empty())
            .unwrap();
        let (response, event) = audit_event_for(app, request).await;

        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        assert_eq!(event["fields"]["path"], "<unmatched>");
        assert_eq!(event["fields"]["status"], 404);
        assert!(event["fields"].get("client_ip").is_none());
        assert!(!event.to_string().contains("private.example"));
        assert_eq!(state.stats.read().await.total_responses, 1);
    }

    #[tokio::test]
    async fn records_request_and_response_metrics_for_authenticated_owner() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route(
                "/private",
                get(|| async {
                    (
                        axum::Extension(AuthExtension {
                            permission: Permission::ReadOnly,
                            key_id: "key-id".to_string(),
                            principal_id: "principal-id".to_string(),
                            tenant_id: Some("tenant-id".to_string()),
                        }),
                        axum::http::StatusCode::OK,
                    )
                }),
            )
            .layer(middleware::from_fn_with_state(state.clone(), metrics));
        let request = axum::http::Request::builder()
            .uri("/private")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let stats = state.stats.read().await;
        assert!(
            stats
                .principal_stats
                .values()
                .any(|owner| { owner.total_requests == 1 && owner.total_responses == 1 })
        );
    }

    #[tokio::test]
    async fn records_owner_metrics_when_principal_has_no_tenant() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route(
                "/private",
                get(|| async {
                    (
                        axum::Extension(AuthExtension {
                            permission: Permission::ReadOnly,
                            key_id: "key-id".to_string(),
                            principal_id: "principal-without-tenant".to_string(),
                            tenant_id: None,
                        }),
                        axum::http::StatusCode::OK,
                    )
                }),
            )
            .layer(middleware::from_fn_with_state(state.clone(), metrics));
        let request = axum::http::Request::builder()
            .uri("/private")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let stats = state.stats.read().await;
        assert!(stats.principal_stats.iter().any(|(scope, owner)| {
            scope.contains("principal-without-tenant")
                && owner.total_requests == 1
                && owner.total_responses == 1
        }));
    }

    #[tokio::test]
    async fn counts_authentication_and_authorization_failures_without_labels() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route(
                "/unauthorized",
                get(|| async { axum::http::StatusCode::UNAUTHORIZED }),
            )
            .route(
                "/forbidden",
                get(|| async { axum::http::StatusCode::FORBIDDEN }),
            )
            .route(
                "/rate-limited",
                get(|| async { axum::http::StatusCode::TOO_MANY_REQUESTS }),
            )
            .layer(middleware::from_fn_with_state(state.clone(), metrics));

        for path in ["/unauthorized", "/forbidden", "/rate-limited"] {
            app.clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
        }

        let stats = state.stats.read().await;
        assert_eq!(stats.http_auth_failures, 2);
        assert_eq!(stats.http_responses_4xx, 3);
    }

    #[cfg(feature = "otel")]
    #[tokio::test]
    async fn rejected_trace_parent_is_logged_without_header_value() {
        use tracing::instrument::WithSubscriber;

        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route("/trace", get(|| async { axum::http::StatusCode::OK }))
            .layer(middleware::from_fn_with_state(state, metrics));
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/trace")
                    .header(
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "trace_context.rejected");
        assert!(!output.contains("4bf92f3577b34da6a3ce929d0e0e4736"));
    }

    #[cfg(feature = "otel")]
    #[tokio::test]
    async fn valid_trace_parent_is_preserved_through_http_middleware() {
        use opentelemetry::trace::{TraceContextExt, TracerProvider};
        use tracing::instrument::WithSubscriber;
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        use tracing_subscriber::prelude::*;

        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let observed_trace_id = Arc::new(Mutex::new(None));
        let route_trace_id = Arc::clone(&observed_trace_id);
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let app = Router::new()
            .route(
                "/trace",
                get(move || {
                    let route_trace_id = Arc::clone(&route_trace_id);
                    async move {
                        *route_trace_id.lock().unwrap() = Some(
                            tracing::Span::current()
                                .context()
                                .span()
                                .span_context()
                                .trace_id()
                                .to_string(),
                        );
                        axum::http::StatusCode::OK
                    }
                }),
            )
            .layer(middleware::from_fn_with_state(state, metrics));
        let output = Arc::new(Mutex::new(Vec::new()));
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(false)
                    .with_writer(CapturedOutput(output.clone()))
                    .with_filter(tracing_subscriber::filter::LevelFilter::INFO),
            );

        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/trace")
                    .header("traceparent", traceparent)
                    .body(Body::empty())
                    .unwrap(),
            )
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            observed_trace_id.lock().unwrap().as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(!output.contains(traceparent));
        provider.shutdown().unwrap();
    }

    #[cfg(feature = "otel")]
    #[test]
    fn extracts_valid_w3c_traceparent_without_logging_header_values() {
        let headers = axum::http::HeaderMap::from_iter([(
            axum::http::header::HeaderName::from_static("traceparent"),
            axum::http::HeaderValue::from_static(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ),
        )]);

        let parent = super::remote_parent_context(&headers).unwrap();
        let span_context = parent.span().span_context().clone();
        assert_eq!(
            span_context.trace_id().to_string(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(span_context.span_id().to_string(), "00f067aa0ba902b7");
    }

    #[cfg(feature = "otel")]
    #[test]
    fn header_extractor_rejects_non_utf8_values_and_exposes_names_only() {
        let headers = axum::http::HeaderMap::from_iter([
            (
                axum::http::header::HeaderName::from_static("traceparent"),
                axum::http::HeaderValue::from_static(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                ),
            ),
            (
                axum::http::header::HeaderName::from_static("x-untrusted"),
                axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
            ),
        ]);
        let extractor = super::HeaderExtractor(&headers);

        assert_eq!(
            opentelemetry::propagation::Extractor::get(&extractor, "traceparent"),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );
        assert_eq!(
            opentelemetry::propagation::Extractor::get(&extractor, "x-untrusted"),
            None
        );
        assert_eq!(
            opentelemetry::propagation::Extractor::get(&extractor, "missing"),
            None
        );
        let keys = opentelemetry::propagation::Extractor::keys(&extractor);
        assert!(keys.contains(&"traceparent"));
        assert!(keys.contains(&"x-untrusted"));
    }
}
