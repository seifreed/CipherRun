//! Optional OpenTelemetry export for the application's tracing spans.

use opentelemetry::{
    Key,
    propagation::{Extractor, TextMapPropagator},
    trace::{TraceContextExt, TracerProvider},
};
use opentelemetry_otlp::{RetryPolicy, SpanExporter, WithHttpConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::{
    Resource,
    error::{OTelSdkError, OTelSdkResult},
    resource::{EnvResourceDetector, ResourceDetector},
    trace::{SdkTracerProvider, SpanData, SpanExporter as SdkSpanExporter},
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{Layer, filter::filter_fn, registry::LookupSpan};

pub fn current_traceparent() -> Option<String> {
    let context = tracing::Span::current().context();
    traceparent_for_context(&context)
}

fn traceparent_for_context(context: &opentelemetry::Context) -> Option<String> {
    if !context.span().span_context().is_valid() {
        return None;
    }
    let mut carrier = HashMap::new();
    TraceContextPropagator::new().inject_context(context, &mut carrier);
    carrier.remove("traceparent")
}

pub fn context_from_traceparent(value: &str) -> Option<opentelemetry::Context> {
    let context = TraceContextPropagator::new().extract(&TraceParentExtractor(value));
    context.span().span_context().is_valid().then_some(context)
}

struct TraceParentExtractor<'a>(&'a str);

impl Extractor for TraceParentExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        (key == "traceparent").then_some(self.0)
    }

    fn keys(&self) -> Vec<&str> {
        vec!["traceparent"]
    }
}

/// Whether the environment asks for spans to be exported over OTLP.
///
/// Export is opt-in: it needs `OTEL_TRACES_EXPORTER` to list `otlp`, or an
/// `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` to be
/// set. `OTEL_SDK_DISABLED=true` and `OTEL_TRACES_EXPORTER=none` turn it off.
/// Without configuration no collector is contacted, so a scan never tries to
/// reach the SDK's default `localhost:4318` endpoint.
pub fn exporter_configured(lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    let set = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
    if set("OTEL_SDK_DISABLED").is_some_and(|value| value.trim().eq_ignore_ascii_case("true")) {
        return false;
    }
    if let Some(exporters) = set("OTEL_TRACES_EXPORTER") {
        return exporters
            .split(',')
            .any(|exporter| exporter.trim().eq_ignore_ascii_case("otlp"));
    }
    set("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_some()
        || set("OTEL_EXPORTER_OTLP_ENDPOINT").is_some()
}

pub fn exporter_configured_from_env() -> bool {
    exporter_configured(&|name| std::env::var(name).ok())
}

/// Builds the tracing layer and its provider. Spans always get trace context
/// (for log and job correlation); they are exported over OTLP only when
/// [`exporter_configured_from_env`] says so.
pub fn layer<S>() -> Result<(impl tracing_subscriber::Layer<S>, SdkTracerProvider), crate::TlsError>
where
    S: tracing::Subscriber + for<'span> LookupSpan<'span>,
{
    let builder = SdkTracerProvider::builder().with_resource(telemetry_resource(
        std::env::var("OTEL_SERVICE_NAME").ok(),
        EnvResourceDetector::new()
            .detect()
            .get(&Key::from_static_str("service.name"))
            .map(|value| value.as_str().into_owned()),
    ));
    let builder = if exporter_configured_from_env() {
        builder.with_batch_exporter(ReportingExporter::new(otlp_exporter()?))
    } else {
        builder
    };
    let provider = builder.build();
    Ok((
        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer("cipherrun"))
            .with_filter(filter_fn(|metadata| {
                !(metadata.is_event() && metadata.target().starts_with("sqlx::query"))
            })),
        provider,
    ))
}

fn otlp_exporter() -> Result<SpanExporter, crate::TlsError> {
    SpanExporter::builder()
        .with_http()
        .with_retry_policy(RetryPolicy {
            max_retries: 3,
            initial_delay_ms: 100,
            max_delay_ms: 1_600,
            jitter_ms: 100,
        })
        .build()
        .map_err(|error| crate::TlsError::Other(format!("Failed to build OTLP exporter: {error}")))
}

/// Wraps the OTLP exporter so a collector outage is reported once at WARN
/// (`telemetry.export.failed`) instead of as an SDK ERROR for every batch.
/// Later failures of the same outage are logged at DEBUG, and the first
/// success afterwards is logged at INFO (`telemetry.export.recovered`).
#[derive(Debug)]
struct ReportingExporter {
    inner: SpanExporter,
    failing: AtomicBool,
}

impl ReportingExporter {
    fn new(inner: SpanExporter) -> Self {
        Self {
            inner,
            failing: AtomicBool::new(false),
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn record(&self, result: &OTelSdkResult) {
        match result {
            Ok(()) => {
                if self.failing.swap(false, Ordering::Relaxed) {
                    #[rustfmt::skip]
                    tracing::info!(event_name = "telemetry.export.recovered", operation = "otlp_export", outcome = "exported", "OpenTelemetry collector reachable again; span export resumed");
                }
            }
            Err(error) => {
                let error_code = export_error_code(error);
                if self.failing.swap(true, Ordering::Relaxed) {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "telemetry.export.failed", operation = "otlp_export", error_type = "otlp_export", error_code, outcome = "spans_dropped", "OpenTelemetry span export still failing");
                } else {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "telemetry.export.failed", operation = "otlp_export", error_type = "otlp_export", error_code, outcome = "spans_dropped", "OpenTelemetry span export failed; check the OTLP collector endpoint");
                }
            }
        }
    }
}

fn export_error_code(error: &OTelSdkError) -> &'static str {
    match error {
        OTelSdkError::AlreadyShutdown => "already_shutdown",
        OTelSdkError::Timeout(_) => "timeout",
        OTelSdkError::InternalFailure(_) => "export_failed",
    }
}

impl SdkSpanExporter for ReportingExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let result = self.inner.export(batch).await;
        self.record(&result);
        // The failure has been reported above; returning it as well would make
        // the batch processor log an SDK ERROR for every batch of the outage.
        Ok(())
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

fn telemetry_resource(
    service_name: Option<String>,
    resource_service_name: Option<String>,
) -> Resource {
    let service_name = service_name
        .filter(|name| !name.is_empty())
        .or_else(|| resource_service_name.filter(|name| !name.is_empty()))
        .unwrap_or_else(|| "cipherrun".to_string());
    Resource::builder().with_service_name(service_name).build()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{
        context_from_traceparent, current_traceparent, telemetry_resource, traceparent_for_context,
    };
    use opentelemetry::Key;
    use opentelemetry::propagation::Extractor;
    use opentelemetry::trace::{TraceContextExt, Tracer, TracerProvider};
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    use tracing_subscriber::prelude::*;

    #[test]
    fn resource_identifies_the_service() {
        let resource = telemetry_resource(None, None);
        assert_eq!(
            resource
                .get(&Key::from_static_str("service.name"))
                .map(|value| value.as_str().into_owned()),
            Some("cipherrun".to_string())
        );
        let empty_name = telemetry_resource(Some(String::new()), None);
        assert_eq!(
            empty_name
                .get(&Key::from_static_str("service.name"))
                .map(|value| value.as_str().into_owned()),
            Some("cipherrun".to_string())
        );
    }

    #[test]
    fn configured_service_name_overrides_default_without_mutating_environment() {
        let resource = telemetry_resource(Some("cipherrun-production".to_string()), None);
        assert_eq!(
            resource
                .get(&Key::from_static_str("service.name"))
                .map(|value| value.as_str().into_owned()),
            Some("cipherrun-production".to_string())
        );
    }

    #[test]
    fn service_name_environment_variable_precedes_resource_attributes() {
        let resource = telemetry_resource(
            Some("cipherrun-production".to_string()),
            Some("resource-service".to_string()),
        );
        assert_eq!(
            resource
                .get(&Key::from_static_str("service.name"))
                .map(|value| value.as_str().into_owned()),
            Some("cipherrun-production".to_string())
        );

        let resource = telemetry_resource(None, Some("resource-service".to_string()));
        assert_eq!(
            resource
                .get(&Key::from_static_str("service.name"))
                .map(|value| value.as_str().into_owned()),
            Some("resource-service".to_string())
        );
    }

    #[test]
    fn traceparent_round_trips_across_background_job_boundary() {
        let provider = SdkTracerProvider::builder().build();
        let span = provider.tracer("test").start("request");
        let context = opentelemetry::Context::new().with_span(span);

        let traceparent = traceparent_for_context(&context).expect("valid request context");
        let extracted = context_from_traceparent(&traceparent).expect("valid traceparent");

        assert_eq!(
            extracted.span().span_context().trace_id(),
            context.span().span_context().trace_id()
        );
        assert_eq!(
            extracted.span().span_context().span_id(),
            context.span().span_context().span_id()
        );
        assert!(context_from_traceparent("invalid").is_none());
    }

    #[test]
    fn active_request_span_context_continues_into_job_span() {
        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));

        crate::test_tracing::with_subscriber(subscriber, || {
            let request_span = tracing::info_span!("http.request");
            request_span.in_scope(|| {
                let traceparent = current_traceparent().expect("active request trace");
                let parent = context_from_traceparent(&traceparent).expect("valid parent");
                let job_span = tracing::info_span!("scan.job");
                job_span.set_parent(parent).unwrap();

                assert_eq!(
                    request_span.context().span().span_context().trace_id(),
                    job_span.context().span().span_context().trace_id()
                );
            });
        });

        provider.shutdown().unwrap();
    }

    #[test]
    fn trace_parent_extractor_only_exposes_the_standard_header() {
        let extractor =
            super::TraceParentExtractor("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01");
        assert_eq!(extractor.get("traceparent"), Some(extractor.0));
        assert_eq!(extractor.get("TraceParent"), None);
        assert_eq!(extractor.keys(), ["traceparent"]);
    }

    fn configured(pairs: &[(&str, &str)]) -> bool {
        super::exporter_configured(&|name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn otlp_export_is_opt_in() {
        assert!(!configured(&[]));
        assert!(!configured(&[("OTEL_EXPORTER_OTLP_ENDPOINT", " ")]));
        assert!(configured(&[(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://collector:4318"
        )]));
        assert!(configured(&[(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://collector:4318/v1/traces"
        )]));
        assert!(configured(&[("OTEL_TRACES_EXPORTER", "console, OTLP")]));
        assert!(!configured(&[
            ("OTEL_TRACES_EXPORTER", "none"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318"),
        ]));
        assert!(!configured(&[
            ("OTEL_SDK_DISABLED", "TRUE"),
            ("OTEL_TRACES_EXPORTER", "otlp"),
        ]));
        assert!(configured(&[
            ("OTEL_SDK_DISABLED", "false"),
            ("OTEL_TRACES_EXPORTER", "otlp"),
        ]));
    }

    #[test]
    fn export_error_codes_are_stable_and_omit_details() {
        use opentelemetry_sdk::error::OTelSdkError;
        assert_eq!(
            super::export_error_code(&OTelSdkError::AlreadyShutdown),
            "already_shutdown"
        );
        assert_eq!(
            super::export_error_code(&OTelSdkError::Timeout(std::time::Duration::from_secs(1))),
            "timeout"
        );
        assert_eq!(
            super::export_error_code(&OTelSdkError::InternalFailure("token=secret".into())),
            "export_failed"
        );
    }

    fn unreachable_exporter() -> super::ReportingExporter {
        use opentelemetry_otlp::WithExportConfig;
        super::ReportingExporter::new(
            opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint("http://127.0.0.1:1/v1/traces")
                .with_timeout(std::time::Duration::from_secs(2))
                .build()
                .unwrap(),
        )
    }

    #[test]
    fn collector_outage_is_one_warning_then_debug_until_recovery() {
        use opentelemetry_sdk::error::OTelSdkError;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || Sink(writer.clone()))
            .finish();
        let exporter = unreachable_exporter();
        crate::test_tracing::with_subscriber(subscriber, || {
            let failure = Err(OTelSdkError::InternalFailure("token=secret".into()));
            exporter.record(&Ok(()));
            exporter.record(&failure);
            exporter.record(&failure);
            exporter.record(&Ok(()));
            exporter.record(&Ok(()));
            exporter.record(&failure);
        });
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<(String, String)> = output
            .lines()
            .map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                (
                    event["level"].as_str().unwrap().to_string(),
                    event["fields"]["event_name"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let expected = [
            ("WARN", "telemetry.export.failed"),
            ("DEBUG", "telemetry.export.failed"),
            ("INFO", "telemetry.export.recovered"),
            ("WARN", "telemetry.export.failed"),
        ];
        assert_eq!(
            events,
            expected.map(|(level, name)| (level.to_string(), name.to_string())),
            "{output}"
        );
        assert!(
            output.contains("\"error_code\":\"export_failed\""),
            "{output}"
        );
        assert!(!output.contains("token=secret"), "{output}");
    }

    #[test]
    fn reporting_exporter_reports_failed_exports_and_delegates_lifecycle() {
        use opentelemetry_sdk::trace::SpanExporter;

        let mut exporter = unreachable_exporter();
        exporter.set_resource(&telemetry_resource(None, None));
        let result = futures::executor::block_on(exporter.export(Vec::new()));
        assert!(result.is_ok(), "the failure is reported, not returned");
        assert!(exporter.failing.load(std::sync::atomic::Ordering::Relaxed));
        assert!(exporter.force_flush().is_ok());
        assert!(
            exporter
                .shutdown_with_timeout(std::time::Duration::from_secs(1))
                .is_ok()
        );
    }

    #[test]
    fn otlp_layer_builds_without_exporting_spans() {
        let (_, provider) = super::layer::<tracing_subscriber::Registry>()
            .expect("OTLP layer should build locally");
        provider
            .shutdown()
            .expect("provider should shut down cleanly");
    }
}
