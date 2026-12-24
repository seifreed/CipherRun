//! Deterministic log capture for the library unit tests.
//!
//! `tracing` caches, per callsite, whether any registered dispatcher is interested
//! in it, and keeps a process-wide maximum level. Both caches are computed from
//! whichever dispatchers happen to be alive at that moment, and when only one
//! dispatcher is registered the computation uses the *calling thread's* default.
//! With tests running in parallel, a thread with no subscriber can therefore
//! register a callsite as `never` (or lower the global level) while another
//! thread's scoped capture subscriber is active, and that test then misses the
//! event it asserts on. A cached `always` has the opposite effect: the
//! per-subscriber `enabled` filter is skipped and a capture receives events
//! below its configured level.
//!
//! Tests avoid both by going through these helpers. They install, once per test
//! process, a global dispatcher that answers `sometimes` for every callsite, so
//! interest is never cached as `never`/`always` and the maximum level stays at
//! `TRACE`; each capturing thread's own subscriber then decides what it records.
//! Creating a capture's `Dispatch` after the global one exists recomputes every
//! callsite, which also repairs interest cached before the global was installed.
//! The helpers deliberately avoid extra `rebuild_interest_cache` calls: a rebuild
//! that upgrades the last reference to a dispatcher being dropped on another
//! thread can re-enter `tracing-core`'s dispatcher lock and deadlock.
//!
//! `tracing-core` (0.1.37 and earlier) also drops a subscriber inside that lock
//! when the last reference to it is the temporary one taken while another
//! thread registers a dispatch. A subscriber whose drop registers a new callsite
//! then waits for the same lock and the test process hangs. An OpenTelemetry
//! layer does exactly that: dropping the last `SdkTracerProvider` reference
//! logs an SDK `otel_debug!` event (`TracerProvider.Drop.AlreadyShutdown` after
//! an explicit `shutdown()`, or a span processor's shutdown error). Tests that
//! need an OpenTelemetry layer therefore take their tracer from [`otel_tracer`],
//! whose provider is never dropped.
//!
//! The global dispatcher only records events from the WebSocket module, which
//! the WebSocket tests read through [`global_logs`] because the server under test
//! runs on other threads.

use std::io::{self, Write};
use std::sync::{Arc, Mutex, OnceLock};

use tracing::subscriber::{Interest, Subscriber};
use tracing::{Dispatch, Metadata, dispatcher::DefaultGuard};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

/// Target prefix recorded by the global test dispatcher.
const GLOBAL_CAPTURE_TARGET: &str = "cipherrun::api::ws";

static GLOBAL_LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

/// Keeps every callsite's cached interest at `sometimes`.
struct DynamicInterest;

impl<S: Subscriber> Layer<S> for DynamicInterest {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        metadata.target().starts_with(GLOBAL_CAPTURE_TARGET)
    }
}

#[derive(Clone)]
struct GlobalWriter(Arc<Mutex<Vec<u8>>>);

impl Write for GlobalWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for GlobalWriter {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Installs the process-wide test dispatcher (once) and returns its log buffer.
pub(crate) fn global_logs() -> &'static Arc<Mutex<Vec<u8>>> {
    GLOBAL_LOGS.get_or_init(|| {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(GlobalWriter(Arc::clone(&logs))),
            )
            .with(DynamicInterest);
        tracing::subscriber::set_global_default(subscriber)
            .expect("the shared test dispatcher must be the only global dispatcher");
        logs
    })
}

/// Returns a tracer of the process-wide test `SdkTracerProvider`.
///
/// The provider lives in a static and is never dropped, so dropping a test
/// subscriber that carries an OpenTelemetry layer never runs the provider's
/// shutdown logging, which could otherwise happen inside `tracing-core`'s
/// dispatcher lock on another thread and deadlock the test run. Callers must not
/// shut the provider down: other tests share it.
#[cfg(feature = "otel")]
pub(crate) fn otel_tracer() -> opentelemetry_sdk::trace::SdkTracer {
    use opentelemetry::trace::TracerProvider;

    static PROVIDER: OnceLock<opentelemetry_sdk::trace::SdkTracerProvider> = OnceLock::new();
    PROVIDER
        .get_or_init(|| opentelemetry_sdk::trace::SdkTracerProvider::builder().build())
        .tracer("test")
}

/// Creates a dispatch for a capture subscriber after the global test dispatcher
/// is installed, so its registration recomputes every callsite with both.
pub(crate) fn dispatch<S>(subscriber: S) -> Dispatch
where
    S: Subscriber + Send + Sync + 'static,
{
    global_logs();
    Dispatch::new(subscriber)
}

/// Drop-in replacement for `tracing::subscriber::with_default`.
pub(crate) fn with_subscriber<S, T>(subscriber: S, f: impl FnOnce() -> T) -> T
where
    S: Subscriber + Send + Sync + 'static,
{
    with_dispatch(&dispatch(subscriber), f)
}

/// Drop-in replacement for `tracing::subscriber::set_default`.
pub(crate) fn set_subscriber<S>(subscriber: S) -> DefaultGuard
where
    S: Subscriber + Send + Sync + 'static,
{
    set_dispatch(&dispatch(subscriber))
}

/// Drop-in replacement for `tracing::dispatcher::with_default`.
pub(crate) fn with_dispatch<T>(dispatch: &Dispatch, f: impl FnOnce() -> T) -> T {
    global_logs();
    tracing::dispatcher::with_default(dispatch, f)
}

/// Drop-in replacement for `tracing::dispatcher::set_default`.
pub(crate) fn set_dispatch(dispatch: &Dispatch) -> DefaultGuard {
    global_logs();
    tracing::dispatcher::set_default(dispatch)
}
/// Captures this thread's events at DEBUG and above as JSON lines until the
/// guard is dropped; for async tests that await while capturing.
pub(crate) fn capture_json_logs() -> (Arc<Mutex<Vec<u8>>>, DefaultGuard) {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(GlobalWriter(Arc::clone(&logs)))
        .finish();
    (logs, set_subscriber(subscriber))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_receives_events_whose_callsite_was_first_hit_without_a_subscriber() {
        fn emit() {
            tracing::debug!(event_name = "test_tracing.probe", "probe");
        }
        // Register the callsite on a thread with no subscriber at all.
        std::thread::spawn(emit).join().expect("probe thread");

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(GlobalWriter(Arc::clone(&output)))
            .finish();
        with_subscriber(subscriber, emit);

        GlobalWriter(Arc::clone(&output))
            .flush()
            .expect("flush is a no-op");
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("test_tracing.probe"), "{output}");
    }

    #[test]
    fn capture_does_not_receive_events_below_its_level() {
        fn emit() {
            tracing::debug!(event_name = "test_tracing.below_level", "below");
            tracing::warn!(event_name = "test_tracing.at_level", "at");
        }
        let debug_capture = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(io::sink)
            .finish();
        with_subscriber(debug_capture, emit);

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(GlobalWriter(Arc::clone(&output)))
            .finish();
        with_subscriber(subscriber, emit);

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("test_tracing.below_level"), "{output}");
        assert!(output.contains("test_tracing.at_level"), "{output}");
    }

    /// Counts every event and every newly registered callsite.
    #[cfg(feature = "otel")]
    struct CountEverything(Arc<Mutex<Vec<String>>>);

    #[cfg(feature = "otel")]
    impl<S: Subscriber> Layer<S> for CountEverything {
        fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
            self.0
                .lock()
                .unwrap()
                .push(format!("callsite {}", metadata.name()));
            Interest::sometimes()
        }

        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            self.0
                .lock()
                .unwrap()
                .push(format!("event {}", event.metadata().name()));
        }
    }

    #[cfg(feature = "otel")]
    #[test]
    fn dropping_an_opentelemetry_test_subscriber_logs_nothing() {
        // A drop that logs can run inside tracing-core's dispatcher lock on
        // another thread, where registering the event's callsite deadlocks.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let observer = tracing_subscriber::registry().with(CountEverything(Arc::clone(&seen)));
        with_subscriber(observer, || {
            for _ in 0..2 {
                let subscriber = tracing_subscriber::registry()
                    .with(tracing_opentelemetry::layer().with_tracer(otel_tracer()));
                let otel_dispatch = dispatch(subscriber);
                with_dispatch(&otel_dispatch, || {
                    tracing::info_span!("test_tracing.otel").in_scope(|| {});
                });
                tracing::info!("test_tracing.observer_ready");
                assert!(
                    seen.lock()
                        .unwrap()
                        .iter()
                        .any(|entry| entry.starts_with("event "))
                );
                seen.lock().unwrap().clear();
                drop(otel_dispatch);
                assert_eq!(*seen.lock().unwrap(), Vec::<String>::new());
            }
        });
    }
}
