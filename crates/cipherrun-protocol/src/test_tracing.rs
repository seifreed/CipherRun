//! Deterministic log capture for this crate's unit tests.
//!
//! `tracing` caches, per callsite, whether any registered dispatcher is
//! interested in it, computed from the dispatchers alive at that moment. With
//! tests running in parallel, a thread with no subscriber can cache a callsite
//! as `never` while another thread's scoped capture is active, and that test
//! misses the event it asserts on. As in the root crate's `test_tracing`, a
//! process-wide dispatcher answering `sometimes` for every callsite keeps the
//! interest dynamic, so each capturing thread's own subscriber decides.

use std::sync::OnceLock;

use tracing::subscriber::{Interest, Subscriber};
use tracing::{Dispatch, Metadata};
use tracing_subscriber::layer::{Layer, SubscriberExt};

/// Keeps every callsite's cached interest at `sometimes`.
struct DynamicInterest;

impl<S: Subscriber> Layer<S> for DynamicInterest {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
}

/// Drop-in replacement for `tracing::subscriber::with_default`.
pub(crate) fn with_subscriber<S, T>(subscriber: S, f: impl FnOnce() -> T) -> T
where
    S: Subscriber + Send + Sync + 'static,
{
    static GLOBAL: OnceLock<()> = OnceLock::new();
    GLOBAL.get_or_init(|| {
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(DynamicInterest),
        )
        .expect("the shared test dispatcher must be the only global dispatcher");
    });
    tracing::dispatcher::with_default(&Dispatch::new(subscriber), f)
}
