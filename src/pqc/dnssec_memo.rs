// Per-scan memo for the DNSSEC assessment.
//
// DNSSEC is a property of the hostname's zone, not of an address, yet a
// multi-IP scan runs the PQC readiness phase once per address. Inside a
// `scope`, the first phase to ask for a hostname runs the assessment and every
// other address of the same scan reuses that result, so the zone is queried
// once and all backends carry the same verdict. The memo lives only as long as
// the scoped future: nothing is shared across scans.

use super::dnssec::DnssecAssessment;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::OnceCell;

const REUSED_EVENT: &str = "pqc.dnssec.assessment.reused";

type Entries = HashMap<String, Arc<OnceCell<DnssecAssessment>>>;

tokio::task_local! {
    static SCAN_MEMO: Arc<Mutex<Entries>>;
}

/// Run `future` with a DNSSEC memo shared by everything it polls in the same
/// task; a nested scope keeps using the enclosing memo.
pub async fn scope<F: Future>(future: F) -> F::Output {
    let memo = SCAN_MEMO.try_with(Arc::clone).unwrap_or_default();
    SCAN_MEMO.scope(memo, future).await
}

/// The DNSSEC assessment of `hostname`: computed by `assess` the first time
/// within a `scope` and reused afterwards; computed every time outside a scope.
pub async fn assess_once<F, Fut>(hostname: &str, assess: F) -> DnssecAssessment
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = DnssecAssessment>,
{
    let key = hostname.trim_end_matches('.').to_ascii_lowercase();
    let Ok(cell) = SCAN_MEMO.try_with(|memo| Arc::clone(memo.lock().entry(key).or_default()))
    else {
        return assess().await;
    };
    let mut computed = false;
    let assessment = cell
        .get_or_init(|| {
            computed = true;
            assess()
        })
        .await
        .clone();
    if !computed {
        tracing::debug!(
            event_name = REUSED_EVENT,
            hostname,
            "DNSSEC assessment reused"
        );
    }
    assessment
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn counted(calls: &AtomicUsize, hostname: &str) -> DnssecAssessment {
        assess_once(hostname, || async {
            calls.fetch_add(1, Ordering::SeqCst);
            DnssecAssessment::unavailable(hostname, "dns_timeout")
        })
        .await
    }

    #[tokio::test]
    async fn outside_a_scope_every_call_assesses() {
        let calls = AtomicUsize::new(0);
        counted(&calls, "example.com").await;
        counted(&calls, "example.com").await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn inside_a_scope_each_hostname_is_assessed_once() {
        let calls = AtomicUsize::new(0);
        let (first, second, other) = scope(async {
            let (first, second) = tokio::join!(
                counted(&calls, "example.com"),
                counted(&calls, "Example.COM.")
            );
            let other = scope(counted(&calls, "example.org")).await;
            let again = scope(counted(&calls, "example.org")).await;
            assert_eq!(other, again);
            (first, second, other)
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(first, second);
        assert_eq!(other.hostname, "example.org");

        // A new scope (a new scan) starts with an empty memo.
        scope(counted(&calls, "example.com")).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn reuse_emits_a_debug_event() {
        let logs = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let writer = Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || CapturedWriter(Arc::clone(&writer)))
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);
        let calls = AtomicUsize::new(0);
        scope(async {
            counted(&calls, "example.com").await;
            counted(&calls, "example.com").await;
        })
        .await;

        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|event: &serde_json::Value| event["fields"]["event_name"] == REUSED_EVENT)
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["level"], "DEBUG");
        assert_eq!(events[0]["fields"]["hostname"], "example.com");
    }

    struct CapturedWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
