// Target liveness during a broad vulnerability scan.
//
// A target that goes silent after the reachability gate (a tarpit, a crashed
// backend behind a load balancer that still accepts TCP) leaves every test
// waiting out its own timeouts: minutes at the default concurrency, far more
// one test at a time. testssl.sh gives up after `MAX_SOCKET_FAIL` (2) failed
// connections ("fatal ... giving up") and sslyze stops a server's scan when
// its connectivity fails, so once tests keep ending without an answer the
// scan rechecks the target with the reachability gate's handshake, alone if
// it must (a server that serves one connection at a time answers no
// connection while a test holds its only one), and stops the remaining tests
// when it no longer answers.

use super::VulnerabilityResult;
use crate::{Result, TlsError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Rechecks the target with the reachability gate's handshake: `Err` when it
/// does not answer. `alone` when no test shares the server with the check, so
/// silence shows the target gone (and is reported as such); beside running
/// tests it may only show a server busy with them.
pub type LivenessCheck =
    Arc<dyn Fn(bool) -> futures::future::BoxFuture<'static, Result<()>> + Send + Sync>;

/// Unanswered tests before the first recheck: testssl.sh's `MAX_SOCKET_FAIL`.
const FIRST_RECHECK_AFTER: usize = 2;

/// Liveness state shared by the tests of one scan.
pub(super) struct TargetLiveness {
    check: Option<LivenessCheck>,
    /// Tests that ended inconclusive since the last recheck.
    unanswered: AtomicUsize,
    /// Unanswered tests that trigger the next recheck; doubles each time the
    /// target answers, so a server with many inconclusive verdicts of its own
    /// is rechecked a handful of times at most.
    recheck_after: AtomicUsize,
    /// One recheck at a time.
    rechecking: tokio::sync::Mutex<()>,
    /// Held shared by each running test and exclusively by a recheck that
    /// must not share the server with a test.
    running: tokio::sync::RwLock<()>,
    /// Stops the running tests; they start again unless the target was found
    /// gone.
    cancel: tokio::sync::Notify,
    /// Why the target was found gone; set once.
    lost: Mutex<Option<TlsError>>,
}

/// A running test's hold on the target: no exclusive recheck starts while it
/// lives.
pub(super) struct TestRun<'a> {
    _permit: tokio::sync::SemaphorePermit<'a>,
    _running: tokio::sync::RwLockReadGuard<'a, ()>,
    /// Created when the test starts, so a stop sent before it is first
    /// polled still reaches it.
    cancel: std::pin::Pin<Box<tokio::sync::futures::Notified<'a>>>,
}

impl TestRun<'_> {
    /// Resolves when a recheck stops the running tests.
    pub(super) async fn cancelled(&mut self) {
        self.cancel.as_mut().await;
    }
}

impl TargetLiveness {
    pub(super) fn new(check: Option<LivenessCheck>) -> Self {
        Self {
            check,
            unanswered: AtomicUsize::new(0),
            recheck_after: AtomicUsize::new(FIRST_RECHECK_AFTER),
            rechecking: tokio::sync::Mutex::new(()),
            running: tokio::sync::RwLock::new(()),
            cancel: tokio::sync::Notify::new(),
            lost: Mutex::new(None),
        }
    }

    /// Whether the target was found gone.
    pub(super) fn is_lost(&self) -> bool {
        self.lost_slot().is_some()
    }

    /// The error that showed the target gone, taken once.
    pub(super) fn take_lost(&self) -> Option<TlsError> {
        self.lost_slot().take()
    }

    /// The lost-target slot; a test that panicked while holding it left a
    /// value that is still the latest one written.
    fn lost_slot(&self) -> std::sync::MutexGuard<'_, Option<TlsError>> {
        self.lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Start a test holding `permit`: `Err` once the target was found gone,
    /// so the test is not run.
    pub(super) async fn start<'a>(
        &'a self,
        permit: tokio::sync::SemaphorePermit<'a>,
    ) -> Result<TestRun<'a>> {
        let running = self.running.read().await;
        if self.is_lost() {
            return Err(TlsError::Other(
                "Not run: the target stopped answering during the scan".to_string(),
            ));
        }
        Ok(TestRun {
            _permit: permit,
            _running: running,
            cancel: Box::pin(self.cancel.notified()),
        })
    }

    /// Record a finished test; `unanswered` when it ended inconclusive. Once
    /// enough tests ended so, recheck the target. A recheck that gets no
    /// answer while other tests hold connections may only show a server that
    /// serves one connection at a time, so those tests are stopped and the
    /// target is checked once more on its own: gone, the remaining tests are
    /// skipped; answering, the stopped tests start again.
    pub(super) async fn finished(&self, test: &str, unanswered: bool) {
        let Some(check) = &self.check else {
            return;
        };
        if !unanswered {
            return;
        }
        let count = self.unanswered.fetch_add(1, Ordering::SeqCst) + 1;
        if count < self.recheck_after.load(Ordering::SeqCst) {
            return;
        }
        let _rechecking = self.rechecking.lock().await;
        // Another test may have rechecked while this one waited.
        if self.is_lost()
            || self.unanswered.load(Ordering::SeqCst) < self.recheck_after.load(Ordering::SeqCst)
        {
            return;
        }
        let outcome = match self.running.try_write() {
            Ok(_alone) => check(true).await,
            // Tests are running: check beside them first, so a server that
            // answers keeps its tests going.
            Err(_) => match check(false).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.tests.stopped_for_recheck", test, unanswered_tests = count, "Target did not answer beside the running tests; stopping them to recheck it alone");
                    self.cancel.notify_waiters();
                    let _alone = self.running.write().await;
                    check(true).await
                }
            },
        };
        match outcome {
            Ok(()) => {
                let next = self.recheck_after.load(Ordering::SeqCst).saturating_mul(2);
                self.recheck_after.store(next, Ordering::SeqCst);
                self.unanswered.store(0, Ordering::SeqCst);
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.target.rechecked", test, unanswered_tests = count, next_recheck_after = next, outcome = "answered", "Target still answers; inconclusive vulnerability verdicts are its own");
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "vulnerability.tests.aborted", test, unanswered_tests = count, error_type = "TlsError", error_code = error.observability_code(), outcome = "target_lost", "Target stopped answering; remaining vulnerability tests are skipped");
                *self.lost_slot() = Some(error);
            }
        }
    }
}

/// Whether a test that produced `result` ended without an answer: an error or
/// an inconclusive verdict.
pub(super) fn single_unanswered(result: &Result<VulnerabilityResult>) -> bool {
    result.as_ref().map_or(true, |result| result.inconclusive)
}

/// [`single_unanswered`] for a test with several verdicts: all inconclusive
/// (none at all is no answer either way).
pub(super) fn many_unanswered(result: &Result<Vec<VulnerabilityResult>>) -> bool {
    result.as_ref().map_or(true, |results| {
        !results.is_empty() && results.iter().all(|result| result.inconclusive)
    })
}

/// [`single_unanswered`] for a test that may not apply (`None`: not run).
pub(super) fn optional_unanswered(result: &Result<Option<VulnerabilityResult>>) -> bool {
    result.as_ref().map_or(true, |result| {
        result.as_ref().is_some_and(|result| result.inconclusive)
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    fn verdict(inconclusive: bool) -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        }
    }

    /// A check answering with `answers` in turn, counting its calls and
    /// recording whether each ran alone.
    fn scripted_check(
        answers: Vec<bool>,
    ) -> (LivenessCheck, Arc<AtomicUsize>, Arc<Mutex<Vec<bool>>>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let alone_flags = Arc::new(Mutex::new(Vec::new()));
        let counter = Arc::clone(&calls);
        let flags = Arc::clone(&alone_flags);
        let check: LivenessCheck = Arc::new(move |alone| {
            let call = counter.fetch_add(1, Ordering::SeqCst);
            flags.lock().expect("flags").push(alone);
            let answers = answers[call];
            Box::pin(async move {
                if answers {
                    Ok(())
                } else {
                    Err(TlsError::TargetUnreachable {
                        target: "127.0.0.1:443".to_string(),
                        reason: "the target stopped answering during the scan: timed out"
                            .to_string(),
                        timed_out: true,
                        handshake_failed: false,
                    })
                }
            })
        });
        (check, calls, alone_flags)
    }

    #[test]
    fn unanswered_tests_are_errors_and_inconclusive_verdicts() {
        let error = || TlsError::Other("timed out".to_string());
        assert!(single_unanswered(&Err(error())));
        assert!(single_unanswered(&Ok(verdict(true))));
        assert!(!single_unanswered(&Ok(verdict(false))));

        assert!(many_unanswered(&Err(error())));
        assert!(many_unanswered(&Ok(vec![verdict(true), verdict(true)])));
        assert!(!many_unanswered(&Ok(vec![verdict(true), verdict(false)])));
        assert!(!many_unanswered(&Ok(Vec::new())));

        assert!(optional_unanswered(&Err(error())));
        assert!(optional_unanswered(&Ok(Some(verdict(true)))));
        assert!(!optional_unanswered(&Ok(Some(verdict(false)))));
        assert!(!optional_unanswered(&Ok(None)));
    }

    #[tokio::test]
    async fn without_a_check_nothing_is_rechecked_or_skipped() {
        let liveness = TargetLiveness::new(None);
        let slots = tokio::sync::Semaphore::new(1);
        for _ in 0..5 {
            liveness.finished("heartbleed", true).await;
        }
        let permit = slots.acquire().await.expect("slot");
        assert!(liveness.start(permit).await.is_ok());
        assert!(liveness.take_lost().is_none());
    }

    #[tokio::test]
    async fn an_answering_target_is_rechecked_less_often_each_time() {
        let (check, calls, alone) = scripted_check(vec![true, true]);
        let liveness = TargetLiveness::new(Some(check));

        liveness.finished("heartbleed", true).await;
        // A conclusive verdict is no evidence either way.
        liveness.finished("freak", false).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        liveness.finished("ccs", true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "second unanswered test");

        for _ in 0..3 {
            liveness.finished("robot", true).await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the next recheck waits for 4"
        );
        liveness.finished("robot", true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(*alone.lock().expect("flags"), [true, true], "no test ran");

        let slots = tokio::sync::Semaphore::new(1);
        let permit = slots.acquire().await.expect("slot");
        assert!(liveness.start(permit).await.is_ok());
        assert!(liveness.take_lost().is_none());
    }

    #[tokio::test]
    async fn a_target_answering_beside_running_tests_keeps_them_running() {
        let (check, calls, alone) = scripted_check(vec![true]);
        let liveness = TargetLiveness::new(Some(check));
        let slots = tokio::sync::Semaphore::new(2);
        let permit = slots.acquire().await.expect("slot");
        let mut running = liveness.start(permit).await.expect("test runs");

        liveness.finished("drown", true).await;
        liveness.finished("ccs", true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*alone.lock().expect("flags"), [false]);
        let stopped =
            tokio::time::timeout(std::time::Duration::from_millis(50), running.cancelled()).await;
        assert!(stopped.is_err(), "the running test was not stopped");
    }

    #[tokio::test]
    async fn a_lost_target_skips_the_tests_not_yet_started() {
        let (check, calls, alone) = scripted_check(vec![false]);
        let liveness = TargetLiveness::new(Some(check));
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        liveness.finished("drown", true).await;
        liveness.finished("poodle_ssl", true).await;
        drop(guard);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "no test ran: checked alone at once"
        );
        assert_eq!(*alone.lock().expect("flags"), [true]);
        let output = String::from_utf8(logs.lock().expect("logs").clone()).expect("utf-8");
        let aborted: serde_json::Value = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json"))
            .find(|event| event["fields"]["event_name"] == "vulnerability.tests.aborted")
            .unwrap_or_else(|| panic!("abort not logged: {output}"));
        assert_eq!(aborted["level"], "WARN");
        assert_eq!(aborted["fields"]["outcome"], "target_lost");
        assert_eq!(aborted["fields"]["test"], "poodle_ssl");
        assert_eq!(aborted["fields"]["unanswered_tests"], 2);

        // Later tests neither recheck again nor run.
        liveness.finished("ccs", true).await;
        liveness.finished("robot", true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let slots = tokio::sync::Semaphore::new(1);
        let permit = slots.acquire().await.expect("slot");
        let error = liveness.start(permit).await.err().expect("not run");
        assert!(error.to_string().contains("stopped answering"), "{error}");

        let lost = liveness.take_lost().expect("lost target recorded");
        assert!(lost.to_string().contains("stopped answering"), "{lost}");
        assert!(liveness.take_lost().is_none(), "taken once");
    }

    #[tokio::test]
    async fn a_server_serving_one_connection_is_rechecked_alone_and_its_tests_restart() {
        // The recheck beside a running test gets no answer, as from a server
        // whose only connection that test holds; the test is stopped and the
        // target answers once it is alone.
        let (check, calls, alone) = scripted_check(vec![false, true]);
        let liveness = Arc::new(TargetLiveness::new(Some(check)));
        let slots = Arc::new(tokio::sync::Semaphore::new(3));
        let permit = slots.acquire().await.expect("slot");
        let mut running = liveness.start(permit).await.expect("test runs");

        liveness.finished("drown", true).await;
        let first = tokio::spawn({
            let liveness = Arc::clone(&liveness);
            async move { liveness.finished("poodle_ssl", true).await }
        });
        running.cancelled().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "beside the running test");
        let second = tokio::spawn({
            let liveness = Arc::clone(&liveness);
            async move { liveness.finished("ccs", true).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "alone only once it stops");

        drop(running);
        first.await.expect("first waiter");
        second.await.expect("second waiter");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one recheck for both");
        assert_eq!(*alone.lock().expect("flags"), [false, true]);
        assert!(liveness.take_lost().is_none());
        let permit = slots.acquire().await.expect("slot");
        assert!(
            liveness.start(permit).await.is_ok(),
            "the test starts again"
        );
    }
}
