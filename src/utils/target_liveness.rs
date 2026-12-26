// Target liveness during a phase's probes.
//
// A target that goes silent after the reachability gate (a tarpit, a crashed
// backend behind a load balancer that still accepts TCP) leaves every probe
// waiting out its own timeouts: minutes for a broad vulnerability scan at the
// default concurrency, far more one test at a time, and a minute or two for
// each phase whose probes run in turn (JARM, client simulation, intolerance,
// ALPN). testssl.sh gives up after `MAX_SOCKET_FAIL` (2) failed
// connections ("fatal ... giving up") and sslyze stops a server's scan when
// its connectivity fails, so once tests keep ending without an answer the
// scan rechecks the target with the reachability gate's handshake, alone if
// it must (a server that serves one connection at a time answers no
// connection while a test holds its only one), and stops the remaining tests
// when it no longer answers.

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

/// Liveness state shared by the tests (probes) of one phase.
pub(crate) struct TargetLiveness {
    /// What runs the probes, for the log events (`vulnerability`, `jarm`).
    component: &'static str,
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
    /// A recheck beside running tests got no answer and stopped them: the
    /// target is to be checked alone before any test starts again. Set
    /// until that check ran, so it still runs when the test that found the
    /// silence was one of the tests it stopped (a cipher enumeration inside
    /// a vulnerability test counts its batches here).
    alone_check_pending: std::sync::atomic::AtomicBool,
    /// Why the target was found gone; set once.
    lost: Mutex<Option<TlsError>>,
}

/// A running test's hold on the target: no exclusive recheck starts while it
/// lives.
pub(crate) struct TestRun<'a> {
    _permit: tokio::sync::SemaphorePermit<'a>,
    _running: tokio::sync::RwLockReadGuard<'a, ()>,
    /// Created when the test starts, so a stop sent before it is first
    /// polled still reaches it.
    cancel: std::pin::Pin<Box<tokio::sync::futures::Notified<'a>>>,
}

impl TestRun<'_> {
    /// Resolves when a recheck stops the running tests.
    pub(crate) async fn cancelled(&mut self) {
        self.cancel.as_mut().await;
    }
}

impl TargetLiveness {
    pub(crate) fn new(component: &'static str, check: Option<LivenessCheck>) -> Self {
        Self {
            component,
            check,
            unanswered: AtomicUsize::new(0),
            recheck_after: AtomicUsize::new(FIRST_RECHECK_AFTER),
            rechecking: tokio::sync::Mutex::new(()),
            running: tokio::sync::RwLock::new(()),
            cancel: tokio::sync::Notify::new(),
            alone_check_pending: std::sync::atomic::AtomicBool::new(false),
            lost: Mutex::new(None),
        }
    }

    /// Whether the target was found gone.
    pub(crate) fn is_lost(&self) -> bool {
        self.lost_slot().is_some()
    }

    /// The error that showed the target gone, taken once.
    pub(crate) fn take_lost(&self) -> Option<TlsError> {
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
    pub(crate) async fn start<'a>(
        &'a self,
        permit: tokio::sync::SemaphorePermit<'a>,
    ) -> Result<TestRun<'a>> {
        // The stop signal is listened for before the test holds the target:
        // a hold granted while a recheck ran alone is the test's from the
        // moment that recheck ends, before this task runs again, and a
        // recheck beside it must be able to stop it from then on. Created
        // after, a stop sent in between would be missed, and the recheck
        // would wait for a test that may itself wait for that recheck. A
        // stop sent while the pending alone check runs only restarts the
        // test once more.
        let cancel = Box::pin(self.cancel.notified());
        let pending = self.alone_check_pending.load(Ordering::SeqCst);
        if let Some(check) = self.check.as_ref().filter(|_| pending) {
            self.check_alone_pending(check).await;
        }
        let running = self.running.read().await;
        if self.is_lost() {
            return Err(TlsError::NotRun {
                reason: "the target stopped answering during the scan".to_string(),
            });
        }
        Ok(TestRun {
            _permit: permit,
            _running: running,
            cancel,
        })
    }

    /// [`Self::finished`] for probes run one at a time: `Err` with the
    /// error that showed the target gone, so the caller stops its probes.
    pub(crate) async fn probe_finished(&self, probe: &str, unanswered: bool) -> Result<()> {
        self.finished(probe, unanswered).await;
        self.take_lost().map_or(Ok(()), Err)
    }

    /// Record a finished test; `unanswered` when it ended inconclusive. Once
    /// enough tests ended so, recheck the target. A recheck that gets no
    /// answer while other tests hold connections may only show a server that
    /// serves one connection at a time, so those tests are stopped and the
    /// target is checked once more on its own: gone, the remaining tests are
    /// skipped; answering, the stopped tests start again.
    pub(crate) async fn finished(&self, test: &str, unanswered: bool) {
        let Some(check) = &self.check else {
            return;
        };
        let component = self.component;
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
                    tracing::debug!(event_name = "target.liveness.stopped_for_recheck", component, test, unanswered_tests = count, "Target did not answer beside the running tests; stopping them to recheck it alone");
                    self.alone_check_pending.store(true, Ordering::SeqCst);
                    self.cancel.notify_waiters();
                    // Stopping the tests may drop this very call (a test
                    // counting its own probes); the next start then checks.
                    let _alone = self.running.write().await;
                    self.alone_check_pending.store(false, Ordering::SeqCst);
                    check(true).await
                }
            },
        };
        self.record(test, count, outcome);
    }

    /// The alone check a recheck that stopped the tests left pending,
    /// because the test whose probes asked for it was stopped with them
    /// (unless the recheck ran it meanwhile).
    async fn check_alone_pending(&self, check: &LivenessCheck) {
        let _rechecking = self.rechecking.lock().await;
        let _alone = self.running.write().await;
        if self.alone_check_pending.swap(false, Ordering::SeqCst) {
            let count = self.unanswered.load(Ordering::SeqCst);
            let outcome = check(true).await;
            self.record("restarted_test", count, outcome);
        }
    }

    /// The outcome of a recheck after `count` unanswered tests, the last
    /// one `test`.
    fn record(&self, test: &str, count: usize, outcome: Result<()>) {
        let component = self.component;
        match outcome {
            Ok(()) => {
                let next = self.recheck_after.load(Ordering::SeqCst).saturating_mul(2);
                self.recheck_after.store(next, Ordering::SeqCst);
                self.unanswered.store(0, Ordering::SeqCst);
                #[rustfmt::skip]
                tracing::debug!(event_name = "target.liveness.rechecked", component, test, unanswered_tests = count, next_recheck_after = next, outcome = "answered", "Target still answers; its inconclusive verdicts are its own");
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "target.liveness.aborted", component, test, unanswered_tests = count, error_type = "TlsError", error_code = error.observability_code(), outcome = "target_lost", "Target stopped answering; remaining probes are skipped");
                *self.lost_slot() = Some(error);
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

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

    #[tokio::test]
    async fn probes_run_in_turn_stop_once_the_target_is_gone() {
        let (check, calls, alone) = scripted_check(vec![false]);
        let liveness = TargetLiveness::new("jarm", Some(check));

        liveness
            .probe_finished("jarm_probe", true)
            .await
            .expect("one unanswered probe is no reason to recheck");
        let error = liveness
            .probe_finished("jarm_probe", true)
            .await
            .expect_err("the recheck found the target gone");
        assert!(error.to_string().contains("stopped answering"), "{error}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*alone.lock().expect("flags"), [true], "checked alone");
    }

    #[tokio::test]
    async fn without_a_check_nothing_is_rechecked_or_skipped() {
        let liveness = TargetLiveness::new("vulnerability", None);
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
        let liveness = TargetLiveness::new("vulnerability", Some(check));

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
        let liveness = TargetLiveness::new("vulnerability", Some(check));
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
        let liveness = TargetLiveness::new("vulnerability", Some(check));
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
            .find(|event| event["fields"]["event_name"] == "target.liveness.aborted")
            .unwrap_or_else(|| panic!("abort not logged: {output}"));
        assert_eq!(aborted["level"], "WARN");
        assert_eq!(aborted["fields"]["outcome"], "target_lost");
        assert_eq!(aborted["fields"]["component"], "vulnerability");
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

    /// A test whose own probes count toward the recheck (a cipher
    /// enumeration inside a vulnerability test) is stopped with the others
    /// when the recheck beside it gets no answer, which drops that recheck
    /// too: the target is still checked alone before the test starts again,
    /// and a target gone is not probed by the test a second time.
    #[tokio::test]
    async fn a_test_stopped_by_its_own_recheck_does_not_restart_on_a_silent_target() {
        let (check, calls, alone) = scripted_check(vec![false; 8]);
        let liveness = TargetLiveness::new("vulnerability", Some(check));
        let slots = tokio::sync::Semaphore::new(1);
        let mut runs = 0;
        let stopped = loop {
            let permit = slots.acquire().await.expect("slot");
            let mut run = match liveness.start(permit).await {
                Ok(run) => run,
                Err(error) => break error,
            };
            runs += 1;
            assert!(runs < 4, "the test keeps restarting on a silent target");
            tokio::select! {
                () = async {
                    liveness.finished("cipher_batch", true).await;
                    liveness.finished("cipher_batch", true).await;
                    std::future::pending::<()>().await;
                } => {}
                () = run.cancelled() => {}
            }
        };
        assert!(
            stopped.to_string().contains("stopped answering"),
            "{stopped}"
        );
        assert_eq!(runs, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(*alone.lock().expect("flags"), [false, true]);
        assert!(liveness.take_lost().is_some());
    }

    #[tokio::test]
    async fn a_server_serving_one_connection_is_rechecked_alone_and_its_tests_restart() {
        // The recheck beside a running test gets no answer, as from a server
        // whose only connection that test holds; the test is stopped and the
        // target answers once it is alone.
        let (check, calls, alone) = scripted_check(vec![false, true]);
        let liveness = Arc::new(TargetLiveness::new("vulnerability", Some(check)));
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

    /// A test whose start waited for an alone recheck holds the target from
    /// the moment that recheck ends, before it runs again: a recheck beside
    /// it that gets no answer must stop it too, or a cipher enumeration
    /// inside it that asks for the next recheck waits for the recheck
    /// lock while the recheck waits for the test (a deadlock).
    #[tokio::test(start_paused = true)]
    async fn a_test_granted_its_start_during_an_alone_recheck_is_stopped_by_the_next() {
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let check: LivenessCheck = Arc::new({
            let calls = Arc::clone(&calls);
            let gate = Arc::clone(&gate);
            move |_alone| {
                let call = calls.fetch_add(1, Ordering::SeqCst);
                let gate = Arc::clone(&gate);
                Box::pin(async move {
                    match call {
                        0 => {
                            gate.notified().await;
                            Ok(())
                        }
                        1 => Err(TlsError::TargetUnreachable {
                            target: "127.0.0.1:443".to_string(),
                            reason: "busy".to_string(),
                            timed_out: true,
                            handshake_failed: false,
                        }),
                        _ => Ok(()),
                    }
                })
            }
        });
        let liveness = Arc::new(TargetLiveness::new("vulnerability", Some(check)));
        let slots = Arc::new(tokio::sync::Semaphore::new(2));

        // Two unanswered tests: a recheck alone, held open by the gate.
        liveness.finished("drown", true).await;
        let recheck = tokio::spawn({
            let liveness = Arc::clone(&liveness);
            async move {
                liveness.finished("ccs", true).await;
                // Four more unanswered tests, the next recheck beside the
                // test below: it gets no answer.
                for _ in 0..4 {
                    liveness.finished("robot", true).await;
                }
            }
        });
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "alone recheck running");
        // A cipher-enumerating test waits to start behind that recheck.
        let test = tokio::spawn({
            let liveness = Arc::clone(&liveness);
            let slots = Arc::clone(&slots);
            async move {
                let permit = slots.acquire().await.expect("slot");
                let mut run = liveness.start(permit).await.expect("test runs");
                tokio::select! {
                    () = liveness.finished("cipher_batch", true) => "finished",
                    () = run.cancelled() => "stopped",
                }
            }
        });
        tokio::task::yield_now().await;
        gate.notify_one();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(60), test)
            .await
            .expect("no deadlock between the test and the recheck")
            .expect("test task");
        assert_eq!(outcome, "stopped");
        tokio::time::timeout(std::time::Duration::from_secs(60), recheck)
            .await
            .expect("the recheck ran alone")
            .expect("recheck task");
        assert_eq!(calls.load(Ordering::SeqCst), 3, "alone, beside, alone");
        assert!(liveness.take_lost().is_none());
    }
}
