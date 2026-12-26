// The end of a broad scan's round of concurrent tests.
//
// A server that serves one connection at a time (OpenSSL `s_server`) serves
// a broad scan's tests one connection after another, so a test waiting for
// an answer the server never sends holds up every other test's connections
// and their probes time out. When the scan's protocol and cipher results
// come from earlier phases (`--full`), the tests' own probes do not count
// toward the liveness recheck, and a recheck made once the queue drained is
// answered at once: the server was never found serial and the tests stayed
// inconclusive. So the tests left unsettled wait for the round to end; its
// last test checks whether the server serves one connection at a time, and
// once it is found to (now or earlier in the round) the tests that ran
// before run once more, one at a time, at the server's pace, as testssl.sh
// runs its checks one after another.

use crate::Result;
use crate::utils::target_liveness::TargetLiveness;
use std::sync::{Arc, Mutex};

/// Checks whether the target serves one connection at a time, pacing its
/// backend when it does: `Ok(true)` when this check found it.
pub type SerialCheck =
    Arc<dyn Fn() -> futures::future::BoxFuture<'static, Result<bool>> + Send + Sync>;

/// Tests of the round that entered and have not left yet, and the
/// unsettled ones waiting for its end.
#[derive(Default)]
struct RoundState {
    active: usize,
    waiting: usize,
}

pub(super) struct SerialRound {
    check: Option<SerialCheck>,
    state: Mutex<RoundState>,
    /// Set once the round ended (its check, if any, done): waiting tests go on.
    ended: tokio::sync::watch::Sender<bool>,
    /// Tests run again after the round run one at a time.
    alone: tokio::sync::Mutex<()>,
}

impl SerialRound {
    pub(super) fn new(check: Option<SerialCheck>) -> Self {
        Self {
            check,
            state: Mutex::new(RoundState::default()),
            ended: tokio::sync::watch::channel(false).0,
            alone: tokio::sync::Mutex::new(()),
        }
    }

    /// A test starts; `concurrent` when the round runs tests side by side
    /// (individually selected checks run one at a time and never queue
    /// behind each other).
    pub(super) fn enter(&self, concurrent: bool) -> Entered<'_> {
        if concurrent {
            self.lock().active += 1;
        }
        Entered {
            round: concurrent.then_some(self),
        }
    }

    /// Runs a round of `tests`, each of which enters on its first poll, so
    /// that every test is a member before any can end the round: a test that
    /// finishes without yielding would otherwise end it (and run its check)
    /// before the others entered, and they would not wait for its end.
    pub(super) async fn run(
        &self,
        concurrent: bool,
        liveness: &TargetLiveness,
        mut tests: std::pin::Pin<&mut (dyn std::future::Future<Output = ()> + Send + '_)>,
    ) {
        let mut opening = self.enter(concurrent);
        // The first poll enters every test; done already, none was left unsettled.
        if futures::poll!(tests.as_mut()).is_pending() {
            tokio::join!(tests, opening.leave(false, liveness));
        }
    }

    /// The turn of a test run again after the round.
    pub(super) async fn alone(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.alone.lock().await
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RoundState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn ended(&self) -> bool {
        *self.ended.borrow()
    }

    fn end(&self) {
        self.ended.send_replace(true);
    }

    /// The round's last test checks the target, unless it was found gone.
    async fn check_and_end(&self, liveness: &TargetLiveness) {
        if let Some(check) = self.check.as_ref().filter(|_| !liveness.is_lost()) {
            match check().await {
                #[rustfmt::skip]
                Ok(serial) => tracing::debug!(event_name = "vulnerability.serial_check.completed", serial, outcome = "checked", "Checked at the end of the round whether the server serves one connection at a time"),
                #[rustfmt::skip]
                Err(error) => tracing::debug!(event_name = "vulnerability.serial_check.failed", error_code = error.observability_code(), error = %error, outcome = "not_checked", "Could not check whether the server serves one connection at a time; keeping the round's verdicts"),
            }
        }
        self.end();
    }
}

/// A test's place in the round; leaving it on drop (an error return or a
/// stopped test) ends a round it was the last test of, without its check.
pub(super) struct Entered<'a> {
    round: Option<&'a SerialRound>,
}

impl Entered<'_> {
    /// The test's first run is over, `unsettled` when it left a verdict
    /// open: wait for the round to end (the last test checks the target).
    /// Whether the test waited for it; it is to run again when the server
    /// was found serial since it started. A round that already ended (a
    /// test that finished before the others started) is not waited for.
    pub(super) async fn leave(&mut self, unsettled: bool, liveness: &TargetLiveness) -> bool {
        let Some(round) = self.round.take() else {
            return false;
        };
        let last = {
            let mut state = round.lock();
            state.active -= 1;
            state.waiting += usize::from(unsettled);
            (state.active == 0).then_some(state.waiting)
        };
        if round.ended() {
            return false;
        }
        match last {
            Some(0) => round.end(),
            Some(_) => round.check_and_end(liveness).await,
            None if unsettled => {
                let mut ended = round.ended.subscribe();
                // The sender lives in the round, which outlives this test.
                let _ = ended.wait_for(|ended| *ended).await;
            }
            None => {}
        }
        unsettled
    }
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        if let Some(round) = self.round.take() {
            let mut state = round.lock();
            state.active -= 1;
            if state.active == 0 {
                drop(state);
                round.end();
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn counting_check(checks: &Arc<AtomicUsize>, outcome: Result<bool>) -> SerialCheck {
        let checks = Arc::clone(checks);
        let outcome = Arc::new(Mutex::new(Some(outcome)));
        Arc::new(move || {
            checks.fetch_add(1, Ordering::SeqCst);
            let outcome = outcome.lock().unwrap().take().unwrap_or(Ok(false));
            Box::pin(async move { outcome })
        })
    }

    fn liveness() -> TargetLiveness {
        TargetLiveness::new("vulnerability", None)
    }

    /// An unsettled test waits for the round's last test, which checks the
    /// target once; settled tests do not wait, and a round without an
    /// unsettled test is not checked.
    #[tokio::test]
    async fn the_last_test_checks_the_target_for_the_unsettled_ones() {
        let checks = Arc::new(AtomicUsize::new(0));
        let round = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        let liveness = liveness();
        let (mut unsettled, mut settled, mut last) =
            (round.enter(true), round.enter(true), round.enter(true));
        assert!(!settled.leave(false, &liveness).await);
        let (waited, last_waited) = tokio::join!(unsettled.leave(true, &liveness), async {
            tokio::task::yield_now().await;
            assert_eq!(checks.load(Ordering::SeqCst), 0, "the round is not over");
            last.leave(false, &liveness).await
        });
        assert!(waited);
        assert!(!last_waited);
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        let _turn = round.alone().await;

        let quiet = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        let mut only = quiet.enter(true);
        assert!(!only.leave(false, &liveness).await);
        assert_eq!(checks.load(Ordering::SeqCst), 1, "nothing to settle");
    }

    /// The last test may itself be unsettled; a failed check keeps the
    /// verdicts and is logged; a round whose target was found gone, or
    /// without a check, ends unchecked.
    #[tokio::test]
    async fn an_unsettled_last_test_checks_and_a_failed_check_is_logged() {
        let checks = Arc::new(AtomicUsize::new(0));
        let failing = SerialRound::new(Some(counting_check(
            &checks,
            Err(crate::TlsError::Other("refused".to_string())),
        )));
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let mut only = failing.enter(true);
        assert!(only.leave(true, &liveness()).await);
        drop(guard);
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "vulnerability.serial_check.failed")
            .unwrap_or_else(|| panic!("failed check not logged: {logs}"));
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["outcome"], "not_checked");

        let silent: crate::utils::target_liveness::LivenessCheck =
            Arc::new(|_| Box::pin(async { Err(crate::TlsError::Other("silent".to_string())) }));
        let lost = TargetLiveness::new("vulnerability", Some(silent));
        lost.finished("drown", true).await;
        lost.finished("ccs", true).await;
        assert!(lost.is_lost());
        let gone = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        let mut test = gone.enter(true);
        assert!(test.leave(true, &lost).await);
        assert_eq!(checks.load(Ordering::SeqCst), 1, "not checked once gone");

        let unchecked = SerialRound::new(None);
        let mut test = unchecked.enter(true);
        assert!(test.leave(true, &liveness()).await);
    }

    /// Every test of a run is a member before any can end the round: tests
    /// that finish without yielding (the first settled, the next unsettled)
    /// do not end it before the others entered, so the unsettled one waits
    /// and the round is checked once, after all of them.
    #[tokio::test]
    async fn a_test_that_finishes_without_yielding_does_not_end_the_round_early() {
        let checks = Arc::new(AtomicUsize::new(0));
        let round = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        let liveness = liveness();
        let mut waited = Vec::new();
        round
            .run(
                true,
                &liveness,
                std::pin::pin!(async {
                    let (settled, unsettled, late) = tokio::join!(
                        async { round.enter(true).leave(false, &liveness).await },
                        async { round.enter(true).leave(true, &liveness).await },
                        async {
                            let mut late = round.enter(true);
                            tokio::task::yield_now().await;
                            late.leave(false, &liveness).await
                        },
                    );
                    waited = vec![settled, unsettled, late];
                }),
            )
            .await;
        assert_eq!(waited, [false, true, false]);
        assert_eq!(checks.load(Ordering::SeqCst), 1);

        // Tests that all finish on the first poll: the run ends the round,
        // checking it when one was left unsettled.
        let quick = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        quick
            .run(
                true,
                &liveness,
                std::pin::pin!(async {
                    assert!(quick.enter(true).leave(true, &liveness).await);
                }),
            )
            .await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        let done = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        done.run(true, &liveness, std::pin::pin!(async {})).await;
        assert!(done.ended());
        assert_eq!(checks.load(Ordering::SeqCst), 2, "nothing to settle");
    }

    /// A test dropped before it left (an error return) still leaves: the
    /// round ends when it was the last one, so the waiting tests go on.
    /// Tests of a round run one at a time take no part, and a test that
    /// leaves a round that already ended does not wait.
    #[tokio::test]
    async fn a_dropped_test_ends_the_round_and_one_at_a_time_tests_take_no_part() {
        let checks = Arc::new(AtomicUsize::new(0));
        let round = SerialRound::new(Some(counting_check(&checks, Ok(true))));
        let liveness = liveness();
        let (mut unsettled, dropped, kept) =
            (round.enter(true), round.enter(true), round.enter(true));
        drop(kept);
        let (waited, ()) = tokio::join!(unsettled.leave(true, &liveness), async {
            tokio::task::yield_now().await;
            drop(dropped);
        });
        assert!(waited);
        assert_eq!(checks.load(Ordering::SeqCst), 0, "ended without a check");
        let mut late = round.enter(true);
        assert!(
            !late.leave(true, &liveness).await,
            "the round already ended"
        );

        let mut alone = round.enter(false);
        assert!(!alone.leave(true, &liveness).await);
        drop(round.enter(false));
    }
}
