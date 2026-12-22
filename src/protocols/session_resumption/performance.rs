use super::SessionResumptionTester;
use crate::Result;
use crate::error::TlsError;
use std::{future::Future, time::Instant};

impl SessionResumptionTester {
    pub(super) async fn measure_performance_gain(&self) -> Result<f64> {
        measure_performance_gain_with(
            || self.establish_session(super::ResumptionMechanism::Ticket),
            |session| self.try_resume_with_session(super::ResumptionMechanism::Ticket, session),
        )
        .await
    }
}

async fn measure_performance_gain_with<S, Establish, EstablishFuture, Resume, ResumeFuture>(
    mut establish_session: Establish,
    mut try_resume_with_session: Resume,
) -> Result<f64>
where
    Establish: FnMut() -> EstablishFuture,
    EstablishFuture: Future<Output = Result<Option<S>>>,
    Resume: FnMut(S) -> ResumeFuture,
    ResumeFuture: Future<Output = Result<bool>>,
{
    let mut full_handshake_times = Vec::new();
    let mut last_error = None;

    for _ in 0..5 {
        let start = Instant::now();
        match establish_session().await {
            Ok(_) => full_handshake_times.push(start.elapsed().as_secs_f64()),
            Err(error) => last_error = Some(error.to_string()),
        }
    }

    if full_handshake_times.is_empty() {
        return Err(TlsError::Other(format!(
            "no successful full handshakes{}",
            last_error
                .map(|error| format!("; last error: {error}"))
                .unwrap_or_default()
        )));
    }

    let avg_full = full_handshake_times.iter().sum::<f64>() / full_handshake_times.len() as f64;

    let mut resumed_handshake_times = Vec::new();
    let mut last_error = None;

    for _ in 0..5 {
        let session = match establish_session().await {
            Ok(Some(session)) => session,
            Ok(None) => {
                last_error = Some("server did not provide a resumable session".to_string());
                continue;
            }
            Err(error) => {
                last_error = Some(error.to_string());
                continue;
            }
        };

        let start = Instant::now();
        match try_resume_with_session(session).await {
            Ok(true) => resumed_handshake_times.push(start.elapsed().as_secs_f64()),
            Ok(false) => last_error = Some("session was not reused".to_string()),
            Err(error) => last_error = Some(error.to_string()),
        }
    }

    if resumed_handshake_times.is_empty() {
        return Err(TlsError::Other(format!(
            "no successful resumed handshakes{}",
            last_error
                .map(|error| format!("; last error: {error}"))
                .unwrap_or_default()
        )));
    }

    let avg_resumed =
        resumed_handshake_times.iter().sum::<f64>() / resumed_handshake_times.len() as f64;

    Ok(performance_improvement(avg_full, avg_resumed))
}

fn performance_improvement(avg_full: f64, avg_resumed: f64) -> f64 {
    if avg_full > 0.0 {
        ((avg_full - avg_resumed) / avg_full * 100.0).max(0.0)
    } else {
        0.0
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{measure_performance_gain_with, performance_improvement};
    use crate::{Result, TlsError};
    use std::collections::VecDeque;
    use std::time::Duration;

    /// Scripted outcomes for the establish/resume callbacks. Every test drives
    /// `measure_performance_gain_with` through this single helper so all of them
    /// share one monomorphized instantiation of the generic measurement loop.
    struct Script {
        establish: Vec<Result<Option<()>>>,
        establish_fallback: fn() -> Result<Option<()>>,
        establish_delay: Option<Duration>,
        resume: Vec<Result<bool>>,
        resume_fallback: fn() -> Result<bool>,
        resume_delay: Option<Duration>,
    }

    impl Script {
        fn new(
            establish_fallback: fn() -> Result<Option<()>>,
            resume_fallback: fn() -> Result<bool>,
        ) -> Self {
            Self {
                establish: Vec::new(),
                establish_fallback,
                establish_delay: None,
                resume: Vec::new(),
                resume_fallback,
                resume_delay: None,
            }
        }
    }

    async fn run(script: Script) -> Result<f64> {
        let mut establish: VecDeque<_> = script.establish.into();
        let mut resume: VecDeque<_> = script.resume.into();
        let establish_fallback = script.establish_fallback;
        let resume_fallback = script.resume_fallback;
        let establish_delay = script.establish_delay;
        let resume_delay = script.resume_delay;
        measure_performance_gain_with(
            move || {
                let outcome = establish.pop_front().unwrap_or_else(establish_fallback);
                async move {
                    if let Some(delay) = establish_delay {
                        tokio::time::sleep(delay).await;
                    }
                    outcome
                }
            },
            move |_session: ()| {
                let outcome = resume.pop_front().unwrap_or_else(resume_fallback);
                async move {
                    if let Some(delay) = resume_delay {
                        tokio::time::sleep(delay).await;
                    }
                    outcome
                }
            },
        )
        .await
    }

    fn offline() -> Result<Option<()>> {
        Err(TlsError::Other("offline".to_string()))
    }

    fn session_available() -> Result<Option<()>> {
        Ok(Some(()))
    }

    fn no_session() -> Result<Option<()>> {
        Ok(None)
    }

    fn intermittent_failure() -> Result<Option<()>> {
        Err(TlsError::Other("intermittent failure".to_string()))
    }

    fn session_not_reused() -> Result<bool> {
        Ok(false)
    }

    fn session_reused() -> Result<bool> {
        Ok(true)
    }

    fn resume_failed() -> Result<bool> {
        Err(TlsError::Other("resume failed".to_string()))
    }

    #[tokio::test]
    async fn reports_error_when_no_full_handshake_succeeds() {
        let error = run(Script::new(offline, session_not_reused))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("no successful full handshakes; last error: offline")
        );
    }

    #[tokio::test]
    async fn reports_error_when_server_returns_no_resumable_session() {
        let error = run(Script::new(session_available, session_not_reused))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("no successful resumed handshakes; last error: session was not reused")
        );
    }

    #[tokio::test]
    async fn reports_error_when_resume_handshakes_fail() {
        let error = run(Script::new(session_available, resume_failed))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("last error: resume failed"));
    }

    #[tokio::test]
    async fn reports_missing_sessions_after_full_handshakes() {
        let mut script = Script::new(no_session, session_reused);
        script.establish = (0..5).map(|_| session_available()).collect();
        let error = run(script).await.unwrap_err();

        assert!(
            error
                .to_string()
                .contains("last error: server did not provide a resumable session")
        );
    }

    #[tokio::test]
    async fn keeps_successful_measurements_when_some_session_establishments_fail() {
        let mut script = Script::new(intermittent_failure, session_reused);
        script.establish = (0..6).map(|_| session_available()).collect();
        let gain = run(script).await.unwrap();

        assert!(gain >= 0.0);
    }

    #[tokio::test]
    async fn returns_positive_gain_for_faster_resumed_handshakes() {
        let mut script = Script::new(session_available, session_reused);
        script.establish_delay = Some(Duration::from_millis(2));
        let gain = run(script).await.unwrap();

        assert!(gain > 0.0);
    }

    #[tokio::test]
    async fn clamps_negative_gain_when_resumed_handshakes_are_slower() {
        let mut script = Script::new(session_available, session_reused);
        script.resume_delay = Some(Duration::from_millis(2));
        let gain = run(script).await.unwrap();

        assert_eq!(gain, 0.0);
    }

    #[test]
    fn returns_zero_when_full_handshake_duration_is_zero() {
        assert_eq!(performance_improvement(0.0, 1.0), 0.0);
    }
}
