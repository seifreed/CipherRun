// Pace and session state shared by every connection a scan opens to one
// backend: servers that reset connections past a connection rate (a
// per-client limiter in front of the TLS server) or that turn STARTTLS
// sessions away (`421` past a per-client session limit, `454` TLS session
// rate limits, a greeting that never comes) count all of this client's
// connections, whichever scan phase opens them and whichever of the host's
// addresses they reach (the addresses of a mail host usually share their
// backends). So the pace a phase discovers, and a block, apply to every
// later connection of the scan.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;
use tokio::time::Instant;

/// How the scan slows down once resets or refusals are confirmed to be
/// throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateLimitBackoff {
    /// Wait after a burst of resets or refusals before connecting again:
    /// long enough for a limiter counting connections over a ten-second
    /// window to forget them.
    pub(crate) cooldown: Duration,
    /// Gap between connection starts the first time throttling is confirmed.
    pub(crate) initial_interval: Duration,
    /// Slowest pace the scan goes down to.
    pub(crate) max_interval: Duration,
    /// Second wait before a server that still turns sessions away is taken
    /// to block the client: Postfix counts its per-client rate limits
    /// (`smtpd_client_new_tls_session_rate_limit`, `454 too many new TLS
    /// sessions`) over `anvil_rate_time_unit`, 60 s by default.
    pub(crate) rate_window: Duration,
    /// How long a block holds before one connection is let through as a
    /// control probe: Postfix's anvil rate window (60 s), resilience4j's
    /// default open-state wait (60 s).
    pub(crate) block_cooldown: Duration,
    /// Longest wait between control probes: each refused probe doubles the
    /// wait (Envoy outlier detection multiplies the ejection time by the
    /// number of ejections, up to `max_ejection_time`) up to this cap,
    /// longer than fail2ban's default 10-minute ban.
    pub(crate) max_block_cooldown: Duration,
}

impl Default for RateLimitBackoff {
    fn default() -> Self {
        Self {
            cooldown: Duration::from_secs(10),
            initial_interval: Duration::from_millis(250),
            max_interval: Duration::from_secs(2),
            rate_window: Duration::from_secs(60),
            block_cooldown: Duration::from_secs(60),
            max_block_cooldown: Duration::from_secs(30 * 60),
        }
    }
}

/// Whether connection resets during this scan's cipher probes are the
/// server's connection-rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetVerdict {
    Unknown,
    /// A reset suite answered after a cooldown: the resets were throttling.
    Throttling,
    /// A reset suite was reset again after a cooldown: the server resets that
    /// hello itself, so the resets stay failed probes.
    Deterministic,
}

/// What a connection whose STARTTLS session was turned away does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRefusal {
    /// The backend never took a session of this scan: the failure is the
    /// server's answer, not throttling, and is returned as it is.
    NotThrottling,
    /// Connect again once the pause is over (the connection start waits it).
    Retry,
    /// The server still turned sessions away after a cooldown and its rate
    /// window: it blocks this client.
    Blocked,
}

/// A block in force: the server still turned sessions away after a cooldown
/// and its rate window. Blocks expire: once its cooldown is over, one
/// connection is let through as a control probe (a circuit breaker's
/// half-open state), and a session the server takes lifts the block.
#[derive(Debug, Clone, Copy)]
struct Block {
    /// No connection is let through before this instant.
    retry_at: Instant,
    /// The wait that set `retry_at`; a refused control probe doubles it.
    cooldown: Duration,
    /// Start of the control probe in flight: no other connection starts
    /// until it is answered, or until the rate window has passed without an
    /// answer (counted as a refusal).
    probe_since: Option<Instant>,
}

#[derive(Debug)]
struct PacerState {
    interval: Duration,
    next_start: Option<Instant>,
    verdict: ResetVerdict,
    /// The server still turned sessions away after a cooldown.
    block: Option<Block>,
    /// Blocks established since the pacer was created (lifted ones
    /// included), for the scan warning.
    blocks: usize,
    /// Most cipher probes run at once since the server turned sessions away
    /// for exceeding its per-client limit.
    session_cap: usize,
    /// The backend took a STARTTLS session of this scan: a later refusal of
    /// the same exchange is throttling, not the server's answer.
    sessions_taken: bool,
    /// No connection starts before this instant (a cooldown in progress).
    paused_until: Option<Instant>,
    /// Pauses in a row without a taken session: cooldown, rate window, block.
    refusal_stage: u8,
    /// Bumped by each pause, so refusals of sessions started before it do
    /// not escalate it again.
    generation: u64,
    /// Sessions turned away on a backend that takes sessions.
    refused_sessions: usize,
}

#[derive(Debug)]
struct PacerShared {
    backoff: RateLimitBackoff,
    state: Mutex<PacerState>,
}

/// Shared by every connection of a scan to one backend (cloning shares the
/// state), so a pace found for TLS 1.2 cipher probes also applies to the
/// TLS 1.3 probes, the feature and vulnerability probes that follow, and
/// the host's other addresses.
#[derive(Debug, Clone)]
pub(crate) struct ProbePacer {
    shared: Arc<PacerShared>,
}

/// Error detail of a session the server turned away while it blocks this
/// client, and of every connection the scan then no longer opens.
pub(crate) const SESSIONS_BLOCKED: &str = "the server blocks sessions from this client (still refused after a cooldown and its rate window)";

/// Whether `error` (or an error wrapping it) reports a session the server
/// blocks: nothing was learned about TLS.
pub(crate) fn is_sessions_blocked(error: &crate::TlsError) -> bool {
    error.to_string().contains(SESSIONS_BLOCKED)
}

/// The error of a connection the blocked server turned away (`last`: its
/// refusal) or that the scan did not open.
pub(crate) fn sessions_blocked_error(
    protocol: &str,
    last: Option<&crate::TlsError>,
) -> crate::TlsError {
    crate::TlsError::StarttlsError {
        protocol: protocol.to_string(),
        details: match last {
            Some(error) => format!("{SESSIONS_BLOCKED}; last refusal: {error}"),
            None => SESSIONS_BLOCKED.to_string(),
        },
    }
}

/// Live pacers by the address their connections go to. Entries are weak: a
/// pacer lives as long as the scan (or tester) holding it.
static REGISTRY: LazyLock<Mutex<HashMap<SocketAddr, Weak<PacerShared>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn registry() -> std::sync::MutexGuard<'static, HashMap<SocketAddr, Weak<PacerShared>>> {
    crate::utils::adaptive::lock_mutex(&REGISTRY)
}

/// The pacer of the backend behind `addrs`: the live one any of them already
/// has (another phase, or another address of the same host, is scanning it),
/// or a new one. Every address without a live pacer is given it. Returns
/// whether the pacer was created by this call.
pub(crate) fn share(addrs: &[SocketAddr]) -> (ProbePacer, bool) {
    let mut registry = registry();
    registry.retain(|_, pacer| pacer.strong_count() > 0);
    let live = addrs
        .iter()
        .find_map(|addr| registry.get(addr).and_then(Weak::upgrade));
    let created = live.is_none();
    let pacer = ProbePacer {
        shared: live.unwrap_or_else(|| new_shared(RateLimitBackoff::default())),
    };
    for addr in addrs {
        registry
            .entry(*addr)
            .or_insert_with(|| Arc::downgrade(&pacer.shared));
    }
    (pacer, created)
}

/// Make `pacer` the one of `addrs`, replacing any live one.
#[cfg(test)]
pub(crate) fn register(addrs: &[SocketAddr], pacer: &ProbePacer) {
    let mut registry = registry();
    for addr in addrs {
        registry.insert(*addr, Arc::downgrade(&pacer.shared));
    }
}

/// The live pacer of connections to `addr`, if a scan holds one.
pub(crate) fn for_addr(addr: SocketAddr) -> Option<ProbePacer> {
    registry()
        .get(&addr)
        .and_then(Weak::upgrade)
        .map(|shared| ProbePacer { shared })
}

fn new_shared(backoff: RateLimitBackoff) -> Arc<PacerShared> {
    Arc::new(PacerShared {
        backoff,
        state: Mutex::new(PacerState {
            interval: Duration::ZERO,
            next_start: None,
            verdict: ResetVerdict::Unknown,
            block: None,
            blocks: 0,
            session_cap: usize::MAX,
            sessions_taken: false,
            paused_until: None,
            refusal_stage: 0,
            generation: 0,
            refused_sessions: 0,
        }),
    })
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl ProbePacer {
    #[cfg(test)]
    pub(crate) fn new(backoff: RateLimitBackoff) -> Self {
        Self {
            shared: new_shared(backoff),
        }
    }

    pub(crate) fn backoff(&self) -> RateLimitBackoff {
        self.shared.backoff
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PacerState> {
        crate::utils::adaptive::lock_mutex(&self.shared.state)
    }

    /// Gap between connection starts (zero while nothing throttles).
    #[cfg(test)]
    pub(crate) fn interval(&self) -> Duration {
        self.lock().interval
    }

    pub(crate) fn verdict(&self) -> ResetVerdict {
        self.lock().verdict
    }

    pub(crate) fn set_verdict(&self, verdict: ResetVerdict) {
        self.lock().verdict = verdict;
    }

    /// Whether a block is in force (cooling down, or a control probe in
    /// flight).
    pub(crate) fn sessions_blocked(&self) -> bool {
        self.lock().block.is_some()
    }

    /// Establish a block (kept as it is when one is in force), or lift it.
    pub(crate) fn set_sessions_blocked(&self, blocked: bool) {
        let mut state = self.lock();
        if !blocked {
            state.block = None;
        } else if state.block.is_none() {
            self.block_locked(&mut state);
        }
    }

    /// Whether a session on an open connection is turned away by the block:
    /// it is, unless a control probe is in flight (the connection let
    /// through is that probe).
    pub(crate) fn refuses_sessions(&self) -> bool {
        self.lock()
            .block
            .is_some_and(|block| block.probe_since.is_none())
    }

    fn block_locked(&self, state: &mut PacerState) {
        let cooldown = self.shared.backoff.block_cooldown;
        state.block = Some(Block {
            retry_at: Instant::now() + cooldown,
            cooldown,
            probe_since: None,
        });
        state.blocks += 1;
    }

    /// The control probe was refused (or never answered): wait twice as
    /// long, up to the cap, before the next one.
    fn rearm_locked(&self, block: &mut Block, reason: &'static str) {
        block.cooldown = block
            .cooldown
            .saturating_mul(2)
            .min(self.shared.backoff.max_block_cooldown);
        block.retry_at = Instant::now() + block.cooldown;
        block.probe_since = None;
        #[rustfmt::skip]
        tracing::warn!(event_name = "backend.block.rearmed", reason, cooldown_ms = millis(block.cooldown), outcome = "blocked", "Server still blocks this client after its block cooled down; waiting longer before the next control probe");
    }

    /// Whether a connection to the backend may start. Always, while it does
    /// not block this client; while it does, only once the block's cooldown
    /// is over, and then for one connection at a time, the control probe,
    /// whichever scan sharing the pacer opens it.
    pub(crate) fn admit_connection(&self) -> bool {
        let lease = self.shared.backoff.rate_window;
        let mut state = self.lock();
        let Some(block) = state.block.as_mut() else {
            return true;
        };
        let now = Instant::now();
        if let Some(since) = block.probe_since {
            if now >= since + lease {
                self.rearm_locked(block, "probe_unanswered");
            }
            return false;
        }
        if now < block.retry_at {
            return false;
        }
        block.probe_since = Some(now);
        #[rustfmt::skip]
        tracing::info!(event_name = "backend.block.control_probe", cooldown_ms = millis(block.cooldown), "Server blocked this client; its block cooled down, so one connection probes whether it still does");
        true
    }

    /// A session the server turned away: when it is the control probe of a
    /// block, the block is re-armed with a longer cooldown.
    pub(crate) fn probe_refused(&self) {
        let mut state = self.lock();
        if let Some(block) = state
            .block
            .as_mut()
            .filter(|block| block.probe_since.is_some())
        {
            self.rearm_locked(block, "probe_refused");
        }
    }

    /// Sessions the server turned away although it takes sessions.
    #[cfg(test)]
    pub(crate) fn refused_sessions(&self) -> usize {
        self.lock().refused_sessions
    }

    /// Whether the backend throttles this client: connections are paced or
    /// its sessions are blocked.
    pub(crate) fn throttled(&self) -> bool {
        let state = self.lock();
        state.block.is_some() || !state.interval.is_zero()
    }

    /// Concurrency limit for the rest of the scan: growing back past a
    /// level the server refused would only trip its session limit again.
    pub(crate) fn session_cap(&self) -> usize {
        self.lock().session_cap
    }

    pub(crate) fn cap_sessions(&self, concurrency: usize) {
        let mut state = self.lock();
        state.session_cap = state.session_cap.min(concurrency.max(1));
    }

    /// Halve the connection rate (first step: the initial interval), capped
    /// at the slowest pace. Returns the new interval.
    pub(crate) fn slow_down(&self) -> Duration {
        let mut state = self.lock();
        self.slow_down_locked(&mut state)
    }

    fn slow_down_locked(&self, state: &mut PacerState) -> Duration {
        state.interval = state
            .interval
            .saturating_mul(2)
            .max(self.shared.backoff.initial_interval)
            .min(self.shared.backoff.max_interval);
        state.interval
    }

    /// Wait for this connection's start slot: after any pause in progress,
    /// and one interval after the previous start. Without throttling the
    /// connection starts at once.
    pub(crate) async fn wait_turn(&self) {
        let start = {
            let mut state = self.lock();
            let now = Instant::now();
            let resume = state.paused_until.map_or(now, |until| until.max(now));
            if state.interval.is_zero() {
                resume
            } else {
                let start = state.next_start.map_or(resume, |next| next.max(resume));
                state.next_start = Some(start + state.interval);
                start
            }
        };
        tokio::time::sleep_until(start).await;
    }

    /// Generation a session starts in (see [`Self::session_refused`]).
    pub(crate) fn session_generation(&self) -> u64 {
        self.lock().generation
    }

    /// The server took a STARTTLS session: refusals from now on are
    /// throttling, the escalation towards a block starts over, and a block
    /// (whose control probe this was) is lifted.
    pub(crate) fn session_taken(&self) {
        let mut state = self.lock();
        state.sessions_taken = true;
        state.refusal_stage = 0;
        if state.block.take().is_some() {
            #[rustfmt::skip]
            tracing::info!(event_name = "backend.block.lifted", blocks = state.blocks, outcome = "unblocked", "Server took a session again after blocking this client; connections resume at the throttled pace");
        }
    }

    /// The server turned away a STARTTLS session started in `generation`.
    /// The first refusal of a burst pauses every connection for the
    /// cooldown and slows the pace; a refusal after it pauses for the rate
    /// window; a refusal after that blocks. Refusals of sessions that
    /// started before the latest pause only wait for it.
    pub(crate) fn session_refused(&self, generation: u64) -> SessionRefusal {
        let mut state = self.lock();
        if let Some(block) = state.block.as_mut() {
            if block.probe_since.is_some() {
                self.rearm_locked(block, "probe_refused");
            }
            return SessionRefusal::Blocked;
        }
        if !state.sessions_taken {
            return SessionRefusal::NotThrottling;
        }
        state.refused_sessions += 1;
        if generation != state.generation {
            return SessionRefusal::Retry;
        }
        state.generation += 1;
        state.refusal_stage += 1;
        let pause = match state.refusal_stage {
            1 => self.shared.backoff.cooldown,
            2 => self.shared.backoff.rate_window,
            _ => {
                self.block_locked(&mut state);
                #[rustfmt::skip]
                tracing::warn!(event_name = "backend.sessions_blocked", refused_sessions = state.refused_sessions, outcome = "blocked", "Server still turns sessions away after a cooldown and its rate window; it blocks this client, so later probes fail at once");
                return SessionRefusal::Blocked;
            }
        };
        state.paused_until = Some(Instant::now() + pause);
        let interval = self.slow_down_locked(&mut state);
        #[rustfmt::skip]
        tracing::warn!(event_name = "backend.sessions_refused", refusal_stage = state.refusal_stage, pause_ms = millis(pause), probe_interval_ms = millis(interval), outcome = "retrying", "Server turned a session away although it takes sessions; pausing and pacing connections before retrying");
        SessionRefusal::Retry
    }

    /// A scan-level warning describing the throttling this backend applied,
    /// if any.
    pub(crate) fn warning(&self) -> Option<String> {
        let state = self.lock();
        if state.block.is_some() {
            return Some(format!(
                "The server stopped accepting sessions from this client (still refused after a {} s cooldown and a {} s wait for its rate window; {} session(s) refused): probes after the block failed and their results are inconclusive or missing; rerun later",
                self.shared.backoff.cooldown.as_secs(),
                self.shared.backoff.rate_window.as_secs(),
                state.refused_sessions
            ));
        }
        if state.blocks > 0 {
            return Some(format!(
                "The server blocked sessions from this client for a while ({} time(s); {} session(s) refused) and took a session again after the block cooled down: probes during the block failed and their results are inconclusive or missing; rerun later",
                state.blocks, state.refused_sessions
            ));
        }
        if state.interval.is_zero() {
            return None;
        }
        Some(format!(
            "The server throttled this client ({} refused session(s), connection resets or refusals in the cipher enumeration); connections were paced down to one every {} ms and refused probes retried",
            state.refused_sessions,
            millis(state.interval)
        ))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn fast_backoff() -> RateLimitBackoff {
        RateLimitBackoff {
            cooldown: Duration::from_millis(30),
            initial_interval: Duration::from_millis(10),
            max_interval: Duration::from_millis(20),
            rate_window: Duration::from_millis(60),
            block_cooldown: Duration::from_millis(40),
            max_block_cooldown: Duration::from_millis(100),
        }
    }

    /// Documentation addresses (RFC 5737) no other test connects to.
    fn test_net(host: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, host], 25))
    }

    #[test]
    fn slow_down_doubles_from_the_initial_interval_up_to_the_cap() {
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::ZERO,
            initial_interval: Duration::from_millis(250),
            max_interval: Duration::from_millis(600),
            rate_window: Duration::ZERO,
            ..fast_backoff()
        });
        assert_eq!(pacer.interval(), Duration::ZERO);
        assert!(!pacer.throttled());
        assert_eq!(pacer.slow_down(), Duration::from_millis(250));
        assert_eq!(pacer.slow_down(), Duration::from_millis(500));
        assert_eq!(pacer.slow_down(), Duration::from_millis(600));
        assert!(pacer.throttled());
        assert_eq!(pacer.verdict(), ResetVerdict::Unknown);
        pacer.set_verdict(ResetVerdict::Throttling);
        assert_eq!(pacer.clone().verdict(), ResetVerdict::Throttling);
        assert_eq!(
            RateLimitBackoff::default().cooldown,
            Duration::from_secs(10)
        );
        assert_eq!(
            RateLimitBackoff::default().rate_window,
            Duration::from_secs(60)
        );
        assert_eq!(millis(Duration::MAX), u64::MAX);
    }

    #[tokio::test]
    async fn wait_turn_spaces_probe_starts_by_the_interval() {
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::ZERO,
            initial_interval: Duration::from_millis(40),
            max_interval: Duration::from_millis(40),
            rate_window: Duration::ZERO,
            ..fast_backoff()
        });
        let started = Instant::now();
        pacer.wait_turn().await;
        assert!(started.elapsed() < Duration::from_millis(40));
        pacer.slow_down();
        for _ in 0..3 {
            pacer.wait_turn().await;
        }
        assert!(started.elapsed() >= Duration::from_millis(80));
    }

    #[tokio::test]
    async fn refusals_pause_then_wait_the_rate_window_then_block() {
        let pacer = ProbePacer::new(fast_backoff());
        // A backend that never took a session answers with its refusal.
        assert_eq!(pacer.session_refused(0), SessionRefusal::NotThrottling);
        assert_eq!(pacer.warning(), None);
        pacer.session_taken();

        let first = pacer.session_generation();
        assert_eq!(pacer.session_refused(first), SessionRefusal::Retry);
        // A session of the same burst only waits for the pause.
        assert_eq!(pacer.session_refused(first), SessionRefusal::Retry);
        assert!(pacer.throttled());
        let started = Instant::now();
        pacer.wait_turn().await;
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(pacer.warning().unwrap().contains("2 refused session(s)"));

        let second = pacer.session_generation();
        assert_ne!(first, second);
        assert_eq!(pacer.session_refused(second), SessionRefusal::Retry);
        let third = pacer.session_generation();
        assert_eq!(pacer.session_refused(third), SessionRefusal::Blocked);
        assert!(pacer.sessions_blocked());
        assert_eq!(pacer.session_refused(third), SessionRefusal::Blocked);
        assert_eq!(pacer.refused_sessions(), 4);
        assert!(
            pacer
                .warning()
                .unwrap()
                .contains("stopped accepting sessions")
        );
    }

    #[test]
    fn a_taken_session_starts_the_escalation_over() {
        let pacer = ProbePacer::new(fast_backoff());
        pacer.session_taken();
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        pacer.session_taken();
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        assert!(!pacer.sessions_blocked());
    }

    #[test]
    fn addresses_of_one_backend_share_one_pacer_while_it_lives() {
        let (a, b, c) = (test_net(201), test_net(202), test_net(203));
        assert!(for_addr(a).is_none());
        let (pacer, created) = share(&[a, b]);
        assert!(created);
        let (joined, created) = share(&[b, c]);
        assert!(!created);
        joined.slow_down();
        assert!(!pacer.interval().is_zero());
        assert!(!for_addr(c).unwrap().interval().is_zero());

        let replacement = ProbePacer::new(fast_backoff());
        register(&[a], &replacement);
        assert_eq!(for_addr(a).unwrap().backoff(), fast_backoff());
        drop((pacer, joined, replacement));
        assert!(for_addr(a).is_none());
        assert!(for_addr(b).is_none());
        let (_fresh, created) = share(&[b]);
        assert!(created);
    }

    #[tokio::test]
    async fn a_block_admits_one_control_probe_per_cooldown() {
        let pacer = ProbePacer::new(fast_backoff());
        assert!(pacer.admit_connection());
        pacer.set_sessions_blocked(true);
        pacer.set_sessions_blocked(true);
        assert!(pacer.refuses_sessions());
        assert!(!pacer.admit_connection());
        // No probe in flight: a refusal leaves the block as it is.
        pacer.probe_refused();
        tokio::time::sleep(Duration::from_millis(45)).await;
        assert!(pacer.admit_connection());
        assert!(!pacer.refuses_sessions());
        // One probe in flight at a time, until the rate window passes
        // without an answer: that re-arms the block (40 ms doubled).
        assert!(!pacer.admit_connection());
        tokio::time::sleep(Duration::from_millis(65)).await;
        assert!(!pacer.admit_connection());
        assert!(pacer.refuses_sessions());
        tokio::time::sleep(Duration::from_millis(85)).await;
        assert!(pacer.admit_connection());
        // A refused probe doubles again, up to the cap (100 ms).
        pacer.probe_refused();
        tokio::time::sleep(Duration::from_millis(105)).await;
        assert!(pacer.admit_connection());
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Blocked
        );
        assert!(!pacer.admit_connection());
        tokio::time::sleep(Duration::from_millis(105)).await;
        assert!(pacer.admit_connection());
        pacer.session_taken();
        assert!(!pacer.sessions_blocked());
        assert!(pacer.admit_connection());
        assert!(
            pacer
                .warning()
                .unwrap()
                .contains("blocked sessions from this client for a while (1 time(s)")
        );
        pacer.set_sessions_blocked(true);
        pacer.set_sessions_blocked(false);
        assert!(!pacer.sessions_blocked());
        assert_eq!(
            RateLimitBackoff::default().max_block_cooldown,
            Duration::from_secs(1800)
        );
    }

    #[test]
    fn session_cap_only_shrinks() {
        let pacer = ProbePacer::new(fast_backoff());
        assert_eq!(pacer.session_cap(), usize::MAX);
        pacer.cap_sessions(4);
        pacer.cap_sessions(8);
        pacer.cap_sessions(0);
        assert_eq!(pacer.session_cap(), 1);
        pacer.set_sessions_blocked(true);
        assert!(pacer.throttled());
    }
}
