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
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// A full window without throttling after the pace was last slowed
    /// halves it again (down to no pace below the initial interval): the
    /// server's per-client counters have forgotten this client by then
    /// (Postfix's anvil rate window, 60 s), and TCP likewise probes for
    /// capacity again after a loss (RFC 5681 congestion avoidance).
    pub(crate) recovery_window: Duration,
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
            recovery_window: Duration::from_secs(60),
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

/// What a probe the server reset (or whose connection it refused after
/// taking connections of this scan) does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetAction {
    /// The reset is the server's answer to this probe: map it as before.
    Answer,
    /// Run the probe again; its connection waits for the pause and pace.
    Retry,
}

/// Attempts a reset probe gets on a throttling backend before its reset is
/// taken as the server's answer (it resets that hello itself).
pub(crate) const MAX_RESET_ATTEMPTS: u32 = 3;

/// What a connection whose STARTTLS session was turned away does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRefusal {
    /// The backend never took a session of this scan: the failure is the
    /// server's answer, not throttling, and is returned as it is.
    NotThrottling,
    /// Connect again once the pause is over (the connection start waits it).
    Retry,
    /// Connect again at once, at the current pace and without a pause: the
    /// backend's refusals came at the same fraction of sessions however
    /// slow the pace was, so waiting buys nothing. Report the outcome of
    /// the new session with [`ProbePacer::quick_retry_settled`].
    RetryNow,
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
    /// The part of the pace the server's session limits forced (STARTTLS
    /// sessions turned away and retried): it stays when resets turn out to
    /// be the server's answers and the pace they set is lifted.
    session_interval: Duration,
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
    /// End of the latest pause a refused session started: a session refused
    /// before it ends connected before the pause began (new connections wait
    /// for it), so it belongs to the burst that started the pause.
    session_paused_until: Option<Instant>,
    /// Bumped by each pause: a connection whose start slot was given before
    /// the latest pause waits for the pause and takes a new slot.
    pause_epoch: u64,
    /// Pauses in a row without a taken session: cooldown, rate window, block.
    refusal_stage: u8,
    /// Bumped by each pause, so refusals of sessions started before it do
    /// not escalate it again.
    generation: u64,
    /// Sessions turned away on a backend that takes sessions.
    refused_sessions: usize,
    /// Bumped by each reset pause, so resets of probes started before it
    /// do not pause again.
    reset_generation: u64,
    /// Reset generation of the retries whose answer set the throttling
    /// verdict: another retry of that round reset again contradicts it.
    throttle_round: Option<u64>,
    /// TCP connections of this scan the backend accepted: once there is
    /// one, a later refused connection may be its limiter.
    opened: u64,
    /// How fast the server answers one connection on its own.
    service: ServiceTime,
    /// When throttling last slowed the pace or paused connections; a
    /// recovery window after it without another, the pace steps down.
    last_throttle: Option<Instant>,
    /// Slowest pace throttling forced, for the scan warning and
    /// [`ProbePacer::throttled`] (the pace may have recovered since).
    peak_interval: Duration,
    /// Slowest pace the server's session limits forced: it stays the peak
    /// when resets turn out to be answers.
    session_peak: Duration,
    /// Sessions the backend took during the scan.
    taken_sessions: usize,
    /// `taken_sessions` when the pace was last raised for refused sessions.
    period_taken_from: usize,
    /// Sessions refused since the pace was last raised for refusals.
    period_refused: usize,
    /// The period before that: (sessions taken, refused, pace in force).
    previous_period: Option<(usize, usize, Duration)>,
    /// Refusals came at much the same share of sessions although the pace
    /// was not lowered: a session retried at once (no pause) tells whether
    /// they depend on the rate at all.
    quick_retry_pending: bool,
    /// A session retried at once was taken: refusals here do not depend on
    /// the rate (a backend that turns away a share of sessions whatever the
    /// pace), so they are retried at once and the pace is not raised.
    rate_independent: bool,
    /// Sessions retried at once since the refusals were found
    /// rate-independent: (taken, refused). A server turning away a share of
    /// sessions takes most of them; once it refuses more than it takes, its
    /// refusals depend on the rate after all.
    quick_retries: (usize, usize),
}

/// What the reachability handshake (the scan's gate and each liveness
/// recheck) shows of a server that serves fewer connections at once than
/// the scan opens: one that serves one at a time answers a handshake that
/// waited behind other connections of the scan only once it has served
/// them.
#[derive(Debug, Default)]
struct ServiceTime {
    /// Shortest reply to the reachability handshake by each address of the
    /// backend: that server's time for one connection with nothing of the
    /// scan ahead of it. Addresses of one host can sit on different paths
    /// (an IPv6 tunnel, another region), so a reply is judged against its
    /// own address's quiet time.
    quiet: HashMap<SocketAddr, Duration>,
    /// Addresses whose quiet time comes from more than one reply.
    resampled: std::collections::HashSet<SocketAddr>,
    /// When the reachability handshake was last answered, and how many
    /// connections the scan had opened by then.
    answered: Option<(Instant, u64)>,
    /// Gap between connection starts once a handshake waited behind the
    /// scan's other connections: one quiet handshake time, so connections
    /// arrive no faster than the server serves them.
    interval: Duration,
    /// Bumped each time `interval` is set.
    epoch: u64,
}

/// How much longer than a quiet handshake (and at least this much) a
/// reachability handshake must take to show it waited behind other
/// connections of the scan.
const QUEUEING_EVIDENCE: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct PacerShared {
    /// Tells this pacer's blocks from another's in a [`ScanTally`].
    id: u64,
    backoff: RateLimitBackoff,
    state: Mutex<PacerState>,
}

static NEXT_PACER_ID: AtomicU64 = AtomicU64::new(1);

tokio::task_local! {
    /// The tally of the scan whose task this is (set by the top-level scan
    /// with `SCAN_TALLY.scope`). A pacer is shared by every scan of its
    /// backend (overlapping API jobs, mass-scan targets), but what each
    /// scan's own probes met is counted here, so a scan is not reported
    /// incomplete (or throttled) for probes another scan sent.
    pub(crate) static SCAN_TALLY: Arc<ScanTally>;
}

/// What one scan's own probes met on the backends it scanned.
#[derive(Debug, Default)]
pub(crate) struct ScanTally {
    state: Mutex<TallyState>,
}

#[derive(Debug, Default, Clone, Copy)]
struct TallyState {
    /// Probes a block turned away: connections not opened and sessions
    /// refused while the backend blocks this client. Their results are
    /// inconclusive or missing, so the scan is incomplete.
    turned_away: usize,
    /// Sessions turned away on a backend that takes sessions.
    refused_sessions: usize,
    /// Probes reset (or connections refused) and run again.
    retried_resets: usize,
    /// Blocks that turned probes of this scan away.
    blocks: usize,
    /// The latest of them: (pacer id, block number).
    last_block: Option<(u64, usize)>,
    /// A connection of this scan waited for the backend's pace or a pause,
    /// or its cipher enumeration settled refused sessions.
    throttled: bool,
    /// In a delta: the backend took a session, or answered a probe it had
    /// reset, after a cooldown.
    answered: bool,
    /// The backend took a session or answered a reset probe after this scan
    /// met a refusal or reset: the refusals were throttling, not a target
    /// going down.
    throttling_confirmed: bool,
    /// A recheck alone found the scan's target no longer answering: sessions
    /// it refused may show the target going down rather than throttling.
    target_lost: bool,
}

impl ScanTally {
    fn lock(&self) -> std::sync::MutexGuard<'_, TallyState> {
        crate::utils::adaptive::lock_mutex(&self.state)
    }

    /// A tally whose scan met throttling.
    #[cfg(test)]
    pub(crate) fn throttled() -> Self {
        let tally = Self::default();
        tally.lock().throttled = true;
        tally
    }

    /// A recheck alone found the scan's target no longer answering.
    pub(crate) fn target_lost(&self) {
        self.lock().target_lost = true;
    }

    #[cfg(test)]
    pub(crate) fn is_target_lost(&self) -> bool {
        self.lock().target_lost
    }

    /// Probes blocks turned away during this scan (see `TallyState`).
    pub(crate) fn turned_away(&self) -> usize {
        self.lock().turned_away
    }

    fn record(&self, delta: TallyState) {
        let mut state = self.lock();
        state.turned_away += delta.turned_away;
        state.refused_sessions += delta.refused_sessions;
        state.retried_resets += delta.retried_resets;
        state.throttled |= delta.throttled;
        state.throttling_confirmed |=
            delta.answered && (state.refused_sessions > 0 || state.retried_resets > 0);
        state.target_lost |= delta.target_lost;
        if delta.last_block.is_some() && delta.last_block != state.last_block {
            state.blocks += 1;
            state.last_block = delta.last_block;
        }
    }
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

/// [`ProbePacer::service_epoch`] of the backend of `target`'s first
/// address (zero without one).
pub(crate) fn service_epoch(target: &crate::utils::network::Target) -> u64 {
    crate::utils::target_addrs::first_socket_addr(target)
        .ok()
        .and_then(for_addr)
        .map_or(0, |pacer| pacer.service_epoch())
}

fn new_shared(backoff: RateLimitBackoff) -> Arc<PacerShared> {
    Arc::new(PacerShared {
        id: NEXT_PACER_ID.fetch_add(1, Ordering::Relaxed),
        backoff,
        state: Mutex::new(PacerState {
            interval: Duration::ZERO,
            session_interval: Duration::ZERO,
            next_start: None,
            verdict: ResetVerdict::Unknown,
            block: None,
            blocks: 0,
            session_cap: usize::MAX,
            sessions_taken: false,
            paused_until: None,
            session_paused_until: None,
            pause_epoch: 0,
            refusal_stage: 0,
            generation: 0,
            refused_sessions: 0,
            reset_generation: 0,
            throttle_round: None,
            opened: 0,
            service: ServiceTime::default(),
            last_throttle: None,
            peak_interval: Duration::ZERO,
            session_peak: Duration::ZERO,
            taken_sessions: 0,
            period_taken_from: 0,
            period_refused: 0,
            previous_period: None,
            quick_retry_pending: false,
            rate_independent: false,
            quick_retries: (0, 0),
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
    #[cfg(test)]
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
    /// A session turned away is counted as a probe the block skipped.
    pub(crate) fn refuses_sessions(&self) -> bool {
        let state = self.lock();
        let refused = state.block.is_some_and(|block| block.probe_since.is_none());
        self.tally(&state, usize::from(refused), 0, 0);
        refused
    }

    /// Count what a probe of the scan running in this task met: `turned_away`
    /// probes a block turned away (noting the block in force), refused
    /// sessions and reset probes run again. Outside a scan nothing counts.
    fn tally(
        &self,
        state: &PacerState,
        turned_away: usize,
        refused_sessions: usize,
        retried_resets: usize,
    ) {
        let delta = TallyState {
            turned_away,
            refused_sessions,
            retried_resets,
            blocks: 0,
            last_block: (turned_away > 0 && state.block.is_some())
                .then_some((self.shared.id, state.blocks)),
            ..TallyState::default()
        };
        Self::record_in_scan(delta);
    }

    fn record_in_scan(delta: TallyState) {
        if let Ok(tally) = SCAN_TALLY.try_with(Arc::clone) {
            tally.record(delta);
        }
    }

    /// Note that throttling held a connection (or a cipher probe) of the
    /// scan running in this task.
    fn tally_throttled() {
        Self::record_in_scan(TallyState {
            throttled: true,
            ..TallyState::default()
        });
    }

    /// Note that the backend answered a connection of the scan running in
    /// this task after a cooldown (see `TallyState::throttling_confirmed`).
    fn tally_answered() {
        Self::record_in_scan(TallyState {
            answered: true,
            ..TallyState::default()
        });
    }

    /// The cipher enumeration found the backend blocking this client: its
    /// `refused` probes were still turned away after a cooldown and the rate
    /// window. A block is established (kept as it is when one is in force),
    /// and the refused probes count as sessions refused and probes the
    /// block turned away.
    pub(crate) fn refusals_blocked(&self, refused: usize) {
        let mut state = self.lock();
        if state.block.is_none() {
            self.block_locked(&mut state);
        }
        state.refused_sessions += refused;
        self.tally(&state, refused, refused, 0);
    }

    /// Probes a scan phase gave up because the backend blocks this client,
    /// without opening a connection for them.
    pub(crate) fn probes_turned_away(&self, probes: usize) {
        let state = self.lock();
        self.tally(&state, probes, 0, 0);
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
    /// whichever scan sharing the pacer opens it. `control_probe` records
    /// that the connection asking was let through as that probe, so asking
    /// again for it (after its pacing wait) keeps it admitted while its
    /// probe is in flight.
    pub(crate) fn admit_connection(&self, control_probe: &mut bool) -> bool {
        let mut state = self.lock();
        let admitted = self.admit_locked(&mut state, control_probe);
        self.tally(&state, usize::from(!admitted), 0, 0);
        admitted
    }

    fn admit_locked(&self, state: &mut PacerState, control_probe: &mut bool) -> bool {
        let lease = self.shared.backoff.rate_window;
        let Some(block) = state.block.as_mut() else {
            return true;
        };
        let now = Instant::now();
        if *control_probe && block.probe_since.is_some_and(|since| now < since + lease) {
            return true;
        }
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
        *control_probe = true;
        #[rustfmt::skip]
        tracing::info!(event_name = "backend.block.control_probe", cooldown_ms = millis(block.cooldown), "Server blocked this client; its block cooled down, so one connection probes whether it still does");
        true
    }

    /// A session the server turned away: when it is the control probe of a
    /// block, the block is re-armed with a longer cooldown, and the probe
    /// counts as one the block turned away (as in [`Self::session_refused`]).
    pub(crate) fn probe_refused(&self) {
        let mut state = self.lock();
        if let Some(block) = state
            .block
            .as_mut()
            .filter(|block| block.probe_since.is_some())
        {
            self.rearm_locked(block, "probe_refused");
            self.tally(&state, 1, 0, 0);
        }
    }

    /// Treat refusals as independent of the rate (as a session retried at
    /// once and taken shows).
    #[cfg(test)]
    pub(crate) fn set_rate_independent(&self) {
        self.lock().rate_independent = true;
    }

    /// Sessions the server turned away although it takes sessions.
    #[cfg(test)]
    pub(crate) fn refused_sessions(&self) -> usize {
        self.lock().refused_sessions
    }

    /// Whether the backend throttles this client: connections were paced
    /// (the pace may have recovered since) or its sessions are blocked.
    pub(crate) fn throttled(&self) -> bool {
        let state = self.lock();
        state.block.is_some() || !state.peak_interval.is_zero()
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

    /// [`Self::slow_down`] for sessions the server turned away: the pace
    /// is kept when resets turn out to be answers. Refusals that do not
    /// depend on the rate leave the pace as it is.
    pub(crate) fn slow_down_sessions(&self) -> Duration {
        let mut state = self.lock();
        if state.rate_independent {
            return state.interval;
        }
        self.slow_down_sessions_locked(&mut state)
    }

    fn slow_down_sessions_locked(&self, state: &mut PacerState) -> Duration {
        let interval = self.slow_down_locked(state);
        state.session_interval = interval;
        state.session_peak = state.session_peak.max(interval);
        interval
    }

    fn slow_down_locked(&self, state: &mut PacerState) -> Duration {
        state.interval = state
            .interval
            .saturating_mul(2)
            .max(self.shared.backoff.initial_interval)
            .min(self.shared.backoff.max_interval);
        state.peak_interval = state.peak_interval.max(state.interval);
        Self::throttled_at(state, Instant::now());
        state.interval
    }

    /// Throttling held the pace until `at`: the recovery window starts
    /// then, or later if a pause in force ends later.
    fn throttled_at(state: &mut PacerState, at: Instant) {
        state.last_throttle = Some(state.last_throttle.map_or(at, |since| since.max(at)));
    }

    /// A recovery window passed since throttling last slowed the pace or
    /// paused connections, and no block is in force: halve the pace (the
    /// part session limits forced with it), and lift it below the initial
    /// interval. Throttling that comes back slows it again (TCP's additive
    /// increase after successes, multiplicative decrease on loss).
    fn recover_locked(&self, state: &mut PacerState, now: Instant) {
        let window = self.shared.backoff.recovery_window;
        if state.interval.is_zero()
            || state.block.is_some()
            || state
                .last_throttle
                .is_some_and(|since| now < since + window)
        {
            return;
        }
        let halved = state.interval / 2;
        state.interval = if halved < self.shared.backoff.initial_interval {
            Duration::ZERO
        } else {
            halved
        };
        state.session_interval = state.session_interval.min(state.interval);
        state.next_start = None;
        state.last_throttle = Some(now);
        #[rustfmt::skip]
        tracing::info!(event_name = "backend.pace.recovered", probe_interval_ms = millis(state.interval), recovery_window_ms = millis(window), outcome = "recovered", "No throttling for a full recovery window; pacing connections faster again");
    }

    /// Close the period of refused sessions at an escalation, before the
    /// pace is raised for it. Returns whether this one, at no faster a pace
    /// than the period before, saw refusals at least at half its share of
    /// sessions: slowing down bought nothing (a limiter the pace satisfies
    /// stops refusing).
    fn close_refusal_period(state: &mut PacerState) -> bool {
        let taken = state.taken_sessions - state.period_taken_from;
        let refused = state.period_refused;
        let current = (taken, refused, state.interval);
        let previous = state.previous_period.replace(current);
        state.period_taken_from = state.taken_sessions;
        state.period_refused = 0;
        previous.is_some_and(|(before_taken, before_refused, before_interval)| {
            state.interval >= before_interval
                && 2 * refused * (before_taken + before_refused)
                    >= before_refused * (taken + refused)
        })
    }

    /// Whether `refused` cipher probes the server turned away together are
    /// to be probed again at once rather than after a cooldown: the
    /// backend's refusals do not depend on the rate, or the refusal period
    /// just closed suggests so (see [`Self::quick_retry_settled`]).
    pub(crate) fn refusals_retry_now(&self, refused: usize) -> bool {
        let mut state = self.lock();
        Self::tally_throttled();
        state.period_refused += refused;
        if state.rate_independent {
            return true;
        }
        state.quick_retry_pending = Self::close_refusal_period(&mut state);
        state.quick_retry_pending
    }

    /// The outcome of a session retried at once after a refusal (the
    /// session itself then goes through the escalation when refused, see
    /// [`Self::session_refused_again`]). Taken, the refusals do not depend
    /// on the rate: later refusals are retried at once and do not raise the
    /// pace, which keeps the pace built so far until recovery windows halve
    /// it. Refused before that, a rate or session limiter is still over
    /// its limit and the comparison starts over; refused on a backend
    /// already found rate-independent, it counts against that finding,
    /// which holds while the server takes most of the retries.
    pub(crate) fn quick_retry_settled(&self, taken: bool) {
        let mut state = self.lock();
        let pending = std::mem::take(&mut state.quick_retry_pending);
        if state.rate_independent {
            if taken {
                state.quick_retries.0 += 1;
            } else {
                state.quick_retries.1 += 1;
            }
            if state.quick_retries.1 <= state.quick_retries.0 {
                return;
            }
        }
        if !taken {
            state.rate_independent = false;
            state.previous_period = None;
            #[rustfmt::skip]
            tracing::info!(event_name = "backend.refusals.rate_dependent", retries_taken = state.quick_retries.0, retries_refused = state.quick_retries.1, outcome = "throttled", "Sessions retried at once were turned away again; refusals depend on the rate, so pausing and pacing go on");
            state.quick_retries = (0, 0);
            return;
        }
        if pending {
            // The pace built so far stays: a rate limiter whose window has
            // just rolled over also takes a session retried at once, and
            // lifting the pace would send it a burst at full speed. The pace
            // comes down through the recovery window instead.
            state.quick_retries = (1, 0);
            state.rate_independent = true;
            #[rustfmt::skip]
            tracing::info!(event_name = "backend.refusals.rate_independent", probe_interval_ms = millis(state.interval), outcome = "retrying", "Server turned sessions away at the same rate however slow the pace was, and took a session retried at once; later refusals are retried at once without slowing down further");
        }
    }

    /// Wait for this connection's start slot: after any pause in progress,
    /// and one interval after the previous start. Without throttling the
    /// connection starts at once. A pause that starts while the connection
    /// waits for its slot (a refusal or reset of a connection that started
    /// earlier) holds it too: connections already queued for slots would
    /// otherwise reach the server during the cooldown and trip its limiter
    /// again.
    pub(crate) async fn wait_turn(&self) {
        loop {
            let (start, epoch) = {
                let mut state = self.lock();
                let now = Instant::now();
                self.recover_locked(&mut state, now);
                let resume = state.paused_until.map_or(now, |until| until.max(now));
                // A server that serves one connection at a time sets a pace
                // of its own, which is no throttling of this client.
                let interval = state.interval.max(state.service.interval);
                let start = if interval.is_zero() {
                    resume
                } else {
                    let start = state.next_start.map_or(resume, |next| next.max(resume));
                    state.next_start = Some(start + interval);
                    start
                };
                if resume > now || !state.interval.is_zero() {
                    Self::tally_throttled();
                }
                (start, state.pause_epoch)
            };
            tokio::time::sleep_until(start).await;
            if self.lock().pause_epoch == epoch {
                return;
            }
        }
    }

    /// Hold every connection start until `until`; slots given before the
    /// pause are given again after it (see [`Self::wait_turn`]).
    fn pause_locked(state: &mut PacerState, until: Instant) {
        // The recovery window starts when the pause ends: a window spent
        // paused, without a connection, shows nothing about the pace.
        Self::throttled_at(state, until);
        state.paused_until = Some(until);
        state.next_start = None;
        state.pause_epoch += 1;
    }

    /// Generation a session starts in (see [`Self::session_refused`]).
    pub(crate) fn session_generation(&self) -> u64 {
        self.lock().generation
    }

    /// The server took a STARTTLS session: refusals from now on are
    /// throttling, the escalation towards a block starts over, and a block
    /// (whose control probe this was) is lifted.
    pub(crate) fn session_taken(&self) {
        Self::tally_answered();
        let mut state = self.lock();
        state.sessions_taken = true;
        state.taken_sessions += 1;
        state.refusal_stage = 0;
        if state.block.take().is_some() {
            // The server blocked this client until now: the recovery window
            // starts with the session it took.
            Self::throttled_at(&mut state, Instant::now());
            #[rustfmt::skip]
            tracing::info!(event_name = "backend.block.lifted", blocks = state.blocks, outcome = "unblocked", "Server took a session again after blocking this client; connections resume at the throttled pace");
        }
    }

    /// The server turned away a STARTTLS session started in `generation`.
    /// The first refusal of a burst pauses every connection for the
    /// cooldown and slows the pace; a refusal after it pauses for the rate
    /// window; a refusal after that blocks. Refusals of sessions that
    /// started before the latest pause, or that come while it is in force,
    /// only wait for it.
    pub(crate) fn session_refused(&self, generation: u64) -> SessionRefusal {
        self.refused(generation, true)
    }

    /// [`Self::session_refused`] for a session opened again at once after a
    /// refusal ([`SessionRefusal::RetryNow`]): it is not retried at once a
    /// second time, so a server that turns every session away meets the
    /// cooldown, the rate window and the block after one extra connection.
    pub(crate) fn session_refused_again(&self, generation: u64) -> SessionRefusal {
        self.refused(generation, false)
    }

    fn refused(&self, generation: u64, retry_now_allowed: bool) -> SessionRefusal {
        let mut state = self.lock();
        if state.block.is_some() {
            if let Some(block) = state
                .block
                .as_mut()
                .filter(|block| block.probe_since.is_some())
            {
                self.rearm_locked(block, "probe_refused");
            }
            self.tally(&state, 1, 0, 0);
            return SessionRefusal::Blocked;
        }
        if !state.sessions_taken {
            return SessionRefusal::NotThrottling;
        }
        state.refused_sessions += 1;
        state.period_refused += 1;
        // A session refused while the pause it would escalate is in force
        // connected before that pause (later connections wait for it): like
        // a session of an older generation, it belongs to the burst that
        // started the pause, and only waits for it.
        let paused = state
            .session_paused_until
            .is_some_and(|until| Instant::now() < until);
        if generation != state.generation || paused {
            self.tally(&state, 0, 1, 0);
            return SessionRefusal::Retry;
        }
        state.generation += 1;
        // A refusal after a pause without a taken session is never retried
        // at once: a server that blocks the client, or a tarpit, then meets
        // the cooldown, the rate window and the block as before.
        let quick_retry = state.rate_independent || Self::close_refusal_period(&mut state);
        if quick_retry && retry_now_allowed && state.refusal_stage == 0 {
            state.quick_retry_pending = true;
            self.tally(&state, 0, 1, 0);
            #[rustfmt::skip]
            tracing::debug!(event_name = "backend.sessions_refused.retry_now", rate_independent = state.rate_independent, outcome = "retrying", "Server turned a session away at the same rate however slow the pace was; connecting again at once");
            return SessionRefusal::RetryNow;
        }
        state.refusal_stage += 1;
        let pause = match state.refusal_stage {
            1 => self.shared.backoff.cooldown,
            2 => self.shared.backoff.rate_window,
            _ => {
                self.block_locked(&mut state);
                self.tally(&state, 1, 1, 0);
                #[rustfmt::skip]
                tracing::warn!(event_name = "backend.sessions_blocked", refused_sessions = state.refused_sessions, outcome = "blocked", "Server still turns sessions away after a cooldown and its rate window; it blocks this client, so later probes fail at once");
                return SessionRefusal::Blocked;
            }
        };
        let until = Instant::now() + pause;
        Self::pause_locked(&mut state, until);
        state.session_paused_until = Some(until);
        // A retried session refused on a backend whose refusals do not
        // depend on the rate waits for the pause, but the pace stays.
        let interval = if state.rate_independent {
            state.interval
        } else {
            self.slow_down_sessions_locked(&mut state)
        };
        self.tally(&state, 0, 1, 0);
        #[rustfmt::skip]
        tracing::warn!(event_name = "backend.sessions_refused", refusal_stage = state.refusal_stage, pause_ms = millis(pause), probe_interval_ms = millis(interval), outcome = "retrying", "Server turned a session away although it takes sessions; pausing and pacing connections before retrying");
        SessionRefusal::Retry
    }

    /// The backend accepted a TCP connection of this scan.
    pub(crate) fn connection_opened(&self) {
        self.lock().opened += 1;
    }

    /// TCP connections of this scan the backend accepted so far.
    pub(crate) fn opened(&self) -> u64 {
        self.lock().opened
    }

    /// Whether a refused connection may be the backend's limiter: it
    /// accepted connections of this scan before.
    pub(crate) fn connections_opened(&self) -> bool {
        self.lock().opened > 0
    }

    /// The reachability handshake to `addr` was answered `reply` after its
    /// connection was opened. A reply slower than that address's quiet one
    /// by more than a quiet handshake (and [`QUEUEING_EVIDENCE`]) waited for
    /// the server to serve other connections of the scan first: from then
    /// on connections start one quiet handshake apart, the rate the server
    /// serves them at, so no backlog builds up in front of later probes and
    /// their timeouts. `opened_before` is [`Self::opened`] when its
    /// connection was opened: the scan's connections opened after it
    /// reached the server after it.
    pub(crate) fn handshake_answered(&self, addr: SocketAddr, reply: Duration, opened_before: u64) {
        let mut state = self.lock();
        let quiet = *state
            .service
            .quiet
            .entry(addr)
            .and_modify(|quiet| *quiet = (*quiet).min(reply))
            .or_insert(reply);
        state.service.answered = Some((Instant::now(), opened_before));
        if reply >= quiet + quiet.max(QUEUEING_EVIDENCE) {
            Self::pace_one_handshake_apart(&mut state, quiet, "handshake_waited", reply);
        }
    }

    /// Whether `addr`'s quiet handshake time rests on one reply of at least
    /// [`QUEUEING_EVIDENCE`]: a server's first handshake can be slow for
    /// reasons of its own (a cold cache, a synchronous OCSP fetch, a
    /// backend scaling up from zero), and a quiet time that high would cap
    /// the cipher enumeration and stretch every recheck of a fast server.
    /// The reachability handshake is then sent once more and the shorter
    /// reply kept. Answers true at most once per address.
    pub(crate) fn needs_second_sample(&self, addr: SocketAddr) -> bool {
        let mut state = self.lock();
        let slow = state
            .service
            .quiet
            .get(&addr)
            .is_some_and(|quiet| *quiet >= QUEUEING_EVIDENCE);
        slow && state.service.resampled.insert(addr)
    }

    /// A probe to `addr` went unanswered within `timeout` beside
    /// `side_by_side` probes and was answered alone: when that many
    /// handshakes, served one at a time at the address's quiet handshake
    /// time, outlast the timeout, it waited for the server to serve the
    /// others, and connections are paced one quiet handshake apart. A
    /// faster server's probe went unanswered for another reason.
    pub(crate) fn answered_alone(&self, addr: SocketAddr, side_by_side: usize, timeout: Duration) {
        let mut state = self.lock();
        let Some(quiet) = state.service.quiet.get(&addr).copied() else {
            return;
        };
        let queue = quiet.saturating_mul(u32::try_from(side_by_side).unwrap_or(u32::MAX));
        if queue >= timeout {
            Self::pace_one_handshake_apart(&mut state, quiet, "answered_alone", quiet);
        }
    }

    /// How long a handshake to `addr` may take, beside a connection the
    /// server does not serve, before it shows the server waiting for that
    /// connection: [`Self::handshake_answered`]'s bound, one quiet handshake
    /// past the quiet one (and [`QUEUEING_EVIDENCE`]). `None` before any
    /// handshake to `addr` was answered.
    pub(crate) fn queueing_window(&self, addr: SocketAddr) -> Option<Duration> {
        let state = self.lock();
        let quiet = state.service.quiet.get(&addr).copied()?;
        Some(quiet + quiet.max(QUEUEING_EVIDENCE))
    }

    /// A handshake to `addr` went unanswered while another connection of the
    /// scan was held open without a ClientHello, and was answered `reply`
    /// after that connection closed: the server serves one connection at a
    /// time, and connections are paced one quiet handshake apart. Whether
    /// this started the pace (false when it was already set).
    pub(crate) fn held_connection_blocked(&self, addr: SocketAddr, reply: Duration) -> bool {
        let mut state = self.lock();
        let Some(quiet) = state.service.quiet.get(&addr).copied() else {
            return false;
        };
        let epoch = state.service.epoch;
        Self::pace_one_handshake_apart(&mut state, quiet, "held_connection", reply);
        state.service.epoch != epoch
    }

    fn pace_one_handshake_apart(
        state: &mut PacerState,
        quiet: Duration,
        evidence: &str,
        reply: Duration,
    ) {
        if state.service.interval >= quiet {
            return;
        }
        state.service.interval = quiet;
        state.service.epoch += 1;
        #[rustfmt::skip]
        tracing::info!(event_name = "backend.pace.serial_server", evidence, reply_ms = millis(reply), service_interval_ms = millis(quiet), outcome = "paced", "Server serves one connection at a time; pacing connections one handshake apart");
    }

    /// How long the server at `addr` may still be serving connections of
    /// this scan opened after the last answered reachability handshake's,
    /// at one quiet handshake each (a server that serves one connection at
    /// a time has them queued; closing them on this side does not take
    /// them off its queue). Zero before any handshake was answered.
    pub(crate) fn queued_work(&self, addr: SocketAddr) -> Duration {
        let state = self.lock();
        let (Some(quiet), Some((at, opened))) = (
            state.service.quiet.get(&addr).copied(),
            state.service.answered,
        ) else {
            return Duration::ZERO;
        };
        let queued = u32::try_from(state.opened - opened).unwrap_or(u32::MAX);
        // A quarter more: a server busy with a queue serves each connection
        // a little slower than the quiet handshake it answered alone.
        let work = quiet.saturating_mul(queued);
        work.saturating_add(work / 4).saturating_sub(at.elapsed())
    }

    /// Most handshakes one probe may wait behind and still be answered
    /// within `timeout` by a server at `addr` that serves one connection at
    /// a time, at its quiet handshake time (at least one; unbounded before
    /// any handshake was answered).
    pub(crate) fn handshakes_within(&self, addr: SocketAddr, timeout: Duration) -> usize {
        let Some(quiet) = self
            .lock()
            .service
            .quiet
            .get(&addr)
            .copied()
            .filter(|quiet| !quiet.is_zero())
        else {
            return usize::MAX;
        };
        usize::try_from(timeout.as_nanos() / quiet.as_nanos())
            .unwrap_or(usize::MAX)
            .max(1)
    }

    /// Bumped each time the server was found to serve one connection at a
    /// time: a probe that went unanswered before the pace was set may be
    /// answered now.
    pub(crate) fn service_epoch(&self) -> u64 {
        self.lock().service.epoch
    }

    /// The scan warning of a server found to serve one connection at a time.
    pub(crate) fn service_warning(&self) -> Option<String> {
        let state = self.lock();
        (state.service.epoch > 0).then(|| {
            // A sub-millisecond handshake (a local single-threaded server)
            // must not read "about 0 ms".
            let per_handshake = match millis(state.service.interval) {
                0 => "under 1".to_string(),
                ms => format!("about {ms}"),
            };
            format!(
                "The server served one connection at a time ({per_handshake} ms per handshake); connections were paced one handshake apart, so the scan was slow"
            )
        })
    }

    /// Generation a probe starts in (see [`Self::probe_reset`]).
    pub(crate) fn reset_generation(&self) -> u64 {
        self.lock().reset_generation
    }

    /// The server reset a probe started in `generation` (`attempt`: runs of
    /// the probe before this one). A per-client connection limiter resets
    /// hellos it would otherwise answer, so the first reset pauses every
    /// connection for the cooldown and runs the probe again: an answer then
    /// shows throttling ([`Self::reset_probe_settled`]), a second reset
    /// shows the server resets that hello itself, and from then on resets
    /// are answers without further waits. On a throttling backend the first
    /// reset of a burst pauses again and slows the pace; a probe still reset
    /// after [`MAX_RESET_ATTEMPTS`] runs gets its reset as the answer.
    ///
    /// Another retry of the round whose answer showed throttling that is
    /// reset again shows either a server resetting that hello itself or a
    /// limiter slower than the pace the retries resumed at (one connection a
    /// second against retries 250 ms apart). Below the slowest pace the round
    /// is run again at that pace after another cooldown, and only a reset
    /// there withdraws the verdict.
    pub(crate) fn probe_reset(&self, generation: u64, attempt: u32) -> ResetAction {
        let mut state = self.lock();
        if attempt > 0 && state.throttle_round == Some(generation) {
            if state.interval < self.shared.backoff.max_interval && attempt + 1 < MAX_RESET_ATTEMPTS
            {
                return self.contest_locked(&mut state);
            }
            // A retry run after the same cooldown as the one whose answer
            // set the verdict was reset again at the slowest pace: as when
            // it is the first to settle, the server resets that hello
            // itself. The verdict must not depend on which retry of the
            // round finishes first.
            #[rustfmt::skip]
            tracing::info!(event_name = "backend.rate_limited.withdrawn", outcome = "answer", "Another probe run after the same cooldown was reset again; resets are the server's answer, not throttling");
            Self::not_throttling(&mut state);
            return ResetAction::Answer;
        }
        let unknown = state.verdict == ResetVerdict::Unknown;
        // Only a retry that started after the latest cooldown settles the
        // verdict: one queued before it ran in the burst that caused it.
        let settles = unknown && attempt > 0 && generation == state.reset_generation;
        if state.verdict == ResetVerdict::Deterministic
            || attempt + 1 >= MAX_RESET_ATTEMPTS
            || settles
        {
            if settles {
                Self::not_throttling(&mut state);
            }
            return ResetAction::Answer;
        }
        self.tally(&state, 0, 0, 1);
        if generation == state.reset_generation {
            state.reset_generation += 1;
            Self::pause_locked(&mut state, Instant::now() + self.shared.backoff.cooldown);
            // Until the verdict is in, the probes waiting for the pause also
            // resume at a pace, or together they would trip the limiter
            // again and hide the answer.
            let interval = if unknown && !state.interval.is_zero() {
                state.interval
            } else {
                self.slow_down_locked(&mut state)
            };
            #[rustfmt::skip]
            tracing::warn!(event_name = "backend.connections_reset", verdict = ?state.verdict, pause_ms = millis(self.shared.backoff.cooldown), probe_interval_ms = millis(interval), outcome = "retrying", "Server reset a probe; pausing connections before running it again");
        }
        ResetAction::Retry
    }

    /// A retry of the round that showed throttling was reset again below the
    /// slowest pace: the verdict is open again, every connection pauses for
    /// the cooldown and the round is run again at the slowest pace, where a
    /// limiter lets the retries through and a server resetting the hello
    /// itself still resets it.
    fn contest_locked(&self, state: &mut PacerState) -> ResetAction {
        self.tally(state, 0, 0, 1);
        state.verdict = ResetVerdict::Unknown;
        state.throttle_round = None;
        state.reset_generation += 1;
        Self::pause_locked(state, Instant::now() + self.shared.backoff.cooldown);
        state.interval = self.shared.backoff.max_interval;
        state.peak_interval = state.peak_interval.max(state.interval);
        #[rustfmt::skip]
        tracing::warn!(event_name = "backend.rate_limited.contested", pause_ms = millis(self.shared.backoff.cooldown), probe_interval_ms = millis(state.interval), outcome = "retrying", "Another probe run after the same cooldown was reset again; running the probes again at the slowest pace to tell a slow limiter from a server resetting that hello");
        ResetAction::Retry
    }

    /// A probe run again after a reset ended (`answered`: without a reset or
    /// failure). The first answer after a cooldown shows the resets were
    /// throttling, and every later connection is paced; a failure shows the
    /// server resets that probe itself.
    pub(crate) fn reset_probe_settled(&self, answered: bool) {
        let mut state = self.lock();
        if state.verdict != ResetVerdict::Unknown {
            return;
        }
        if !answered {
            Self::not_throttling(&mut state);
            return;
        }
        Self::tally_answered();
        state.verdict = ResetVerdict::Throttling;
        state.throttle_round = Some(state.reset_generation);
        let interval = state.interval;
        #[rustfmt::skip]
        tracing::warn!(event_name = "backend.rate_limited", probe_interval_ms = millis(interval), outcome = "throttled", "Server answered a reset probe after a cooldown; it resets connections past a connection rate, so every connection is paced");
    }

    /// The server resets probes itself: resets are answers, and the pace
    /// held while that was unknown is lifted, down to the pace its session
    /// limits forced.
    fn not_throttling(state: &mut PacerState) {
        state.verdict = ResetVerdict::Deterministic;
        state.throttle_round = None;
        state.interval = state.session_interval;
        state.peak_interval = state.session_peak;
        state.next_start = None;
        #[rustfmt::skip]
        tracing::debug!(event_name = "backend.reset.not_throttling", outcome = "answer", "Server reset a probe again (or failed it) after a cooldown; resets are its answer");
    }

    /// A scan-level warning describing the throttling this backend applied
    /// to the scan whose probes `scan` counted, if any. The pace is the
    /// backend's (every connection of the scan waited for it); a block is
    /// reported only when it turned probes of this scan away, and the counts
    /// are this scan's. When the scan's target stopped answering and the
    /// backend never answered after a refusal or reset of this scan, the
    /// refusals may only show the target going down, and the warning says
    /// so instead of calling them throttling or a block.
    pub(crate) fn warning(&self, scan: &ScanTally) -> Option<String> {
        let state = self.lock();
        let scan = *scan.lock();
        let unconfirmed = scan.target_lost && !scan.throttling_confirmed;
        if let Some(last_block) = scan.last_block {
            if state.block.is_some() && last_block == (self.shared.id, state.blocks) {
                if unconfirmed {
                    return Some(format!(
                        "Sessions of this client were refused ({} session(s)) and the target then stopped answering: the refusals may show the target going down rather than a block; probes after them failed and their results are inconclusive or missing; rerun once the target answers again",
                        scan.refused_sessions
                    ));
                }
                return Some(format!(
                    "The server stopped accepting sessions from this client (still refused after a {} s cooldown and a {} s wait for its rate window; {} session(s) refused): probes after the block failed and their results are inconclusive or missing; rerun later",
                    self.shared.backoff.cooldown.as_secs(),
                    self.shared.backoff.rate_window.as_secs(),
                    scan.refused_sessions
                ));
            }
            return Some(format!(
                "The server blocked sessions from this client for a while ({} time(s); {} session(s) refused) and took a session again after the block cooled down: probes during the block failed and their results are inconclusive or missing; rerun later",
                scan.blocks, scan.refused_sessions
            ));
        }
        // A pace lifted before this scan's connections met it (another scan
        // sharing the backend was throttled) is not this scan's.
        if state.peak_interval.is_zero()
            || (state.interval.is_zero()
                && !scan.throttled
                && scan.refused_sessions == 0
                && scan.retried_resets == 0)
        {
            return None;
        }
        let current = if state.interval.is_zero() {
            "lifted since".to_string()
        } else {
            format!("now one every {} ms", millis(state.interval))
        };
        if unconfirmed {
            return Some(format!(
                "Sessions or probes of this client were refused or reset ({} refused session(s), {} reset probe(s) run again) and the target then stopped answering: the target going down, not throttling, may explain them; connections were paced down to one every {} ms ({current})",
                scan.refused_sessions,
                scan.retried_resets,
                millis(state.peak_interval),
            ));
        }
        Some(format!(
            "The server throttled this client ({} refused session(s), {} reset probe(s) run again, plus any resets or refusals in the cipher enumeration); connections were paced down to one every {} ms ({current}) and refused or reset probes retried",
            scan.refused_sessions,
            scan.retried_resets,
            millis(state.peak_interval),
        ))
    }
}

/// The tally of the scan running in this task, if any: a check that may run
/// outside the task (a liveness recheck) records into it.
pub(crate) fn scan_tally() -> Option<Arc<ScanTally>> {
    SCAN_TALLY.try_with(Arc::clone).ok()
}

/// A probe the server ended with a TCP reset (or whose write hit the reset).
pub(crate) fn is_connection_reset(error: &crate::TlsError) -> bool {
    matches!(error, crate::TlsError::IoError { source } if is_reset_kind(source.kind()))
}

/// An I/O failure of a connection the peer reset (or whose write hit it).
pub(crate) fn is_reset_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

/// The reset an OpenSSL read or write failed on, as the error
/// [`is_connection_reset`] (and so [`error_run`]) recognises.
pub(crate) fn openssl_reset(error: &openssl::ssl::Error) -> Option<crate::TlsError> {
    let kind = error.io_error()?.kind();
    is_reset_kind(kind).then(|| crate::TlsError::IoError {
        source: std::io::Error::from(kind),
    })
}

/// The reset an OpenSSL handshake failed on (see [`openssl_reset`]).
pub(crate) fn handshake_reset(
    error: &openssl::ssl::HandshakeError<std::net::TcpStream>,
) -> Option<crate::TlsError> {
    match error {
        openssl::ssl::HandshakeError::Failure(mid) => openssl_reset(mid.error()),
        _ => None,
    }
}

/// Whether an OpenSSL handshake ended on its read or write timeout. Unix
/// kernels report an expired `SO_RCVTIMEO` as `EAGAIN`, which OpenSSL reads
/// as a retry (`WouldBlock`); Winsock reports `WSAETIMEDOUT`, which OpenSSL
/// passes up as the I/O error of a failed handshake.
pub(crate) fn handshake_timed_out(
    error: &openssl::ssl::HandshakeError<std::net::TcpStream>,
) -> bool {
    matches!(error, openssl::ssl::HandshakeError::WouldBlock(_))
        || matches!(error, openssl::ssl::HandshakeError::Failure(mid) if mid.error().io_error().is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut))
}

/// Whether the backend of `addr` resets connections past a connection rate
/// (a reset probe answered after a cooldown). A probe it still reset after
/// its runs ([`retry_resets`]) shows the limiter, not the server's answer to
/// that probe, so it has no verdict.
pub(crate) fn resets_throttled(addr: SocketAddr) -> bool {
    for_addr(addr).is_some_and(|pacer| pacer.verdict() == ResetVerdict::Throttling)
}

/// How one run of a probe ended, for [`retry_resets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeRun {
    /// The server reset the connection (or refused it after taking others).
    Reset,
    /// The server answered.
    Answered,
    /// The probe failed otherwise (timeout, transport error, ambiguous
    /// reply): it shows no answer.
    Failed,
}

/// The run of a probe that returns its resets as errors.
pub(crate) fn error_run<T>(outcome: &crate::Result<T>) -> ProbeRun {
    match outcome {
        Ok(_) => ProbeRun::Answered,
        Err(error) if is_connection_reset(error) => ProbeRun::Reset,
        Err(_) => ProbeRun::Failed,
    }
}

/// The runs of one probe against the backend of `addr` (see
/// [`ProbePacer::probe_reset`]).
#[derive(Debug)]
pub(crate) struct ResetRetry {
    pacer: Option<ProbePacer>,
    generation: u64,
    attempt: u32,
}

impl ResetRetry {
    pub(crate) fn new(addr: SocketAddr) -> Self {
        let pacer = for_addr(addr);
        let generation = pacer.as_ref().map_or(0, ProbePacer::reset_generation);
        Self {
            pacer,
            generation,
            attempt: 0,
        }
    }

    /// Whether to run the probe again after a run that ended as `run`.
    pub(crate) fn again(&mut self, run: ProbeRun) -> bool {
        let Some(pacer) = &self.pacer else {
            return false;
        };
        if run != ProbeRun::Reset {
            if self.attempt > 0 {
                pacer.reset_probe_settled(run == ProbeRun::Answered);
            }
            return false;
        }
        if pacer.probe_reset(self.generation, self.attempt) == ResetAction::Answer {
            return false;
        }
        self.attempt += 1;
        self.generation = pacer.reset_generation();
        #[rustfmt::skip]
        tracing::debug!(event_name = "backend.reset.retry", attempt = self.attempt, outcome = "retrying", "Server reset a probe; running it again after the shared pause");
        true
    }
}

/// Run `probe` (one connection to `addr`) and, while the backend's pacer
/// takes its resets (`run_of`) for throttling, run it again. Without a
/// pacer for `addr` the probe runs once.
pub(crate) async fn retry_resets<T, F, Fut>(
    addr: SocketAddr,
    run_of: fn(&crate::Result<T>) -> ProbeRun,
    mut probe: F,
) -> crate::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = crate::Result<T>>,
{
    let mut runs = ResetRetry::new(addr);
    loop {
        let outcome = probe().await;
        if !runs.again(run_of(&outcome)) {
            return outcome;
        }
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
            recovery_window: Duration::from_secs(60),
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

    /// A handshake answered only after the server served the scan's other
    /// connections paces connections one quiet handshake apart, which is no
    /// throttling; until then the queued work is what the connections
    /// opened since the last answer cost at the quiet handshake time.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_waited_for_the_scan_paces_one_handshake_apart() {
        let tally = std::sync::Arc::new(ScanTally::default());
        SCAN_TALLY
            .scope(std::sync::Arc::clone(&tally), async {
                let pacer = ProbePacer::new(fast_backoff());
                let quiet = Duration::from_secs(2);
                let addr = SocketAddr::from(([192, 0, 2, 70], 443));
                pacer.connection_opened();
                assert_eq!(
                    pacer.queued_work(addr),
                    Duration::ZERO,
                    "nothing answered yet"
                );
                pacer.handshake_answered(addr, quiet, pacer.opened());
                assert_eq!(pacer.queued_work(addr), Duration::ZERO);
                for _ in 0..10 {
                    pacer.connection_opened();
                }
                // Ten handshakes and a quarter more.
                assert_eq!(pacer.queued_work(addr), Duration::from_secs(25));
                tokio::time::advance(Duration::from_secs(5)).await;
                assert_eq!(pacer.queued_work(addr), Duration::from_secs(20));

                // A little slower than alone is no evidence of a queue.
                let (logs, guard) = crate::test_tracing::capture_json_logs();
                pacer.handshake_answered(addr, Duration::from_millis(3_900), 1);
                assert_eq!(pacer.service_epoch(), 0);
                assert_eq!(pacer.service_warning(), None);
                // Answered after the ten opened before it: they were served.
                assert_eq!(pacer.queued_work(addr), Duration::from_secs(25));
                pacer.handshake_answered(addr, Duration::from_secs(30), pacer.opened());
                assert_eq!(pacer.queued_work(addr), Duration::ZERO);
                drop(guard);
                assert_eq!(pacer.service_epoch(), 1);
                let output = String::from_utf8(logs.lock().expect("logs").clone()).expect("utf-8");
                let paced: serde_json::Value = output
                    .lines()
                    .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json"))
                    .find(|event| event["fields"]["event_name"] == "backend.pace.serial_server")
                    .unwrap_or_else(|| panic!("pace not logged: {output}"));
                assert_eq!(paced["level"], "INFO");
                assert_eq!(paced["fields"]["service_interval_ms"], 2000);
                assert_eq!(paced["fields"]["reply_ms"], 30000);
                assert!(
                    pacer
                        .service_warning()
                        .is_some_and(|warning| warning.contains("about 2000 ms")),
                    "{:?}",
                    pacer.service_warning()
                );
                // Set once: a faster quiet handshake later does not pace again.
                pacer.handshake_answered(addr, Duration::from_secs(1), pacer.opened());
                pacer.handshake_answered(addr, Duration::from_secs(30), pacer.opened());
                assert_eq!(pacer.service_epoch(), 1);

                let started = Instant::now();
                for _ in 0..3 {
                    pacer.wait_turn().await;
                }
                assert_eq!(started.elapsed(), Duration::from_secs(4));
                assert!(!pacer.throttled());
                assert!(!tally.lock().throttled, "the server's own pace");
                assert_eq!(pacer.warning(&tally), None);
            })
            .await;
    }

    /// A probe answered alone after going unanswered side by side paces
    /// connections only when the side-by-side queue, at the quiet handshake
    /// time, outlasts the probe timeout.
    #[test]
    fn a_probe_answered_alone_paces_only_a_server_slow_enough_to_queue_it() {
        let pacer = ProbePacer::new(fast_backoff());
        let timeout = Duration::from_secs(5);
        let addr = SocketAddr::from(([192, 0, 2, 71], 443));
        pacer.answered_alone(addr, 6, timeout);
        assert_eq!(pacer.service_epoch(), 0, "no handshake time yet");
        pacer.handshake_answered(addr, Duration::from_millis(500), 0);
        pacer.answered_alone(addr, 6, timeout);
        assert_eq!(pacer.service_epoch(), 0, "six 500 ms handshakes fit in 5 s");
        pacer.handshake_answered(addr, Duration::from_secs(1), 0);
        pacer.answered_alone(addr, 6, timeout);
        assert_eq!(pacer.service_epoch(), 0, "the quiet time is the shortest");
        let slow = ProbePacer::new(fast_backoff());
        slow.handshake_answered(addr, Duration::from_secs(2), 0);
        slow.answered_alone(addr, 6, timeout);
        assert_eq!(slow.service_epoch(), 1);
        slow.answered_alone(addr, 6, timeout);
        assert_eq!(slow.service_epoch(), 1, "paced once");
        slow.answered_alone(addr, usize::MAX, timeout);
        assert_eq!(slow.service_epoch(), 1);
    }

    /// A handshake held up by a connection the server does not serve paces
    /// connections one quiet handshake apart, once; the window it is given
    /// is one quiet handshake past the quiet one, at least a second.
    #[test]
    fn a_handshake_held_up_by_an_idle_connection_paces_once() {
        let pacer = ProbePacer::new(fast_backoff());
        let addr = SocketAddr::from(([192, 0, 2, 79], 443));
        assert_eq!(pacer.queueing_window(addr), None);
        assert!(!pacer.held_connection_blocked(addr, Duration::from_secs(1)));
        assert_eq!(pacer.service_epoch(), 0, "no handshake time yet");
        pacer.handshake_answered(addr, Duration::from_millis(5), 0);
        assert_eq!(
            pacer.queueing_window(addr),
            Some(Duration::from_millis(1_005))
        );
        assert!(pacer.held_connection_blocked(addr, Duration::from_millis(1_010)));
        assert_eq!(pacer.service_epoch(), 1);
        assert!(!pacer.held_connection_blocked(addr, Duration::from_millis(1_010)));
        assert_eq!(pacer.service_epoch(), 1, "paced once");
        let slow = ProbePacer::new(fast_backoff());
        slow.handshake_answered(addr, Duration::from_secs(2), 0);
        assert_eq!(slow.queueing_window(addr), Some(Duration::from_secs(4)));
    }

    /// Regression (a server whose first handshake took 2.5 s and every
    /// later one a few ms): the gate's single reply became the quiet
    /// handshake time and capped the cipher enumeration at three suites at
    /// once. A slow first reply asks for one more sample, once.
    #[test]
    fn a_slow_first_reply_asks_for_one_more_sample() {
        let pacer = ProbePacer::new(fast_backoff());
        let cold = SocketAddr::from(([192, 0, 2, 74], 443));
        let quick = SocketAddr::from(([192, 0, 2, 75], 443));
        assert!(!pacer.needs_second_sample(cold), "nothing measured");
        pacer.handshake_answered(quick, Duration::from_millis(5), 0);
        assert!(!pacer.needs_second_sample(quick));
        pacer.handshake_answered(cold, Duration::from_millis(2_500), 0);
        assert!(pacer.needs_second_sample(cold));
        assert!(!pacer.needs_second_sample(cold), "once per address");
        pacer.handshake_answered(cold, Duration::from_millis(5), 0);
        assert_eq!(pacer.handshakes_within(cold, Duration::from_secs(3)), 600);
        assert_eq!(pacer.service_epoch(), 0);
    }

    /// Regression (localhost:41010, IPv4 answering in 1 ms, IPv6 1.5 s
    /// later on every connection, served side by side): the quiet handshake
    /// time was the backend's, so the IPv6 recheck's ordinary reply looked
    /// like one that waited behind the scan, and the scan was paced and
    /// warned "served one connection at a time (about 1 ms per handshake)".
    /// Each address is judged against its own quiet handshake time.
    #[test]
    fn a_reply_is_judged_against_its_own_address_handshake_time() {
        let pacer = ProbePacer::new(fast_backoff());
        let fast = SocketAddr::from(([127, 0, 0, 1], 443));
        let far = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        pacer.handshake_answered(fast, Duration::from_millis(1), 0);
        pacer.handshake_answered(far, Duration::from_millis(1_500), 0);
        pacer.handshake_answered(far, Duration::from_millis(1_503), 0);
        assert_eq!(pacer.service_epoch(), 0, "{:?}", pacer.service_warning());
        assert_eq!(pacer.handshakes_within(fast, Duration::from_secs(3)), 3_000);
        assert_eq!(pacer.handshakes_within(far, Duration::from_secs(3)), 2);
        let unmeasured = SocketAddr::from(([192, 0, 2, 72], 443));
        assert_eq!(
            pacer.handshakes_within(unmeasured, Duration::from_secs(3)),
            usize::MAX
        );
        pacer.connection_opened();
        assert_eq!(pacer.queued_work(unmeasured), Duration::ZERO);
        pacer.answered_alone(unmeasured, 6, Duration::from_secs(5));
        assert_eq!(pacer.service_epoch(), 0);
        // The far address's own queue still shows.
        pacer.handshake_answered(far, Duration::from_secs(5), 0);
        assert_eq!(pacer.service_epoch(), 1);
        assert!(
            pacer
                .service_warning()
                .is_some_and(|warning| warning.contains("about 1500 ms")),
            "{:?}",
            pacer.service_warning()
        );
    }

    /// Regression (openssl s_server on 127.0.0.1, a handshake in 0.4 ms):
    /// the warning said "about 0 ms per handshake".
    #[test]
    fn a_sub_millisecond_serial_server_is_not_called_0_ms_per_handshake() {
        let pacer = ProbePacer::new(fast_backoff());
        let local = SocketAddr::from(([127, 0, 0, 1], 443));
        pacer.handshake_answered(local, Duration::from_micros(400), 0);
        pacer.handshake_answered(local, Duration::from_secs(5), 0);
        assert_eq!(pacer.service_epoch(), 1);
        let warning = pacer.service_warning().expect("serial server warned");
        assert!(warning.contains("(under 1 ms per handshake)"), "{warning}");
    }

    /// Regression (an SMTP fake that went silent mid-scan): the scan whose
    /// target stopped answering reported "The server throttled this client
    /// (1 refused session(s) ...)" for the session the dead target never
    /// greeted. Refusals the backend never answered after are not called
    /// throttling or a block once the target is lost; a session taken after
    /// a refusal (or a reset probe answered after a cooldown) still shows
    /// throttling, and the warning keeps saying so.
    #[tokio::test]
    async fn refusals_of_a_target_that_went_down_are_not_called_throttling() {
        let scan = |pacer: ProbePacer, steps: fn(&ProbePacer)| {
            let tally = std::sync::Arc::new(ScanTally::default());
            let scoped = std::sync::Arc::clone(&tally);
            async move {
                SCAN_TALLY
                    .scope(scoped, async {
                        let tally = scan_tally().expect("inside the scan");
                        steps(&pacer);
                        tally.target_lost();
                        pacer.warning(&tally)
                    })
                    .await
            }
        };
        assert!(scan_tally().is_none(), "outside a scan");

        let lost = scan(ProbePacer::new(fast_backoff()), |pacer| {
            pacer.session_taken();
            let generation = pacer.session_generation();
            assert_eq!(pacer.session_refused(generation), SessionRefusal::Retry);
        })
        .await
        .expect("refusals are reported");
        assert!(
            lost.starts_with("Sessions or probes of this client were refused or reset (1 refused session(s), 0 reset probe(s) run again) and the target then stopped answering"),
            "{lost}"
        );
        assert!(!lost.contains("throttled this client"), "{lost}");

        let throttled = scan(ProbePacer::new(fast_backoff()), |pacer| {
            pacer.session_taken();
            let generation = pacer.session_generation();
            assert_eq!(pacer.session_refused(generation), SessionRefusal::Retry);
            pacer.session_taken();
        })
        .await
        .expect("throttling is reported");
        assert!(
            throttled.starts_with("The server throttled this client"),
            "{throttled}"
        );

        let answered = scan(ProbePacer::new(fast_backoff()), |pacer| {
            assert_eq!(
                pacer.probe_reset(pacer.reset_generation(), 0),
                ResetAction::Retry
            );
            pacer.reset_probe_settled(true);
        })
        .await
        .expect("throttling is reported");
        assert!(
            answered.starts_with("The server throttled this client"),
            "{answered}"
        );

        let blocked = scan(ProbePacer::new(fast_backoff()), |pacer| {
            pacer.session_taken();
            pacer.refusals_blocked(3);
        })
        .await
        .expect("the refusals are reported");
        assert!(
            blocked.starts_with("Sessions of this client were refused (3 session(s)) and the target then stopped answering"),
            "{blocked}"
        );
    }

    #[tokio::test]
    async fn refusals_pause_then_wait_the_rate_window_then_block() {
        let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
        crate::utils::backend_pacer::SCAN_TALLY
            .scope(std::sync::Arc::clone(&tally), async {
                let pacer = ProbePacer::new(fast_backoff());
                // A backend that never took a session answers with its refusal.
                assert_eq!(pacer.session_refused(0), SessionRefusal::NotThrottling);
                assert_eq!(pacer.warning(&ScanTally::default()), None);
                pacer.session_taken();

                let first = pacer.session_generation();
                assert_eq!(pacer.session_refused(first), SessionRefusal::Retry);
                // A session of the same burst only waits for the pause.
                assert_eq!(pacer.session_refused(first), SessionRefusal::Retry);
                assert!(pacer.throttled());
                let started = Instant::now();
                pacer.wait_turn().await;
                assert!(started.elapsed() >= Duration::from_millis(25));
                assert!(
                    pacer
                        .warning(&tally)
                        .unwrap()
                        .contains("2 refused session(s)")
                );

                let second = pacer.session_generation();
                assert_ne!(first, second);
                assert_eq!(pacer.session_refused(second), SessionRefusal::Retry);
                pacer.wait_turn().await;
                let third = pacer.session_generation();
                assert_eq!(pacer.session_refused(third), SessionRefusal::Blocked);
                assert!(pacer.sessions_blocked());
                assert_eq!(pacer.session_refused(third), SessionRefusal::Blocked);
                assert_eq!(pacer.refused_sessions(), 4);
                assert!(
                    pacer
                        .warning(&tally)
                        .unwrap()
                        .contains("stopped accepting sessions")
                );
            })
            .await;
    }

    /// Regression: a reset the server sends itself lifted every pace,
    /// including the one its session limit forced (STARTTLS sessions turned
    /// away and retried), so the next connections went out at full speed
    /// and tripped the session limit again.
    #[test]
    fn a_reset_answer_keeps_the_pace_of_refused_sessions() {
        let pacer = ProbePacer::new(fast_backoff());
        pacer.session_taken();
        let generation = pacer.session_generation();
        assert_eq!(pacer.session_refused(generation), SessionRefusal::Retry);
        let paced = pacer.interval();
        assert!(!paced.is_zero());

        let generation = pacer.reset_generation();
        assert_eq!(pacer.probe_reset(generation, 0), ResetAction::Retry);
        let generation = pacer.reset_generation();
        assert_eq!(pacer.probe_reset(generation, 1), ResetAction::Answer);
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        assert_eq!(pacer.interval(), paced);

        // The cipher enumeration's session pace is kept the same way.
        let pacer = ProbePacer::new(fast_backoff());
        let paced = pacer.slow_down_sessions();
        assert_eq!(pacer.slow_down(), fast_backoff().max_interval);
        pacer.reset_probe_settled(false);
        assert_eq!(pacer.interval(), paced);
    }

    /// Regression: sessions refused together (a server answering `421` past
    /// its per-client session limit to every connection of a burst) each
    /// escalated the pause when their negotiation began just after the
    /// first refusal: three refusals within a millisecond blocked a server
    /// that took one session a second, and every cipher probe failed.
    #[tokio::test]
    async fn refusals_of_one_burst_escalate_once() {
        // Pauses long enough that the refusals of the burst come while the
        // first one's pause is in force, however loaded the test machine is.
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::from_millis(300),
            rate_window: Duration::from_millis(300),
            ..fast_backoff()
        });
        pacer.session_taken();
        let first = pacer.session_generation();
        assert_eq!(pacer.session_refused(first), SessionRefusal::Retry);
        // Connected before the pause, negotiating after it began.
        let late = pacer.session_generation();
        assert_ne!(first, late);
        assert_eq!(pacer.session_refused(late), SessionRefusal::Retry);
        assert_eq!(pacer.session_refused(late), SessionRefusal::Retry);
        pacer.wait_turn().await;
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        pacer.wait_turn().await;
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Blocked
        );
    }

    /// Regression: a connection waiting for its paced start slot when a
    /// pause began started at its slot, during the cooldown, so connections
    /// queued at the slowed pace reached the server while it still refused
    /// sessions and escalated the refusals to a block.
    #[tokio::test]
    async fn a_pause_holds_connections_already_queued_for_a_slot() {
        let pacer = ProbePacer::new(fast_backoff());
        pacer.slow_down();
        pacer.wait_turn().await;
        let queued = pacer.clone();
        let started = Instant::now();
        let waiter = tokio::spawn(async move {
            queued.wait_turn().await;
            started.elapsed()
        });
        tokio::task::yield_now().await;
        pacer.session_taken();
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        let waited = waiter.await.expect("waiter should finish");
        assert!(waited >= Duration::from_millis(25), "{waited:?}");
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
        let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
        crate::utils::backend_pacer::SCAN_TALLY
            .scope(std::sync::Arc::clone(&tally), async {
                let pacer = ProbePacer::new(fast_backoff());
                assert!(pacer.admit_connection(&mut false));
                pacer.set_sessions_blocked(true);
                pacer.set_sessions_blocked(true);
                assert!(pacer.refuses_sessions());
                assert!(!pacer.admit_connection(&mut false));
                // No probe in flight: a refusal leaves the block as it is.
                pacer.probe_refused();
                tokio::time::sleep(Duration::from_millis(45)).await;
                let mut probe = false;
                assert!(pacer.admit_connection(&mut probe));
                assert!(probe);
                assert!(!pacer.refuses_sessions());
                // The probe asking again (after its pacing wait) is still admitted;
                // any other connection is not: one probe in flight at a time, until
                // the rate window passes without an answer, which re-arms the block
                // (40 ms doubled) for the probe too.
                assert!(pacer.admit_connection(&mut probe));
                assert!(!pacer.admit_connection(&mut false));
                tokio::time::sleep(Duration::from_millis(65)).await;
                assert!(!pacer.admit_connection(&mut probe));
                assert!(pacer.refuses_sessions());
                tokio::time::sleep(Duration::from_millis(85)).await;
                assert!(pacer.admit_connection(&mut false));
                // A refused probe doubles again, up to the cap (100 ms).
                pacer.probe_refused();
                tokio::time::sleep(Duration::from_millis(105)).await;
                assert!(pacer.admit_connection(&mut false));
                assert_eq!(
                    pacer.session_refused(pacer.session_generation()),
                    SessionRefusal::Blocked
                );
                assert!(!pacer.admit_connection(&mut false));
                tokio::time::sleep(Duration::from_millis(105)).await;
                assert!(pacer.admit_connection(&mut false));
                pacer.session_taken();
                assert!(!pacer.sessions_blocked());
                assert!(pacer.admit_connection(&mut false));
                assert!(
                    pacer
                        .warning(&tally)
                        .unwrap()
                        .contains("blocked sessions from this client for a while (1 time(s)")
                );
                // Every connection and session the block turned away was counted.
                assert!(tally.turned_away() >= 6, "{}", tally.turned_away());
                pacer.set_sessions_blocked(true);
                pacer.set_sessions_blocked(false);
                assert!(!pacer.sessions_blocked());
                assert_eq!(
                    RateLimitBackoff::default().max_block_cooldown,
                    Duration::from_secs(1800)
                );
            })
            .await;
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

    fn reset() -> crate::TlsError {
        std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()
    }

    #[test]
    fn error_runs_tell_resets_from_answers_and_failures() {
        assert_eq!(error_run(&Ok(())), ProbeRun::Answered);
        assert_eq!(error_run::<()>(&Err(reset())), ProbeRun::Reset);
        assert_eq!(
            error_run::<()>(&Err(crate::TlsError::Other("timeout".into()))),
            ProbeRun::Failed
        );
    }

    /// An OpenSSL handshake reset by the server reads as a reset; one that
    /// timed out or failed otherwise does not.
    #[test]
    fn openssl_handshake_resets_are_recognised() {
        fn handshake(addr: SocketAddr) -> openssl::ssl::HandshakeError<std::net::TcpStream> {
            let stream = std::net::TcpStream::connect(addr).expect("connect");
            stream
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("read timeout");
            openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
                .expect("connector")
                .build()
                .connect("localhost", stream)
                .expect_err("the handshake must fail")
        }
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let timed_out = handshake(silent.local_addr().expect("address"));
        assert!(handshake_timed_out(&timed_out), "{timed_out}");
        assert!(handshake_reset(&timed_out).is_none());

        let resetting = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = resetting.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (mut socket, _) = resetting.accept().expect("accept");
            let mut hello = [0u8; 5];
            std::io::Read::read_exact(&mut socket, &mut hello).expect("hello");
            socket2::SockRef::from(&socket)
                .set_linger(Some(Duration::ZERO))
                .expect("linger");
        });
        let reset = handshake(addr);
        server.join().expect("server");
        assert!(handshake_reset(&reset).is_some_and(|error| is_connection_reset(&error)));

        let closing = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = closing.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (mut socket, _) = closing.accept().expect("accept");
            // The whole hello, or the close with unread data is a reset.
            let mut hello = [0u8; 4096];
            std::io::Read::read(&mut socket, &mut hello).expect("hello");
        });
        let closed = handshake(addr);
        server.join().expect("server");
        assert!(handshake_reset(&closed).is_none(), "{closed}");
    }

    /// A second burst of resets while the verdict is still unknown pauses
    /// again but keeps the pace the first burst set, so the probes waiting
    /// for the verdict are not slowed before it is known.
    #[test]
    fn a_new_reset_burst_before_the_verdict_keeps_the_pace() {
        let pacer = ProbePacer::new(fast_backoff());
        assert_eq!(
            pacer.probe_reset(pacer.reset_generation(), 0),
            ResetAction::Retry
        );
        let paced = pacer.interval();
        assert!(!paced.is_zero());
        assert_eq!(
            pacer.probe_reset(pacer.reset_generation(), 0),
            ResetAction::Retry
        );
        assert_eq!(pacer.interval(), paced);
        assert_eq!(pacer.verdict(), ResetVerdict::Unknown);
    }

    /// Without a pacer for the address the probe runs once.
    #[tokio::test]
    async fn a_probe_without_a_pacer_runs_once() {
        let mut runs = 0;
        let outcome = retry_resets(test_net(210), error_run::<()>, || {
            runs += 1;
            std::future::ready(Err(reset()))
        })
        .await;
        assert!(outcome.is_err());
        assert_eq!(runs, 1);
    }

    /// A reset answered after the cooldown is throttling: the pace slows
    /// and the scan warning counts the probe run again.
    #[tokio::test]
    async fn a_reset_probe_answered_after_the_cooldown_confirms_throttling() {
        let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
        crate::utils::backend_pacer::SCAN_TALLY
            .scope(std::sync::Arc::clone(&tally), async {
                let addr = test_net(211);
                let pacer = ProbePacer::new(fast_backoff());
                register(&[addr], &pacer);
                let mut runs = 0;
                let started = Instant::now();
                let outcome = retry_resets(addr, error_run::<u8>, || {
                    runs += 1;
                    let first = runs == 1;
                    async move {
                        // The connection of each run waits for its turn.
                        for_addr(addr).expect("registered").wait_turn().await;
                        if first { Err(reset()) } else { Ok(7) }
                    }
                })
                .await;
                assert_eq!(outcome.expect("answered"), 7);
                assert_eq!(runs, 2);
                assert!(started.elapsed() >= Duration::from_millis(25));
                assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
                assert_eq!(pacer.interval(), Duration::from_millis(10));
                assert!(
                    pacer
                        .warning(&tally)
                        .unwrap()
                        .contains("1 reset probe(s) run again")
                );

                // On a throttling backend a probe is run again until its last
                // attempt, each burst slowing the pace once more.
                let mut runs = 0;
                let outcome = retry_resets(addr, error_run::<u8>, || {
                    runs += 1;
                    std::future::ready(Err(reset()))
                })
                .await;
                assert!(outcome.is_err());
                assert_eq!(runs, MAX_RESET_ATTEMPTS);
                assert_eq!(pacer.interval(), Duration::from_millis(20));
                assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
            })
            .await;
    }

    /// Probes reset in one burst are run again after the same cooldown.
    /// When one of them is answered first and another is reset again, the
    /// round is run again at the slowest pace; a retry reset there too shows
    /// the server resets that hello itself (google.com resets one protocol
    /// probe and answers the others): the throttling verdict the first
    /// answer set is withdrawn instead of pacing the whole scan.
    #[test]
    fn a_retry_reset_again_at_the_slowest_pace_withdraws_throttling() {
        let pacer = ProbePacer::new(fast_backoff());
        let start = pacer.reset_generation();
        assert_eq!(pacer.probe_reset(start, 0), ResetAction::Retry);
        assert_eq!(pacer.probe_reset(start, 0), ResetAction::Retry);
        let round = pacer.reset_generation();
        pacer.reset_probe_settled(true);
        assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
        // Reset again while the pace is below the slowest: contested.
        assert_eq!(pacer.probe_reset(round, 1), ResetAction::Retry);
        assert_eq!(pacer.verdict(), ResetVerdict::Unknown);
        assert_eq!(pacer.interval(), Duration::from_millis(20));
        let slowest = pacer.reset_generation();
        assert!(slowest > round);
        // A retry queued before the contest ran in the burst that caused
        // it: its reset is retried and settles nothing.
        assert_eq!(pacer.probe_reset(round, 1), ResetAction::Retry);
        assert_eq!(pacer.verdict(), ResetVerdict::Unknown);
        // Another probe of the slowest round is answered, and the contested
        // probe is reset again there: the server resets that hello itself.
        pacer.reset_probe_settled(true);
        assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
        assert_eq!(pacer.probe_reset(slowest, 2), ResetAction::Answer);
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        assert!(!pacer.throttled());
        assert_eq!(pacer.warning(&ScanTally::default()), None);
        // Resets are answers from then on.
        assert_eq!(
            pacer.probe_reset(pacer.reset_generation(), 0),
            ResetAction::Answer
        );
    }

    /// The contested probe reset first in the slowest round settles the
    /// verdict as the server's answer at once.
    #[test]
    fn a_contested_retry_reset_first_at_the_slowest_pace_is_the_answer() {
        let pacer = ProbePacer::new(fast_backoff());
        assert_eq!(pacer.probe_reset(0, 0), ResetAction::Retry);
        let round = pacer.reset_generation();
        pacer.reset_probe_settled(true);
        assert_eq!(pacer.probe_reset(round, 1), ResetAction::Retry);
        assert_eq!(
            pacer.probe_reset(pacer.reset_generation(), 2),
            ResetAction::Answer
        );
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        assert!(!pacer.throttled());
    }

    /// A limiter slower than the pace the retries resumed at (one connection
    /// a second, retries 250 ms apart) lets the first retry of a round
    /// through and resets the next: run again at the slowest pace, the
    /// contested probe is answered and the backend stays throttling, its
    /// pace at the slowest, instead of every later reset being taken for the
    /// server's answer.
    #[test]
    fn a_slow_limiter_contested_round_keeps_throttling() {
        let pacer = ProbePacer::new(fast_backoff());
        assert_eq!(pacer.probe_reset(0, 0), ResetAction::Retry);
        let round = pacer.reset_generation();
        pacer.reset_probe_settled(true);
        assert_eq!(pacer.probe_reset(round, 1), ResetAction::Retry);
        pacer.reset_probe_settled(true);
        assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
        assert_eq!(pacer.interval(), Duration::from_millis(20));
        assert!(pacer.throttled());
        assert!(
            pacer
                .warning(&ScanTally::throttled())
                .is_some_and(|warning| warning.contains("20 ms")),
            "{:?}",
            pacer.warning(&ScanTally::throttled())
        );
    }

    /// A retry of the round that showed throttling reset again on its last
    /// attempt is not contested: it gets its reset as the answer, and the
    /// verdict is withdrawn as before.
    #[test]
    fn a_last_attempt_reset_again_in_the_throttle_round_withdraws() {
        let pacer = ProbePacer::new(fast_backoff());
        assert_eq!(pacer.probe_reset(0, 0), ResetAction::Retry);
        let round = pacer.reset_generation();
        pacer.reset_probe_settled(true);
        assert_eq!(
            pacer.probe_reset(round, MAX_RESET_ATTEMPTS - 1),
            ResetAction::Answer
        );
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
    }

    /// A server that resets the same probe after the cooldown resets it
    /// itself: one cooldown, then every reset is an answer at once.
    #[tokio::test]
    async fn a_probe_reset_again_after_the_cooldown_is_the_answer() {
        let addr = test_net(212);
        let pacer = ProbePacer::new(fast_backoff());
        register(&[addr], &pacer);
        let mut runs = 0;
        let outcome = retry_resets(addr, error_run::<()>, || {
            runs += 1;
            std::future::ready(Err(reset()))
        })
        .await;
        assert!(outcome.is_err());
        assert_eq!(runs, 2);
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        assert!(!pacer.throttled());

        let mut runs = 0;
        let started = Instant::now();
        let outcome = retry_resets(addr, error_run::<()>, || {
            runs += 1;
            std::future::ready(Err(reset()))
        })
        .await;
        assert!(outcome.is_err());
        assert_eq!(runs, 1);
        assert!(started.elapsed() < Duration::from_millis(25));
        assert_eq!(pacer.warning(&ScanTally::default()), None);
    }

    /// A rerun that fails otherwise (a timeout) shows no answer either.
    #[test]
    fn a_rerun_that_fails_shows_no_throttling() {
        let addr = test_net(213);
        let pacer = ProbePacer::new(fast_backoff());
        register(&[addr], &pacer);
        let mut runs = ResetRetry::new(addr);
        assert!(runs.again(ProbeRun::Reset));
        // A probe of the same burst only waits for the pause.
        let mut other = ResetRetry {
            pacer: Some(pacer.clone()),
            generation: 0,
            attempt: 0,
        };
        assert!(other.again(ProbeRun::Reset));
        assert!(!runs.again(ProbeRun::Failed));
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        // Settled verdicts are kept.
        pacer.reset_probe_settled(true);
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        assert!(!pacer.connections_opened());
        pacer.connection_opened();
        assert!(pacer.connections_opened());
        assert!(!ResetRetry::new(test_net(214)).again(ProbeRun::Reset));
    }

    /// A limiter that refuses connections (SYNs) past its rate: a refused
    /// connection after taken ones is opened again after the cooldown, and
    /// one accepted then shows throttling; a port still closed after the
    /// cooldown is closed.
    #[tokio::test]
    async fn a_connection_refused_after_taken_ones_is_opened_again() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");
        // A cooldown that leaves time to reopen the port once the refusal
        // is seen.
        let pacer = ProbePacer::new(RateLimitBackoff {
            cooldown: Duration::from_millis(500),
            ..fast_backoff()
        });
        register(&[addr], &pacer);
        let timeout = crate::utils::test_support::refusal_timeout(Duration::from_secs(1));
        let connect = || crate::utils::network::connect_with_timeout(addr, timeout, None);
        connect().await.expect("first connection is taken");
        assert!(pacer.connections_opened());
        drop(listener);

        // The port opens again during the cooldown that follows the refusal
        // (Winsock retries a refused SYN for two seconds, so a port reopened
        // on a timer would take the first attempt itself).
        let refusals = pacer.clone();
        let generation = refusals.reset_generation();
        let reopened = tokio::spawn(async move {
            while refusals.reset_generation() == generation {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let listener = tokio::net::TcpListener::bind(addr).await.expect("rebind");
            let _accepted = listener.accept().await.expect("accept");
        });
        connect()
            .await
            .expect("the refused connection is opened again");
        reopened.await.expect("listener task");
        assert_eq!(pacer.verdict(), ResetVerdict::Throttling);

        // A port that stays closed stays refused, after one cooldown.
        let pacer = ProbePacer::new(fast_backoff());
        register(&[addr], &pacer);
        pacer.connection_opened();
        let error = connect().await.expect_err("closed port");
        assert!(
            matches!(error, crate::TlsError::ConnectionRefused { .. }),
            "{error}"
        );
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
    }

    /// One STARTTLS session as `negotiate_starttls_paced` opens it (every
    /// connection waits for its turn), against a server whose `refuses`
    /// decides each session offered. Returns whether the server took it.
    async fn paced_session(pacer: &ProbePacer, refuses: &mut dyn FnMut() -> bool) -> bool {
        let mut retried_now = false;
        loop {
            pacer.wait_turn().await;
            let generation = pacer.session_generation();
            let refused = refuses();
            if retried_now {
                pacer.quick_retry_settled(!refused);
            }
            if !refused {
                pacer.session_taken();
                return true;
            }
            let refusal = if retried_now {
                pacer.session_refused_again(generation)
            } else {
                pacer.session_refused(generation)
            };
            retried_now = refusal == SessionRefusal::RetryNow;
            if matches!(
                refusal,
                SessionRefusal::Blocked | SessionRefusal::NotThrottling
            ) {
                return false;
            }
        }
    }

    fn logs_of(logs: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>) -> String {
        String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs")
    }

    /// Regression (an SMTP front answering `454` to every fifth STARTTLS,
    /// whatever the rate): every refusal paused all connections for the
    /// cooldown and slowed the pace, down to one connection every 2 s, so a
    /// default scan took over 25 minutes. Refusals that keep coming at the
    /// same share of sessions after the pace was raised do not depend on
    /// the rate: once a session retried at once is taken, later refusals
    /// are retried at once without raising the pace, which a recovery
    /// window then halves.
    #[tokio::test(start_paused = true)]
    async fn refusals_that_do_not_depend_on_the_rate_stop_slowing_the_scan() {
        let pacer = ProbePacer::new(RateLimitBackoff::default());
        let mut offered = 0_usize;
        let mut every_fifth = || {
            offered += 1;
            offered.is_multiple_of(5)
        };
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let started = Instant::now();
        for _ in 0..200 {
            assert!(paced_session(&pacer, &mut every_fifth).await);
        }
        let elapsed = started.elapsed();
        drop(guard);
        let logs = logs_of(&logs);
        // The pace the refusals built (500 ms) stays until a recovery
        // window halves it, then goes (below the 250 ms initial interval).
        assert!(elapsed < Duration::from_secs(75), "{elapsed:?}\n{logs}");
        assert_eq!(pacer.interval(), Duration::ZERO);
        assert!(!pacer.sessions_blocked());
        assert!(logs.contains("backend.refusals.rate_independent"), "{logs}");
        assert!(
            logs.contains("backend.sessions_refused.retry_now"),
            "{logs}"
        );
        let warning = pacer.warning(&ScanTally::throttled()).expect("throttled");
        assert!(
            warning.contains("paced down to one every 250 ms (lifted since)"),
            "{warning}"
        );
    }

    /// A server that takes at most ten sessions every ten seconds (Postfix's
    /// per-client rate limits) does depend on the rate: a session retried at
    /// once is refused again, so the pace goes on rising until the server
    /// takes every session, and the client is never blocked. A recovery
    /// window later the pace is tried faster again, and slowed once more
    /// when refusals come back.
    #[tokio::test(start_paused = true)]
    async fn a_session_rate_limit_is_still_paced_and_never_blocks() {
        let pacer = ProbePacer::new(RateLimitBackoff::default());
        let mut taken = std::collections::VecDeque::<Instant>::new();
        let mut limiter = || {
            let now = Instant::now();
            while taken
                .front()
                .is_some_and(|start| now - *start >= Duration::from_secs(10))
            {
                taken.pop_front();
            }
            let refused = taken.len() >= 10;
            if !refused {
                taken.push_back(now);
            }
            refused
        };
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let started = Instant::now();
        for _ in 0..200 {
            assert!(paced_session(&pacer, &mut limiter).await, "blocked");
        }
        let elapsed = started.elapsed();
        drop(guard);
        let logs = logs_of(&logs);
        assert!(!pacer.sessions_blocked());
        assert!(logs.contains("backend.refusals.rate_dependent"), "{logs}");
        assert!(logs.contains("backend.pace.recovered"), "{logs}");
        assert!(
            !logs.contains("backend.refusals.rate_independent"),
            "{logs}"
        );
        // The server's rate: ten sessions every ten seconds.
        assert!(elapsed >= Duration::from_secs(190), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(300), "{elapsed:?}\n{logs}");
    }

    /// Regression: a fixed-window limiter (nine sessions per ten-second
    /// window) takes the session retried at once after the refusal that
    /// closes a window, since the retry lands in the next one. That marked
    /// its refusals rate-independent and dropped the pace built so far to
    /// none, so the next sessions went at full speed into the limiter, which
    /// blocks a client it already had to refuse that then opens five
    /// sessions within a second (a burst is what gets a scanner blocked by
    /// fastmail's MX). The pace now stays, and only the recovery window
    /// brings it down.
    #[tokio::test(start_paused = true)]
    async fn a_quick_retry_taken_by_a_window_limiter_keeps_the_pace() {
        let pacer = ProbePacer::new(RateLimitBackoff::default());
        let origin = Instant::now();
        // (window index, sessions taken), the refusals, the latest session
        // starts and the block.
        let mut window = (0_u128, 0_usize);
        let mut refusals = 0_usize;
        let mut starts = std::collections::VecDeque::<Instant>::new();
        let mut blocked = false;
        let mut limiter = || {
            let now = Instant::now();
            starts.push_back(now);
            while starts
                .front()
                .is_some_and(|start| now - *start >= Duration::from_secs(1))
            {
                starts.pop_front();
            }
            blocked |= refusals > 0 && starts.len() >= 5;
            let index = (now - origin).as_millis() / 10_000;
            if window.0 != index {
                window = (index, 0);
            }
            let refused = blocked || window.1 >= 9;
            if refused {
                refusals += 1;
            } else {
                window.1 += 1;
            }
            refused
        };
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        for _ in 0..200 {
            assert!(paced_session(&pacer, &mut limiter).await, "blocked");
        }
        drop(guard);
        let logs = logs_of(&logs);
        assert!(logs.contains("backend.refusals.rate_independent"), "{logs}");
        assert!(!pacer.sessions_blocked());
        // The limiter's rate: nine sessions every ten seconds.
        assert!(
            origin.elapsed() < Duration::from_secs(250),
            "{:?}",
            origin.elapsed()
        );
    }

    /// A retry refused on a backend whose refusals proved rate-independent
    /// may be its share of refusals: the retried session goes through the
    /// cooldown, but later refusals are still retried at once until the
    /// server refuses more retries than it takes. Confirming the refusals
    /// rate-independent keeps a pace that connection resets proved.
    #[tokio::test]
    async fn retries_refused_more_often_than_taken_end_the_rate_independence() {
        let pacer = ProbePacer::new(fast_backoff());
        pacer.set_verdict(ResetVerdict::Throttling);
        pacer.slow_down();
        for _ in 0..4 {
            pacer.session_taken();
        }
        assert!(!pacer.refusals_retry_now(1));
        pacer.slow_down_sessions();
        for _ in 0..4 {
            pacer.session_taken();
        }
        assert!(pacer.refusals_retry_now(1));
        pacer.quick_retry_settled(true);
        let paced = pacer.interval();
        assert!(!paced.is_zero());
        assert_eq!(pacer.slow_down_sessions(), paced);

        pacer.session_taken();
        let refused = pacer.session_refused(pacer.session_generation());
        assert_eq!(refused, SessionRefusal::RetryNow);
        pacer.quick_retry_settled(false);
        let refused = pacer.session_refused_again(pacer.session_generation());
        assert_eq!(refused, SessionRefusal::Retry);
        pacer.wait_turn().await;
        pacer.session_taken();
        let refused = pacer.session_refused(pacer.session_generation());
        assert_eq!(refused, SessionRefusal::RetryNow);
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        pacer.quick_retry_settled(false);
        drop(guard);
        assert!(logs_of(&logs).contains("backend.refusals.rate_dependent"));
        pacer.session_taken();
        let refused = pacer.session_refused(pacer.session_generation());
        assert_eq!(refused, SessionRefusal::Retry);
    }

    /// Regression: the scan warning followed the slowest pace the backend
    /// ever had, so a scan that started after another scan's throttling had
    /// been lifted (overlapping API jobs, mass-scan targets on one backend)
    /// was told its connections were paced although none of them waited.
    #[tokio::test(start_paused = true)]
    async fn a_pace_lifted_before_a_scan_is_not_its_warning() {
        let pacer = ProbePacer::new(RateLimitBackoff::default());
        let first = Arc::new(ScanTally::default());
        let throttled = pacer.clone();
        SCAN_TALLY
            .scope(Arc::clone(&first), async move {
                throttled.slow_down_sessions();
                throttled.wait_turn().await;
                throttled.wait_turn().await;
                tokio::time::sleep(Duration::from_secs(60)).await;
                throttled.wait_turn().await;
            })
            .await;
        assert_eq!(pacer.interval(), Duration::ZERO);
        let later = Arc::new(ScanTally::default());
        let unpaced = pacer.clone();
        SCAN_TALLY
            .scope(Arc::clone(&later), async move {
                unpaced.wait_turn().await;
            })
            .await;
        assert_eq!(pacer.warning(&later), None);
        let warning = pacer.warning(&first).expect("the first scan was paced");
        assert!(warning.contains("(lifted since)"), "{warning}");
        // Refusals the cipher enumeration settled are the scan's throttling.
        let settled = Arc::new(ScanTally::default());
        let refused = pacer.clone();
        SCAN_TALLY
            .scope(Arc::clone(&settled), async move {
                refused.refusals_retry_now(1);
            })
            .await;
        assert!(pacer.warning(&settled).is_some());
    }

    /// Regression: the recovery window ran from the start of a pause, so
    /// the rate-window pause (60 s, as long as the window) ended with the
    /// pace halved: the next connection undid the slow-down of a server
    /// that had just refused a session after a cooldown, with no connection
    /// in between to show the pace was low enough.
    #[tokio::test(start_paused = true)]
    async fn a_pause_is_not_a_recovery_window() {
        let pacer = ProbePacer::new(RateLimitBackoff::default());
        pacer.session_taken();
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        pacer.wait_turn().await;
        assert_eq!(
            pacer.session_refused(pacer.session_generation()),
            SessionRefusal::Retry
        );
        let paced = pacer.interval();
        assert_eq!(paced, Duration::from_millis(500));
        pacer.wait_turn().await;
        pacer.session_taken();
        pacer.wait_turn().await;
        assert_eq!(pacer.interval(), paced);
        tokio::time::sleep(Duration::from_secs(60)).await;
        pacer.wait_turn().await;
        assert_eq!(pacer.interval(), Duration::from_millis(250));
    }

    /// Regression: the pace never came back down, so one limiter episode
    /// early in a long scan slowed the rest of it. Each recovery window
    /// without throttling halves the pace (a block in force holds it),
    /// down to none below the initial interval; the scan warning still
    /// names the slowest pace.
    #[tokio::test(start_paused = true)]
    async fn the_pace_halves_after_each_recovery_window_without_throttling() {
        let pacer = ProbePacer::new(RateLimitBackoff::default());
        for _ in 0..4 {
            pacer.slow_down_sessions();
        }
        pacer.wait_turn().await;
        assert_eq!(pacer.interval(), Duration::from_secs(2));
        tokio::time::sleep(Duration::from_secs(59)).await;
        pacer.wait_turn().await;
        assert_eq!(pacer.interval(), Duration::from_secs(2));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        pacer.wait_turn().await;
        drop(guard);
        assert_eq!(pacer.interval(), Duration::from_secs(1));
        assert!(logs_of(&logs).contains("backend.pace.recovered"));
        let warning = pacer.warning(&ScanTally::default()).expect("throttled");
        assert!(warning.contains("(now one every 1000 ms)"), "{warning}");

        pacer.set_sessions_blocked(true);
        tokio::time::sleep(Duration::from_secs(60)).await;
        pacer.wait_turn().await;
        assert_eq!(pacer.interval(), Duration::from_secs(1));
        // A block the server lifts starts a recovery window, as a pause
        // does: neither shows the pace is low enough.
        pacer.session_taken();
        pacer.wait_turn().await;
        assert_eq!(pacer.interval(), Duration::from_secs(1));
        for expected in [500, 250, 0] {
            tokio::time::sleep(Duration::from_secs(60)).await;
            pacer.wait_turn().await;
            assert_eq!(pacer.interval(), Duration::from_millis(expected));
        }
        assert!(pacer.throttled());
        let warning = pacer.warning(&ScanTally::throttled()).expect("throttled");
        assert!(
            warning.contains("paced down to one every 2000 ms (lifted since)"),
            "{warning}"
        );
    }

    #[test]
    fn a_block_found_while_one_is_in_force_keeps_it_and_counts_the_refusals() {
        let pacer = ProbePacer::new(fast_backoff());
        pacer.refusals_blocked(2);
        let first = pacer.lock().block.as_ref().map(|block| block.retry_at);
        pacer.refusals_blocked(3);
        assert!(pacer.refuses_sessions());
        assert_eq!(
            pacer.lock().block.as_ref().map(|block| block.retry_at),
            first
        );
        assert_eq!(pacer.refused_sessions(), 5);
    }

    #[test]
    fn a_taken_session_with_no_quick_retry_pending_changes_nothing() {
        let pacer = ProbePacer::new(fast_backoff());
        pacer.quick_retry_settled(true);
        let state = pacer.lock();
        assert!(!state.rate_independent);
        assert_eq!(state.quick_retries, (0, 0));
        assert_eq!(state.interval, Duration::ZERO);
    }
}
