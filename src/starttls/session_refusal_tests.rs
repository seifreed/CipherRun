//! STARTTLS sessions a mail server turns away before the ClientHello (a
//! per-client session limit answering `421`, a block after too many
//! sessions) against a local fake with a greeting pause, in every phase that
//! connects through `connect_with_starttls` / `negotiate_starttls_paced`.

use crate::utils::backend_pacer::{self, ProbePacer, RateLimitBackoff};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone, Copy)]
struct FakeMxConfig {
    greet_pause: Duration,
    /// Sessions held at once per client; the next one gets a `421`.
    session_limit: usize,
    /// How long a taken session stays open after `220 Ready`.
    hold: Duration,
    /// Taken sessions after which the client is blocked (once).
    block_after: Option<usize>,
    /// How long the block lasts (`None`: for good).
    block_for: Option<Duration>,
    /// STARTTLS commands (counted from 1) answered `454`, whatever the rate.
    refuse: Option<fn(usize) -> bool>,
}

struct FakeMx {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    taken: Arc<AtomicUsize>,
}

async fn spawn_fake_mx(config: FakeMxConfig) -> FakeMx {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let taken = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let blocked = Arc::new(AtomicBool::new(false));
    let starttls = Arc::new(AtomicUsize::new(0));
    let (accepted_count, taken_count) = (Arc::clone(&accepted), Arc::clone(&taken));
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            accepted_count.fetch_add(1, Ordering::SeqCst);
            let (taken, active, blocked, starttls) = (
                Arc::clone(&taken_count),
                Arc::clone(&active),
                Arc::clone(&blocked),
                Arc::clone(&starttls),
            );
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                if blocked.load(Ordering::SeqCst) {
                    // fastmail: the block reply comes after a long pause.
                    tokio::time::sleep(config.greet_pause).await;
                    let reply = b"421 4.7.0 Client host [127.0.0.1] blocked using internal list; Too many timeouts\r\n";
                    let _ignored = write.write_all(reply).await;
                    return;
                }
                if active.fetch_add(1, Ordering::SeqCst) >= config.session_limit {
                    active.fetch_sub(1, Ordering::SeqCst);
                    let reply =
                        b"421 4.7.0 mx.example.com Error: too many connections from 127.0.0.1\r\n";
                    let _ignored = write.write_all(reply).await;
                    return;
                }
                tokio::time::sleep(config.greet_pause).await;
                let mut lines = BufReader::new(read).lines();
                let greeted = write.write_all(b"220 mx.example.com ESMTP\r\n").await;
                while greeted.is_ok()
                    && let Ok(Some(line)) = lines.next_line().await
                {
                    let command = line.to_ascii_uppercase();
                    if command.starts_with("EHLO") {
                        let reply = b"250-mx.example.com\r\n250 STARTTLS\r\n";
                        if write.write_all(reply).await.is_err() {
                            break;
                        }
                    } else if command == "STARTTLS" {
                        let offered = starttls.fetch_add(1, Ordering::SeqCst) + 1;
                        if config.refuse.is_some_and(|refuse| refuse(offered)) {
                            let _ignored =
                                write.write_all(b"454 4.7.0 TLS not available\r\n").await;
                            break;
                        }
                        if write.write_all(b"220 2.0.0 Ready\r\n").await.is_ok() {
                            let sessions = taken.fetch_add(1, Ordering::SeqCst) + 1;
                            if config.block_after == Some(sessions)
                                && !blocked.swap(true, Ordering::SeqCst)
                                && let Some(duration) = config.block_for
                            {
                                let blocked = Arc::clone(&blocked);
                                tokio::spawn(async move {
                                    tokio::time::sleep(duration).await;
                                    blocked.store(false, Ordering::SeqCst);
                                });
                            }
                            tokio::time::sleep(config.hold).await;
                        }
                        break;
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    FakeMx {
        addr,
        accepted,
        taken,
    }
}

fn fast_backoff() -> RateLimitBackoff {
    RateLimitBackoff {
        cooldown: Duration::from_millis(150),
        initial_interval: Duration::from_millis(20),
        max_interval: Duration::from_millis(40),
        rate_window: Duration::from_millis(300),
        block_cooldown: Duration::from_secs(30),
        max_block_cooldown: Duration::from_secs(60),
        recovery_window: Duration::from_secs(60),
    }
}

fn paced(addr: SocketAddr) -> ProbePacer {
    paced_with(addr, fast_backoff())
}

fn paced_with(addr: SocketAddr, backoff: RateLimitBackoff) -> ProbePacer {
    let pacer = ProbePacer::new(backoff);
    backend_pacer::register(&[addr], &pacer);
    pacer
}

async fn starttls_session(addr: SocketAddr) -> crate::Result<tokio::net::TcpStream> {
    crate::utils::network::connect_with_starttls(
        addr,
        Duration::from_secs(2),
        Some(crate::starttls::StarttlsProtocol::SMTP),
        "scanner.example.com",
        false,
    )
    .await
}

/// Regression (fastmail-like MX): a feature or vulnerability probe whose
/// session the server turned away with `421` past its per-client session
/// limit failed and became an inconclusive (or negative) verdict. Once the
/// server has taken a session of the scan, the refusal is throttling: the
/// session is opened again after the shared pause and the probe goes on.
#[tokio::test]
async fn a_session_turned_away_for_the_session_limit_is_opened_again() {
    let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
    crate::utils::backend_pacer::SCAN_TALLY
        .scope(std::sync::Arc::clone(&tally), async {
            let mx = spawn_fake_mx(FakeMxConfig {
                greet_pause: Duration::from_millis(50),
                session_limit: 1,
                hold: Duration::from_millis(300),
                block_after: None,
                block_for: None,
                refuse: None,
            })
            .await;
            let pacer = paced(mx.addr);

            let first = starttls_session(mx.addr)
                .await
                .expect("first session taken");
            let (logs, guard) = crate::test_tracing::capture_json_logs();
            let second = starttls_session(mx.addr).await;
            drop(guard);
            let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8");

            assert!(second.is_ok(), "{second:?}\n{logs}");
            drop(first);
            assert_eq!(mx.taken.load(Ordering::SeqCst), 2);
            assert!(pacer.refused_sessions() >= 1);
            assert!(!pacer.sessions_blocked());
            assert!(logs.contains("starttls.session_refused.retry"), "{logs}");
            assert!(logs.contains("backend.sessions_refused"), "{logs}");
            let warning = pacer.warning(&tally).expect("throttling is reported");
            assert!(warning.contains("throttled this client"), "{warning}");
        })
        .await;
}

/// A server that keeps turning sessions away after the cooldown and its rate
/// window blocks the client: the probe fails with the block, not with a
/// verdict, and no later connection of the scan reaches the server.
#[tokio::test]
async fn a_blocked_client_stops_connecting_and_reports_the_block() {
    let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
    crate::utils::backend_pacer::SCAN_TALLY
        .scope(std::sync::Arc::clone(&tally), async {
            let mx = spawn_fake_mx(FakeMxConfig {
                greet_pause: Duration::from_millis(20),
                session_limit: usize::MAX,
                hold: Duration::ZERO,
                block_after: Some(1),
                block_for: None,
                refuse: None,
            })
            .await;
            let pacer = paced(mx.addr);
            starttls_session(mx.addr)
                .await
                .expect("first session taken");

            let error = starttls_session(mx.addr).await.expect_err("blocked");
            assert!(backend_pacer::is_sessions_blocked(&error), "{error}");
            assert!(
                error.to_string().contains("blocked using internal list"),
                "{error}"
            );
            assert!(pacer.sessions_blocked());
            // The refused session, after the cooldown, after the rate window.
            let accepted = mx.accepted.load(Ordering::SeqCst);
            assert_eq!(accepted, 4);

            let started = tokio::time::Instant::now();
            let error = starttls_session(mx.addr).await.expect_err("still blocked");
            assert!(backend_pacer::is_sessions_blocked(&error), "{error}");
            assert!(started.elapsed() < Duration::from_millis(100));
            assert_eq!(mx.accepted.load(Ordering::SeqCst), accepted);
            let warning = pacer.warning(&tally).expect("the block is reported");
            assert!(warning.contains("stopped accepting sessions"), "{warning}");
        })
        .await;
}

/// Regression (API server, many domains behind one MX): the block stayed in
/// force as long as any scan held the backend's pacer, so overlapping jobs
/// inherited it and never connected again. A block cools down: then one
/// connection, whichever scan opens it, probes the server; a refusal waits
/// twice as long, and a session the server takes lifts the block.
#[tokio::test]
async fn a_block_cools_down_and_one_control_probe_lifts_it() {
    let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
    crate::utils::backend_pacer::SCAN_TALLY
        .scope(std::sync::Arc::clone(&tally), async {
            let mx = spawn_fake_mx(FakeMxConfig {
                greet_pause: Duration::from_millis(20),
                session_limit: usize::MAX,
                hold: Duration::ZERO,
                block_after: Some(1),
                block_for: Some(Duration::from_millis(1500)),
                refuse: None,
            })
            .await;
            let pacer = paced_with(
                mx.addr,
                RateLimitBackoff {
                    block_cooldown: Duration::from_millis(300),
                    max_block_cooldown: Duration::from_millis(600),
                    ..fast_backoff()
                },
            );
            starttls_session(mx.addr)
                .await
                .expect("first session taken");
            let error = starttls_session(mx.addr).await.expect_err("blocked");
            assert!(backend_pacer::is_sessions_blocked(&error), "{error}");
            let accepted = mx.accepted.load(Ordering::SeqCst);

            // Cooling down: nothing reaches the server.
            let error = starttls_session(mx.addr).await.expect_err("cooling down");
            assert!(backend_pacer::is_sessions_blocked(&error), "{error}");
            assert_eq!(mx.accepted.load(Ordering::SeqCst), accepted);

            // Cooled down while the server still blocks: of several concurrent
            // sessions only one connects, and its refusal re-arms the block.
            tokio::time::sleep(Duration::from_millis(350)).await;
            let (logs, guard) = crate::test_tracing::capture_json_logs();
            let sessions =
                futures::future::join_all((0..4).map(|_| starttls_session(mx.addr))).await;
            drop(guard);
            let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8");
            assert!(sessions.iter().all(Result::is_err), "{logs}");
            assert_eq!(mx.accepted.load(Ordering::SeqCst), accepted + 1, "{logs}");
            assert!(logs.contains("backend.block.control_probe"), "{logs}");
            assert!(logs.contains("backend.block.rearmed"), "{logs}");
            assert!(pacer.sessions_blocked());

            // The server has lifted its block when the longer cooldown is over: the
            // control probe gets a session and the block is gone for every scan.
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let (logs, guard) = crate::test_tracing::capture_json_logs();
            let session = starttls_session(mx.addr).await;
            drop(guard);
            let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8");
            assert!(session.is_ok(), "{session:?}\n{logs}");
            assert!(logs.contains("backend.block.lifted"), "{logs}");
            assert!(!pacer.sessions_blocked());
            starttls_session(mx.addr)
                .await
                .expect("sessions resume after the block");
            let warning = pacer
                .warning(&tally)
                .expect("the earlier block is reported");
            assert!(
                warning.contains("blocked sessions from this client for a while"),
                "{warning}"
            );
        })
        .await;
}

/// A direct caller that connected itself gets the same treatment: the block
/// discovered by another phase fails its negotiation at once.
#[tokio::test]
async fn a_negotiation_on_a_blocked_backend_fails_without_a_session() {
    let mx = spawn_fake_mx(FakeMxConfig {
        greet_pause: Duration::ZERO,
        session_limit: usize::MAX,
        hold: Duration::ZERO,
        block_after: None,
        block_for: None,
        refuse: None,
    })
    .await;
    let mut stream = tokio::net::TcpStream::connect(mx.addr)
        .await
        .expect("connect");
    let pacer = paced(mx.addr);
    pacer.set_sessions_blocked(true);
    let negotiator = crate::starttls::protocols::get_negotiator(
        crate::starttls::StarttlsProtocol::SMTP,
        "scanner.example.com".to_string(),
        false,
    );
    let error = crate::starttls::protocols::negotiate_starttls_paced(
        mx.addr,
        negotiator.as_ref(),
        &mut stream,
        Duration::from_secs(1),
    )
    .await
    .expect_err("blocked");
    assert!(backend_pacer::is_sessions_blocked(&error), "{error}");
    assert_eq!(mx.taken.load(Ordering::SeqCst), 0);
}

/// Before the server has taken any session of the scan, its refusal is its
/// answer (a server that turns every client away), returned as it is.
#[tokio::test]
async fn a_refusal_before_any_taken_session_is_the_servers_answer() {
    let mx = spawn_fake_mx(FakeMxConfig {
        greet_pause: Duration::ZERO,
        session_limit: 0,
        hold: Duration::ZERO,
        block_after: None,
        block_for: None,
        refuse: None,
    })
    .await;
    let pacer = paced(mx.addr);

    let error = starttls_session(mx.addr).await.expect_err("refused");
    assert!(!backend_pacer::is_sessions_blocked(&error), "{error}");
    assert!(
        error.to_string().contains("too many connections"),
        "{error}"
    );
    assert_eq!(mx.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(pacer.refused_sessions(), 0);
    assert_eq!(pacer.warning(&Default::default()), None);
}

/// Without a scan holding a pacer for the address, the negotiation is the
/// plain one.
#[tokio::test]
async fn without_a_pacer_a_refusal_fails_the_session() {
    let mx = spawn_fake_mx(FakeMxConfig {
        greet_pause: Duration::ZERO,
        session_limit: 0,
        hold: Duration::ZERO,
        block_after: None,
        block_for: None,
        refuse: None,
    })
    .await;
    let error = starttls_session(mx.addr).await.expect_err("refused");
    assert!(
        error.to_string().contains("too many connections"),
        "{error}"
    );
}

/// Regression (an SMTP front answering `454` to every fifth STARTTLS,
/// whatever the rate): each refusal paused every connection for the
/// cooldown and slowed the pace further. Once the refusals came at the same
/// share of sessions at a slower pace, a session retried at once is taken:
/// later refusals are retried at once without raising the pace.
#[tokio::test]
async fn refusals_that_do_not_depend_on_the_rate_are_retried_at_once() {
    let mx = spawn_fake_mx(FakeMxConfig {
        greet_pause: Duration::ZERO,
        session_limit: usize::MAX,
        hold: Duration::ZERO,
        block_after: None,
        block_for: None,
        // A fifth of the sessions, and once the retry of a refused one.
        refuse: Some(|offered| offered.is_multiple_of(5) || offered == 21),
    })
    .await;
    let pacer = paced_with(
        mx.addr,
        RateLimitBackoff {
            cooldown: Duration::from_secs(1),
            rate_window: Duration::from_secs(2),
            ..fast_backoff()
        },
    );
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let started = tokio::time::Instant::now();
    for _ in 0..40 {
        drop(starttls_session(mx.addr).await.expect("session taken"));
    }
    let elapsed = started.elapsed();
    drop(guard);
    let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8");

    // Two cooldowns; before, each of the ten refusals cost one.
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}\n{logs}");
    assert_eq!(mx.taken.load(Ordering::SeqCst), 40);
    // The pace the refusals built stays (a window limiter also takes a
    // retry after its window rolls over); the refused retry waited for a
    // cooldown but did not slow it again.
    assert!(!pacer.interval().is_zero());
    assert!(!pacer.sessions_blocked());
    assert!(logs.contains("backend.refusals.rate_independent"), "{logs}");
    // The refused retry waited for one more cooldown.
    assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
}
