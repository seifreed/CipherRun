use super::super::test_support::make_cipher;
use super::*;
use crate::utils::network::Target;

#[test]
fn recovered_network_errors_emit_an_info_event() {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();

    crate::test_tracing::with_subscriber(subscriber, || {
        CipherTester::log_recovered_network_errors(2);
    });
}

#[test]
fn prepare_cipher_batch_disables_pool_when_target_has_no_addresses() {
    let tester = CipherTester::new(Target {
        hostname: "example.test".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    });

    let (ciphers, concurrency, pool) = tester
        .prepare_cipher_batch(Protocol::TLS12)
        .expect("cipher metadata should load without target addresses");

    assert!(!ciphers.is_empty());
    assert!(concurrency > 0);
    assert!(pool.is_none());
}

#[test]
fn prepare_cipher_batch_skips_sslv2_cipher_kinds_a_tls_hello_cannot_carry() {
    let tester = CipherTester::new(Target {
        hostname: "example.test".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    })
    .test_all(true);

    // SSLv2 kinds are 24-bit values (e.g. 0x060040); TLS cipher suites are
    // 16-bit, so none of them can go into this batch.
    let (ciphers, _, _) = tester
        .prepare_cipher_batch(Protocol::SSLv2)
        .expect("cipher metadata should load");

    assert!(ciphers.is_empty(), "{ciphers:?}");
}

#[test]
fn process_batch_errors_separates_success_network_and_other_failures() {
    let ciphers = [
        make_cipher("002F", "TLSv1.2", "AES128-CBC", 128, false, "RSA"),
        make_cipher("0035", "TLSv1.2", "AES256-CBC", 256, false, "RSA"),
        make_cipher("009C", "TLSv1.2", "AES128-GCM", 128, false, "RSA"),
    ];
    let batch = vec![
        (ciphers[0].clone(), Ok((true, Some(12)))),
        (
            ciphers[1].clone(),
            Err(crate::TlsError::Other("network is down".to_string())),
        ),
        (
            ciphers[2].clone(),
            Err(crate::TlsError::Other("handshake rejected".to_string())),
        ),
        (
            ciphers[2].clone(),
            Err(crate::TlsError::ConnectionClosed {
                details: "server closed connection before cipher probe response".to_string(),
            }),
        ),
        (
            ciphers[2].clone(),
            Err(crate::TlsError::ConnectionClosed {
                details: "proxy closed the tunnel".to_string(),
            }),
        ),
        (
            ciphers[1].clone(),
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()),
        ),
    ];
    let mut results = Vec::new();
    let mut retry_queue = Vec::new();
    let mut silent_closes = Vec::new();
    let mut resets = Vec::new();
    let mut refusals = Vec::new();
    let mut failed = Vec::new();

    let (network_errors, other_errors) = CipherTester::process_batch_errors(
        batch,
        Protocol::TLS12,
        &mut results,
        (&mut retry_queue, &mut failed),
        &mut silent_closes,
        (&mut resets, &mut refusals),
    );
    assert_eq!(resets.len(), 1);
    assert!(refusals.is_empty());

    // Only a clean close right after the ClientHello is set aside; any other
    // closed connection stays a failed probe.
    assert_eq!((network_errors, other_errors), (1, 2));
    assert_eq!(
        failed.len(),
        2,
        "kept for a retry at a serial server's pace"
    );
    assert_eq!(silent_closes.len(), 1);
    assert_eq!(results.len(), 1);
    assert!(results[0].supported);
    assert_eq!(results[0].handshake_time_ms, Some(12));
    assert_eq!(retry_queue.len(), 1);
    assert_eq!(retry_queue[0].hexcode, ciphers[1].hexcode);
}

#[tokio::test]
async fn retry_loop_stops_after_the_configured_round_limit() {
    let cipher = make_cipher("002F", "TLSv1.2", "AES128-CBC", 128, false, "RSA");
    let mut cipher_queue = Vec::new();
    let mut retry_queue = vec![cipher];
    let mut retry_round = 3;

    let should_continue = CipherTester::continue_retry_loop_if_needed(
        &mut cipher_queue,
        &mut retry_queue,
        &mut retry_round,
        3,
    )
    .await;

    assert!(!should_continue);
    assert!(cipher_queue.is_empty());
    assert_eq!(retry_queue.len(), 1);
    assert_eq!(retry_round, 3);
}

/// How the fake server answers a hello that does not offer its one suite.
#[derive(Clone, Copy)]
enum UnsharedSuite {
    /// FIN without an alert, as Schannel does.
    Close,
    /// TCP reset.
    Reset,
}

const ACCEPTED_SUITE: u16 = 0xc02f;
const SERVER_HELLO_C02F: &[u8] = &[
    0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0xc0, 0x2f, 0x00,
];

fn offers_accepted_suite(hello: &[u8]) -> bool {
    let Some(&session_len) = hello.get(43) else {
        return false;
    };
    let start = 44 + usize::from(session_len);
    let Some(len) = hello.get(start..start + 2) else {
        return false;
    };
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    hello.get(start + 2..start + 2 + len).is_some_and(|suites| {
        suites
            .as_chunks::<2>()
            .0
            .iter()
            .any(|suite| u16::from_be_bytes(*suite) == ACCEPTED_SUITE)
    })
}

/// A TLS 1.2 server that accepts only ECDHE-RSA-AES128-GCM-SHA256, at most
/// `accept_limit` times, and ends every other hello the `unshared` way.
async fn spawn_single_suite_server(unshared: UnsharedSuite, accept_limit: usize) -> Target {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture should bind");
    let address = listener.local_addr().expect("fixture address");
    tokio::spawn(async move {
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let accepted = accepted.clone();
            tokio::spawn(async move {
                let mut hello = vec![0u8; 4096];
                let Ok(read) = socket.read(&mut hello).await else {
                    return;
                };
                if offers_accepted_suite(&hello[..read])
                    && accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < accept_limit
                {
                    socket
                        .write_all(SERVER_HELLO_C02F)
                        .await
                        .expect("ServerHello should be sent");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    return;
                }
                if matches!(unshared, UnsharedSuite::Reset) {
                    socket.set_zero_linger().expect("linger should be set");
                }
            });
        }
    });
    Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
        .expect("fixture target should be valid")
}

async fn enumerate_tls12_with_logs(tester: &CipherTester) -> (ProtocolCipherSummary, String) {
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let summary = tester
        .test_protocol_ciphers(Protocol::TLS12)
        .await
        .expect("enumeration should complete");
    drop(guard);
    let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
    (summary, logs)
}

fn tls12_probe_count(tester: &CipherTester) -> usize {
    tester
        .prepare_cipher_batch(Protocol::TLS12)
        .expect("cipher metadata should load")
        .0
        .len()
}

#[tokio::test]
async fn silent_closes_on_a_server_that_completes_handshakes_are_refusals() {
    let target = spawn_single_suite_server(UnsharedSuite::Close, usize::MAX).await;
    let tester = CipherTester::new(target).with_connect_timeout(std::time::Duration::from_secs(2));

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.failed_probes, 0, "{logs}");
    let hexcodes: Vec<&str> = summary
        .supported_ciphers
        .iter()
        .map(|cipher| cipher.hexcode.as_str())
        .collect();
    assert_eq!(hexcodes.len(), 1);
    assert!(hexcodes[0].eq_ignore_ascii_case("c02f"));
    assert!(logs.contains("cipher_test.silent_close.refusals"), "{logs}");
}

/// A server behind a per-client connection limiter: it accepts
/// ECDHE-RSA-AES128-GCM-SHA256, refuses every other suite with a
/// handshake_failure alert, and resets every connection past `burst` within
/// a `window`, as wiz.world does (about 30 connections in ten seconds).
async fn spawn_rate_limited_server(burst: usize, window: std::time::Duration) -> Target {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture should bind");
    let address = listener.local_addr().expect("fixture address");
    tokio::spawn(async move {
        let mut recent: std::collections::VecDeque<tokio::time::Instant> =
            std::collections::VecDeque::new();
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let now = tokio::time::Instant::now();
            while recent.front().is_some_and(|seen| now - *seen > window) {
                recent.pop_front();
            }
            recent.push_back(now);
            let throttled = recent.len() > burst;
            tokio::spawn(async move {
                let mut hello = vec![0u8; 4096];
                let Ok(read) = socket.read(&mut hello).await else {
                    return;
                };
                if throttled {
                    socket.set_zero_linger().expect("linger should be set");
                    return;
                }
                let answer: &[u8] = if offers_accepted_suite(&hello[..read]) {
                    SERVER_HELLO_C02F
                } else {
                    &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                };
                socket
                    .write_all(answer)
                    .await
                    .expect("answer should be sent");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            });
        }
    });
    Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
        .expect("fixture target should be valid")
}

fn fast_rate_limit_backoff() -> super::super::rate_limit::RateLimitBackoff {
    super::super::rate_limit::RateLimitBackoff {
        cooldown: std::time::Duration::from_millis(300),
        initial_interval: std::time::Duration::from_millis(4),
        max_interval: std::time::Duration::from_millis(16),
        rate_window: std::time::Duration::from_millis(300),
        // The next protocol's first probe is the block's control probe.
        block_cooldown: std::time::Duration::ZERO,
        max_block_cooldown: std::time::Duration::ZERO,
        recovery_window: std::time::Duration::from_secs(60),
    }
}

/// Regression (wiz.world): a connection limiter reset every probe past its
/// burst, and the resets were counted as failed probes, so TLS 1.2 and 1.3
/// were "not enumerated" and the grade Unverified. Resets confirmed to be
/// throttling are retried at a slower pace and the enumeration completes.
#[tokio::test]
async fn rate_limited_resets_are_retried_at_a_slower_pace() {
    let target = spawn_rate_limited_server(30, std::time::Duration::from_millis(250)).await;
    let tester = CipherTester::new(target)
        .with_connect_timeout(std::time::Duration::from_secs(2))
        .with_rate_limit_backoff(fast_rate_limit_backoff());

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.failed_probes, 0, "{logs}");
    let hexcodes: Vec<&str> = summary
        .supported_ciphers
        .iter()
        .map(|cipher| cipher.hexcode.as_str())
        .collect();
    assert_eq!(hexcodes.len(), 1, "{hexcodes:?}");
    assert!(hexcodes[0].eq_ignore_ascii_case("c02f"));
    assert!(logs.contains("cipher_test.rate_limited"), "{logs}");
    assert_eq!(
        tester.pacer.verdict(),
        super::super::rate_limit::ResetVerdict::Throttling
    );
}

/// A server that resets the same hello again after the cooldown resets it
/// itself: the resets stay failed probes and later batches skip the cooldown.
#[tokio::test]
async fn resets_that_repeat_after_a_cooldown_stay_failed_probes() {
    let target = spawn_single_suite_server(UnsharedSuite::Reset, usize::MAX).await;
    let tester = CipherTester::new(target)
        .with_connect_timeout(std::time::Duration::from_secs(2))
        .with_rate_limit_backoff(fast_rate_limit_backoff());
    let probed = tls12_probe_count(&tester);

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.supported_ciphers.len(), 1);
    assert_eq!(summary.failed_probes, probed - 1);
    assert_eq!(
        logs.matches("cipher_test.reset.cooldown").count(),
        1,
        "{logs}"
    );
    assert!(logs.contains("cipher_test.reset.not_throttling"), "{logs}");
}

#[tokio::test]
async fn silent_closes_without_an_accepted_suite_stay_failed_probes() {
    let target = spawn_single_suite_server(UnsharedSuite::Close, 0).await;
    let tester = CipherTester::new(target).with_connect_timeout(std::time::Duration::from_secs(2));
    let probed = tls12_probe_count(&tester);

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert!(summary.supported_ciphers.is_empty());
    assert_eq!(summary.failed_probes, probed, "{logs}");
    assert!(logs.contains("no_accepted_suite"), "{logs}");
}

#[tokio::test]
async fn silent_closes_stay_failed_when_the_known_good_suite_stops_completing() {
    // The server accepted the suite once, then closes everything, as a rate
    // limiter that started dropping hellos mid-enumeration does.
    let target = spawn_single_suite_server(UnsharedSuite::Close, 1).await;
    let tester = CipherTester::new(target).with_connect_timeout(std::time::Duration::from_secs(2));
    let probed = tls12_probe_count(&tester);

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.supported_ciphers.len(), 1);
    assert_eq!(summary.failed_probes, probed - 1, "{logs}");
    assert!(logs.contains("baseline_failed"), "{logs}");
}

fn post_quantum_lab_tester(groups: &str) -> Option<CipherTester> {
    post_quantum_lab_tester_for(groups, 400)
}

fn post_quantum_lab_tester_for(groups: &str, connections: usize) -> Option<CipherTester> {
    let address =
        crate::protocols::pq_client_hello::tests::openssl_tls13_server(groups, connections)?;
    Some(
        CipherTester::new(
            Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
                .expect("lab target should be valid"),
        )
        .with_read_timeout(std::time::Duration::from_secs(2)),
    )
}

/// Regression: on an X25519MLKEM768-only server the raw TLS 1.3 probes
/// (classical groups only) were all refused, so TLS 1.3 listed no suites.
#[tokio::test]
async fn tls13_enumeration_retries_with_ml_kem_groups_on_post_quantum_only_server() {
    let Some(tester) = post_quantum_lab_tester("X25519MLKEM768") else {
        return;
    };

    let classical = tester
        .test_protocol_ciphers(Protocol::TLS13)
        .await
        .expect("classical enumeration should run");
    assert!(classical.supported_ciphers.is_empty());

    let summary = tester
        .test_supported_protocol_ciphers(Protocol::TLS13)
        .await
        .expect("post-quantum enumeration should run");
    let suites: Vec<&str> = summary
        .supported_ciphers
        .iter()
        .map(|cipher| cipher.hexcode.as_str())
        .collect();
    assert!(suites.contains(&"1301"), "{suites:?}");
    assert!(suites.contains(&"1302"), "{suites:?}");
    assert_eq!(summary.failed_probes, 0);
}

#[tokio::test]
async fn supported_protocol_enumeration_keeps_classical_results_and_other_protocols() {
    let Some(tester) = post_quantum_lab_tester("X25519MLKEM768:X25519") else {
        return;
    };

    let tls13 = tester
        .test_supported_protocol_ciphers(Protocol::TLS13)
        .await
        .expect("TLS 1.3 enumeration should run");
    assert!(!tls13.supported_ciphers.is_empty());
    assert!(!tester.tls13_post_quantum_groups);

    let tls12 = tester
        .test_supported_protocol_ciphers(Protocol::TLS12)
        .await
        .expect("TLS 1.2 enumeration should run");
    assert!(tls12.supported_ciphers.is_empty());
}

/// Regression: `test_all_protocols` (the `CipherTestingPort` entry point
/// used by library callers) enumerated without the ML-KEM retry, so an
/// X25519MLKEM768-only server had no TLS 1.3 entry.
#[tokio::test]
async fn all_protocol_enumeration_finds_tls13_on_post_quantum_only_server() {
    // Every protocol is enumerated, so the lab serves far more connections.
    let Some(tester) = post_quantum_lab_tester_for("X25519MLKEM768", 20_000) else {
        return;
    };

    let results = tester
        .test_all_protocols()
        .await
        .expect("enumeration should run");
    let tls13 = results
        .get(&Protocol::TLS13)
        .expect("TLS 1.3 suites should be listed");
    assert!(
        tls13
            .supported_ciphers
            .iter()
            .any(|cipher| cipher.hexcode == "1301")
    );
}

/// A STARTTLS SMTP server with a greeting pause and a per-client limit on
/// concurrent sessions (fastmail's MX hosts pause about 1.3 s before the
/// greeting). A session past the limit gets `421` after the pause, as
/// Postfix (`smtpd_client_connection_count_limit`) and Exim
/// (`smtp_accept_max_per_host`) answer, and so does every session numbered
/// in `blocked` (a client on the server's block list). Other sessions get
/// STARTTLS, then ECDHE-RSA-AES128-GCM-SHA256 is accepted and every other
/// suite refused with a handshake_failure alert. Returns the target and the
/// count of sessions opened.
async fn spawn_session_limited_smtp_server(
    session_limit: usize,
    greet_pause: std::time::Duration,
    blocked: std::ops::Range<usize>,
) -> (Target, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture should bind");
    let address = listener.local_addr().expect("fixture address");
    let active = std::sync::Arc::new(AtomicUsize::new(0));
    let sessions = std::sync::Arc::new(AtomicUsize::new(0));
    let opened = sessions.clone();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let over_limit = active.fetch_add(1, Ordering::SeqCst) >= session_limit;
            let refused = over_limit || blocked.contains(&sessions.fetch_add(1, Ordering::SeqCst));
            let active = active.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                tokio::time::sleep(greet_pause).await;
                if refused {
                    let reply: &[u8] = b"421 4.7.0 Too many concurrent SMTP connections\r\n";
                    reader.get_mut().write_all(reply).await.ok();
                } else {
                    let greeting: &[u8] = b"220 mx.example.com ESMTP\r\n";
                    reader.get_mut().write_all(greeting).await.ok();
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.is_ok_and(|read| read > 0) {
                        let command = line.trim_end().to_ascii_uppercase();
                        line.clear();
                        if command.starts_with("EHLO") {
                            let reply: &[u8] = b"250-mx.example.com\r\n250 STARTTLS\r\n";
                            reader.get_mut().write_all(reply).await.ok();
                        } else if command == "STARTTLS" {
                            let reply: &[u8] = b"220 2.0.0 Ready to start TLS\r\n";
                            reader.get_mut().write_all(reply).await.ok();
                            let mut hello = vec![0u8; 4096];
                            let read = reader.read(&mut hello).await.unwrap_or(0);
                            let answer: &[u8] = if offers_accepted_suite(&hello[..read]) {
                                SERVER_HELLO_C02F
                            } else {
                                &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                            };
                            reader.get_mut().write_all(answer).await.ok();
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            break;
                        }
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let target = Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
        .expect("fixture target should be valid");
    (target, opened)
}

fn smtp_tester(target: Target) -> CipherTester {
    CipherTester::new(target)
        .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
        .with_connect_timeout(std::time::Duration::from_secs(2))
        .with_read_timeout(std::time::Duration::from_secs(2))
        .with_rate_limit_backoff(fast_rate_limit_backoff())
}

/// Regression (fastmail MX, greeting pause): sessions past the server's
/// per-client limit were answered `421` before the ClientHello, and each
/// one was counted as a failed probe, so the cipher lists were incomplete
/// and differed between protocols. A refusal before the hello says nothing
/// about the suite: the probes are retried at a slower pace with fewer
/// sessions at once, and the enumeration completes.
#[tokio::test]
async fn smtp_sessions_over_the_per_client_limit_are_retried_at_a_slower_pace() {
    let (target, _) =
        spawn_session_limited_smtp_server(3, std::time::Duration::from_millis(10), 0..0).await;
    let tester = smtp_tester(target);

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.failed_probes, 0, "{logs}");
    let hexcodes: Vec<&str> = summary
        .supported_ciphers
        .iter()
        .map(|cipher| cipher.hexcode.as_str())
        .collect();
    assert_eq!(hexcodes.len(), 1, "{hexcodes:?}");
    assert!(hexcodes[0].eq_ignore_ascii_case("c02f"));
    assert!(logs.contains("cipher_test.sessions_throttled"), "{logs}");
    // Once the server refused sessions, the concurrency never grows back
    // past the level it refused.
    assert!(tester.pacer.session_cap() < 10, "{logs}");
}

/// Regression (fastmail MX: "421 Client host blocked using internal list;
/// Too many timeouts"): a server that keeps turning sessions away after a
/// cooldown has blocked the client. Every further probe waited out its
/// timeout against the tarpit and the scan ran for many minutes while
/// extending the block; the enumeration now stops, and the next protocol
/// costs one probe while the block lasts.
#[tokio::test]
async fn smtp_enumeration_stops_once_the_server_blocks_the_client() {
    let (target, sessions) = spawn_session_limited_smtp_server(
        usize::MAX,
        std::time::Duration::from_millis(10),
        20..usize::MAX,
    )
    .await;
    let tester = smtp_tester(target);
    let probed = tls12_probe_count(&tester);

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert!(summary.supported_ciphers.len() <= 1, "{logs}");
    assert_eq!(
        summary.failed_probes + 20,
        probed,
        "every suite but the 20 answered stays unprobed: {logs}"
    );
    assert!(logs.contains("cipher_test.sessions_refused"), "{logs}");
    assert!(tester.pacer.sessions_blocked());
    // One batch of probes plus two control probes, not the whole suite list.
    let opened = sessions.load(std::sync::atomic::Ordering::SeqCst);
    assert!(opened <= 52, "{opened} sessions opened");

    let tls11 = tester
        .test_protocol_ciphers(Protocol::TLS11)
        .await
        .expect("enumeration should complete");
    assert!(tls11.supported_ciphers.is_empty());
    assert!(tls11.failed_probes > 0);
    assert_eq!(
        sessions.load(std::sync::atomic::Ordering::SeqCst),
        opened + 1
    );
}

/// A limiter that still refuses after the cooldown but takes sessions once
/// its rate window has passed (Postfix `454 too many new TLS sessions`) is
/// throttling, not a block: the refused suites are retried.
#[tokio::test]
async fn smtp_refusals_that_end_within_the_rate_window_are_retried() {
    let (target, _) =
        spawn_session_limited_smtp_server(usize::MAX, std::time::Duration::ZERO, 20..51).await;
    let tester = smtp_tester(target);

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.failed_probes, 0, "{logs}");
    assert_eq!(summary.supported_ciphers.len(), 1, "{logs}");
    assert!(!tester.pacer.sessions_blocked());
    assert!(logs.contains("cipher_test.sessions_throttled"), "{logs}");
}

/// A block that has lifted when the next protocol starts: its first probe
/// gets a session, so that protocol is enumerated in full.
#[tokio::test]
async fn smtp_enumeration_resumes_once_the_block_lifts() {
    let (target, _) =
        spawn_session_limited_smtp_server(usize::MAX, std::time::Duration::ZERO, 20..52).await;
    let tester = smtp_tester(target);
    let tally = std::sync::Arc::new(crate::utils::backend_pacer::ScanTally::default());
    let tls12 = crate::utils::backend_pacer::SCAN_TALLY
        .scope(
            std::sync::Arc::clone(&tally),
            tester.test_protocol_ciphers(Protocol::TLS12),
        )
        .await
        .expect("enumeration should complete");
    assert!(tester.pacer.sessions_blocked());
    // Regression: the suites the block cost were not counted as probes it
    // turned away, so a block lifted by the next protocol left the scan
    // complete although TLS 1.2 was only partly enumerated, and the warning
    // said no session had been refused.
    assert!(tls12.failed_probes > 0);
    assert_eq!(tally.turned_away(), tls12.failed_probes);
    let warning = tester.pacer.warning(&tally).expect("the block is reported");
    assert!(!warning.contains("; 0 session(s) refused"), "{warning}");

    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let tls11 = tester
        .test_protocol_ciphers(Protocol::TLS11)
        .await
        .expect("enumeration should complete");
    drop(guard);
    let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");

    assert_eq!(tls11.failed_probes, 0, "{logs}");
    assert!(!tester.pacer.sessions_blocked());
    assert!(
        logs.contains("cipher_test.sessions_blocked.check"),
        "{logs}"
    );
}

/// A control probe that gets a session but fails later (a reset, no
/// ServerHello or alert) shows the server takes sessions again: the refused
/// suites are retried and only the control probe counts as failed.
/// Regression: a control the server closed without an alert (Schannel
/// refusing a suite it does not share) also counted as failed, so an SMTP
/// front that turns a share of sessions away (Exchange Online throttling)
/// left one failed probe per refusal and "cipher list may be incomplete";
/// it is a silent close, settled with the protocol's others.
#[tokio::test]
async fn session_refusal_control_probe_that_fails_after_the_session_requeues_the_rest() {
    let refused = || {
        vec![
            make_cipher("002F", "TLSv1.2", "AES128-CBC", 128, false, "RSA"),
            make_cipher("0035", "TLSv1.2", "AES256-CBC", 256, false, "RSA"),
        ]
    };
    let tester = |target| {
        CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(2))
            .with_rate_limit_backoff(fast_rate_limit_backoff())
    };
    let reset = tester(spawn_single_suite_server(UnsharedSuite::Reset, 0).await);
    let (mut results, mut retry_queue, mut silent_closes) = (Vec::new(), Vec::new(), Vec::new());
    let outcome = reset
        .settle_session_refusals(
            &None,
            Protocol::TLS12,
            refused(),
            &mut results,
            (&mut retry_queue, &mut silent_closes),
        )
        .await;
    assert_eq!(outcome, (1, 1));
    assert_eq!(retry_queue.len(), 1);
    assert!(results.is_empty() && silent_closes.is_empty());

    let tester = tester(spawn_single_suite_server(UnsharedSuite::Close, 0).await);
    let (mut results, mut retry_queue, mut silent_closes) = (Vec::new(), Vec::new(), Vec::new());
    let outcome = tester
        .settle_session_refusals(
            &None,
            Protocol::TLS12,
            refused(),
            &mut results,
            (&mut retry_queue, &mut silent_closes),
        )
        .await;

    assert_eq!(outcome, (1, 0));
    assert_eq!(retry_queue.len(), 1);
    assert!(results.is_empty());
    assert_eq!(
        silent_closes.len(),
        1,
        "the closed control is settled later"
    );
    assert_eq!(silent_closes[0].hexcode, "0035");
    assert!(!tester.pacer.sessions_blocked());

    // A protocol with nothing left to probe has nothing to check.
    tester.pacer.set_sessions_blocked(true);
    assert!(
        !tester
            .sessions_still_blocked(&None, Protocol::TLS12, &[])
            .await
    );
}

/// Regression (an SMTP front answering `454` to a share of STARTTLS
/// sessions whatever the rate): every batch with a refusal waited the
/// cooldown and slowed the pace. On a backend whose refusals do not depend
/// on the rate, the control is probed at once and, taken, the refused
/// suites are requeued without a cooldown or a slower pace.
#[tokio::test]
async fn rate_independent_refusals_are_requeued_without_a_cooldown() {
    let (target, _) =
        spawn_session_limited_smtp_server(usize::MAX, std::time::Duration::ZERO, 0..0).await;
    let tester = smtp_tester(target);
    tester.pacer.session_taken();
    tester.pacer.set_rate_independent();
    let refused = vec![
        make_cipher("002F", "TLSv1.2", "AES128-CBC", 128, false, "RSA"),
        make_cipher("0035", "TLSv1.2", "AES256-CBC", 256, false, "RSA"),
    ];
    let (mut results, mut retry_queue) = (Vec::new(), Vec::new());
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let started = std::time::Instant::now();
    let outcome = tester
        .settle_session_refusals(
            &None,
            Protocol::TLS12,
            refused,
            &mut results,
            (&mut retry_queue, &mut Vec::new()),
        )
        .await;
    drop(guard);
    let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
    assert_eq!(outcome, (1, 0), "{logs}");
    assert!(
        started.elapsed() < fast_rate_limit_backoff().cooldown,
        "{logs}"
    );
    assert_eq!((results.len(), retry_queue.len()), (1, 1));
    assert_eq!(tester.pacer.interval(), std::time::Duration::ZERO);
    assert!(
        logs.contains("cipher_test.sessions_refused.retry_now"),
        "{logs}"
    );
}

/// Refusals at the same share of sessions after the pace was raised look
/// rate-independent, but a control probed at once that is refused again
/// shows they depend on the rate: the cooldown and the slower pace follow.
#[tokio::test]
async fn a_control_refused_at_once_falls_back_to_the_cooldown() {
    let (target, _) =
        spawn_session_limited_smtp_server(usize::MAX, std::time::Duration::ZERO, 0..1).await;
    let tester = smtp_tester(target);
    for _ in 0..4 {
        tester.pacer.session_taken();
    }
    assert!(!tester.pacer.refusals_retry_now(1));
    let slowed = tester.pacer.slow_down_sessions();
    for _ in 0..4 {
        tester.pacer.session_taken();
    }
    let refused = vec![
        make_cipher("002F", "TLSv1.2", "AES128-CBC", 128, false, "RSA"),
        make_cipher("0035", "TLSv1.2", "AES256-CBC", 256, false, "RSA"),
    ];
    let (mut results, mut retry_queue) = (Vec::new(), Vec::new());
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let started = std::time::Instant::now();
    let outcome = tester
        .settle_session_refusals(
            &None,
            Protocol::TLS12,
            refused,
            &mut results,
            (&mut retry_queue, &mut Vec::new()),
        )
        .await;
    drop(guard);
    let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
    assert_eq!(outcome, (1, 0), "{logs}");
    assert!(
        started.elapsed() >= fast_rate_limit_backoff().cooldown,
        "{logs}"
    );
    assert!(tester.pacer.interval() > slowed);
    assert!(logs.contains("backend.refusals.rate_dependent"), "{logs}");
    assert!(logs.contains("cipher_test.sessions_throttled"), "{logs}");
}

/// Regression: a control probed at once whose connection was never opened
/// (a firewall dropping or refusing the client's connections after the
/// server refused its sessions) was counted as a session the server took,
/// so the refusals were found rate-independent, the pace was lifted and the
/// refused suites requeued at full speed. A control that reached no session
/// shows nothing: the cooldown and the slower pace follow.
#[tokio::test]
async fn a_control_whose_connection_fails_is_not_a_taken_session() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture should bind");
    let address = listener.local_addr().expect("fixture address");
    drop(listener);
    let target = Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
        .expect("fixture target should be valid");
    let tester = smtp_tester(target);
    for _ in 0..4 {
        tester.pacer.session_taken();
    }
    assert!(!tester.pacer.refusals_retry_now(1));
    let slowed = tester.pacer.slow_down_sessions();
    for _ in 0..4 {
        tester.pacer.session_taken();
    }
    let refused = vec![
        make_cipher("002F", "TLSv1.2", "AES128-CBC", 128, false, "RSA"),
        make_cipher("0035", "TLSv1.2", "AES256-CBC", 256, false, "RSA"),
    ];
    let (mut results, mut retry_queue) = (Vec::new(), Vec::new());
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let started = std::time::Instant::now();
    let outcome = tester
        .settle_session_refusals(
            &None,
            Protocol::TLS12,
            refused,
            &mut results,
            (&mut retry_queue, &mut Vec::new()),
        )
        .await;
    drop(guard);
    let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
    assert_eq!(outcome, (1, 1), "{logs}");
    assert!(
        started.elapsed() >= fast_rate_limit_backoff().cooldown,
        "{logs}"
    );
    assert!(tester.pacer.interval() > slowed);
    assert!(
        !logs.contains("backend.refusals.rate_independent"),
        "{logs}"
    );
}

/// The limiter of `spawn_rate_limited_server`, in front of two addresses of
/// one host (127.0.0.1 and ::1) that share its connection count, as the
/// addresses of a load-balanced host share their backends.
async fn spawn_rate_limited_host(burst: usize, window: std::time::Duration) -> [Target; 2] {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let recent = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::<
        tokio::time::Instant,
    >::new()));
    let mut targets = Vec::new();
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .expect("fixture should bind");
        let address = listener.local_addr().expect("fixture address");
        let recent = std::sync::Arc::clone(&recent);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let throttled = {
                    let mut recent = recent.lock().expect("limiter state");
                    let now = tokio::time::Instant::now();
                    while recent.front().is_some_and(|seen| now - *seen > window) {
                        recent.pop_front();
                    }
                    recent.push_back(now);
                    recent.len() > burst
                };
                tokio::spawn(async move {
                    let mut hello = vec![0u8; 4096];
                    let Ok(read) = socket.read(&mut hello).await else {
                        return;
                    };
                    if throttled {
                        socket.set_zero_linger().expect("linger should be set");
                        return;
                    }
                    let answer: &[u8] = if offers_accepted_suite(&hello[..read]) {
                        SERVER_HELLO_C02F
                    } else {
                        &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                    };
                    socket
                        .write_all(answer)
                        .await
                        .expect("answer should be sent");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                });
            }
        });
        targets.push(
            Target::with_ips(
                "example.com".to_string(),
                address.port(),
                vec![address.ip()],
            )
            .expect("fixture target should be valid"),
        );
    }
    let second = targets.pop().expect("two targets");
    [targets.pop().expect("two targets"), second]
}

/// Regression: the pace a limiter forced on one address of a host was the
/// tester's own, so the scan of the host's next address started at full
/// speed against the same limiter. The addresses of one host share the
/// pacer: the second address is enumerated at the pace found on the first,
/// without tripping the limiter again.
#[tokio::test]
async fn the_pace_found_on_one_address_applies_to_the_hosts_other_addresses() {
    let [first, second] = spawn_rate_limited_host(30, std::time::Duration::from_millis(250)).await;
    let first_tester = CipherTester::new(first.clone())
        .with_connect_timeout(std::time::Duration::from_secs(2))
        .with_rate_limit_backoff(fast_rate_limit_backoff());
    let host = [first.socket_addrs(), second.socket_addrs()].concat();
    let (_host_pacer, created) = crate::utils::backend_pacer::share(&host);
    assert!(!created, "the first address already has the tester's pacer");

    let (summary, logs) = enumerate_tls12_with_logs(&first_tester).await;
    assert_eq!(summary.failed_probes, 0, "{logs}");
    assert!(logs.contains("cipher_test.rate_limited"), "{logs}");

    let second_tester =
        CipherTester::new(second).with_connect_timeout(std::time::Duration::from_secs(2));
    assert_eq!(
        second_tester.pacer.verdict(),
        super::super::rate_limit::ResetVerdict::Throttling
    );
    assert!(!second_tester.pacer.interval().is_zero());
    let (summary, logs) = enumerate_tls12_with_logs(&second_tester).await;
    assert_eq!(summary.failed_probes, 0, "{logs}");
    assert_eq!(summary.supported_ciphers.len(), 1, "{summary:?}");
}

/// A block another phase found stops the enumeration at its first refusals,
/// without the control probes after a cooldown and the rate window.
#[tokio::test]
async fn refusals_on_a_backend_already_blocked_stop_without_control_probes() {
    let tester = CipherTester::new(
        Target::with_ips(
            "example.com".to_string(),
            25,
            vec!["192.0.2.25".parse().expect("address")],
        )
        .expect("target"),
    )
    .with_rate_limit_backoff(super::super::rate_limit::RateLimitBackoff {
        cooldown: std::time::Duration::from_secs(600),
        ..fast_rate_limit_backoff()
    });
    tester.pacer.set_sessions_blocked(true);
    let suites = tester
        .prepare_cipher_batch(Protocol::TLS12)
        .expect("cipher metadata should load")
        .0;
    let (mut results, mut retry_queue) = (Vec::new(), Vec::new());
    let started = std::time::Instant::now();
    let (requeued, failed) = tester
        .settle_session_refusals(
            &None,
            Protocol::TLS12,
            suites[..3].to_vec(),
            &mut results,
            (&mut retry_queue, &mut Vec::new()),
        )
        .await;
    assert_eq!((requeued, failed), (0, 3));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert!(results.is_empty() && retry_queue.is_empty());
}

/// The suites of a TLS 1.2 ClientHello, in the order offered.
fn offered_suites(hello: &[u8]) -> Vec<u16> {
    let Some(&session_len) = hello.get(43) else {
        return Vec::new();
    };
    let start = 44 + usize::from(session_len);
    let Some(len) = hello.get(start..start + 2) else {
        return Vec::new();
    };
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    hello
        .get(start + 2..start + 2 + len)
        .map(|suites| {
            suites
                .as_chunks::<2>()
                .0
                .iter()
                .map(|suite| u16::from_be_bytes(*suite))
                .collect()
        })
        .unwrap_or_default()
}

/// A TLS 1.2 server that accepts ECDHE-RSA-AES128-GCM-SHA256 and
/// ECDHE-RSA-AES256-GCM-SHA384 and, whatever the client's order, picks
/// AES256-GCM when it is offered (a server-enforced order).
async fn spawn_server_order_server() -> Target {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture should bind");
    let address = listener.local_addr().expect("fixture address");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hello = vec![0u8; 4096];
                let Ok(read) = socket.read(&mut hello).await else {
                    return;
                };
                let offered = offered_suites(&hello[..read]);
                let chosen = [0xc030u16, 0xc02f]
                    .into_iter()
                    .find(|suite| offered.contains(suite));
                let answer = match chosen {
                    Some(suite) => {
                        let mut server_hello = SERVER_HELLO_C02F.to_vec();
                        server_hello[44..46].copy_from_slice(&suite.to_be_bytes());
                        server_hello
                    }
                    None => vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
                };
                socket
                    .write_all(&answer)
                    .await
                    .expect("answer should be sent");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            });
        }
    });
    Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
        .expect("fixture target should be valid")
}

/// A server that enforces its own order has a preferred suite: its first
/// choice, AES256-GCM, not the lowest supported hexcode.
#[tokio::test]
async fn a_server_enforced_order_names_the_servers_first_choice_as_preferred() {
    let target = spawn_server_order_server().await;
    let tester = CipherTester::new(target).with_connect_timeout(std::time::Duration::from_secs(2));

    let (summary, logs) = enumerate_tls12_with_logs(&tester).await;

    assert_eq!(summary.supported_ciphers.len(), 2, "{logs}");
    assert_eq!(summary.cipher_order, CipherOrder::Server, "{logs}");
    assert!(summary.server_ordered);
    let preference: Vec<String> = summary
        .server_preference
        .iter()
        .map(|hexcode| hexcode.to_ascii_lowercase())
        .collect();
    assert_eq!(preference, ["c030", "c02f"], "{logs}");
    let preferred = summary
        .preferred_cipher
        .expect("a server order has a preferred suite");
    assert!(
        preferred.hexcode.eq_ignore_ascii_case("c030"),
        "{preferred:?}"
    );
}
