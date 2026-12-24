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

    let (network_errors, other_errors) = CipherTester::process_batch_errors(
        batch,
        Protocol::TLS12,
        &mut results,
        &mut retry_queue,
        &mut silent_closes,
        &mut resets,
    );
    assert_eq!(resets.len(), 1);

    // Only a clean close right after the ClientHello is set aside; any other
    // closed connection stays a failed probe.
    assert_eq!((network_errors, other_errors), (1, 2));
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
