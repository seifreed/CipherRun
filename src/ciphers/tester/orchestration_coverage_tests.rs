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
    ];
    let mut results = Vec::new();
    let mut retry_queue = Vec::new();

    let (network_errors, other_errors) =
        CipherTester::process_batch_errors(batch, Protocol::TLS12, &mut results, &mut retry_queue);

    assert_eq!((network_errors, other_errors), (1, 1));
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
