//! Phase tests against a direct-TLS server behind a per-client connection
//! limiter that resets every connection past a burst (wiz.world resets
//! about 30 connections in ten seconds), scanned without a cipher phase.

use super::{ScanContext, ScanPhase};
use crate::application::ScanRequest;
use crate::protocols::Protocol;
use crate::utils::backend_pacer::{self, ProbePacer, RateLimitBackoff, ResetVerdict};
use crate::utils::test_support::{
    example_com_loopback_target, spawn_reset_limiter, spawn_rsa_tls12_server,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// A TLS 1.0-1.2 server behind a limiter forwarding `burst` connections a
/// window, with a pacer for it whose cooldown outlasts the window.
async fn limited_server(
    burst: usize,
) -> (ScanContext, ProbePacer, Arc<std::sync::atomic::AtomicUsize>) {
    limited_server_with(burst, |request| request.scan.proto.enabled = true).await
}

async fn limited_server_with(
    burst: usize,
    configure: impl FnOnce(&mut ScanRequest),
) -> (ScanContext, ProbePacer, Arc<std::sync::atomic::AtomicUsize>) {
    // CBC suites, so that TLS 1.0 and 1.1 hellos find a suite.
    let upstream = spawn_rsa_tls12_server(usize::MAX, |acceptor| {
        acceptor
            .set_cipher_list("ALL:@SECLEVEL=0")
            .expect("cipher list");
    });
    let window = Duration::from_millis(400);
    let (addr, resets) = spawn_reset_limiter(upstream, burst, window).await;
    let pacer = ProbePacer::new(RateLimitBackoff {
        cooldown: Duration::from_millis(500),
        initial_interval: Duration::from_millis(250),
        max_interval: Duration::from_millis(400),
        rate_window: Duration::from_millis(500),
        block_cooldown: Duration::from_millis(500),
        max_block_cooldown: Duration::from_millis(1000),
        recovery_window: Duration::from_secs(60),
    });
    backend_pacer::register(&[addr], &pacer);
    let mut request = ScanRequest::default();
    configure(&mut request);
    request.connection.connect_timeout = Some(2);
    request.connection.socket_timeout = Some(2);
    let context = ScanContext::new(
        example_com_loopback_target(addr.port()),
        Arc::new(request),
        None,
        None,
    );
    (context, pacer, resets)
}

/// Regression: with `-p` there is no cipher phase to notice the limiter,
/// so the resets of the protocol probes read as "not offered" and a TLS
/// 1.0-1.2 server lost protocols it supports. The first reset now pauses
/// the backend and the probe runs again; its answer shows throttling and
/// every later connection is paced.
#[tokio::test]
async fn protocol_probes_reset_by_a_connection_limiter_are_run_again() {
    let (mut context, pacer, resets) = limited_server(2).await;
    let (logs, _guard) = crate::test_tracing::capture_json_logs();
    super::ProtocolPhase::new()
        .execute(&mut context)
        .await
        .expect("protocol phase should complete");

    let verdict = |protocol: Protocol| {
        let result = context
            .results
            .protocols
            .iter()
            .find(|result| result.protocol == protocol)
            .expect("protocol probed");
        (result.supported, result.inconclusive)
    };
    assert!(
        resets.load(Ordering::SeqCst) > 0,
        "the limiter must have tripped"
    );
    for protocol in [Protocol::TLS10, Protocol::TLS11, Protocol::TLS12] {
        assert_eq!(
            verdict(protocol),
            (true, false),
            "{protocol}: {}",
            String::from_utf8_lossy(&logs.lock().unwrap())
        );
    }
    assert_eq!(verdict(Protocol::TLS13), (false, false));
    assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
    assert!(pacer.throttled());
}

/// A server that resets every hello resets it itself: one cooldown, then
/// its resets are answers ("not offered") without further waits.
#[tokio::test]
async fn a_server_resetting_every_hello_costs_one_cooldown() {
    let (mut context, pacer, resets) = limited_server(0).await;
    let started = tokio::time::Instant::now();
    super::ProtocolPhase::new()
        .execute(&mut context)
        .await
        .expect("protocol phase should complete");
    assert!(resets.load(Ordering::SeqCst) > 0);
    assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
    assert!(!pacer.throttled());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    for result in &context.results.protocols {
        assert!(!result.supported, "{result:?}");
    }
}

/// Regression: with single vulnerability flags (no cipher or protocol
/// phase) the resets of the shared raw cipher probe left Lucky13 and
/// SWEET32 inconclusive, and DROWN's SSLv2 probe read its reset as "SSLv2
/// not offered", on a server whose CBC suites a client can use. The probes
/// now run again once the limiter is shown to throttle.
#[tokio::test]
async fn vulnerability_probes_reset_by_a_connection_limiter_are_run_again() {
    let (mut context, pacer, resets) = limited_server_with(1, |request| {
        request.scan.vulns.lucky13 = true;
        request.scan.vulns.drown = true;
        request.scan.vulns.heartbleed = true;
    })
    .await;
    super::VulnerabilityPhase::new()
        .execute(&mut context)
        .await
        .expect("vulnerability phase should complete");

    assert!(
        resets.load(Ordering::SeqCst) > 0,
        "the limiter must have tripped"
    );
    let result = |kind: crate::vulnerabilities::VulnerabilityType| {
        context
            .results
            .vulnerabilities
            .iter()
            .find(|result| result.vuln_type == kind)
            .unwrap_or_else(|| panic!("{kind:?} tested: {:?}", context.results.vulnerabilities))
    };
    let lucky13 = result(crate::vulnerabilities::VulnerabilityType::LUCKY13);
    assert!(lucky13.vulnerable, "{lucky13:?}");
    let drown = result(crate::vulnerabilities::VulnerabilityType::DROWN);
    assert!(!drown.vulnerable && !drown.inconclusive, "{drown:?}");
    let heartbleed = result(crate::vulnerabilities::VulnerabilityType::Heartbleed);
    assert!(
        !heartbleed.vulnerable && !heartbleed.inconclusive,
        "{heartbleed:?}"
    );
    assert_eq!(pacer.verdict(), ResetVerdict::Throttling);
}
