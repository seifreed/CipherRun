// CipherRun - Local address-family reachability filter
// Copyright (C) 2025 Marc Rivero López
// Licensed under GPL-3.0

//! Drop an address family the scanning host cannot reach at all.
//!
//! A hostname with both A and AAAA records is scanned on every address by
//! default. When the scanning host has no working IPv6 (or IPv4) route, every
//! probe against those addresses waits for the connect timeout and is retried,
//! which multiplies scan time (minutes per address) and feeds results made only
//! of timeouts into the conservative multi-IP aggregation, turning every
//! protocol verdict "Inconclusive". That is a property of the scanner's
//! network, not of the server, so when *every* address of one family fails a
//! plain TCP connect while the other family has at least one reachable
//! address, the unreachable family is removed before scanning. A partial
//! outage inside a reachable family is left untouched.

use crate::utils::network::Target;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

async fn tcp_reachable(addr: SocketAddr, connect_timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// Remove the address family that is entirely unreachable from this host.
///
/// Returns the removed addresses (empty when nothing was removed). Only
/// targets that mix IPv4 and IPv6 addresses are probed.
pub(crate) async fn drop_unreachable_address_family(
    target: &mut Target,
    connect_timeout: Duration,
) -> Vec<IpAddr> {
    let has_v4 = target.ip_addresses.iter().any(IpAddr::is_ipv4);
    let has_v6 = target.ip_addresses.iter().any(IpAddr::is_ipv6);
    if !(has_v4 && has_v6) {
        return Vec::new();
    }

    let started = Instant::now();
    let port = target.port;
    let reachability = futures::future::join_all(
        target
            .ip_addresses
            .iter()
            .map(|ip| tcp_reachable(SocketAddr::new(*ip, port), connect_timeout)),
    )
    .await;
    let family_reachable = |ipv6: bool| {
        target
            .ip_addresses
            .iter()
            .zip(&reachability)
            .any(|(ip, reachable)| ip.is_ipv6() == ipv6 && *reachable)
    };
    let (v4_reachable, v6_reachable) = (family_reachable(false), family_reachable(true));

    let dropped_ipv6 = match (v4_reachable, v6_reachable) {
        (true, false) => true,
        (false, true) => false,
        _ => return Vec::new(),
    };
    let (dropped, kept): (Vec<IpAddr>, Vec<IpAddr>) = target
        .ip_addresses
        .iter()
        .partition(|ip| ip.is_ipv6() == dropped_ipv6);
    target.ip_addresses = kept;

    let dropped_family = if dropped_ipv6 { "ipv6" } else { "ipv4" };
    #[rustfmt::skip]
    tracing::warn!(event_name = "scan.address_family.unreachable", operation = "address_family_reachability", dropped_family, dropped_address_count = dropped.len(), remaining_address_count = target.ip_addresses.len(), duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "dropped", "Address family unreachable from this host; scanning remaining addresses");
    dropped
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn target(port: u16, ips: &[&str]) -> Target {
        Target::with_ips(
            "dual.example".to_string(),
            port,
            ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn single_family_targets_are_not_probed() {
        let mut only_v4 = target(9, &["127.0.0.1", "127.0.0.2"]);
        let dropped =
            drop_unreachable_address_family(&mut only_v4, Duration::from_millis(50)).await;
        assert!(dropped.is_empty());
        assert_eq!(only_v4.ip_addresses.len(), 2);
    }

    #[tokio::test]
    async fn unreachable_ipv6_family_is_dropped_when_ipv4_answers() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // 100::/64 is the IPv6 discard-only prefix (RFC 6666): never reachable.
        let mut dual = target(port, &["100::1", "127.0.0.1"]);

        let dropped = drop_unreachable_address_family(&mut dual, Duration::from_millis(200)).await;

        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            dual.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn unreachable_ipv4_family_is_dropped_when_ipv6_answers() {
        let Ok(listener) = TcpListener::bind(("::1", 0)) else {
            return; // host without IPv6 loopback
        };
        let port = listener.local_addr().unwrap().port();
        // 192.0.2.0/24 (TEST-NET-1) is never routed.
        let mut dual = target(port, &["192.0.2.1", "::1"]);

        let dropped = drop_unreachable_address_family(&mut dual, Duration::from_millis(200)).await;

        assert_eq!(dropped, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(dual.ip_addresses, vec!["::1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn both_families_kept_when_neither_or_both_answer() {
        // Neither family reachable: keep everything so the scan reports the outage.
        let mut neither = target(9, &["100::1", "192.0.2.1"]);
        let dropped =
            drop_unreachable_address_family(&mut neither, Duration::from_millis(100)).await;
        assert!(dropped.is_empty());
        assert_eq!(neither.ip_addresses.len(), 2);

        let Ok(v6) = TcpListener::bind(("::1", 0)) else {
            return;
        };
        let port = v6.local_addr().unwrap().port();
        let _v4 = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let mut both = target(port, &["127.0.0.1", "::1"]);
        let dropped = drop_unreachable_address_family(&mut both, Duration::from_millis(200)).await;
        assert!(dropped.is_empty());
        assert_eq!(both.ip_addresses.len(), 2);
    }
}
