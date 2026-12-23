// CipherRun - Local address-family reachability filter
// Copyright (C) 2025 Marc Rivero López
// Licensed under GPL-3.0

//! TCP reachability preflight for the resolved target addresses.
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
//!
//! When the caller asks for it, the same single connect per address also
//! gates the scan: if no address accepts a TCP connection at all there is
//! nothing to scan, and running every phase against timeouts would only
//! produce a report made of missing data.

use crate::error::TlsError;
use crate::scanner::probe_status::ErrorType;
use crate::utils::network::Target;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Result of one plain TCP connect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpOutcome {
    Connected,
    TimedOut,
    Refused,
    Failed(ErrorKind),
}

impl TcpOutcome {
    fn from_error_kind(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::ConnectionRefused => Self::Refused,
            ErrorKind::TimedOut => Self::TimedOut,
            other => Self::Failed(other),
        }
    }

    fn describe(self) -> String {
        match self {
            Self::Connected => "connected".to_string(),
            Self::TimedOut => "connection timed out".to_string(),
            Self::Refused => "connection refused".to_string(),
            Self::Failed(kind) => format!("connection failed: {kind}"),
        }
    }
}

async fn tcp_connect(addr: SocketAddr, connect_timeout: Duration) -> TcpOutcome {
    match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => TcpOutcome::Connected,
        Ok(Err(error)) => TcpOutcome::from_error_kind(error.kind()),
        Err(_) => TcpOutcome::TimedOut,
    }
}

/// What the reachability probe must establish before a scan starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachabilityGate {
    /// Only drop an unreachable address family; never refuse the target.
    Off,
    /// Refuse the target when no resolved address accepts a connection.
    AnyAddress,
    /// The scan uses only the first resolved address (`--first-ip-only`):
    /// refuse the target when that address does not accept a connection,
    /// even if a later one does.
    FirstAddress,
}

impl ReachabilityGate {
    fn requires_probe(self) -> bool {
        self != Self::Off
    }
}

/// No address the scan would use accepted a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unreachable {
    hostname: String,
    port: u16,
    outcomes: Vec<(IpAddr, TcpOutcome)>,
    /// Other resolved addresses that did accept a connection; non-empty only
    /// when the scan was restricted to the first address.
    reachable_elsewhere: Vec<IpAddr>,
}

impl Unreachable {
    /// The user-facing error: names only the target the user asked to scan,
    /// its resolved addresses and the connect failure kind.
    pub(crate) fn to_error(&self) -> TlsError {
        if let ([(ip, outcome)], false) = (
            self.outcomes.as_slice(),
            self.reachable_elsewhere.is_empty(),
        ) {
            let alternatives = self
                .reachable_elsewhere
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return TlsError::TargetUnreachable {
                target: SocketAddr::new(*ip, self.port).to_string(),
                reason: format!(
                    "{}; --first-ip-only scans only the first resolved address of {}, other addresses accept connections: {alternatives}; pin one with --ip or drop --first-ip-only",
                    outcome.describe(),
                    self.hostname
                ),
                timed_out: *outcome == TcpOutcome::TimedOut,
            };
        }
        let single_literal = matches!(
            self.outcomes.as_slice(),
            [(ip, _)] if self.hostname.parse::<IpAddr>().ok() == Some(*ip)
        );
        let (target, reason) = if single_literal {
            let (ip, outcome) = self.outcomes[0];
            (
                SocketAddr::new(ip, self.port).to_string(),
                outcome.describe(),
            )
        } else {
            let reasons = self
                .outcomes
                .iter()
                .map(|(ip, outcome)| format!("{ip}: {}", outcome.describe()))
                .collect::<Vec<_>>()
                .join("; ");
            (format!("{}:{}", self.hostname, self.port), reasons)
        };
        TlsError::TargetUnreachable {
            target,
            reason,
            timed_out: self.error_type() == ErrorType::Timeout,
        }
    }

    /// Probe-status classification: a single failure kind shared by every
    /// address keeps its specific type, a mix is a generic network error.
    pub(crate) fn error_type(&self) -> ErrorType {
        let all = |wanted: TcpOutcome| self.outcomes.iter().all(|(_, o)| *o == wanted);
        if all(TcpOutcome::TimedOut) {
            ErrorType::Timeout
        } else if all(TcpOutcome::Refused) {
            ErrorType::ConnectionRefused
        } else {
            ErrorType::NetworkError
        }
    }
}

/// Probe the target's addresses with one TCP connect each.
///
/// Drops an address family that is entirely unreachable while the other one
/// answers, returning the removed addresses (empty when nothing was removed).
/// With a gate other than [`ReachabilityGate::Off`], every target is probed
/// and `Err` is returned when the addresses the scan would use accept no
/// connection; with `Off` only targets that mix IPv4 and IPv6 are probed.
pub(crate) async fn assess_tcp_reachability(
    target: &mut Target,
    connect_timeout: Duration,
    gate: ReachabilityGate,
) -> Result<Vec<IpAddr>, Unreachable> {
    let has_v4 = target.ip_addresses.iter().any(IpAddr::is_ipv4);
    let has_v6 = target.ip_addresses.iter().any(IpAddr::is_ipv6);
    let mixed_families = has_v4 && has_v6;
    if !mixed_families && !gate.requires_probe() {
        return Ok(Vec::new());
    }

    let started = Instant::now();
    let probed = probe_addresses(target, connect_timeout).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if gate.requires_probe() && !probed.iter().any(|(_, o)| *o == TcpOutcome::Connected) {
        let unreachable = Unreachable {
            hostname: target.hostname.clone(),
            port: target.port,
            outcomes: probed,
            reachable_elsewhere: Vec::new(),
        };
        #[rustfmt::skip]
        tracing::warn!(event_name = "scan.target.unreachable", operation = "tcp_reachability", address_count = unreachable.outcomes.len(), error_type = ?unreachable.error_type(), duration_ms, outcome = "unreachable", "No resolved address accepted a TCP connection; scan not started");
        return Err(unreachable);
    }
    let dropped = if mixed_families {
        drop_unreachable_family(target, &probed, duration_ms)
    } else {
        Vec::new()
    };
    if gate == ReachabilityGate::FirstAddress {
        check_first_address(target, &probed, duration_ms)?;
    }
    Ok(dropped)
}

async fn probe_addresses(target: &Target, connect_timeout: Duration) -> Vec<(IpAddr, TcpOutcome)> {
    let port = target.port;
    futures::future::join_all(target.ip_addresses.iter().map(|ip| async move {
        (
            *ip,
            tcp_connect(SocketAddr::new(*ip, port), connect_timeout).await,
        )
    }))
    .await
}

/// Drop an address family none of whose addresses accepts a TCP connection
/// while the other family has a reachable address, returning the removed
/// addresses. Only targets that mix IPv4 and IPv6 are probed, and the target
/// is never refused: callers that check every address (the certificate
/// monitor) report per-address failures themselves.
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
    let probed = probe_addresses(target, connect_timeout).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    drop_unreachable_family(target, &probed, duration_ms)
}

/// `--first-ip-only` scans `target.ip_addresses[0]` (after any family drop):
/// another address answering the gate does not make that one reachable, so
/// the scan is refused rather than run against timeouts on the first one.
fn check_first_address(
    target: &Target,
    probed: &[(IpAddr, TcpOutcome)],
    duration_ms: u64,
) -> Result<(), Unreachable> {
    let first_failure = probed
        .iter()
        .find(|(ip, _)| target.ip_addresses.first() == Some(ip))
        .filter(|(_, outcome)| *outcome != TcpOutcome::Connected);
    let Some(&(first, outcome)) = first_failure else {
        return Ok(());
    };
    let unreachable = Unreachable {
        hostname: target.hostname.clone(),
        port: target.port,
        outcomes: vec![(first, outcome)],
        reachable_elsewhere: probed
            .iter()
            .filter(|(_, outcome)| *outcome == TcpOutcome::Connected)
            .map(|(ip, _)| *ip)
            .collect(),
    };
    #[rustfmt::skip]
    tracing::warn!(event_name = "scan.target.first_address_unreachable", operation = "tcp_reachability", reachable_address_count = unreachable.reachable_elsewhere.len(), error_type = ?unreachable.error_type(), duration_ms, outcome = "unreachable", "First resolved address accepted no TCP connection; --first-ip-only scan not started");
    Err(unreachable)
}

fn drop_unreachable_family(
    target: &mut Target,
    probed: &[(IpAddr, TcpOutcome)],
    duration_ms: u64,
) -> Vec<IpAddr> {
    let family_reachable = |ipv6: bool| {
        probed
            .iter()
            .any(|(ip, outcome)| ip.is_ipv6() == ipv6 && *outcome == TcpOutcome::Connected)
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
    tracing::warn!(event_name = "scan.address_family.unreachable", operation = "address_family_reachability", dropped_family, dropped_address_count = dropped.len(), remaining_address_count = target.ip_addresses.len(), duration_ms, outcome = "dropped", "Address family unreachable from this host; scanning remaining addresses");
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
        let dropped = assess_tcp_reachability(
            &mut only_v4,
            Duration::from_millis(50),
            ReachabilityGate::Off,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(only_v4.ip_addresses.len(), 2);
    }

    #[tokio::test]
    async fn unreachable_ipv6_family_is_dropped_when_ipv4_answers() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // 100::/64 is the IPv6 discard-only prefix (RFC 6666): never reachable.
        let mut dual = target(port, &["100::1", "127.0.0.1"]);

        let dropped =
            assess_tcp_reachability(&mut dual, Duration::from_millis(200), ReachabilityGate::Off)
                .await
                .unwrap();

        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            dual.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn ungated_family_drop_probes_only_mixed_targets() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut dual = target(port, &["100::1", "127.0.0.1"]);
        let dropped = drop_unreachable_address_family(&mut dual, Duration::from_millis(200)).await;
        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            dual.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );

        // A single-family target is left alone, even when it is unreachable.
        let mut only_v6 = target(port, &["100::1"]);
        let dropped =
            drop_unreachable_address_family(&mut only_v6, Duration::from_millis(50)).await;
        assert!(dropped.is_empty());
        assert_eq!(only_v6.ip_addresses.len(), 1);
    }

    #[tokio::test]
    async fn unreachable_ipv4_family_is_dropped_when_ipv6_answers() {
        let Ok(listener) = TcpListener::bind(("::1", 0)) else {
            return; // host without IPv6 loopback
        };
        let port = listener.local_addr().unwrap().port();
        // 192.0.2.0/24 (TEST-NET-1) is never routed.
        let mut dual = target(port, &["192.0.2.1", "::1"]);

        let dropped =
            assess_tcp_reachability(&mut dual, Duration::from_millis(200), ReachabilityGate::Off)
                .await
                .unwrap();

        assert_eq!(dropped, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(dual.ip_addresses, vec!["::1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn both_families_kept_when_neither_or_both_answer() {
        // Neither family reachable: keep everything so the scan reports the outage.
        let mut neither = target(9, &["100::1", "192.0.2.1"]);
        let dropped = assess_tcp_reachability(
            &mut neither,
            Duration::from_millis(100),
            ReachabilityGate::Off,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(neither.ip_addresses.len(), 2);

        let Ok(v6) = TcpListener::bind(("::1", 0)) else {
            return;
        };
        let port = v6.local_addr().unwrap().port();
        let _v4 = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let mut both = target(port, &["127.0.0.1", "::1"]);
        let dropped =
            assess_tcp_reachability(&mut both, Duration::from_millis(200), ReachabilityGate::Off)
                .await
                .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(both.ip_addresses.len(), 2);
    }
    fn closed_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn gate_rejects_a_single_literal_address_that_times_out() {
        // 192.0.2.0/24 (TEST-NET-1) is never routed, so the connect times out.
        let mut unroutable = Target::with_ips(
            "192.0.2.1".to_string(),
            443,
            vec!["192.0.2.1".parse().unwrap()],
        )
        .unwrap();

        let unreachable = assess_tcp_reachability(
            &mut unroutable,
            Duration::from_millis(100),
            ReachabilityGate::AnyAddress,
        )
        .await
        .unwrap_err();

        assert_eq!(unreachable.error_type(), ErrorType::Timeout);
        let error = unreachable.to_error();
        assert_eq!(error.observability_code(), "target_unreachable");
        assert_eq!(
            error.to_string(),
            "cannot connect to 192.0.2.1:443 (connection timed out)"
        );
        assert!(matches!(
            error,
            TlsError::TargetUnreachable {
                timed_out: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn gate_rejects_a_hostname_whose_addresses_all_fail() {
        let port = closed_port();
        let mut refused = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut refused,
            Duration::from_millis(500),
            ReachabilityGate::AnyAddress,
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.error_type(), ErrorType::ConnectionRefused);
        assert_eq!(
            unreachable.to_error().to_string(),
            format!("cannot connect to dual.example:{port} (127.0.0.1: connection refused)")
        );
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: false,
                ..
            }
        ));

        let mut mixed = target(port, &["127.0.0.1", "192.0.2.1"]);
        let unreachable = assess_tcp_reachability(
            &mut mixed,
            Duration::from_millis(100),
            ReachabilityGate::AnyAddress,
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.error_type(), ErrorType::NetworkError);
        assert_eq!(
            unreachable.to_error().to_string(),
            format!(
                "cannot connect to dual.example:{port} (127.0.0.1: connection refused; 192.0.2.1: connection timed out)"
            )
        );
        // An address that refused answered, so the target as a whole did not time out.
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn gate_passes_when_one_address_accepts() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut one_alive = target(port, &["127.0.0.1", "192.0.2.1"]);

        let dropped = assess_tcp_reachability(
            &mut one_alive,
            Duration::from_millis(100),
            ReachabilityGate::AnyAddress,
        )
        .await
        .unwrap();

        // Same family: a partial outage is left to the per-address scans.
        assert!(dropped.is_empty());
        assert_eq!(one_alive.ip_addresses.len(), 2);
    }

    #[tokio::test]
    async fn first_address_gate_refuses_a_dead_first_address() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // 127.0.0.2 has no listener: refused on Linux, unrouted (timeout) on macOS.
        let mut dead_first = target(port, &["127.0.0.2", "127.0.0.1"]);

        // Any-address gate: the live second address lets the scan start.
        let mut any = dead_first.clone();
        assess_tcp_reachability(
            &mut any,
            Duration::from_millis(200),
            ReachabilityGate::AnyAddress,
        )
        .await
        .unwrap();

        let unreachable = assess_tcp_reachability(
            &mut dead_first,
            Duration::from_millis(200),
            ReachabilityGate::FirstAddress,
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes.len(), 1);
        assert_eq!(
            unreachable.outcomes[0].0,
            "127.0.0.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            unreachable.reachable_elsewhere,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        let message = unreachable.to_error().to_string();
        assert!(message.starts_with(&format!("cannot connect to 127.0.0.2:{port} (")));
        assert!(message.contains(
            "--first-ip-only scans only the first resolved address of dual.example, other addresses accept connections: 127.0.0.1; pin one with --ip or drop --first-ip-only)"
        ));
        assert_eq!(
            unreachable.to_error().observability_code(),
            "target_unreachable"
        );
        let first_timed_out = unreachable.outcomes[0].1 == TcpOutcome::TimedOut;
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable { timed_out, .. } if timed_out == first_timed_out
        ));
    }

    #[tokio::test]
    async fn first_address_gate_passes_a_live_first_address() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut live_first = target(port, &["127.0.0.1", "127.0.0.2"]);
        let dropped = assess_tcp_reachability(
            &mut live_first,
            Duration::from_millis(200),
            ReachabilityGate::FirstAddress,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(live_first.ip_addresses.len(), 2);

        // The first address of an unreachable family is dropped first, so the
        // scan uses the first address of the family that answers.
        let mut v6_first = target(port, &["100::1", "127.0.0.1"]);
        let dropped = assess_tcp_reachability(
            &mut v6_first,
            Duration::from_millis(200),
            ReachabilityGate::FirstAddress,
        )
        .await
        .unwrap();
        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            v6_first.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn describes_other_connect_failures_by_kind() {
        assert_eq!(
            TcpOutcome::from_error_kind(ErrorKind::TimedOut),
            TcpOutcome::TimedOut
        );
        assert_eq!(
            TcpOutcome::from_error_kind(ErrorKind::NetworkUnreachable),
            TcpOutcome::Failed(ErrorKind::NetworkUnreachable)
        );
        assert_eq!(TcpOutcome::Connected.describe(), "connected");
        assert_eq!(
            TcpOutcome::Failed(ErrorKind::NetworkUnreachable).describe(),
            "connection failed: network unreachable"
        );
    }
}
