// Failed-authentication throttling keyed on the client address.
//
// The per-key rate limiter needs a verified credential, so it cannot slow
// down requests that have none. This layer counts the 401 answers each client
// address receives and, once it reaches `auth_failure_limit` within
// `auth_failure_window_seconds`, answers every request from that address with
// 429 for one window without checking its credentials (OWASP ASVS v4 2.2.1,
// nginx `limit_req` keyed on `$binary_remote_addr`).

use crate::api::{
    config::ApiConfig,
    middleware::{auth::is_public_path, proxy::client_ip},
    models::error::RateLimitErrorResponse,
    state::AppState,
};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::Response,
};
use dashmap::DashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Most client addresses tracked at once, which bounds the memory an attacker
/// with many source addresses can make the throttle use.
const MAX_TRACKED_CLIENTS: usize = 10_000;

/// IPv6 clients are counted per /64, the smallest prefix a site is assigned
/// (RFC 6177), so one host cannot rotate through its own subnet.
const IPV6_CLIENT_PREFIX_MASK: u128 = !((1u128 << 64) - 1);

struct FailureWindow {
    started: Instant,
    failures: u32,
    blocked_until: Option<Instant>,
}

impl FailureWindow {
    fn is_live(&self, now: Instant, window: Duration) -> bool {
        self.blocked_until.is_some_and(|until| until > now)
            || now.saturating_duration_since(self.started) < window
    }
}

/// Per-client counter of failed authentications.
pub struct AuthFailureThrottle {
    windows: DashMap<IpAddr, FailureWindow>,
    limit: u32,
    window: Duration,
    capacity: usize,
    capacity_reported: AtomicBool,
}

impl AuthFailureThrottle {
    pub fn new(limit: u32, window_seconds: u64) -> Self {
        Self::with_capacity(limit, window_seconds, MAX_TRACKED_CLIENTS)
    }

    pub fn from_config(config: &ApiConfig) -> Self {
        Self::new(
            config.auth_failure_limit,
            config.auth_failure_window_seconds,
        )
    }

    fn with_capacity(limit: u32, window_seconds: u64, capacity: usize) -> Self {
        Self {
            windows: DashMap::new(),
            limit,
            window: Duration::from_secs(window_seconds),
            capacity,
            capacity_reported: AtomicBool::new(false),
        }
    }

    /// Seconds the client must wait when it is throttled at `now`.
    fn retry_after(&self, client: IpAddr, now: Instant) -> Option<u64> {
        let entry = self.windows.get(&client_key(client))?;
        let until = entry.blocked_until.filter(|until| *until > now)?;
        Some(ceil_seconds(until - now))
    }

    /// Count one failed authentication; true when it starts a block.
    fn record_failure(&self, client: IpAddr, now: Instant) -> bool {
        let key = client_key(client);
        if !self.windows.contains_key(&key) && self.windows.len() >= self.capacity {
            self.prune(now);
            if self.windows.len() >= self.capacity {
                if !self.capacity_reported.swap(true, Ordering::Relaxed) {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "api.auth.throttle.capacity_exhausted", tracked_clients = self.capacity, outcome = "untracked", "Failed-authentication throttle is tracking its maximum number of client addresses; new addresses are not counted");
                }
                return false;
            }
            self.capacity_reported.store(false, Ordering::Relaxed);
        }
        let mut entry = self.windows.entry(key).or_insert(FailureWindow {
            started: now,
            failures: 0,
            blocked_until: None,
        });
        if !entry.is_live(now, self.window) {
            *entry = FailureWindow {
                started: now,
                failures: 0,
                blocked_until: None,
            };
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.limit && entry.blocked_until.is_none() {
            entry.blocked_until = Some(now + self.window);
            return true;
        }
        false
    }

    fn prune(&self, now: Instant) {
        self.windows
            .retain(|_, window| window.is_live(now, self.window));
    }

    /// Drop expired client entries (called periodically).
    pub fn cleanup(&self) {
        self.prune(Instant::now());
    }

    fn throttled_response(&self, retry_after: u64) -> Response {
        let body = RateLimitErrorResponse {
            error: "Too many failed authentication attempts".to_string(),
            limit: self.limit,
            window_seconds: self.window.as_secs(),
            retry_after,
        };
        let json = serde_json::to_string(&body)
            .expect("rate limit error response contains only serializable fields");
        let reset_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + retry_after;
        let mut response = Response::new(Body::from(json));
        *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        let headers = response.headers_mut();
        headers.insert("Content-Type", HeaderValue::from_static("application/json"));
        headers.insert("Retry-After", HeaderValue::from(retry_after));
        headers.insert("X-RateLimit-Limit", HeaderValue::from(self.limit));
        headers.insert("X-RateLimit-Remaining", HeaderValue::from_static("0"));
        headers.insert("X-RateLimit-Reset", HeaderValue::from(reset_at));
        response
    }
}

fn client_key(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V4(address) => IpAddr::V4(address),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => IpAddr::V4(mapped),
            None => IpAddr::V6(Ipv6Addr::from(
                u128::from(address) & IPV6_CLIENT_PREFIX_MASK,
            )),
        },
    }
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() > 0))
        .max(1)
}

/// Middleware answering 429 to client addresses with too many failed
/// authentications; it wraps `authenticate`, so it sees its 401 answers.
pub async fn throttle_failed_authentication(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let throttle = &state.auth_throttle;
    if throttle.limit == 0 || is_public_path(req.uri().path()) {
        return next.run(req).await;
    }
    let Some(client) = client_ip(&req, &state) else {
        #[rustfmt::skip]
        tracing::debug!(event_name = "api.auth.throttle.no_client_address", outcome = "skipped", "Request has no client address; failed-authentication throttle skipped");
        return next.run(req).await;
    };
    if let Some(retry_after) = throttle.retry_after(client, Instant::now()) {
        #[rustfmt::skip]
        tracing::debug!(event_name = "api.auth.throttle.rejected", client_ip = %client, retry_after_seconds = retry_after, outcome = "rejected", "Request from a throttled client address rejected");
        return throttle.throttled_response(retry_after);
    }
    let response = next.run(req).await;
    if response.status() == StatusCode::UNAUTHORIZED
        && throttle.record_failure(client, Instant::now())
    {
        let block_seconds = throttle.window.as_secs();
        #[rustfmt::skip]
        tracing::warn!(target: "audit", event_name = "api.auth.throttled", client_ip = %client, failures = throttle.limit, window_seconds = block_seconds, block_seconds, outcome = "throttled", "Client address throttled after repeated failed authentications");
    }
    response
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn blocks_after_the_limit_and_releases_after_the_window() {
        let throttle = AuthFailureThrottle::new(3, 60);
        let start = Instant::now();
        let client = addr("198.51.100.7");

        assert!(!throttle.record_failure(client, start));
        assert!(!throttle.record_failure(client, start));
        assert_eq!(throttle.retry_after(client, start), None);
        assert!(throttle.record_failure(client, start));
        assert_eq!(throttle.retry_after(client, start), Some(60));
        assert_eq!(
            throttle.retry_after(client, start + Duration::from_millis(30_500)),
            Some(30)
        );
        // Failures counted while blocked do not restart the block.
        assert!(!throttle.record_failure(client, start + Duration::from_secs(10)));
        assert_eq!(throttle.retry_after(addr("198.51.100.8"), start), None);

        let later = start + Duration::from_secs(60);
        assert_eq!(throttle.retry_after(client, later), None);
        // The next failure after the block starts a fresh window.
        assert!(!throttle.record_failure(client, later));
        assert_eq!(throttle.retry_after(client, later), None);
    }

    #[test]
    fn failures_outside_the_window_do_not_add_up() {
        let throttle = AuthFailureThrottle::new(2, 60);
        let start = Instant::now();
        let client = addr("198.51.100.7");

        assert!(!throttle.record_failure(client, start));
        assert!(!throttle.record_failure(client, start + Duration::from_secs(61)));
        assert!(throttle.record_failure(client, start + Duration::from_secs(62)));
    }

    #[test]
    fn ipv6_clients_share_their_64_and_mapped_ipv4_is_ipv4() {
        assert_eq!(
            client_key(addr("2001:db8:1:2:aaaa::1")),
            addr("2001:db8:1:2::")
        );
        assert_eq!(client_key(addr("::ffff:192.0.2.9")), addr("192.0.2.9"));

        let throttle = AuthFailureThrottle::new(2, 60);
        let now = Instant::now();
        assert!(!throttle.record_failure(addr("2001:db8:1:2::1"), now));
        assert!(throttle.record_failure(addr("2001:db8:1:2::2"), now));
        assert_eq!(throttle.retry_after(addr("2001:db8:1:2::3"), now), Some(60));
        assert_eq!(throttle.retry_after(addr("2001:db8:1:3::1"), now), None);
    }

    #[test]
    fn tracked_clients_are_bounded_and_expired_entries_make_room() {
        let throttle = AuthFailureThrottle::with_capacity(2, 60, 2);
        let start = Instant::now();
        assert!(!throttle.record_failure(addr("192.0.2.1"), start));
        assert!(!throttle.record_failure(addr("192.0.2.2"), start));

        // Full: a third address is not tracked (reported once).
        assert!(!throttle.record_failure(addr("192.0.2.3"), start));
        assert!(!throttle.record_failure(addr("192.0.2.3"), start));
        assert_eq!(throttle.windows.len(), 2);
        assert!(throttle.capacity_reported.load(Ordering::Relaxed));
        // A tracked address still counts while the table is full.
        assert!(throttle.record_failure(addr("192.0.2.1"), start));

        // Once the windows expire, pruning frees room for new addresses.
        let later = start + Duration::from_secs(61);
        assert!(!throttle.record_failure(addr("192.0.2.3"), later));
        assert!(!throttle.capacity_reported.load(Ordering::Relaxed));
        assert_eq!(throttle.windows.len(), 1);
    }

    #[test]
    fn cleanup_drops_expired_entries_and_keeps_live_ones() {
        let throttle = AuthFailureThrottle::new(5, 60);
        let now = Instant::now();
        throttle.record_failure(addr("192.0.2.1"), now - Duration::from_secs(120));
        throttle.record_failure(addr("192.0.2.2"), now);
        throttle.cleanup();
        assert_eq!(throttle.windows.len(), 1);
        assert!(throttle.windows.contains_key(&addr("192.0.2.2")));
    }

    #[test]
    fn ceil_seconds_rounds_up_and_never_says_zero() {
        assert_eq!(ceil_seconds(Duration::from_millis(1)), 1);
        assert_eq!(ceil_seconds(Duration::from_millis(1500)), 2);
        assert_eq!(ceil_seconds(Duration::from_secs(4)), 4);
    }
}
