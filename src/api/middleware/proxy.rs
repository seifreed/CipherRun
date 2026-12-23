use crate::api::{server::PeerAddr, state::AppState};
use axum::{extract::ConnectInfo, http::Request};
use std::net::IpAddr;
use std::sync::Arc;

/// Resolve the client address without trusting spoofable forwarding headers.
///
/// Every proxy appends the address it received the request from, so only the
/// entries added by trusted proxies are reliable: the client is the rightmost
/// `X-Forwarded-For` address that is not itself a trusted proxy (MDN
/// X-Forwarded-For "Security and privacy concerns", nginx realip with
/// `real_ip_recursive on`). Entries to its left were written by the client.
/// An entry that is not an IP address stops the walk at the last trusted hop.
pub fn client_ip<B>(request: &Request<B>, state: &Arc<AppState>) -> Option<IpAddr> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<PeerAddr>>()
        .map(|ConnectInfo(PeerAddr(address))| address.ip())?;
    let trusted = |address: IpAddr| {
        state
            .config
            .trusted_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(address))
    };
    let mut client = peer;
    if !trusted(client) {
        return Some(client);
    }
    // Split the raw bytes: a value with one non-ASCII byte the client wrote
    // (nginx appends to the client's own header) must still yield the
    // entries the trusted proxies appended, not be dropped as a whole.
    let forwarded: Vec<&[u8]> = request
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .collect();
    for entry in forwarded.into_iter().rev() {
        let Some(address) = std::str::from_utf8(entry)
            .ok()
            .and_then(|entry| entry.trim().parse::<IpAddr>().ok())
        else {
            break;
        };
        client = address;
        if !trusted(client) {
            break;
        }
    }
    Some(client)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ApiConfig;
    use axum::http::Request;
    use std::net::SocketAddr;

    #[test]
    fn returns_none_when_request_has_no_peer_address() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let request = Request::new(());

        assert_eq!(client_ip(&request, &state), None);
    }

    #[test]
    fn ignores_forwarded_address_from_untrusted_peer() {
        let state = Arc::new(AppState::new(ApiConfig::default()).unwrap());
        let request = Request::builder()
            .header("x-forwarded-for", "198.51.100.8")
            .body(())
            .unwrap();
        let mut request = request;
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr("192.0.2.10:443".parse().unwrap())));
        assert_eq!(
            client_ip(&request, &state),
            Some("192.0.2.10".parse().unwrap())
        );
    }

    #[test]
    fn accepts_forwarded_address_from_trusted_proxy() {
        let config = ApiConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config).unwrap());
        let mut request = Request::builder()
            .header("x-forwarded-for", "198.51.100.8, 192.0.2.10")
            .body(())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr(SocketAddr::new(
                "192.0.2.10".parse().unwrap(),
                443,
            ))));
        assert_eq!(
            client_ip(&request, &state),
            Some("198.51.100.8".parse().unwrap())
        );
    }

    #[test]
    fn falls_back_to_trusted_peer_when_forwarded_address_is_invalid() {
        let config = ApiConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config).unwrap());
        let mut request = Request::builder()
            .header("x-forwarded-for", "not-an-ip")
            .body(())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr("192.0.2.10:443".parse().unwrap())));

        assert_eq!(
            client_ip(&request, &state),
            Some("192.0.2.10".parse().unwrap())
        );
    }

    fn trusted_request(forwarded: &[&str]) -> (Arc<AppState>, Request<()>) {
        let config = ApiConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config).unwrap());
        let mut builder = Request::builder();
        for value in forwarded {
            builder = builder.header("x-forwarded-for", *value);
        }
        let mut request = builder.body(()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr("192.0.2.10:443".parse().unwrap())));
        (state, request)
    }

    #[test]
    fn client_supplied_leftmost_entry_is_not_the_client_address() {
        // The client sent "X-Forwarded-For: 203.0.113.66"; the trusted proxy
        // appended the address it saw.
        let (state, request) = trusted_request(&["203.0.113.66, 198.51.100.8"]);

        assert_eq!(
            client_ip(&request, &state),
            Some("198.51.100.8".parse().unwrap())
        );
    }

    #[test]
    fn skips_trusted_proxy_hops_from_the_right() {
        let (state, request) =
            trusted_request(&["203.0.113.66", "198.51.100.8, 192.0.2.20, 192.0.2.30"]);

        assert_eq!(
            client_ip(&request, &state),
            Some("198.51.100.8".parse().unwrap())
        );
    }

    #[test]
    fn invalid_entry_stops_at_the_last_trusted_hop() {
        let (state, request) = trusted_request(&["198.51.100.8, not-an-ip, 192.0.2.20"]);

        assert_eq!(
            client_ip(&request, &state),
            Some("192.0.2.20".parse().unwrap())
        );
    }

    #[test]
    fn all_trusted_entries_yield_the_leftmost_trusted_address() {
        let (state, request) = trusted_request(&["192.0.2.20, 192.0.2.30"]);

        assert_eq!(
            client_ip(&request, &state),
            Some("192.0.2.20".parse().unwrap())
        );
    }

    /// nginx appends the address it saw to the client's own header, so a
    /// client byte outside ASCII must not hide the appended entries and make
    /// the trusted proxy the client (shared throttle bucket, audit logs
    /// naming the proxy).
    #[test]
    fn a_non_ascii_client_entry_keeps_the_appended_addresses() {
        let (state, mut request) = trusted_request(&[]);
        request.headers_mut().append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\xe9t\xe9, 198.51.100.8").unwrap(),
        );

        assert_eq!(
            client_ip(&request, &state),
            Some("198.51.100.8".parse().unwrap())
        );
    }

    #[test]
    fn missing_header_keeps_the_trusted_peer() {
        let (state, request) = trusted_request(&[]);

        assert_eq!(
            client_ip(&request, &state),
            Some("192.0.2.10".parse().unwrap())
        );
    }
}
