use crate::api::{server::PeerAddr, state::AppState};
use axum::{extract::ConnectInfo, http::Request};
use std::net::IpAddr;
use std::sync::Arc;

/// Resolve the client address without trusting spoofable forwarding headers.
///
/// `X-Forwarded-For` is read only when the TCP peer is a trusted proxy. Each
/// proxy appends the address it received the request from, so the list is
/// walked from the right and the first address that is not itself a trusted
/// proxy is the client. Entries to the left of it are supplied by the client
/// and can be forged.
pub fn client_ip<B>(request: &Request<B>, state: &Arc<AppState>) -> Option<IpAddr> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<PeerAddr>>()
        .map(|ConnectInfo(PeerAddr(address))| address.ip());
    let peer = peer?;
    let is_trusted = |ip: IpAddr| {
        state
            .config
            .trusted_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(ip))
    };
    if !is_trusted(peer) {
        return Some(peer);
    }

    let mut entries = Vec::new();
    for value in request.headers().get_all("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return Some(peer);
        };
        entries.extend(value.split(','));
    }

    let mut client = peer;
    for entry in entries.iter().rev() {
        let Ok(ip) = entry.trim().parse::<IpAddr>() else {
            break;
        };
        client = ip;
        if !is_trusted(ip) {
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

    #[test]
    fn ignores_client_supplied_entries_left_of_the_proxy_hop() {
        let config = ApiConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config).unwrap());
        // The client sent "203.0.113.66"; the proxy appended the real address.
        let mut request = Request::builder()
            .header("x-forwarded-for", "203.0.113.66, 198.51.100.8")
            .body(())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr("192.0.2.10:443".parse().unwrap())));

        assert_eq!(
            client_ip(&request, &state),
            Some("198.51.100.8".parse().unwrap())
        );
    }

    #[test]
    fn skips_trusted_proxy_hops_and_reads_repeated_headers() {
        let config = ApiConfig {
            trusted_proxy_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let state = Arc::new(AppState::new(config).unwrap());
        let mut request = Request::builder()
            .header("x-forwarded-for", "203.0.113.66")
            .header("x-forwarded-for", "198.51.100.8, 192.0.2.20")
            .body(())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr("192.0.2.10:443".parse().unwrap())));

        assert_eq!(
            client_ip(&request, &state),
            Some("198.51.100.8".parse().unwrap())
        );
    }
}
