// SOCKS5 client (RFC 1928) with username/password authentication (RFC 1929).
//
// Only the CONNECT command is implemented. `socks5://` resolves the target
// locally and sends an IP address; `socks5h://` sends the hostname so the
// proxy resolves it (curl's convention). Credentials are never logged and are
// redacted from `Debug` output.

use crate::utils::network::{canonical_target, resolve_hostname_unsafe, split_target_host_port};
use crate::utils::proxy::ProxyConfig;
use crate::{Result, TlsError};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Default SOCKS port.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
const USER_PASS_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
/// RFC 1928 §6: the destination refused the connection.
const REPLY_CONNECTION_REFUSED: u8 = 0x05;
const CONNECTED_EVENT: &str = "network.socks5.connected";

/// Who resolves destination hostnames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5Resolution {
    /// `socks5://`: resolve locally, send an IP address.
    Local,
    /// `socks5h://`: send the hostname, the proxy resolves it.
    Remote,
}

/// A parsed `socks5://` or `socks5h://` proxy.
pub struct Socks5Proxy {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub resolution: Socks5Resolution,
}

impl std::fmt::Debug for Socks5Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Proxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("authenticated", &self.username.is_some())
            .field("resolution", &self.resolution)
            .finish()
    }
}

/// Where the proxy should connect.
#[derive(Debug, Clone, Copy)]
pub enum Socks5Destination<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

impl Socks5Proxy {
    /// Parse `socks5://[user[:pass]@]host[:port]` or `socks5h://...`.
    /// Returns `Ok(None)` for any other proxy string (HTTP proxies).
    pub fn parse(proxy: &str) -> Result<Option<Self>> {
        let proxy = proxy.trim();
        let Some((scheme, rest)) = proxy.split_once("://") else {
            return Ok(None);
        };
        let resolution = if scheme.eq_ignore_ascii_case("socks5") {
            Socks5Resolution::Local
        } else if scheme.eq_ignore_ascii_case("socks5h") {
            Socks5Resolution::Remote
        } else {
            return Ok(None);
        };
        // Reuse the HTTP proxy parser for credentials (percent-decoded) and host
        // validation; only the default port differs.
        let parsed = ProxyConfig::parse(&format!("http://{rest}"))?;
        let hostport = rest.rsplit_once('@').map_or(rest, |(_, hostport)| hostport);
        let (_, explicit_port) = split_target_host_port(hostport)?;
        for (label, value) in [
            ("username", &parsed.username),
            ("password", &parsed.password),
        ] {
            if value.as_ref().is_some_and(|value| value.len() > 255) {
                return Err(TlsError::InvalidInput {
                    message: format!("SOCKS5 proxy {label} exceeds 255 bytes"),
                });
            }
        }
        Ok(Some(Self {
            host: parsed.host,
            port: explicit_port.unwrap_or(DEFAULT_SOCKS_PORT),
            username: parsed.username,
            password: parsed.password,
            resolution,
        }))
    }

    /// True for `socks5h://` (the proxy resolves hostnames).
    pub fn remote_dns(&self) -> bool {
        self.resolution == Socks5Resolution::Remote
    }

    /// `host:port` of the proxy, without credentials.
    pub fn authority(&self) -> String {
        canonical_target(&self.host, self.port)
    }
}

/// Open a TCP connection to `destination` through `proxy`. Resolving the
/// proxy, each connect attempt to one of its addresses and the SOCKS
/// handshake are each bounded by `connect_timeout`, so an unreachable proxy
/// address (e.g. a blackholed IPv6 route) falls back to the next one, as the
/// HTTP CONNECT path does.
pub async fn connect(
    proxy: &Socks5Proxy,
    destination: Socks5Destination<'_>,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    let started = std::time::Instant::now();
    let timed_out = |_| TlsError::Timeout {
        duration: Some(connect_timeout),
    };
    let outcome = async {
        let ips = tokio::time::timeout(connect_timeout, resolve_hostname_unsafe(&proxy.host))
            .await
            .map_err(timed_out)??;
        let mut stream = connect_proxy(&ips, proxy.port, connect_timeout).await?;
        tokio::time::timeout(connect_timeout, handshake(&mut stream, proxy, destination))
            .await
            .map_err(timed_out)??;
        Ok(stream)
    }
    .await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match &outcome {
        Ok(_) => log_connected(duration_ms, proxy),
        Err(error) => log_failed(duration_ms, error),
    }
    outcome
}

#[rustfmt::skip]
fn log_connected(duration_ms: u64, proxy: &Socks5Proxy) { tracing::debug!(event_name = CONNECTED_EVENT, outcome = "success", duration_ms, authenticated = proxy.username.is_some(), remote_dns = proxy.remote_dns(), "SOCKS5 tunnel established"); }

#[rustfmt::skip]
fn log_failed(duration_ms: u64, error: &TlsError) { tracing::debug!(event_name = CONNECTED_EVENT, outcome = "failure", duration_ms, error_code = error.observability_code(), "SOCKS5 tunnel failed"); }

async fn connect_proxy(ips: &[IpAddr], port: u16, attempt_timeout: Duration) -> Result<TcpStream> {
    let mut last_error = TlsError::Other("No IP addresses found for SOCKS5 proxy".to_string());
    for ip in ips {
        match tokio::time::timeout(
            attempt_timeout,
            TcpStream::connect(SocketAddr::new(*ip, port)),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                last_error = TlsError::Other(format!("Failed to connect to SOCKS5 proxy: {error}"))
            }
            Err(_) => {
                last_error = TlsError::Timeout {
                    duration: Some(attempt_timeout),
                }
            }
        }
    }
    Err(last_error)
}

async fn handshake(
    stream: &mut TcpStream,
    proxy: &Socks5Proxy,
    destination: Socks5Destination<'_>,
) -> Result<()> {
    let greeting: &[u8] = if proxy.username.is_some() {
        &[SOCKS_VERSION, 2, METHOD_NO_AUTH, METHOD_USER_PASS]
    } else {
        &[SOCKS_VERSION, 1, METHOD_NO_AUTH]
    };
    stream.write_all(greeting).await?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice[0] != SOCKS_VERSION {
        return Err(socks_error(format!(
            "proxy answered with version {} (not a SOCKS5 proxy)",
            choice[0]
        )));
    }
    match choice[1] {
        METHOD_NO_AUTH => {}
        METHOD_USER_PASS if proxy.username.is_some() => authenticate(stream, proxy).await?,
        METHOD_NONE_ACCEPTABLE => {
            return Err(socks_error(
                "proxy accepts none of the offered authentication methods".to_string(),
            ));
        }
        other => {
            return Err(socks_error(format!(
                "proxy selected an authentication method that was not offered ({other})"
            )));
        }
    }
    stream.write_all(&connect_request(destination)?).await?;
    read_connect_reply(stream, destination).await
}

/// RFC 1929 username/password sub-negotiation.
async fn authenticate(stream: &mut TcpStream, proxy: &Socks5Proxy) -> Result<()> {
    let username = proxy.username.as_deref().unwrap_or_default().as_bytes();
    let password = proxy.password.as_deref().unwrap_or_default().as_bytes();
    let mut request = vec![USER_PASS_VERSION, username.len() as u8];
    request.extend_from_slice(username);
    request.push(password.len() as u8);
    request.extend_from_slice(password);
    stream.write_all(&request).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(socks_error(
            "proxy rejected the username/password".to_string(),
        ));
    }
    Ok(())
}

fn connect_request(destination: Socks5Destination<'_>) -> Result<Vec<u8>> {
    let mut request = vec![SOCKS_VERSION, CMD_CONNECT, 0x00];
    let port = match destination {
        Socks5Destination::Ip(addr) => {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    request.push(ATYP_IPV4);
                    request.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    request.push(ATYP_IPV6);
                    request.extend_from_slice(&ip.octets());
                }
            }
            addr.port()
        }
        Socks5Destination::Domain(host, port) => {
            let host = host.trim_end_matches('.').as_bytes();
            if host.is_empty() || host.len() > 255 {
                return Err(TlsError::InvalidInput {
                    message: "SOCKS5 destination hostname must be 1-255 bytes".to_string(),
                });
            }
            request.push(ATYP_DOMAIN);
            request.push(host.len() as u8);
            request.extend_from_slice(host);
            port
        }
    };
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

async fn read_connect_reply(
    stream: &mut TcpStream,
    destination: Socks5Destination<'_>,
) -> Result<()> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION {
        return Err(socks_error(format!(
            "malformed CONNECT reply (version {})",
            header[0]
        )));
    }
    if let (REPLY_CONNECTION_REFUSED, Socks5Destination::Ip(addr)) = (header[1], destination) {
        return Err(TlsError::ConnectionRefused { addr });
    }
    if header[1] != 0 {
        return Err(socks_error(format!(
            "CONNECT failed: {} (reply {})",
            reply_text(header[1]),
            header[1]
        )));
    }
    let address_len = match header[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => usize::from(stream.read_u8().await?),
        other => {
            return Err(socks_error(format!(
                "CONNECT reply has unknown address type {other}"
            )));
        }
    };
    // BND.ADDR + BND.PORT are not needed; consume them so the tunnel starts clean.
    let mut bound = vec![0u8; address_len + 2];
    stream.read_exact(&mut bound).await?;
    Ok(())
}

/// RFC 1928 §6 reply field.
fn reply_text(code: u8) -> &'static str {
    match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unassigned error",
    }
}

fn socks_error(details: String) -> TlsError {
    TlsError::UnexpectedResponse {
        details: format!("SOCKS5 proxy: {details}"),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "socks5_tests.rs"]
pub(crate) mod tests;
