// Proxy support for HTTP/HTTPS connections
// Supports CONNECT method for HTTPS proxying

use crate::Result;
use crate::error::TlsError;
use crate::utils::network::canonical_target;
use crate::utils::socks5::{self, Socks5Destination, Socks5Proxy, Socks5Resolution};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Which tunnelling protocol the proxy speaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyKind {
    /// `http://` (or bare `host:port`): HTTP `CONNECT`.
    Http,
    /// `socks5://` (local DNS) or `socks5h://` (the proxy resolves names).
    /// `target_name` is the scanned hostname that `socks5h://` sends in place
    /// of the locally resolved address (see `network_runtime::scope_proxy_for_target`).
    Socks5 {
        resolution: Socks5Resolution,
        target_name: Option<String>,
    },
}

/// Proxy configuration
#[derive(Clone)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub kind: ProxyKind,
}

/// Debug output never contains proxy credentials.
impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| "<redacted>");
        f.debug_struct("ProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &redact(&self.username))
            .field("password", &redact(&self.password))
            .field("kind", &self.kind)
            .finish()
    }
}

impl ProxyConfig {
    /// Parse proxy string (host:port, http://host:port, user:pass@host:port,
    /// `socks5://[user[:pass]@]host[:port]` or `socks5h://...`)
    pub fn parse(proxy_str: &str) -> Result<Self> {
        if let Some(socks) = Socks5Proxy::parse(proxy_str)? {
            return Ok(Self {
                host: socks.host,
                port: socks.port,
                username: socks.username,
                password: socks.password,
                kind: ProxyKind::Socks5 {
                    resolution: socks.resolution,
                    target_name: None,
                },
            });
        }
        let proxy_str = proxy_str.trim();
        let (proxy_str, url_form) = if let Some((scheme, rest)) = proxy_str.split_once("://") {
            if !scheme.eq_ignore_ascii_case("http") {
                crate::tls_bail!(
                    "Unsupported proxy scheme; only http://, socks5:// and socks5h:// proxies are supported"
                );
            }
            (rest, true)
        } else {
            (proxy_str, false)
        };
        // Check for user:pass@host:port format
        if let Some((auth, hostport)) = proxy_str.rsplit_once('@') {
            let decode = |value: &str| -> Result<String> {
                if url_form {
                    urlencoding::decode(value)
                        .map(|decoded| decoded.into_owned())
                        .map_err(|error| crate::TlsError::InvalidInput {
                            message: format!("Invalid proxy credentials: {error}"),
                        })
                } else {
                    Ok(value.to_string())
                }
            };

            let (username, password) = if let Some((u, p)) = auth.split_once(':') {
                if u.is_empty() {
                    crate::tls_bail!("Proxy username cannot be empty");
                }
                (Some(decode(u)?), Some(decode(p)?))
            } else {
                if auth.is_empty() {
                    crate::tls_bail!("Proxy username cannot be empty");
                }
                (Some(decode(auth)?), None)
            };

            let (host, port) = Self::parse_hostport(hostport)?;
            Ok(Self {
                host,
                port,
                username,
                password,
                kind: ProxyKind::Http,
            })
        } else {
            // Simple host:port format
            let (host, port) = Self::parse_hostport(proxy_str)?;
            Ok(Self {
                host,
                port,
                username: None,
                password: None,
                kind: ProxyKind::Http,
            })
        }
    }

    /// Parse host:port string
    fn parse_hostport(hostport: &str) -> Result<(String, u16)> {
        use crate::utils::network::split_target_host_port;

        if hostport.trim().is_empty() {
            crate::tls_bail!("Proxy host cannot be empty");
        }
        if hostport.contains("://") {
            crate::tls_bail!("Proxy host must be host[:port], not a URL");
        }
        let (host, port) = split_target_host_port(hostport)?;
        crate::security::validate_hostname(&host).map_err(|error| TlsError::InvalidInput {
            message: format!("Invalid proxy host: {error}"),
        })?;
        // Default to port 8080 for HTTP proxies
        Ok((host, port.unwrap_or(8080)))
    }

    /// Get socket address for proxy
    pub async fn socket_addr(&self) -> Result<SocketAddr> {
        let addrs = self.socket_addrs().await?;
        Self::first_socket_addr(addrs)
    }

    fn first_socket_addr(addrs: Vec<SocketAddr>) -> Result<SocketAddr> {
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| TlsError::Other("No IP addresses found for proxy".to_string()))
    }

    /// Get all socket addresses for proxy resolution.
    pub async fn socket_addrs(&self) -> Result<Vec<SocketAddr>> {
        use crate::utils::network::resolve_hostname_unsafe;

        let ips = resolve_hostname_unsafe(&self.host).await?;
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, self.port))
            .collect())
    }

    pub fn authority(&self) -> String {
        canonical_target(&self.host, self.port)
    }

    /// True for a `socks5://` or `socks5h://` proxy.
    pub fn is_socks(&self) -> bool {
        matches!(self.kind, ProxyKind::Socks5 { .. })
    }

    /// For `socks5h://`, remember the target hostname so connections to its
    /// locally resolved addresses are sent to the proxy by name. An address
    /// target replaces any name set before: it is sent as is.
    pub fn with_target_name(mut self, hostname: &str) -> Self {
        if let ProxyKind::Socks5 {
            resolution: Socks5Resolution::Remote,
            target_name,
        } = &mut self.kind
        {
            *target_name = hostname
                .parse::<IpAddr>()
                .is_err()
                .then(|| hostname.to_string());
        }
        self
    }

    /// True for `socks5h://`: the proxy resolves hostnames itself.
    pub fn resolves_names(&self) -> bool {
        matches!(
            self.kind,
            ProxyKind::Socks5 {
                resolution: Socks5Resolution::Remote,
                ..
            }
        )
    }

    /// True when connections are sent to the proxy by the scanned hostname
    /// (`socks5h://` after [`Self::with_target_name`]).
    pub fn sends_target_by_name(&self) -> bool {
        matches!(
            self.kind,
            ProxyKind::Socks5 {
                target_name: Some(_),
                ..
            }
        )
    }

    fn scheme(&self) -> &'static str {
        match self.kind {
            ProxyKind::Http => "http",
            ProxyKind::Socks5 {
                resolution: Socks5Resolution::Local,
                ..
            } => "socks5",
            ProxyKind::Socks5 { .. } => "socks5h",
        }
    }

    pub fn url(&self) -> String {
        let scheme = self.scheme();
        match (&self.username, &self.password) {
            (Some(username), Some(password)) => {
                format!(
                    "{scheme}://{}:{}@{}",
                    urlencoding::encode(username),
                    urlencoding::encode(password),
                    self.authority()
                )
            }
            (Some(username), None) => {
                format!(
                    "{scheme}://{}@{}",
                    urlencoding::encode(username),
                    self.authority()
                )
            }
            _ => format!("{scheme}://{}", self.authority()),
        }
    }
}

/// Where a SOCKS5 proxy should connect. An address is sent as is, except that
/// `socks5h://` sends the scanned hostname in its place; any other hostname is
/// sent by name (`socks5h://`) or resolved locally first (`socks5://`).
async fn socks5_destination<'a>(
    proxy: &Socks5Proxy,
    target_name: Option<&'a str>,
    target_host: &'a str,
    target_port: u16,
) -> Result<Socks5Destination<'a>> {
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        return Ok(match target_name {
            Some(name) if proxy.remote_dns() => Socks5Destination::Domain(name, target_port),
            _ => Socks5Destination::Ip(SocketAddr::new(ip, target_port)),
        });
    }
    if proxy.remote_dns() {
        return Ok(Socks5Destination::Domain(target_host, target_port));
    }
    let ip = crate::utils::network::resolve_hostname_unsafe(target_host)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            TlsError::Other("No IP addresses found for the proxied target".to_string())
        })?;
    Ok(Socks5Destination::Ip(SocketAddr::new(ip, target_port)))
}

/// Longest wait for an HTTP proxy's CONNECT response, whatever the caller's
/// connect timeout.
const MAX_PROXY_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Connect to target through the proxy: HTTP CONNECT or SOCKS5.
pub async fn connect_via_proxy(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    if let ProxyKind::Socks5 {
        resolution,
        target_name,
    } = &proxy.kind
    {
        let socks = Socks5Proxy {
            host: proxy.host.clone(),
            port: proxy.port,
            username: proxy.username.clone(),
            password: proxy.password.clone(),
            resolution: *resolution,
        };
        let destination =
            socks5_destination(&socks, target_name.as_deref(), target_host, target_port).await?;
        return socks5::connect(&socks, destination, connect_timeout).await;
    }
    // Connect to proxy
    let proxy_addrs = proxy.socket_addrs().await?;
    let mut stream = connect_to_any_socket_addr(&proxy_addrs, connect_timeout).await?;

    // Send CONNECT request
    let connect_request =
        build_connect_request(target_host, target_port, &proxy.username, &proxy.password);

    stream.write_all(connect_request.as_bytes()).await?;

    // Read proxy response one byte at a time: `into_inner` below discards
    // whatever a larger buffer had read past the blank line, and a server that
    // speaks first (SMTP/IMAP/FTP banner) can arrive in the same segment as
    // the `200` response.
    let mut reader = BufReader::with_capacity(1, stream);
    let mut status_line = String::new();

    // The whole CONNECT response (status line and headers) must arrive within
    // the caller's connect timeout, capped at MAX_PROXY_RESPONSE_TIMEOUT, so
    // a short --connect-timeout or HTTP request timeout also bounds a proxy
    // that accepts the connection but never answers.
    let response_timeout = connect_timeout.min(MAX_PROXY_RESPONSE_TIMEOUT);
    let started = tokio::time::Instant::now();
    timeout(
        response_timeout,
        read_proxy_line(&mut reader, &mut status_line),
    )
    .await
    .map_err(|_| TlsError::Other("Proxy response timeout".to_string()))??;

    // Parse HTTP status code from "HTTP/1.x NNN Reason" — substring matching "200"
    // would accept any response body or reason phrase that happens to contain "200".
    let status_token =
        status_line
            .split(' ')
            .nth(1)
            .ok_or_else(|| TlsError::UnexpectedResponse {
                details: format!(
                    "Proxy CONNECT response missing status code: {}",
                    status_line_for_display(&status_line)
                ),
            })?;
    let status_code: u16 = status_token
        .parse()
        .map_err(|e| TlsError::UnexpectedResponse {
            details: format!(
                "Proxy CONNECT response has invalid status code '{}': {}",
                status_line_for_display(status_token),
                e
            ),
        })?;
    if !(200..300).contains(&status_code) {
        crate::tls_bail!(
            "Proxy CONNECT failed: {}",
            status_line_for_display(&status_line)
        );
    }

    read_proxy_response_headers(
        &mut reader,
        response_timeout.saturating_sub(started.elapsed()),
    )
    .await?;

    // Return the underlying stream
    Ok(reader.into_inner())
}

/// The proxy's status line (status code and reason phrase) as error text:
/// control characters escaped, so a hostile proxy cannot inject lines into
/// the user's terminal or the logs, and capped at 128 characters.
fn status_line_for_display(line: &str) -> String {
    const MAX_CHARS: usize = 128;
    let line = line.trim();
    let mut shown: String = line
        .chars()
        .take(MAX_CHARS)
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect();
    if line.chars().count() > MAX_CHARS {
        shown.push_str("...");
    }
    shown
}

/// Read the CONNECT response headers; `read_timeout` bounds all of them
/// together, so a proxy dripping one header at a time cannot stretch it.
async fn read_proxy_response_headers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    read_timeout: Duration,
) -> Result<()> {
    // Guard against a slow or malicious proxy sending headers indefinitely.
    const MAX_PROXY_HEADERS: usize = 100;
    let deadline = tokio::time::Instant::now() + read_timeout;
    let mut header_count = 0usize;
    loop {
        let mut header = String::new();
        tokio::time::timeout_at(deadline, read_proxy_line(reader, &mut header))
            .await
            .map_err(|_| TlsError::Other("Proxy header read timeout".to_string()))??;
        header_count += 1;
        if header_count > MAX_PROXY_HEADERS {
            crate::tls_bail!("Proxy returned too many response headers");
        }
        if header.trim().is_empty() {
            break;
        }
    }
    Ok(())
}

async fn read_proxy_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut String,
) -> Result<usize> {
    const MAX_PROXY_LINE_LEN: usize = 8192;
    let mut bytes = Vec::new();

    loop {
        let (take, done) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if bytes.is_empty() {
                    return Err(TlsError::ConnectionClosed {
                        details: "Proxy closed connection before sending a response line"
                            .to_string(),
                    });
                }
                return Err(TlsError::UnexpectedResponse {
                    details: "Proxy response line ended before newline".to_string(),
                });
            }

            let newline_pos = available.iter().position(|&byte| byte == b'\n');
            let take = newline_pos.map_or(available.len(), |pos| pos + 1);
            if bytes.len().saturating_add(take) > MAX_PROXY_LINE_LEN {
                return Err(TlsError::UnexpectedResponse {
                    details: "Proxy response line too long".to_string(),
                });
            }
            bytes.extend_from_slice(&available[..take]);
            (take, newline_pos.is_some())
        };

        reader.consume(take);
        if done {
            break;
        }
    }

    let text = String::from_utf8(bytes).map_err(|error| TlsError::UnexpectedResponse {
        details: format!("Proxy response line is not valid UTF-8: {error}"),
    })?;
    let len = text.len();
    line.push_str(&text);
    Ok(len)
}

async fn connect_to_any_socket_addr(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<TcpStream> {
    connect_to_any_socket_addr_with(addrs, connect_timeout, TcpStream::connect).await
}

async fn connect_to_any_socket_addr_with<F, Fut>(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    connect: F,
) -> Result<TcpStream>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<TcpStream>>,
{
    let mut last_error: Option<TlsError> = None;

    for addr in addrs {
        match timeout(connect_timeout, connect(*addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => {
                last_error = Some(TlsError::Other(format!(
                    "Failed to connect to proxy {addr}: {err}"
                )));
            }
            Err(_) => {
                last_error = Some(TlsError::Other(format!(
                    "Proxy connection timeout for {addr}"
                )));
            }
        }
    }

    Err(last_error
        .unwrap_or_else(|| TlsError::Other("No IP addresses found for proxy".to_string())))
}

/// Build HTTP CONNECT request
fn build_connect_request(
    host: &str,
    port: u16,
    username: &Option<String>,
    password: &Option<String>,
) -> String {
    let authority = canonical_target(normalize_connect_host(host), port);
    let mut request = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", authority, authority);

    // Add Proxy-Authorization if credentials provided
    if let Some(user) = username {
        use base64::{Engine as _, engine::general_purpose};
        let credentials = format!("{}:{}", user, password.as_deref().unwrap_or(""));
        let encoded = general_purpose::STANDARD.encode(credentials.as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", encoded));
    }

    request.push_str("\r\n");
    request
}

fn normalize_connect_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
}

/// Check if proxy is working
pub async fn test_proxy(proxy: &ProxyConfig) -> Result<bool> {
    connect_via_proxy(proxy, "example.com", 443, Duration::from_secs(10)).await?;
    Ok(true)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    #[test]
    fn debug_output_redacts_credentials() {
        let config = ProxyConfig::parse("http://alice:s3cret@proxy.example:3128").unwrap();
        let rendered = format!("{config:?}");
        assert!(
            !rendered.contains("s3cret") && !rendered.contains("alice"),
            "{rendered}"
        );
        assert!(rendered.contains("proxy.example") && rendered.contains("<redacted>"));
        let anonymous = format!("{:?}", ProxyConfig::parse("proxy.example:3128").unwrap());
        assert!(anonymous.contains("username: None"), "{anonymous}");
    }

    use super::*;

    /// A proxy answering one CONNECT with `response` after reading the
    /// whole request (see [`crate::utils::test_support::finish_reply`]).
    async fn answer_connect(listener: tokio::net::TcpListener, response: Vec<u8>) {
        use tokio::io::AsyncBufReadExt;
        let (stream, _) = listener.accept().await.expect("client should connect");
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        while stream.read_line(&mut line).await.is_ok_and(|read| read > 0) && line != "\r\n" {
            line.clear();
        }
        let mut stream = stream.into_inner();
        let _ = stream.write_all(&response).await;
        crate::utils::test_support::finish_reply(&mut stream).await;
    }

    #[test]
    fn test_parse_proxy_simple() {
        let proxy = ProxyConfig::parse("localhost:8080").expect("test assertion should succeed");
        assert_eq!(proxy.host, "localhost");
        assert_eq!(proxy.port, 8080);
        assert!(proxy.username.is_none());
    }

    #[test]
    fn test_parse_proxy_with_auth() {
        let proxy = ProxyConfig::parse("user:pass@proxy.example.com:3128")
            .expect("test assertion should succeed");
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.username.as_deref(), Some("user"));
        assert_eq!(proxy.password.as_deref(), Some("pass"));
    }

    #[test]
    fn test_parse_proxy_accepts_http_url() {
        let proxy =
            ProxyConfig::parse("http://proxy.example.com:3128").expect("proxy URL should parse");
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 3128);
        assert!(proxy.username.is_none());
    }

    #[test]
    fn test_parse_proxy_accepts_uppercase_http_scheme() {
        let proxy =
            ProxyConfig::parse("HTTP://proxy.example.com:3128").expect("proxy URL should parse");
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 3128);
    }

    #[test]
    fn test_parse_proxy_rejects_https_url() {
        let err = ProxyConfig::parse("https://proxy.example.com:443")
            .expect_err("HTTPS proxy URLs are not supported");
        assert!(err.to_string().contains("Unsupported proxy scheme"));
    }

    #[test]
    fn test_parse_proxy_rejects_nested_url_after_http_scheme() {
        let err = ProxyConfig::parse("http://https://proxy.example.com:443")
            .expect_err("nested proxy URL should fail");
        assert!(err.to_string().contains("Proxy host must be host"));
    }

    #[test]
    fn test_parse_proxy_rejects_url_path() {
        let err = ProxyConfig::parse("http://proxy.example.com/path")
            .expect_err("proxy URL paths should fail at parse time");
        assert!(err.to_string().contains("Invalid proxy host"));
    }

    #[test]
    fn test_parse_proxy_round_trips_url_with_auth() {
        let original =
            ProxyConfig::parse("user:pass@proxy.example.com:3128").expect("proxy should parse");
        let proxy = ProxyConfig::parse(&original.url()).expect("proxy URL should parse");
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.username.as_deref(), Some("user"));
        assert_eq!(proxy.password.as_deref(), Some("pass"));
    }

    #[test]
    fn test_proxy_url_encodes_credentials() {
        let proxy = ProxyConfig {
            host: "proxy.example.com".to_string(),
            port: 3128,
            username: Some("user name".to_string()),
            password: Some("pa:ss@word".to_string()),
            kind: ProxyKind::Http,
        };

        let url = proxy.url();
        assert!(url.contains("user%20name"));
        assert!(url.contains("pa%3Ass%40word"));
        assert!(reqwest::Url::parse(&url).is_ok());
    }

    #[test]
    fn test_parse_proxy_decodes_url_credentials() {
        let proxy = ProxyConfig::parse("http://user%20name:pa%3Ass@proxy.example.com:3128")
            .expect("proxy URL should parse");

        assert_eq!(proxy.username.as_deref(), Some("user name"));
        assert_eq!(proxy.password.as_deref(), Some("pa:ss"));
        assert_eq!(
            proxy.url(),
            "http://user%20name:pa%3Ass@proxy.example.com:3128"
        );
    }

    #[test]
    fn test_parse_proxy_rejects_non_utf8_encoded_credentials() {
        let error = ProxyConfig::parse("http://user%FF:pass@proxy.example.com:3128")
            .expect_err("encoded credentials must decode to valid UTF-8");

        assert!(error.to_string().contains("Invalid proxy credentials"));
        assert!(!error.to_string().contains("user%FF"));
    }

    #[test]
    fn test_parse_proxy_trims_outer_whitespace() {
        let proxy = ProxyConfig::parse("  user:pass@proxy.example.com:3128\t")
            .expect("proxy should be trimmed");
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.username.as_deref(), Some("user"));
        assert_eq!(proxy.password.as_deref(), Some("pass"));
    }

    #[test]
    fn test_parse_proxy_password_can_contain_at_sign() {
        let proxy = ProxyConfig::parse("user:pa@ss@proxy.example.com:3128")
            .expect("password with @ should parse using the final authority separator");
        assert_eq!(proxy.host, "proxy.example.com");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.username.as_deref(), Some("user"));
        assert_eq!(proxy.password.as_deref(), Some("pa@ss"));
    }

    #[test]
    fn test_parse_proxy_default_port() {
        let proxy = ProxyConfig::parse("proxy.local").expect("test assertion should succeed");
        assert_eq!(proxy.host, "proxy.local");
        assert_eq!(proxy.port, 8080);
    }

    #[test]
    fn test_parse_proxy_bracketed_ipv6() {
        let proxy = ProxyConfig::parse("[::1]:3128").expect("test assertion should succeed");
        assert_eq!(proxy.host, "::1");
        assert_eq!(proxy.port, 3128);
    }

    #[test]
    fn test_build_connect_request_no_auth() {
        let request = build_connect_request("example.com", 443, &None, &None);
        assert!(request.contains("CONNECT example.com:443"));
        assert!(request.contains("Host: example.com:443"));
        assert!(!request.contains("Proxy-Authorization"));
    }

    #[test]
    fn test_build_connect_request_with_auth() {
        let request = build_connect_request(
            "example.com",
            443,
            &Some("user".to_string()),
            &Some("pass".to_string()),
        );
        assert!(request.contains("CONNECT example.com:443"));
        assert!(request.contains("Proxy-Authorization: Basic"));
    }

    #[test]
    fn test_build_connect_request_brackets_ipv6() {
        let request = build_connect_request("2001:db8::1", 443, &None, &None);
        assert!(request.contains("CONNECT [2001:db8::1]:443"));
        assert!(request.contains("Host: [2001:db8::1]:443"));
    }

    #[test]
    fn test_parse_proxy_invalid_port_non_numeric() {
        let err = ProxyConfig::parse("proxy.example.com:notaport").expect_err("should fail");
        assert!(err.to_string().contains("Invalid port"));
    }

    #[test]
    fn test_parse_proxy_invalid_port() {
        let err = ProxyConfig::parse("proxy.local:notaport").expect_err("should fail");
        assert!(err.to_string().contains("Invalid port"));
    }

    #[test]
    fn test_parse_proxy_rejects_zero_port() {
        let err = ProxyConfig::parse("proxy.local:0").expect_err("port zero should fail");
        assert!(err.to_string().contains("Port must be between"));
    }

    #[test]
    fn test_parse_proxy_rejects_empty_host_after_auth() {
        let err = ProxyConfig::parse("user:pass@").expect_err("empty proxy host should fail");
        assert!(err.to_string().contains("Proxy host cannot be empty"));
    }

    #[test]
    fn test_parse_proxy_rejects_hostless_authority_with_port() {
        let error = ProxyConfig::parse(":8080").expect_err("proxy host is required");
        assert!(error.to_string().contains("Target host cannot be empty"));
    }

    #[test]
    fn test_proxy_url_without_credentials() {
        let proxy = ProxyConfig::parse("proxy.example.com:3128").expect("proxy should parse");
        assert_eq!(proxy.url(), "http://proxy.example.com:3128");

        let username_only = ProxyConfig::parse("user@proxy.example.com:3128")
            .expect("username-only proxy should parse");
        assert_eq!(username_only.url(), "http://user@proxy.example.com:3128");
    }

    #[tokio::test]
    async fn test_read_proxy_line_rejects_invalid_and_incomplete_lines() {
        let mut invalid_utf8 = BufReader::new(&b"\xff\n"[..]);
        let error = read_proxy_line(&mut invalid_utf8, &mut String::new())
            .await
            .expect_err("proxy line must be UTF-8");
        assert!(error.to_string().contains("not valid UTF-8"));

        let mut closed = BufReader::new(&b""[..]);
        let error = read_proxy_line(&mut closed, &mut String::new())
            .await
            .expect_err("closed proxy must fail");
        assert!(error.to_string().contains("closed connection"));

        let mut unterminated = BufReader::new(&b"HTTP/1.1 200 OK"[..]);
        let error = read_proxy_line(&mut unterminated, &mut String::new())
            .await
            .expect_err("proxy lines must end with newline");
        assert!(error.to_string().contains("ended before newline"));

        let oversized_line = vec![b'a'; 8193];
        let mut oversized = BufReader::new(oversized_line.as_slice());
        let error = read_proxy_line(&mut oversized, &mut String::new())
            .await
            .expect_err("proxy line length is bounded");
        assert!(error.to_string().contains("line too long"));
    }

    #[test]
    fn status_line_for_display_caps_a_long_reason_phrase() {
        let long = format!("HTTP/1.1 403 {}\r\n", "x".repeat(500));
        let shown = status_line_for_display(&long);
        assert!(shown.starts_with("HTTP/1.1 403 xxx"), "{shown}");
        assert!(shown.ends_with("x..."), "{shown}");
        assert_eq!(shown.chars().count(), 131);
        assert_eq!(
            status_line_for_display("HTTP/1.1 502 Bad Gateway\r\n"),
            "HTTP/1.1 502 Bad Gateway"
        );
    }

    #[tokio::test]
    async fn test_connect_proxy_rejects_malformed_and_non_success_status_lines() {
        for (response, expected) in [
            ("HTTP/1.1\r\n", "missing status code"),
            ("HTTP/1.1 nope\r\n", "invalid status code"),
            (
                "HTTP/1.1 403 Forbidden\r\n",
                "Proxy CONNECT failed: HTTP/1.1 403 Forbidden",
            ),
            // The proxy's text is quoted escaped, so it cannot forge lines.
            (
                "HTTP/1.1 407 Auth\x1b[2J\rFAKE\r\n",
                "Proxy CONNECT failed: HTTP/1.1 407 Auth\\u{1b}[2J\\rFAKE",
            ),
            ("HTTP/1.1 n\x07pe\r\n", "invalid status code 'n\\u{7}pe'"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("loopback proxy should bind");
            let address = listener.local_addr().expect("bound address should exist");
            let server = tokio::spawn(answer_connect(listener, response.as_bytes().to_vec()));
            let proxy = ProxyConfig {
                host: address.ip().to_string(),
                port: address.port(),
                username: None,
                password: None,
                kind: ProxyKind::Http,
            };

            let error = connect_via_proxy(&proxy, "example.com", 443, Duration::from_secs(1))
                .await
                .expect_err("malformed or rejected status must fail");
            assert!(error.to_string().contains(expected), "{error}");
            server.await.expect("loopback proxy should finish");
        }
    }

    #[tokio::test]
    async fn test_connect_to_any_socket_addr_rejects_empty_and_refused_addresses() {
        let error = connect_to_any_socket_addr(&[], Duration::from_secs(1))
            .await
            .expect_err("empty address list must fail");
        assert!(error.to_string().contains("No IP addresses"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener.local_addr().expect("bound address should exist");
        drop(listener);
        // Windows retries a refused SYN for about two seconds before it
        // reports the refusal.
        let error = connect_to_any_socket_addr(&[address], Duration::from_secs(5))
            .await
            .expect_err("refused proxy connection must fail");
        assert!(error.to_string().contains("Failed to connect to proxy"));
    }

    #[tokio::test]
    async fn test_connect_via_proxy_rejects_too_many_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback proxy should bind");
        let address = listener.local_addr().expect("bound address should exist");
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        for _ in 0..101 {
            response.extend_from_slice(b"X-Test: value\r\n");
        }
        let server = tokio::spawn(answer_connect(listener, response));
        let proxy = ProxyConfig {
            host: address.ip().to_string(),
            port: address.port(),
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let error = connect_via_proxy(&proxy, "example.com", 443, Duration::from_secs(1))
            .await
            .expect_err("header count is bounded");
        assert!(error.to_string().contains("too many response headers"));
        server.await.expect("loopback proxy should finish");
    }

    #[tokio::test]
    async fn test_connect_via_proxy_times_out_while_reading_headers() {
        let (_writer, reader) = tokio::io::duplex(64);
        let mut reader = BufReader::new(reader);
        let error = read_proxy_response_headers(&mut reader, Duration::ZERO)
            .await
            .expect_err("pending response headers should time out");
        assert!(
            error.to_string().contains("Proxy header read timeout"),
            "unexpected proxy error: {error}"
        );
    }

    #[test]
    fn test_build_connect_request_normalizes_bracketed_ipv6() {
        let request = build_connect_request("[2001:db8::1]", 443, &None, &None);
        assert!(request.contains("CONNECT [2001:db8::1]:443"));
        assert!(request.contains("Host: [2001:db8::1]:443"));
    }

    #[test]
    fn test_parse_proxy_username_only() {
        let proxy =
            ProxyConfig::parse("user@proxy.local:8080").expect("test assertion should succeed");
        assert_eq!(proxy.username.as_deref(), Some("user"));
        assert!(proxy.password.is_none());
        assert_eq!(proxy.host, "proxy.local");
        assert_eq!(proxy.port, 8080);
    }

    #[test]
    fn test_build_connect_request_username_only_sends_empty_password() {
        let request = build_connect_request("example.com", 443, &Some("user".to_string()), &None);
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjo="));
    }

    #[test]
    fn test_parse_proxy_user_without_port_defaults() {
        let proxy = ProxyConfig::parse("user@proxy.local").expect("test assertion should succeed");
        assert_eq!(proxy.host, "proxy.local");
        assert_eq!(proxy.port, 8080);
        assert_eq!(proxy.username.as_deref(), Some("user"));
        assert!(proxy.password.is_none());
    }

    #[test]
    fn test_parse_proxy_rejects_empty_username() {
        let err = ProxyConfig::parse("@proxy.local").expect_err("empty username should fail");
        assert!(err.to_string().contains("Proxy username cannot be empty"));

        let err = ProxyConfig::parse(":pass@proxy.local").expect_err("empty username should fail");
        assert!(err.to_string().contains("Proxy username cannot be empty"));
    }

    #[tokio::test]
    async fn test_socket_addr_allows_private_ip_proxy() {
        let proxy = ProxyConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let addr = proxy
            .socket_addr()
            .await
            .expect("private proxy IP should be allowed");
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        assert_eq!(addr.port(), 8080);
    }

    #[test]
    fn test_socket_addr_rejects_empty_dns_results() {
        let error = ProxyConfig::first_socket_addr(Vec::new())
            .expect_err("empty DNS results should not produce a socket address");

        assert!(
            error
                .to_string()
                .contains("No IP addresses found for proxy")
        );
    }

    #[tokio::test]
    async fn test_connect_to_any_socket_addr_falls_back_to_second_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let fallback_addr = listener
            .local_addr()
            .expect("listener should expose local addr");
        let unreachable_addr =
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1);

        let stream =
            connect_to_any_socket_addr(&[unreachable_addr, fallback_addr], Duration::from_secs(1))
                .await
                .expect("second address should succeed");

        let peer = stream
            .peer_addr()
            .expect("connected stream should expose peer address");
        assert_eq!(peer, fallback_addr);
    }

    #[tokio::test]
    async fn test_connect_via_proxy_rejects_malformed_status_code() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener should expose addr");

        tokio::spawn(answer_connect(listener, b"HTTP/1.1 OK\r\n\r\n".to_vec()));

        let proxy = ProxyConfig {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let err = connect_via_proxy(&proxy, "example.com", 443, Duration::from_secs(1))
            .await
            .expect_err("malformed proxy status code should fail");
        assert!(err.to_string().contains("invalid status code"));
    }

    #[tokio::test]
    async fn test_proxy_propagates_connection_errors() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener
            .local_addr()
            .expect("listener should expose addr")
            .port();
        drop(listener);

        let proxy = ProxyConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let err = test_proxy(&proxy)
            .await
            .expect_err("proxy connection failure must not be collapsed to false");
        assert!(!err.to_string().is_empty());
    }

    #[tokio::test]
    async fn test_proxy_connection_timeout_is_reported() {
        let address: SocketAddr = "127.0.0.1:9".parse().expect("valid loopback address");
        let error = connect_to_any_socket_addr_with(&[address], Duration::ZERO, |_| {
            std::future::pending::<std::io::Result<TcpStream>>()
        })
        .await
        .expect_err("pending connection should time out");

        assert!(error.to_string().contains("Proxy connection timeout"));
    }

    #[tokio::test]
    async fn test_proxy_returns_true_after_successful_connect_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener should expose addr");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("proxy should connect");
            let mut reader = BufReader::new(socket);
            let mut request = String::new();
            loop {
                let mut line = String::new();
                reader
                    .read_line(&mut line)
                    .await
                    .expect("CONNECT request line should read");
                request.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 Connection Established\r\nX-Proxy: test\r\n\r\n")
                .await
                .expect("proxy response should write");
            request
        });
        let proxy = ProxyConfig {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        assert!(test_proxy(&proxy).await.expect("proxy should pass CONNECT"));
        let request = server.await.expect("proxy fixture should finish");
        assert!(request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn test_connect_via_proxy_rejects_oversized_status_line() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener should expose addr");

        tokio::spawn(answer_connect(listener, vec![b'A'; 9000]));

        let proxy = ProxyConfig {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let err = connect_via_proxy(&proxy, "example.com", 443, Duration::from_secs(1))
            .await
            .expect_err("oversized proxy status line should fail");
        assert!(err.to_string().contains("too long"));
    }

    #[tokio::test]
    async fn test_read_proxy_line_rejects_unterminated_line() {
        let mut reader = BufReader::new(&b"HTTP/1.1 200 OK"[..]);
        let mut line = String::new();

        let err = read_proxy_line(&mut reader, &mut line)
            .await
            .expect_err("unterminated proxy line should fail");

        assert!(err.to_string().contains("ended before newline"));
    }

    #[tokio::test]
    async fn test_read_proxy_line_rejects_empty_eof() {
        let mut reader = BufReader::new(&b""[..]);
        let mut line = String::new();

        let err = read_proxy_line(&mut reader, &mut line)
            .await
            .expect_err("empty EOF should fail");

        assert!(matches!(err, TlsError::ConnectionClosed { .. }));
    }

    /// Connected loopback pair so the header/line readers are exercised with
    /// the production `BufReader<TcpStream>` instantiation.
    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener.local_addr().expect("bound address should exist");
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        (
            client.expect("client should connect"),
            accepted.expect("listener should accept").0,
        )
    }

    #[tokio::test]
    async fn tcp_proxy_line_reader_handles_split_lines_and_every_eof_shape() {
        // A line delivered across two TCP writes is reassembled.
        let (client, mut server) = loopback_pair().await;
        let mut reader = BufReader::new(client);
        let writer = tokio::spawn(async move {
            server.write_all(b"HTTP/1.1 ").await.expect("first chunk");
            server.flush().await.expect("flush first chunk");
            tokio::time::sleep(Duration::from_millis(50)).await;
            server.write_all(b"200 OK\r\n").await.expect("second chunk");
            server
        });
        let mut line = String::new();
        let len = read_proxy_line(&mut reader, &mut line)
            .await
            .expect("split line should be reassembled");
        assert_eq!((len, line.as_str()), (17, "HTTP/1.1 200 OK\r\n"));
        drop(writer.await.expect("writer task should finish"));

        // The peer closes before sending anything.
        let error = read_proxy_line(&mut reader, &mut String::new())
            .await
            .expect_err("EOF before any byte fails");
        assert!(matches!(error, TlsError::ConnectionClosed { .. }));

        // The peer closes in the middle of a line.
        let (client, mut server) = loopback_pair().await;
        server.write_all(b"X-Partial").await.expect("partial line");
        drop(server);
        let error = read_proxy_line(&mut BufReader::new(client), &mut String::new())
            .await
            .expect_err("EOF mid-line fails");
        assert!(error.to_string().contains("ended before newline"));
    }

    #[tokio::test]
    async fn tcp_proxy_header_reader_covers_success_limit_eof_and_timeout() {
        let (client, mut server) = loopback_pair().await;
        server
            .write_all(b"X-Proxy: test\r\n\r\n")
            .await
            .expect("headers should write");
        read_proxy_response_headers(&mut BufReader::new(client), Duration::from_secs(5))
            .await
            .expect("terminated headers are accepted");

        let (client, mut server) = loopback_pair().await;
        server
            .write_all(&b"X-Test: value\r\n".repeat(101))
            .await
            .expect("headers should write");
        let error =
            read_proxy_response_headers(&mut BufReader::new(client), Duration::from_secs(5))
                .await
                .expect_err("header count is bounded");
        assert!(error.to_string().contains("too many response headers"));

        let (client, server) = loopback_pair().await;
        drop(server);
        let error =
            read_proxy_response_headers(&mut BufReader::new(client), Duration::from_secs(5))
                .await
                .expect_err("EOF while reading headers fails");
        assert!(matches!(error, TlsError::ConnectionClosed { .. }));

        let (client, _server) = loopback_pair().await;
        let error =
            read_proxy_response_headers(&mut BufReader::new(client), Duration::from_millis(20))
                .await
                .expect_err("silent proxy times out");
        assert!(error.to_string().contains("Proxy header read timeout"));
    }

    #[tokio::test]
    async fn tcp_proxy_line_reader_rejects_invalid_utf8() {
        let (client, mut server) = loopback_pair().await;
        server
            .write_all(b"\xff\xfe\r\n")
            .await
            .expect("bytes write");
        let error = read_proxy_line(&mut BufReader::new(client), &mut String::new())
            .await
            .expect_err("invalid UTF-8 fails");
        assert!(error.to_string().contains("not valid UTF-8"));
    }

    /// The headers share one deadline: a proxy that sends a header just
    /// before each per-line wait would end cannot hold the scan open.
    #[tokio::test(start_paused = true)]
    async fn proxy_headers_share_one_deadline() {
        let (mut writer, reader) = tokio::io::duplex(1024);
        let dripper = tokio::spawn(async move {
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(15)).await;
                if writer.write_all(b"X-Drip: 1\r\n").await.is_err() {
                    break;
                }
            }
        });
        let error =
            read_proxy_response_headers(&mut BufReader::new(reader), Duration::from_millis(20))
                .await
                .expect_err("dripped headers must hit the shared deadline");
        assert!(
            error.to_string().contains("Proxy header read timeout"),
            "{error}"
        );
        dripper.abort();
    }

    /// A short connect timeout also bounds the wait for the CONNECT reply.
    #[tokio::test(start_paused = true)]
    async fn connect_via_proxy_response_wait_follows_the_connect_timeout() {
        let (address, request_seen, release_tx, server, busy) = silent_connect_proxy().await;
        let proxy = ProxyConfig {
            host: address.ip().to_string(),
            port: address.port(),
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let started = tokio::time::Instant::now();
        let error = connect_via_proxy(&proxy, "example.com", 443, Duration::from_secs(2))
            .await
            .expect_err("a silent proxy must time out");
        assert!(
            error.to_string().contains("Proxy response timeout"),
            "{error}"
        );
        assert!(
            started.elapsed() < MAX_PROXY_RESPONSE_TIMEOUT,
            "{:?}",
            started.elapsed()
        );
        assert!(request_seen.load(std::sync::atomic::Ordering::SeqCst));
        let _ = release_tx.send(());
        server.await.expect("loopback proxy should finish");
        busy.await.expect("busy task should finish");
    }

    type SilentProxy = (
        SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    );

    /// A loopback HTTP proxy that reads the CONNECT request and never
    /// answers it, for a paused-clock test; the flag is set once the request
    /// has arrived and the sender lets the proxy close.
    async fn silent_connect_proxy() -> SilentProxy {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback proxy should bind");
        let address = listener.local_addr().expect("bound address should exist");
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let request_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_seen = request_seen.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client should connect");
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0_u8; 512];
                let read = stream.read(&mut chunk).await.expect("request should read");
                assert_ne!(read, 0, "client closed before finishing CONNECT");
                request.extend_from_slice(&chunk[..read]);
            }
            server_seen.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = release_rx.await;
            drop(stream);
        });
        // Keep the paused runtime busy (so the clock cannot auto-advance and
        // fire the connect timeout) until the CONNECT request has arrived;
        // afterwards the only pending timer is the status-line timeout.
        let busy_seen = request_seen.clone();
        let busy = tokio::spawn(async move {
            while !busy_seen.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        });
        (address, request_seen, release_tx, server, busy)
    }

    #[tokio::test(start_paused = true)]
    async fn connect_via_proxy_times_out_when_proxy_never_answers() {
        let (address, request_seen, release_tx, server, busy) = silent_connect_proxy().await;
        let proxy = ProxyConfig {
            host: address.ip().to_string(),
            port: address.port(),
            username: None,
            password: None,
            kind: ProxyKind::Http,
        };

        let error = connect_via_proxy(&proxy, "example.com", 443, Duration::from_secs(3600))
            .await
            .expect_err("a silent proxy must time out");
        assert!(
            error.to_string().contains("Proxy response timeout"),
            "{error}"
        );
        assert!(request_seen.load(std::sync::atomic::Ordering::SeqCst));
        let _ = release_tx.send(());
        server.await.expect("loopback proxy should finish");
        busy.await.expect("busy task should finish");
    }

    /// One connector type for every outcome so a single instantiation of
    /// `connect_to_any_socket_addr_with` covers each branch. Port 1 refuses,
    /// port 2 never completes, anything else is a real loopback connect.
    async fn connect_scripted(addrs: &[SocketAddr]) -> Result<TcpStream> {
        connect_to_any_socket_addr_with(addrs, Duration::from_millis(50), |addr| async move {
            match addr.port() {
                1 => Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                )),
                2 => std::future::pending().await,
                _ => TcpStream::connect(addr).await,
            }
        })
        .await
    }

    #[tokio::test]
    async fn scripted_connector_covers_empty_refused_timeout_and_success() {
        let error = connect_scripted(&[]).await.expect_err("empty list fails");
        assert!(error.to_string().contains("No IP addresses"));

        let refused: SocketAddr = "127.0.0.1:1".parse().expect("address");
        let pending: SocketAddr = "127.0.0.1:2".parse().expect("address");
        let error = connect_scripted(&[refused])
            .await
            .expect_err("refused fails");
        assert!(error.to_string().contains("Failed to connect to proxy"));
        let error = connect_scripted(&[refused, pending])
            .await
            .expect_err("timeout is the last error");
        assert!(error.to_string().contains("Proxy connection timeout"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let live = listener.local_addr().expect("bound address should exist");
        connect_scripted(&[refused, pending, live])
            .await
            .expect("falls through to the live address");
    }

    #[test]
    fn socks5_proxies_parse_with_their_kind_and_url() {
        let local = ProxyConfig::parse("socks5://u%20s:p%40ss@127.0.0.1:1081").unwrap();
        assert!(local.is_socks());
        assert_eq!(local.url(), "socks5://u%20s:p%40ss@127.0.0.1:1081");
        assert!(!format!("{local:?}").contains("p@ss"));
        let remote = ProxyConfig::parse("socks5h://user@proxy.example").unwrap();
        assert_eq!(remote.url(), "socks5h://user@proxy.example:1080");
        assert_eq!(
            ProxyConfig::parse("socks5h://proxy.example").unwrap().url(),
            "socks5h://proxy.example:1080"
        );
        assert!(
            !ProxyConfig::parse("http://proxy.example")
                .unwrap()
                .is_socks()
        );
        let error = ProxyConfig::parse("socks4://proxy.example").unwrap_err();
        assert!(error.to_string().contains("socks5h://"), "{error}");
    }

    #[test]
    fn only_socks5h_with_a_hostname_target_sends_the_target_by_name() {
        let remote = ProxyConfig::parse("socks5h://127.0.0.1").unwrap();
        assert!(
            remote
                .clone()
                .with_target_name("example.com")
                .sends_target_by_name()
        );
        assert!(
            !remote
                .clone()
                .with_target_name("192.0.2.1")
                .sends_target_by_name()
        );
        assert!(!remote.sends_target_by_name());
        // A redirect from the scanned host to an address literal: the
        // address is sent, not the scanned name set for the scan.
        assert!(
            !remote
                .clone()
                .with_target_name("example.com")
                .with_target_name("192.0.2.1")
                .sends_target_by_name()
        );
        let local = ProxyConfig::parse("socks5://127.0.0.1").unwrap();
        assert!(!local.with_target_name("example.com").sends_target_by_name());
        let http = ProxyConfig::parse("127.0.0.1:3128").unwrap();
        assert!(!http.with_target_name("example.com").sends_target_by_name());
    }

    #[tokio::test]
    async fn socks5_destinations_follow_the_dns_mode() {
        let proxy = |remote| crate::utils::socks5::tests::proxy_at(1080, None, remote);
        let ip = "192.0.2.7".parse::<IpAddr>().unwrap();
        let addr = SocketAddr::new(ip, 443);
        let by_ip = |d: Socks5Destination<'_>| matches!(d, Socks5Destination::Ip(a) if a == addr);
        assert!(by_ip(
            socks5_destination(&proxy(true), None, "192.0.2.7", 443)
                .await
                .unwrap()
        ));
        assert!(by_ip(
            socks5_destination(&proxy(false), Some("example.com"), "192.0.2.7", 443)
                .await
                .unwrap()
        ));
        let named = socks5_destination(&proxy(true), Some("example.com"), "192.0.2.7", 443)
            .await
            .unwrap();
        assert!(matches!(
            named,
            Socks5Destination::Domain("example.com", 443)
        ));
        let name = socks5_destination(&proxy(true), None, "example.com", 443)
            .await
            .unwrap();
        assert!(matches!(
            name,
            Socks5Destination::Domain("example.com", 443)
        ));
        let resolved = socks5_destination(&proxy(false), None, "localhost", 443)
            .await
            .unwrap();
        assert!(matches!(resolved, Socks5Destination::Ip(a) if a.ip().is_loopback()));
        assert!(
            socks5_destination(&proxy(false), None, "no-such-host.invalid", 443)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn socks5_destination_rejects_a_name_with_no_cached_addresses() {
        let proxy = crate::utils::socks5::tests::proxy_at(1080, None, false);
        let hostname = format!("socks5-empty-{}.example.com", std::process::id());
        crate::utils::dns_cache::global_cache()
            .insert(hostname.clone(), Vec::new())
            .await;
        let error = match socks5_destination(&proxy, None, &hostname, 443).await {
            Ok(_) => panic!("an empty address list must not yield a destination"),
            Err(error) => error,
        };
        assert!(
            matches!(&error, TlsError::Other(message) if message.contains("No IP addresses found")),
            "{error}"
        );
    }

    #[tokio::test]
    async fn connect_via_a_socks5_proxy_sends_the_scanned_name_for_socks5h() {
        use crate::utils::socks5::tests::{FakeProxy, fake_proxy};
        use tokio::io::AsyncReadExt;

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            stream.write_all(b"hi").await.unwrap();
        });
        let (proxy_port, seen) = fake_proxy(FakeProxy::relaying(0)).await;
        let proxy = ProxyConfig::parse(&format!("socks5h://127.0.0.1:{proxy_port}"))
            .unwrap()
            .with_target_name("localhost");
        let mut stream =
            connect_via_proxy(&proxy, "127.0.0.1", target_port, Duration::from_secs(5))
                .await
                .expect("SOCKS5 tunnel should open");
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hi");
        drop(stream);
        server.await.unwrap();
        assert_eq!(
            seen.await.unwrap().destination,
            format!("localhost:{target_port}")
        );
    }

    /// A server that speaks first (SMTP/IMAP/FTP banners, SSH) can have its
    /// greeting arrive in the same segment as the proxy's `200` response; those
    /// bytes belong to the tunnel and must not be swallowed by the header reader.
    #[tokio::test]
    async fn connect_via_proxy_keeps_tunnel_bytes_sent_with_the_connect_response() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0_u8; 512];
                let read = socket.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "client closed before finishing CONNECT");
                request.extend_from_slice(&chunk[..read]);
            }
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\nVia: test\r\n\r\n220 mail ESMTP ready\r\n")
                .await
                .unwrap();
            socket
        });
        let proxy = ProxyConfig::parse(&format!("127.0.0.1:{port}")).unwrap();
        let mut stream = connect_via_proxy(&proxy, "192.0.2.1", 25, Duration::from_secs(5))
            .await
            .expect("CONNECT tunnel should open");
        let mut banner = [0u8; 22];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut banner))
            .await
            .expect("the banner sent with the CONNECT response must reach the caller")
            .unwrap();
        assert_eq!(&banner, b"220 mail ESMTP ready\r\n");
        drop(server.await.unwrap());
    }
}
