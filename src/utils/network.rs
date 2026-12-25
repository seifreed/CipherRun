// Network utilities - DNS resolution, socket helpers, etc.

use crate::Result;
use crate::error::TlsError;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::*;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use openssl::ssl::{ErrorCode, HandshakeError, SslConnector, SslMethod, SslStream, SslVerifyMode};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream as StdTcpStream};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

// Import SSRF validation for DNS rebinding protection
use crate::security::input_validation::{
    hostname_to_ascii, looks_like_obfuscated_ip, validate_hostname, validate_resolved_ips,
};
use crate::utils::{network_runtime, proxy::connect_via_proxy};

mod target_names;
pub use target_names::{
    canonical_target, display_target_host, normalize_dns_hostname, parse_port,
    reject_port_conflict, reject_port_flag_conflict, server_name_for_hostname,
    sni_hostname_for_target, split_target_host_port,
};

/// Target information
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "TargetUnchecked")]
pub struct Target {
    pub hostname: String,
    pub port: u16,
    pub ip_addresses: Vec<IpAddr>,
}

#[derive(serde::Deserialize)]
struct TargetUnchecked {
    hostname: String,
    port: u16,
    ip_addresses: Vec<IpAddr>,
}

impl TryFrom<TargetUnchecked> for Target {
    type Error = String;

    fn try_from(value: TargetUnchecked) -> std::result::Result<Self, Self::Error> {
        Self::with_ips(value.hostname, value.port, value.ip_addresses).map_err(|e| e.to_string())
    }
}

impl Target {
    /// Parse target from string (host:port or just host)
    pub async fn parse(input: &str) -> Result<Self> {
        Self::parse_with_port_override(input, None).await
    }

    /// Parse target from string, allowing an explicit port override.
    ///
    /// The override wins over any embedded port in the input.
    pub async fn parse_with_port_override(input: &str, port_override: Option<u16>) -> Result<Self> {
        Self::parse_with_port_override_and_private(input, port_override, false).await
    }

    pub async fn parse_with_port_override_and_private(
        input: &str,
        port_override: Option<u16>,
        allow_private_resolution: bool,
    ) -> Result<Self> {
        let (hostname, parsed_port) = split_target_host_port(input)?;
        let hostname = normalize_dns_hostname(hostname);
        validate_hostname(&hostname)
            .map_err(|error| TlsError::Other(format!("Invalid target hostname: {}", error)))?;
        let port = port_override.or(parsed_port).unwrap_or(443);
        if port == 0 {
            crate::tls_bail!("Port must be between 1 and 65535");
        }
        let ip_addresses = if allow_private_resolution {
            resolve_hostname_unsafe(&hostname).await?
        } else {
            resolve_hostname(&hostname).await?
        };

        Ok(Self {
            hostname,
            port,
            ip_addresses,
        })
    }

    /// Create a Target with pre-resolved IP addresses.
    /// Returns error if ip_addresses is empty.
    pub fn with_ips(hostname: String, port: u16, ip_addresses: Vec<IpAddr>) -> Result<Self> {
        let hostname = hostname.trim();
        if hostname.is_empty() {
            return Err(TlsError::Other(
                "Target hostname cannot be empty".to_string(),
            ));
        }
        if ip_addresses.is_empty() {
            return Err(TlsError::Other(
                "Target must have at least one IP address".to_string(),
            ));
        }
        if port == 0 {
            return Err(TlsError::Other(
                "Port must be between 1 and 65535".to_string(),
            ));
        }
        let hostname = &hostname_to_ascii(hostname)
            .map_err(|error| TlsError::Other(format!("Invalid target hostname: {}", error)))?;
        validate_hostname(hostname)
            .map_err(|error| TlsError::Other(format!("Invalid target hostname: {}", error)))?;
        // Canonicalize here too so every construction path (the --ip override and
        // custom-resolver branches build Targets directly through this) yields
        // the same hostname as the DNS path; otherwise a rooted FQDN reaches the
        // TLS layer / output inconsistently depending on how the scan was invoked.
        Ok(Self {
            hostname: normalize_dns_hostname(hostname.to_string()),
            port,
            ip_addresses,
        })
    }

    /// Get all socket addresses
    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        self.ip_addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect()
    }

    /// Returns the primary IP address.
    pub fn primary_ip(&self) -> Result<IpAddr> {
        self.ip_addresses
            .first()
            .copied()
            .ok_or_else(|| TlsError::Other("Target must have at least one IP address".to_string()))
    }
}

/// Resolve hostname to IP addresses with DNS caching
///
/// Performance optimization: Uses global DNS cache to avoid redundant lookups.
/// This significantly improves mass scanning performance by reducing DNS queries.
///
/// # Security
/// Validates resolved IPs against SSRF rules by default (blocks private IPs).
/// Use `resolve_hostname_unsafe()` for internal scanning scenarios.
///
/// # Performance Characteristics
/// - Cache hit: O(1) - instant return
/// - Cache miss: O(n) where n is DNS resolution time
/// - Typical improvement: 100-500ms saved per cached lookup
pub async fn resolve_hostname(hostname: &str) -> Result<Vec<IpAddr>> {
    resolve_hostname_with_ssrf_check(hostname, false).await
}

/// Resolve hostname without SSRF validation (for internal scanning).
///
/// # Security Warning
/// This function bypasses SSRF protection and should only be used when
/// internal network scanning is explicitly authorized.
pub async fn resolve_hostname_unsafe(hostname: &str) -> Result<Vec<IpAddr>> {
    resolve_hostname_with_ssrf_check(hostname, true).await
}

/// Public DNS servers used when the host has no usable system resolver
/// configuration (`/etc/resolv.conf` missing or empty, e.g. minimal containers).
const FALLBACK_DNS_SERVERS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];

/// Build an asynchronous DNS resolver from the host's system configuration.
///
/// Reads `/etc/resolv.conf` on Unix and the registry on Windows. When the
/// system configuration is unavailable, falls back to public DNS servers so
/// hostname resolution still works on hosts without a resolver configuration.
///
/// `ResolverConfig::default()` must not be used here: in hickory 0.26 it
/// carries no name servers, so every lookup fails with "no connections
/// available".
pub fn build_system_resolver() -> Result<TokioResolver> {
    build_resolver_from_system_configuration(
        TokioResolver::builder_tokio(),
        build_resolver_from_system_builder,
        build_fallback_resolver,
    )
}

fn build_resolver_from_system_builder(
    builder: hickory_resolver::ResolverBuilder<TokioRuntimeProvider>,
) -> Result<TokioResolver> {
    map_system_resolver_build_result(builder.build())
}

/// Build a resolver from the system configuration (or the public fallback)
/// that validates DNSSEC from the root trust anchor and marks each answer
/// with its proof (secure, insecure, bogus or indeterminate).
pub fn build_system_validating_resolver() -> Result<TokioResolver> {
    build_resolver_from_system_configuration(
        TokioResolver::builder_tokio(),
        build_validating_resolver_from_system_builder,
        build_validating_fallback_resolver,
    )
}

fn build_validating_resolver_from_system_builder(
    builder: hickory_resolver::ResolverBuilder<TokioRuntimeProvider>,
) -> Result<TokioResolver> {
    build_resolver_from_system_builder(with_dnssec_validation(builder))
}

fn build_validating_fallback_resolver() -> Result<TokioResolver> {
    map_fallback_resolver_build_result(with_dnssec_validation(fallback_resolver_builder()).build())
}

fn with_dnssec_validation(
    mut builder: hickory_resolver::ResolverBuilder<TokioRuntimeProvider>,
) -> hickory_resolver::ResolverBuilder<TokioRuntimeProvider> {
    builder.options_mut().validate = true;
    builder
}

fn build_resolver_from_system_configuration<B, E>(
    system_configuration: std::result::Result<B, E>,
    build_system: impl FnOnce(B) -> Result<TokioResolver>,
    build_fallback: impl FnOnce() -> Result<TokioResolver>,
) -> Result<TokioResolver> {
    match system_configuration {
        Ok(builder) => build_system(builder),
        Err(_) => build_fallback(),
    }
}

fn map_system_resolver_build_result<E: std::fmt::Display>(
    result: std::result::Result<TokioResolver, E>,
) -> Result<TokioResolver> {
    result.map_err(|error| {
        TlsError::Other(format!(
            "failed to build DNS resolver from system configuration: {error}"
        ))
    })
}

fn map_fallback_resolver_build_result<E: std::fmt::Display>(
    result: std::result::Result<TokioResolver, E>,
) -> Result<TokioResolver> {
    result
        .map_err(|error| TlsError::Other(format!("failed to build fallback DNS resolver: {error}")))
}

fn build_fallback_resolver() -> Result<TokioResolver> {
    map_fallback_resolver_build_result(fallback_resolver_builder().build())
}

fn fallback_resolver_builder() -> hickory_resolver::ResolverBuilder<TokioRuntimeProvider> {
    let name_servers = FALLBACK_DNS_SERVERS
        .iter()
        .map(|ip| {
            NameServerConfig::new(
                *ip,
                true,
                vec![ConnectionConfig::udp(), ConnectionConfig::tcp()],
            )
        })
        .collect();
    let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
}

/// A refused private/local target is a user-input problem: say how to opt in.
pub(crate) fn ssrf_refusal(reason: String) -> TlsError {
    TlsError::InvalidInput {
        message: format!("{reason} (pass --allow-private to scan private or local targets)"),
    }
}

/// Internal implementation with SSRF check parameter.
async fn resolve_hostname_with_ssrf_check(
    hostname: &str,
    allow_private_ips: bool,
) -> Result<Vec<IpAddr>> {
    resolve_hostname_with_resolver_factory(
        hostname,
        allow_private_ips,
        super::dns_cache::global_cache(),
        build_system_resolver,
    )
    .await
}

/// An authoritative "no such name / no address" answer (NXDOMAIN or NODATA,
/// RFC 2308) is `NotFound`, so callers can tell it from a resolver that
/// failed or did not answer, which may succeed on a later attempt.
/// `resolver` names who was asked ("system resolver", "custom resolvers"),
/// and the message says which of the two cases it was.
pub(crate) fn dns_lookup_error(
    error: &hickory_resolver::net::NetError,
    resolver: &str,
) -> std::io::Error {
    if error.is_no_records_found() {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no such name or no address records ({resolver} answered: {error})"),
        )
    } else {
        std::io::Error::other(format!("{resolver} failed or did not answer: {error}"))
    }
}

async fn resolve_hostname_with_resolver_factory<F>(
    hostname: &str,
    allow_private_ips: bool,
    cache: &crate::utils::dns_cache::DnsCache,
    build_resolver: F,
) -> Result<Vec<IpAddr>>
where
    F: FnOnce() -> Result<TokioResolver>,
{
    // Check if it's already an IP address
    if let Ok(ip) = hostname.parse::<IpAddr>() {
        // SECURITY: Validate against SSRF rules (DNS rebinding protection)
        validate_resolved_ips(&[ip], allow_private_ips)
            .map_err(|e| ssrf_refusal(format!("SSRF validation failed: {e}")))?;
        return Ok(vec![ip]);
    }

    if looks_like_obfuscated_ip(hostname) {
        return Err(TlsError::InvalidInput {
            message: format!("Invalid hostname: obfuscated IP notation is not allowed: {hostname}"),
        });
    }

    // Check DNS cache first
    if let Some(cached_ips) = cache.get(hostname).await {
        tracing::trace!(event_name = "dns_cache.hit", "DNS cache hit");
        // SECURITY: Validate cached IPs against SSRF rules
        validate_resolved_ips(&cached_ips, allow_private_ips).map_err(|e| {
            ssrf_refusal(format!("SSRF validation failed for cached {hostname}: {e}"))
        })?;
        return Ok(cached_ips);
    }

    tracing::trace!(event_name = "dns_cache.miss", "DNS cache miss");
    let resolver = build_resolver()?;
    let resolved_ips = resolver
        .lookup_ip(hostname)
        .await
        .map(|response| response.iter().collect())
        .map_err(|e| TlsError::DnsResolutionFailed {
            hostname: hostname.to_string(),
            source: dns_lookup_error(&e, "system resolver"),
        });
    cache_dns_result(hostname, allow_private_ips, cache, resolved_ips).await
}

async fn cache_dns_result(
    hostname: &str,
    allow_private_ips: bool,
    cache: &super::dns_cache::DnsCache,
    resolved_ips: Result<Vec<IpAddr>>,
) -> Result<Vec<IpAddr>> {
    let ips = resolved_ips?;

    if ips.is_empty() {
        crate::tls_bail!("No IP addresses found for {}", hostname);
    }

    // SECURITY: Validate resolved IPs against SSRF rules (DNS rebinding protection)
    validate_resolved_ips(&ips, allow_private_ips)
        .map_err(|e| ssrf_refusal(format!("SSRF validation failed for {hostname}: {e}")))?;

    // Store in cache for future use
    cache.insert(hostname.to_string(), ips.clone()).await;

    Ok(ips)
}

/// Test TCP connection to target with optional retry logic.
///
/// This function attempts to establish a TCP connection with configurable retry behavior.
/// It uses exponential backoff to handle transient network failures while avoiding
/// unnecessary retries for permanent failures (e.g., connection refused).
///
/// # Arguments
///
/// * `addr` - The socket address to connect to
/// * `connect_timeout` - Timeout for each connection attempt
/// * `retry_config` - Optional retry configuration. If None, no retries are performed.
pub async fn test_connection(
    addr: SocketAddr,
    connect_timeout: Duration,
    retry_config: Option<&super::retry::RetryConfig>,
) -> Result<()> {
    let connect_op = || async {
        connect_once(addr, connect_timeout, retry_config)
            .await
            .map(|_| ())
    };

    if let Some(config) = retry_config {
        // Use retry logic with exponential backoff
        super::retry::retry_with_backoff(config, connect_op).await
    } else {
        // No retry - fail immediately
        connect_op().await
    }
}

/// Connect to target with timeout and optional retry logic.
///
/// This function attempts to establish a TCP connection and return the stream.
/// It supports configurable retry behavior with exponential backoff for handling
/// transient network failures.
///
/// # Arguments
///
/// * `addr` - The socket address to connect to
/// * `connect_timeout` - Timeout for each connection attempt
/// * `retry_config` - Optional retry configuration. If None, no retries are performed.
pub async fn connect_with_timeout(
    addr: SocketAddr,
    connect_timeout: Duration,
    retry_config: Option<&super::retry::RetryConfig>,
) -> Result<TcpStream> {
    let connect_op = || async { connect_once(addr, connect_timeout, retry_config).await };

    if let Some(config) = retry_config {
        // Use retry logic with exponential backoff
        super::retry::retry_with_backoff(config, connect_op).await
    } else {
        // No retry - fail immediately
        connect_op().await
    }
}

/// Connect to `addr` and, for plaintext-first services, upgrade the connection
/// via STARTTLS before returning it.
///
/// When `starttls` is `None` this is equivalent to [`connect_with_timeout`].
/// When `Some`, the appropriate STARTTLS negotiation is performed so callers
/// (vulnerability probes, certificate/cipher testers) receive a stream that is
/// positioned at the start of the TLS handshake rather than at the plaintext
/// application greeting (which would otherwise be misread as a corrupt TLS
/// record). `hostname` is used where the negotiation announces a client/server
/// name (e.g. SMTP EHLO, XMPP `to`).
pub async fn connect_with_starttls(
    addr: SocketAddr,
    connect_timeout: Duration,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    hostname: &str,
    server_mode: bool,
) -> Result<TcpStream> {
    let mut stream = connect_with_timeout(addr, connect_timeout, None).await?;
    if let Some(protocol) = starttls {
        let negotiator =
            crate::starttls::protocols::get_negotiator(protocol, hostname.to_string(), server_mode);
        crate::starttls::protocols::negotiate_starttls_paced(
            addr,
            negotiator.as_ref(),
            &mut stream,
            connect_timeout,
        )
        .await
        .map_err(|e| TlsError::StarttlsError {
            protocol: protocol.to_string(),
            details: format!("STARTTLS negotiation failed: {e}"),
        })?;
    }
    Ok(stream)
}

pub async fn connect_with_starttls_target(
    addr: SocketAddr,
    connect_timeout: Duration,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    target: &Target,
    starttls_hostname: Option<&str>,
    server_mode: bool,
) -> Result<TcpStream> {
    let hostname = starttls_hostname.unwrap_or(&target.hostname);
    connect_with_starttls(addr, connect_timeout, starttls, hostname, server_mode).await
}

async fn connect_once(
    addr: SocketAddr,
    connect_timeout: Duration,
    retry_config: Option<&super::retry::RetryConfig>,
) -> Result<TcpStream> {
    let effective_timeout = retry_config
        .and_then(|config| config.adaptive.as_ref())
        .map(|adaptive| adaptive.connect_timeout())
        .unwrap_or(connect_timeout);
    // A backend that throttles this client sets the pace of every
    // connection the scan opens to it, whichever phase opens it.
    // A backend that blocks the client gets no further connection until the
    // block cools down (each one would only be refused or, on a tarpit,
    // extend the block); then one connection at a time probes it.
    // Admission is asked again after each pacing wait: a block the backend
    // established meanwhile (another phase's sessions were refused) turns
    // this connection away too, instead of opening one more connection to a
    // backend that just blocked the client.
    let pacer = super::backend_pacer::for_addr(addr);
    let mut control_probe = false;
    let blocked = || super::backend_pacer::sessions_blocked_error("STARTTLS", None);
    if pacer
        .as_ref()
        .is_some_and(|pacer| !pacer.admit_connection(&mut control_probe))
    {
        return Err(blocked());
    }
    // A connection refused after the backend accepted connections of this
    // scan may be its limiter (refusing SYNs past a connection rate): it is
    // opened again after the shared cooldown (see `backend_pacer`).
    let mut runs = super::backend_pacer::ResetRetry::new(addr);
    loop {
        if let Some(pacer) = &pacer {
            pacer.wait_turn().await;
            if !pacer.admit_connection(&mut control_probe) {
                return Err(blocked());
            }
        }
        let outcome = connect_tcp(addr, effective_timeout).await;
        let run = match &outcome {
            Ok(_) => super::backend_pacer::ProbeRun::Answered,
            Err(TlsError::ConnectionRefused { .. })
                if pacer
                    .as_ref()
                    .is_some_and(|pacer| pacer.connections_opened()) =>
            {
                super::backend_pacer::ProbeRun::Reset
            }
            Err(_) => super::backend_pacer::ProbeRun::Failed,
        };
        if !runs.again(run) {
            if let (Ok(_), Some(pacer)) = (&outcome, &pacer) {
                pacer.connection_opened();
            }
            return outcome;
        }
    }
}

async fn connect_tcp(addr: SocketAddr, effective_timeout: Duration) -> Result<TcpStream> {
    if let Some(proxy) = network_runtime::current_proxy() {
        return connect_via_proxy(
            &proxy,
            &addr.ip().to_string(),
            addr.port(),
            effective_timeout,
        )
        .await
        .map_err(|e| TlsError::Other(format!("Proxy connection failed: {e}")));
    }

    timeout(effective_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| TlsError::ConnectionTimeout {
            duration: effective_timeout,
            addr,
        })?
        .map_err(|source| map_tcp_connect_error(addr, source))
}

fn map_tcp_connect_error(addr: SocketAddr, source: std::io::Error) -> TlsError {
    if source.kind() == std::io::ErrorKind::ConnectionRefused {
        TlsError::ConnectionRefused { addr }
    } else {
        source.into()
    }
}

/// Convert a Tokio TCP stream into a blocking std stream with socket timeouts.
///
/// OpenSSL handshakes in this codebase run on blocking sockets. Without explicit
/// read/write timeouts, some negative-handshake paths can wait indefinitely for
/// peer data and stall tests or scans.
#[cfg_attr(coverage_nightly, inline(never))]
pub fn into_blocking_std_stream(
    stream: TcpStream,
    socket_timeout: Duration,
) -> Result<StdTcpStream> {
    let std_stream = map_stream_setup(
        stream.into_std(),
        "failed to convert Tokio TCP stream to std::net::TcpStream",
    )?;
    map_stream_setup(
        std_stream.set_nonblocking(false),
        "failed to switch TCP stream to blocking mode",
    )?;
    map_stream_setup(
        crate::utils::socket_options::set_read_timeout(&std_stream, Some(socket_timeout)),
        "failed to configure TCP read timeout",
    )?;
    map_stream_setup(
        crate::utils::socket_options::set_write_timeout(&std_stream, Some(socket_timeout)),
        "failed to configure TCP write timeout",
    )?;
    Ok(std_stream)
}

fn map_stream_setup<T>(result: std::io::Result<T>, operation: &str) -> Result<T> {
    result.map_err(|error| TlsError::Other(format!("{operation}: {error}")))
}

fn map_blocking_join_error(error: tokio::task::JoinError) -> TlsError {
    TlsError::Other(format!("Spawn blocking failed: {error}"))
}

/// Whether a TLS handshake error string describes a transport-level anomaly
/// (connection reset, timeout, clean/unexpected EOF, no usable protocols)
/// rather than a protocol-level rejection (a TLS alert).
///
/// OpenSSL 3.x surfaces a mid-handshake connection close as an `SSL`-class
/// error ("unexpected eof while reading") rather than a `SYSCALL`, so callers
/// that classify a probe outcome must inspect the message to keep such
/// anomalies inconclusive instead of treating them as a definite "not
/// supported"/"not vulnerable" verdict.
pub fn is_transport_anomaly_error(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("unexpected eof")
        || error.contains("connection reset")
        || error.contains("reset by peer")
        || error.contains("connection refused")
        || error.contains("timed out")
        || error.contains("timeout")
        || error.contains("closed")
        || error.contains("no protocols available")
        || error.contains("shutdown while in init")
        || error.contains("errno=54")
        // A write into a reset connection (EPIPE, "Broken pipe (os error
        // 32)") and an aborted one ("Software caused connection abort"):
        // resets, not refusals.
        || error.contains("broken pipe")
        || error.contains("connection abort")
}

/// Check if port is STARTTLS by default
pub fn is_starttls_port(port: u16) -> bool {
    matches!(
        port,
        21 | 23 | 24 | 25 | 110 | 119 | 143 | 389 | 587 | 2525 | 4190 | 5222 | 5269 | 5432 | 3306
    )
}

/// Get default STARTTLS protocol for port
pub fn default_starttls_protocol(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("ftp"),
        25 | 587 | 2525 => Some("smtp"),
        110 => Some("pop3"),
        119 => Some("nntp"),
        143 => Some("imap"),
        389 => Some("ldap"),
        4190 => Some("sieve"),
        5222 => Some("xmpp"),
        5269 => Some("xmpp-server"),
        24 => Some("lmtp"),
        23 => Some("telnet"),
        5432 => Some("postgres"),
        3306 => Some("mysql"),
        _ => None,
    }
}

/// Configuration for SSL connection attempts in vulnerability testing
#[derive(Debug, Clone)]
pub struct VulnSslConfig {
    pub cipher_list: Option<&'static str>,
    pub timeout_secs: u64,
    /// STARTTLS protocol to negotiate before the TLS handshake (plaintext-first
    /// services); `None` connects directly.
    pub starttls: Option<crate::starttls::StarttlsProtocol>,
    /// Hostname to present during STARTTLS negotiation when the protocol uses
    /// a stream-level target distinct from the TCP hostname.
    pub starttls_hostname: Option<String>,
    /// Whether STARTTLS should use the XMPP server-to-server stream dialect.
    pub starttls_server_mode: bool,
}

impl Default for VulnSslConfig {
    fn default() -> Self {
        Self {
            cipher_list: None,
            timeout_secs: 5,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
        }
    }
}

/// Result of a vulnerability SSL connection attempt
#[derive(Debug)]
pub enum VulnSslResult {
    /// Connection succeeded - returns the SSL stream for further inspection
    Connected(SslStream<StdTcpStream>),
    /// Probe could not complete (transport/STARTTLS/local setup failure)
    Inconclusive,
    /// Connection failed definitively enough to mean "not supported" for the probe.
    Failed,
}

/// Attempt an SSL connection with the given configuration for vulnerability testing.
///
/// This helper consolidates the common pattern used across vulnerability testers:
/// 1. TCP connect with timeout
/// 2. Convert to std stream and set blocking mode
/// 3. Configure the SSL builder with the cipher constraint
/// 4. Attempt SSL handshake
///
/// Returns `VulnSslResult::Connected` with the stream if successful, allowing
/// further inspection (e.g., checking cipher used, DH parameters, etc.).
pub async fn try_vuln_ssl_connection(
    target: &Target,
    config: VulnSslConfig,
) -> Result<VulnSslResult> {
    let addr = target
        .socket_addrs()
        .first()
        .copied()
        .ok_or(TlsError::NoSocketAddresses)?;
    let hostname = config
        .starttls_hostname
        .clone()
        .unwrap_or_else(|| target.hostname.clone());

    // For plaintext-first services, upgrade via STARTTLS before the TLS handshake.
    let stream = match connect_with_starttls(
        addr,
        Duration::from_secs(config.timeout_secs),
        config.starttls,
        &hostname,
        config.starttls_server_mode,
    )
    .await
    {
        Ok(s) => s,
        Err(_) => return Ok(VulnSslResult::Inconclusive),
    };

    let std_stream = into_blocking_std_stream(stream, Duration::from_secs(config.timeout_secs))?;
    let (hostname, use_sni) =
        openssl_hostname_and_sni(&target.hostname, config.starttls_hostname.as_deref());

    // Wrap blocking SSL operations in spawn_blocking to avoid blocking async runtime
    let result =
        crate::utils::task::spawn_blocking_with_current_span(move || -> Result<VulnSslResult> {
            let mut builder = SslConnector::builder(SslMethod::tls())?;
            // Vulnerability/cipher probes detect a capability by whether a handshake
            // with a specific cipher/version succeeds; certificate validity is
            // irrelevant and is assessed separately. A verifying connector would
            // fail at cert validation on bad-cert hosts and false-negative.
            builder.set_verify(SslVerifyMode::NONE);

            // Legacy fixtures and real vulnerable implementations intentionally
            // expose protocols/ciphers rejected by OpenSSL 3's default security
            // policy. The probe has already been explicitly scoped to that legacy
            // capability, so lower the client policy here rather than reporting a
            // local-policy failure as a remote negative.
            builder.set_security_level(0);
            crate::utils::legacy_openssl::accept_servers_without_secure_renegotiation(&mut builder);
            crate::utils::legacy_openssl::offer_every_group(&mut builder)?;

            if let Some(ciphers) = config.cipher_list
                && builder.set_cipher_list(ciphers).is_err()
            {
                return Ok(VulnSslResult::Inconclusive);
            }

            let connector = builder.build();

            match connector
                .configure()?
                .use_server_name_indication(use_sni)
                .connect(&hostname, std_stream)
            {
                Ok(ssl_stream) => Ok(VulnSslResult::Connected(ssl_stream)),
                Err(error) => Ok(classify_vuln_ssl_handshake_error(error)),
            }
        })
        .await
        .map_err(map_blocking_join_error)??;

    Ok(result)
}

fn classify_vuln_ssl_handshake_error(error: HandshakeError<StdTcpStream>) -> VulnSslResult {
    match error {
        HandshakeError::SetupFailure(_) | HandshakeError::WouldBlock(_) => {
            VulnSslResult::Inconclusive
        }
        HandshakeError::Failure(stream) => {
            classify_vuln_ssl_error(stream.error().code(), &stream.error().to_string())
        }
    }
}

fn classify_vuln_ssl_error(error_code: ErrorCode, message: &str) -> VulnSslResult {
    match error_code {
        ErrorCode::SYSCALL
        | ErrorCode::ZERO_RETURN
        | ErrorCode::WANT_READ
        | ErrorCode::WANT_WRITE => VulnSslResult::Inconclusive,
        _ if is_transport_anomaly_error(message) => VulnSslResult::Inconclusive,
        _ => VulnSslResult::Failed,
    }
}

pub(crate) fn openssl_hostname_and_sni(
    target_hostname: &str,
    override_hostname: Option<&str>,
) -> (String, bool) {
    let sni_hostname = sni_hostname_for_target(target_hostname, override_hostname);
    let hostname = sni_hostname
        .clone()
        .unwrap_or_else(|| target_hostname.to_string());
    (hostname, sni_hostname.is_some())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
