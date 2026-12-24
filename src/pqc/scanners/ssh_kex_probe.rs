// Live SSH key-exchange PQC probe.
//
// Connects to an SSH server, exchanges identification strings (RFC 4253
// §4.2), reads the server's unencrypted SSH_MSG_KEXINIT (RFC 4253 §7.1) and
// classifies the advertised key-exchange algorithms as PQ hybrid or classical.
// It never authenticates and never completes the key exchange: after KEXINIT
// it sends SSH_MSG_DISCONNECT and closes the connection.
//
// Every resolved address is probed (bounded concurrency, deterministic order);
// the reported exposure is the worst one. `--proxy` may be an HTTP CONNECT
// proxy or a SOCKS5 proxy (`socks5://` local DNS, `socks5h://` proxy DNS).

use super::ssh_algorithms::{SshKexClass, classify_kex, is_ssh_pqc_hostkey};
use crate::application::scan_request::ScanRequestNetwork;
use crate::utils::network::{
    canonical_target, connect_with_timeout, normalize_dns_hostname, reject_port_flag_conflict,
    split_target_host_port,
};
use crate::utils::network_runtime;
use crate::utils::socks5::{self, Socks5Destination, Socks5Proxy};
use crate::{Result, TlsError};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Default SSH port.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Default TCP connect timeout for the probe.
pub const DEFAULT_SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for the whole banner + KEXINIT exchange.
pub const DEFAULT_SSH_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Our identification string (RFC 4253 §4.2: no spaces or '-' in softwareversion).
const CLIENT_IDENTIFICATION: &[u8] = b"SSH-2.0-CipherRun_PQC_probe\r\n";
/// RFC 4253 §4.2: the identification line is at most 255 bytes incl. CR LF.
const MAX_IDENTIFICATION_LINE: usize = 255;
/// Bound on each pre-banner line (servers may send text before the version line).
const MAX_PRE_BANNER_LINE: usize = 1024;
/// Bound on the number of pre-banner lines we tolerate.
const MAX_PRE_BANNER_LINES: usize = 50;
/// RFC 4253 §6.1: implementations must handle packets of 35000 bytes.
const MAX_PACKET_LENGTH: u32 = 35_000;
/// Packets the server may send before KEXINIT (SSH_MSG_IGNORE / SSH_MSG_DEBUG).
const MAX_PACKETS_BEFORE_KEXINIT: usize = 4;

const SSH_MSG_DISCONNECT: u8 = 1;
const SSH_MSG_IGNORE: u8 = 2;
const SSH_MSG_DEBUG: u8 = 4;
const SSH_MSG_KEXINIT: u8 = 20;
const SSH_DISCONNECT_BY_APPLICATION: u32 = 11;
const KEXINIT_COOKIE_LEN: usize = 16;
const COMPLETED_EVENT: &str = "pqc.ssh_kex_probe.completed";
const ADDRESS_FAILED_EVENT: &str = "pqc.ssh_kex_probe.address_failed";
/// Addresses probed at the same time.
const MAX_CONCURRENT_ADDRESS_PROBES: usize = 4;

/// Harvest-now-decrypt-later exposure of recorded SSH sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshHndlExposure {
    /// No PQ hybrid key exchange is offered: every session is exposed.
    High,
    /// PQ hybrid is offered, but classical key exchange is still negotiable.
    Partial,
    /// Only PQ hybrid key exchange is offered.
    Mitigated,
}

impl SshHndlExposure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Partial => "partial",
            Self::Mitigated => "mitigated",
        }
    }

    /// Higher is worse; used to let the worst address win.
    fn severity(self) -> u8 {
        match self {
            Self::High => 2,
            Self::Partial => 1,
            Self::Mitigated => 0,
        }
    }
}

/// Outcome of the probe against one resolved address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAddressResult {
    /// `ip:port`, or `host:port` when a `socks5h://` proxy resolved the name.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software: Option<String>,
    #[serde(default)]
    pub kex_algorithms: Vec<String>,
    #[serde(default)]
    pub pq_hybrid_kex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_kex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hndl_exposure: Option<SshHndlExposure>,
    /// Why this address could not be probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Its whole address family was unreachable from this host while the
    /// other family answered: listed, but not counted in `failed_addresses`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub family_unreachable: bool,
    pub duration_ms: u64,
}

/// Parsed server identification string.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerIdentification {
    line: String,
    protocol_version: String,
    software: String,
    comments: Option<String>,
    pre_banner_lines: usize,
}

/// The name-lists of an SSH_MSG_KEXINIT.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct KexInit {
    kex_algorithms: Vec<String>,
    server_host_key_algorithms: Vec<String>,
    ciphers_client_to_server: Vec<String>,
    ciphers_server_to_client: Vec<String>,
    macs_client_to_server: Vec<String>,
    macs_server_to_client: Vec<String>,
    compression_client_to_server: Vec<String>,
    compression_server_to_client: Vec<String>,
}

/// Result of one live SSH key-exchange probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKexProbeResult {
    pub host: String,
    pub port: u16,
    /// Address the probe connected to.
    pub address: String,
    /// Server identification line (control characters replaced).
    pub banner: String,
    pub protocol_version: String,
    /// softwareversion field of the identification line, e.g. `OpenSSH_9.9`.
    pub software: String,
    pub comments: Option<String>,
    /// Lines the server sent before its identification line.
    pub pre_banner_lines: usize,
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
    pub ciphers_client_to_server: Vec<String>,
    pub ciphers_server_to_client: Vec<String>,
    pub macs_client_to_server: Vec<String>,
    pub macs_server_to_client: Vec<String>,
    pub compression_client_to_server: Vec<String>,
    pub compression_server_to_client: Vec<String>,
    pub pq_hybrid_kex: Vec<String>,
    pub classical_kex: Vec<String>,
    pub unrecognized_kex: Vec<String>,
    pub kex_extension_markers: Vec<String>,
    pub pq_hybrid_offered: bool,
    /// First real kex algorithm in the server's list (its preference; the
    /// algorithm actually negotiated is the client's first mutual choice).
    pub preferred_kex: Option<String>,
    pub preferred_kex_is_pq_hybrid: bool,
    pub quantum_vulnerable_host_keys: Vec<String>,
    pub pqc_host_keys: Vec<String>,
    /// Worst exposure over every address that answered.
    pub hndl_exposure: SshHndlExposure,
    pub notes: Vec<String>,
    pub duration_ms: u64,
    /// Every probed address in deterministic order (IPv4 then IPv6, ascending).
    /// The fields above describe the worst address.
    #[serde(default)]
    pub addresses: Vec<SshAddressResult>,
    /// Answering addresses report different software versions, kex or host-key lists.
    #[serde(default)]
    pub addresses_differ: bool,
    /// Addresses that could not be probed (their exposure is unknown), not
    /// counting a skipped unreachable address family.
    #[serde(default)]
    pub failed_addresses: usize,
}

impl SshKexProbeResult {
    /// True when recorded sessions can still be harvested (classical kex
    /// negotiable).
    pub fn has_findings(&self) -> bool {
        self.hndl_exposure != SshHndlExposure::Mitigated
    }

    /// True when some address could not be probed, so the result is partial.
    pub fn is_partial(&self) -> bool {
        self.failed_addresses > 0
    }
}

/// One connection the probe will make.
#[derive(Clone, Copy)]
enum Endpoint<'a> {
    Direct(SocketAddr),
    Socks(&'a Socks5Proxy, Socks5Destination<'a>),
}

impl Endpoint<'_> {
    fn ipv6(&self) -> Option<bool> {
        match self {
            Self::Direct(addr) | Self::Socks(_, Socks5Destination::Ip(addr)) => {
                Some(addr.is_ipv6())
            }
            Self::Socks(_, Socks5Destination::Domain(..)) => None,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Direct(addr) | Self::Socks(_, Socks5Destination::Ip(addr)) => addr.to_string(),
            Self::Socks(_, Socks5Destination::Domain(host, port)) => canonical_target(host, *port),
        }
    }
}

/// Live SSH KEXINIT probe configuration.
#[derive(Debug, Clone)]
pub struct SshKexProbe {
    target: String,
    port: Option<u16>,
    network: ScanRequestNetwork,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl SshKexProbe {
    /// `target` is `host`, `host:port`, `[v6]:port` or an IP literal. An
    /// explicit `port` must match an embedded one; the default is 22.
    pub fn new(target: impl Into<String>, port: Option<u16>, network: ScanRequestNetwork) -> Self {
        Self {
            target: target.into(),
            port,
            network,
            connect_timeout: DEFAULT_SSH_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_SSH_IO_TIMEOUT,
        }
    }

    /// The target as the user named it (`host` or `host:port`), for messages.
    pub fn target_label(&self) -> String {
        match self.port {
            Some(port) => crate::utils::network::canonical_target(&self.target, port),
            None => self.target.clone(),
        }
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }

    /// Resolve (SSRF-checked), connect every address (honouring `--proxy`),
    /// read banner and KEXINIT, disconnect.
    pub async fn run(&self) -> Result<SshKexProbeResult> {
        let started = Instant::now();
        let outcome = match Socks5Proxy::parse(self.network.proxy.as_deref().unwrap_or_default()) {
            Err(error) => Err(error),
            Ok(Some(proxy)) => self.probe(Some(&proxy)).await,
            Ok(None) => {
                network_runtime::scope_proxy(self.network.proxy.clone(), self.probe(None)).await
            }
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match outcome {
            Ok(mut result) => {
                result.duration_ms = duration_ms;
                log_probe_success(&result, duration_ms);
                Ok(result)
            }
            Err(error) => {
                log_probe_failure(&error, duration_ms);
                Err(error)
            }
        }
    }

    async fn probe(&self, socks: Option<&Socks5Proxy>) -> Result<SshKexProbeResult> {
        let (host, embedded_port) = split_target_host_port(&self.target)?;
        reject_port_flag_conflict(&self.target, embedded_port, self.port, "--ssh-port")?;
        let port = self.port.or(embedded_port).unwrap_or(DEFAULT_SSH_PORT);
        let hostname = normalize_dns_hostname(host);
        let endpoints = match socks {
            Some(proxy) if proxy.remote_dns() && hostname.parse::<IpAddr>().is_err() => {
                self.check_remote_dns_target(&hostname)?;
                vec![Endpoint::Socks(
                    proxy,
                    Socks5Destination::Domain(&hostname, port),
                )]
            }
            _ => self
                .resolve(&hostname, port)
                .await?
                .into_iter()
                .map(|ip| match socks {
                    Some(proxy) => {
                        Endpoint::Socks(proxy, Socks5Destination::Ip(SocketAddr::new(ip, port)))
                    }
                    None => Endpoint::Direct(SocketAddr::new(ip, port)),
                })
                .collect(),
        };
        let remote_dns = matches!(
            endpoints[..],
            [Endpoint::Socks(_, Socks5Destination::Domain(..))]
        );
        let mut result = self.probe_endpoints(&hostname, port, &endpoints).await?;
        if remote_dns {
            result.notes.push(
                "The SOCKS5 proxy resolved the hostname (socks5h://): only the address it chose was probed. Use socks5:// to resolve locally and probe every address.".to_string(),
            );
        }
        Ok(result)
    }

    /// With `socks5h://` the proxy resolves the name, so the resolved-address
    /// SSRF check, `-4`/`-6` and `--resolvers` cannot run locally; refuse what
    /// we cannot honour.
    fn check_remote_dns_target(&self, hostname: &str) -> Result<()> {
        if !self.network.resolvers.is_empty() {
            return Err(TlsError::InvalidInput {
                message: "--resolvers cannot be used when a socks5h:// proxy resolves the hostname; use socks5:// to resolve locally".to_string(),
            });
        }
        if self.network.ipv4_only || self.network.ipv6_only {
            return Err(TlsError::InvalidInput {
                message: "-4/-6 cannot be enforced when a socks5h:// proxy resolves the hostname; use socks5:// to resolve locally".to_string(),
            });
        }
        crate::security::validate_target(hostname, self.network.allow_private)
            .map(|_| ())
            .map_err(|error| TlsError::InvalidInput {
                message: format!("{error}; use --allow-private"),
            })
    }

    /// Resolve the way a scan does (`--resolvers` or system DNS, then the
    /// `-4`/`-6` filter, then the private-address policy on the addresses
    /// that will be probed); sorted and de-duplicated. A private AAAA record
    /// does not refuse a `-4` probe, while any private address of a probed
    /// family still does (DNS-rebinding guard).
    async fn resolve(&self, hostname: &str, port: u16) -> Result<Vec<IpAddr>> {
        let mut ips = self
            .network
            .resolve_target(&canonical_target(hostname, port), Some(port))
            .await?
            .ip_addresses;
        ips.sort();
        ips.dedup();
        Ok(ips)
    }

    /// Probe every endpoint (bounded concurrency, results kept in order) and
    /// fold them into one result where the worst address wins. With a single
    /// address this is exactly one probe.
    async fn probe_endpoints(
        &self,
        host: &str,
        port: u16,
        endpoints: &[Endpoint<'_>],
    ) -> Result<SshKexProbeResult> {
        // A plain loop (not a closure) keeps the future `Send` for async-trait callers.
        let mut probes = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            probes.push(self.probe_timed(host, port, *endpoint));
        }
        let outcomes: Vec<AddressOutcome> = futures::stream::iter(probes)
            .buffered(MAX_CONCURRENT_ADDRESS_PROBES)
            .collect()
            .await;
        aggregate(outcomes)
    }

    async fn probe_timed(&self, host: &str, port: u16, endpoint: Endpoint<'_>) -> AddressOutcome {
        let started = Instant::now();
        let label = endpoint.label();
        let mut connect_failed = false;
        let result = self
            .probe_endpoint(host, port, endpoint, label.clone(), &mut connect_failed)
            .await;
        if let Err(error) = &result {
            log_address_failure(error);
        }
        AddressOutcome {
            label,
            ipv6: endpoint.ipv6(),
            result,
            connect_failed,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    async fn probe_endpoint(
        &self,
        host: &str,
        port: u16,
        endpoint: Endpoint<'_>,
        label: String,
        connect_failed: &mut bool,
    ) -> Result<SshKexProbeResult> {
        let stream = match endpoint {
            Endpoint::Direct(addr) => connect_with_timeout(addr, self.connect_timeout, None).await,
            Endpoint::Socks(proxy, destination) => {
                socks5::connect(proxy, destination, self.connect_timeout).await
            }
        }
        .inspect_err(|error| {
            *connect_failed = is_unreachable(error);
            log_connect_failure(error);
        })?;
        let (identification, kexinit) = tokio::time::timeout(self.io_timeout, exchange(stream))
            .await
            .map_err(|_| TlsError::Timeout {
                duration: Some(self.io_timeout),
            })??;
        Ok(build_result(host, port, label, identification, kexinit))
    }
}

/// A refused connection means the address family is reachable (the host
/// answered with a reset); only other connect failures suggest it is not.
fn is_unreachable(error: &TlsError) -> bool {
    !matches!(error, TlsError::ConnectionRefused { .. })
}

/// What probing one endpoint produced.
struct AddressOutcome {
    label: String,
    /// `None` when the proxy resolved the name.
    ipv6: Option<bool>,
    result: Result<SshKexProbeResult>,
    /// The TCP (or proxy) connection failed other than by a refusal.
    connect_failed: bool,
    duration_ms: u64,
}

/// The address family (true = IPv6) none of whose addresses could be
/// reached (refusals count as reached) while the other family answered: unreachable from this host, so it is
/// skipped like the TLS scan's address-family check does.
fn unreachable_family(outcomes: &[AddressOutcome]) -> Option<bool> {
    let answered = |ipv6: bool| {
        outcomes
            .iter()
            .any(|o| o.ipv6 == Some(ipv6) && o.result.is_ok())
    };
    let unreachable = |ipv6: bool| {
        let mut family = outcomes.iter().filter(|o| o.ipv6 == Some(ipv6)).peekable();
        family.peek().is_some() && family.all(|o| o.connect_failed)
    };
    [true, false]
        .into_iter()
        .find(|&ipv6| answered(!ipv6) && unreachable(ipv6))
}

/// Worst address wins; ties keep the first address in order.
fn aggregate(outcomes: Vec<AddressOutcome>) -> Result<SshKexProbeResult> {
    let skipped_family = unreachable_family(&outcomes);
    let mut addresses = Vec::with_capacity(outcomes.len());
    let mut successes: Vec<SshKexProbeResult> = Vec::new();
    let mut first_error = None;
    let mut failed_addresses = 0;
    for outcome in outcomes {
        let skipped = skipped_family.is_some() && outcome.ipv6 == skipped_family;
        let mut entry = address_entry(outcome.label, &outcome.result, outcome.duration_ms);
        entry.family_unreachable = skipped;
        addresses.push(entry);
        match outcome.result {
            Ok(result) => successes.push(result),
            Err(error) => {
                failed_addresses += usize::from(!skipped);
                first_error.get_or_insert(error);
            }
        }
    }
    let mut chosen = 0;
    for (index, result) in successes.iter().enumerate() {
        if result.hndl_exposure.severity() > successes[chosen].hndl_exposure.severity() {
            chosen = index;
        }
    }
    if successes.is_empty() {
        return Err(first_error.unwrap_or(TlsError::Other("no address to probe".to_string())));
    }
    let worst = &successes[chosen];
    // The banner comment often names the node; compare the software version.
    let addresses_differ = successes.iter().any(|other| {
        other.protocol_version != worst.protocol_version
            || other.software != worst.software
            || other.kex_algorithms != worst.kex_algorithms
            || other.server_host_key_algorithms != worst.server_host_key_algorithms
    });
    let mut result = successes.swap_remove(chosen);
    if addresses_differ {
        result.notes.push(format!(
            "Addresses answer differently (software version, key exchange or host-key lists differ): the details above are for {}, the worst address; the overall HNDL exposure is the worst one.",
            result.address
        ));
    }
    if let Some(ipv6) = skipped_family {
        let (family, flag) = if ipv6 { ("IPv6", "-6") } else { ("IPv4", "-4") };
        let skipped = addresses.iter().filter(|a| a.family_unreachable).count();
        log_family_unreachable(family, skipped);
        result.notes.push(format!(
            "No {family} address accepted a connection from this host while the other family answered: the {skipped} {family} address(es) are listed but not counted as failures (the TLS scan skips an unreachable family the same way). Probe them with {flag} from a host that has {family} connectivity."
        ));
    }
    if failed_addresses > 0 {
        result.notes.push(format!(
            "{failed_addresses} of {} addresses could not be probed: their exposure is unknown, so the run is reported as having findings.",
            addresses.len()
        ));
    }
    result.addresses = addresses;
    result.addresses_differ = addresses_differ;
    result.failed_addresses = failed_addresses;
    Ok(result)
}

fn address_entry(
    address: String,
    outcome: &Result<SshKexProbeResult>,
    duration_ms: u64,
) -> SshAddressResult {
    match outcome {
        Ok(result) => SshAddressResult {
            address,
            banner: Some(result.banner.clone()),
            software: Some(result.software.clone()),
            kex_algorithms: result.kex_algorithms.clone(),
            pq_hybrid_kex: result.pq_hybrid_kex.clone(),
            preferred_kex: result.preferred_kex.clone(),
            hndl_exposure: Some(result.hndl_exposure),
            error: None,
            error_code: None,
            family_unreachable: false,
            duration_ms,
        },
        Err(error) => SshAddressResult {
            address,
            banner: None,
            software: None,
            kex_algorithms: Vec::new(),
            pq_hybrid_kex: Vec::new(),
            preferred_kex: None,
            hndl_exposure: None,
            error: Some(error.to_string()),
            error_code: Some(error.observability_code().to_string()),
            family_unreachable: false,
            duration_ms,
        },
    }
}

/// Run the identification + KEXINIT exchange on an established stream.
async fn exchange<S>(stream: S) -> Result<(ServerIdentification, KexInit)>
where
    S: tokio::io::AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut stream = tokio::io::BufReader::new(stream);
    let read = async {
        stream.get_mut().write_all(CLIENT_IDENTIFICATION).await?;
        let identification = read_identification(&mut stream).await?;
        let payload = read_kexinit_payload(&mut stream).await?;
        Ok((identification, parse_kexinit(&payload)?))
    };
    let (identification, kexinit) = read.await.map_err(peer_ended_exchange)?;
    send_disconnect(stream.get_mut()).await;
    Ok((identification, kexinit))
}

/// Once connected, a reset or an end of stream is the server ending the
/// exchange (a TLS service resets an SSH banner, a throttled sshd drops the
/// connection), the same as a clean close; other I/O failures stay network
/// errors.
fn peer_ended_exchange(error: TlsError) -> TlsError {
    use std::io::ErrorKind;
    match error {
        TlsError::IoError { source }
            if matches!(
                source.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            ) =>
        {
            TlsError::ConnectionClosed {
                details: format!("server ended the SSH exchange ({:?})", source.kind()),
            }
        }
        other => other,
    }
}

async fn read_identification<R>(reader: &mut R) -> Result<ServerIdentification>
where
    R: AsyncBufRead + Unpin + Send,
{
    for pre_banner_lines in 0..=MAX_PRE_BANNER_LINES {
        let line = read_line(reader, MAX_PRE_BANNER_LINE).await?;
        if line.starts_with(b"SSH-") {
            if line.len() + 2 > MAX_IDENTIFICATION_LINE {
                return Err(protocol_error("SSH identification line exceeds 255 bytes"));
            }
            return parse_identification(&sanitize(&line), pre_banner_lines);
        }
    }
    Err(protocol_error(
        "too many lines before the SSH identification string",
    ))
}

/// Read one line terminated by LF (CR stripped), bounded by `limit` bytes.
// ponytail: `dyn` keeps one instantiation, so every branch is measured together.
async fn read_line(
    reader: &mut (dyn AsyncBufRead + Unpin + Send),
    limit: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let byte = match reader.read_u8().await {
            Ok(byte) => byte,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(TlsError::ConnectionClosed {
                    details: "server closed the connection before sending an SSH identification"
                        .to_string(),
                });
            }
            Err(error) => return Err(error.into()),
        };
        if byte == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        if line.len() >= limit {
            return Err(protocol_error(
                "line before SSH KEXINIT exceeds the size limit",
            ));
        }
        line.push(byte);
    }
}

fn parse_identification(line: &str, pre_banner_lines: usize) -> Result<ServerIdentification> {
    let rest = &line["SSH-".len()..];
    let (protocol_version, rest) = rest
        .split_once('-')
        .ok_or_else(|| protocol_error("malformed SSH identification string"))?;
    if protocol_version != "2.0" && protocol_version != "1.99" {
        return Err(TlsError::ProtocolNotSupported {
            protocol: format!("SSH-{protocol_version}"),
        });
    }
    let (software, comments) = match rest.split_once(' ') {
        Some((software, comments)) => (software, Some(comments.to_string())),
        None => (rest, None),
    };
    Ok(ServerIdentification {
        line: line.to_string(),
        protocol_version: protocol_version.to_string(),
        software: software.to_string(),
        comments,
        pre_banner_lines,
    })
}

/// Replace anything that is not printable ASCII so banners are safe to print.
fn sanitize(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '?'
            }
        })
        .collect()
}

async fn read_kexinit_payload<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin + Send,
{
    for _ in 0..MAX_PACKETS_BEFORE_KEXINIT {
        let payload = read_packet(reader).await?;
        match payload.first() {
            Some(&SSH_MSG_KEXINIT) => return Ok(payload),
            Some(&(SSH_MSG_IGNORE | SSH_MSG_DEBUG)) => continue,
            Some(&other) => {
                return Err(protocol_error(&format!(
                    "expected SSH_MSG_KEXINIT, got message type {other}"
                )));
            }
            None => return Err(protocol_error("empty SSH packet payload")),
        }
    }
    Err(protocol_error("server did not send SSH_MSG_KEXINIT"))
}

/// Read one unencrypted binary packet (RFC 4253 §6) and return its payload.
async fn read_packet<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin + Send,
{
    let length = reader.read_u32().await?;
    if !(5..=MAX_PACKET_LENGTH).contains(&length) {
        return Err(protocol_error(&format!(
            "SSH packet length {length} outside 5..={MAX_PACKET_LENGTH}"
        )));
    }
    let mut packet = vec![0u8; length as usize];
    reader.read_exact(&mut packet).await?;
    let padding = usize::from(packet[0]);
    if padding + 1 > packet.len() {
        return Err(protocol_error("SSH padding length exceeds packet length"));
    }
    let payload_end = packet.len() - padding;
    Ok(packet[1..payload_end].to_vec())
}

fn parse_kexinit(payload: &[u8]) -> Result<KexInit> {
    let mut cursor = Cursor {
        data: payload,
        pos: 1 + KEXINIT_COOKIE_LEN,
    };
    if payload.len() < cursor.pos {
        return Err(protocol_error("truncated SSH_MSG_KEXINIT"));
    }
    Ok(KexInit {
        kex_algorithms: cursor.name_list()?,
        server_host_key_algorithms: cursor.name_list()?,
        ciphers_client_to_server: cursor.name_list()?,
        ciphers_server_to_client: cursor.name_list()?,
        macs_client_to_server: cursor.name_list()?,
        macs_server_to_client: cursor.name_list()?,
        compression_client_to_server: cursor.name_list()?,
        compression_server_to_client: cursor.name_list()?,
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| protocol_error("truncated SSH_MSG_KEXINIT"))?;
        let bytes = &self.data[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn name_list(&mut self) -> Result<Vec<String>> {
        let len_bytes: [u8; 4] = self.take(4)?.try_into().expect("take(4) returns 4 bytes");
        let raw = self.take(u32::from_be_bytes(len_bytes) as usize)?;
        if !raw.iter().all(|b| (0x21..0x7f).contains(b)) {
            return Err(protocol_error("SSH name-list contains non-printable bytes"));
        }
        Ok(String::from_utf8_lossy(raw)
            .split(',')
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect())
    }
}

/// Encode SSH_MSG_DISCONNECT as an unencrypted binary packet.
// ponytail: one-line helpers keep each completion event on a single measurable line.
#[rustfmt::skip]
fn log_probe_success(result: &SshKexProbeResult, duration_ms: u64) { tracing::info!(event_name = COMPLETED_EVENT, outcome = "success", duration_ms, pq_hybrid_offered = result.pq_hybrid_offered, kex_count = result.kex_algorithms.len(), hndl_exposure = result.hndl_exposure.as_str(), address_count = result.addresses.len(), failed_addresses = result.failed_addresses, addresses_differ = result.addresses_differ, "SSH key-exchange probe completed"); }

#[rustfmt::skip]
fn log_connect_failure(error: &TlsError) { tracing::debug!(event_name = "pqc.ssh_kex_probe.connect_failed", error_code = error.observability_code(), "SSH probe address failed"); }

#[rustfmt::skip]
fn log_family_unreachable(dropped_family: &str, dropped_address_count: usize) { tracing::warn!(event_name = "pqc.ssh_kex_probe.address_family_unreachable", dropped_family, dropped_address_count, outcome = "skipped", "Address family unreachable from this host; its SSH addresses were not counted"); }

#[rustfmt::skip]
fn log_address_failure(error: &TlsError) { tracing::debug!(event_name = ADDRESS_FAILED_EVENT, error_code = error.observability_code(), "SSH probe of one address failed"); }

#[rustfmt::skip]
fn log_probe_failure(error: &TlsError, duration_ms: u64) { tracing::warn!(event_name = COMPLETED_EVENT, outcome = "failure", duration_ms, error_code = error.observability_code(), "SSH key-exchange probe failed"); }

fn disconnect_packet() -> Vec<u8> {
    let description = b"CipherRun PQC probe complete";
    let mut payload = vec![SSH_MSG_DISCONNECT];
    payload.extend_from_slice(&SSH_DISCONNECT_BY_APPLICATION.to_be_bytes());
    payload.extend_from_slice(&(description.len() as u32).to_be_bytes());
    payload.extend_from_slice(description);
    payload.extend_from_slice(&0u32.to_be_bytes());
    // padding_length >= 4 and (4 + 1 + payload + padding) % 8 == 0
    let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
    let mut packet = Vec::with_capacity(5 + payload.len() + padding);
    packet.extend_from_slice(&((1 + payload.len() + padding) as u32).to_be_bytes());
    packet.push(padding as u8);
    packet.extend_from_slice(&payload);
    packet.resize(packet.len() + padding, 0);
    packet
}

/// Best-effort polite disconnect: the result is already in hand.
async fn send_disconnect(writer: &mut (dyn AsyncWrite + Unpin + Send)) {
    let outcome = async {
        writer.write_all(&disconnect_packet()).await?;
        writer.shutdown().await
    }
    .await;
    if let Err(error) = outcome {
        tracing::debug!(event_name = "pqc.ssh_kex_probe.disconnect_failed", error_kind = ?error.kind(), "SSH disconnect not delivered");
    }
}

fn protocol_error(details: &str) -> TlsError {
    TlsError::UnexpectedResponse {
        details: details.to_string(),
    }
}

fn build_result(
    host: &str,
    port: u16,
    address: String,
    identification: ServerIdentification,
    kexinit: KexInit,
) -> SshKexProbeResult {
    let mut pq_hybrid_kex = Vec::new();
    let mut classical_kex = Vec::new();
    let mut unrecognized_kex = Vec::new();
    let mut kex_extension_markers = Vec::new();
    for alg in &kexinit.kex_algorithms {
        match classify_kex(alg) {
            SshKexClass::PqHybrid => pq_hybrid_kex.push(alg.clone()),
            SshKexClass::Classical => classical_kex.push(alg.clone()),
            SshKexClass::ExtensionMarker => kex_extension_markers.push(alg.clone()),
            SshKexClass::Unknown => unrecognized_kex.push(alg.clone()),
        }
    }
    let preferred_kex = kexinit
        .kex_algorithms
        .iter()
        .find(|alg| classify_kex(alg) != SshKexClass::ExtensionMarker)
        .cloned();
    let preferred_kex_is_pq_hybrid = preferred_kex
        .as_deref()
        .is_some_and(|alg| classify_kex(alg) == SshKexClass::PqHybrid);
    let (pqc_host_keys, quantum_vulnerable_host_keys): (Vec<String>, Vec<String>) = kexinit
        .server_host_key_algorithms
        .iter()
        .cloned()
        .partition(|alg| is_ssh_pqc_hostkey(alg));
    let pq_hybrid_offered = !pq_hybrid_kex.is_empty();
    // An unrecognised algorithm is not known to be post-quantum, so it keeps
    // the exposure partial like a classical one.
    let mut negotiable = classical_kex.join(", ");
    if !unrecognized_kex.is_empty() {
        let separator = if negotiable.is_empty() { "" } else { "; " };
        negotiable.push_str(&format!(
            "{separator}unrecognised, counted as classical: {}",
            unrecognized_kex.join(", ")
        ));
    }
    let hndl_exposure = match (pq_hybrid_offered, negotiable.is_empty()) {
        (false, _) => SshHndlExposure::High,
        (true, false) => SshHndlExposure::Partial,
        (true, true) => SshHndlExposure::Mitigated,
    };
    let notes = build_notes(
        hndl_exposure,
        &negotiable,
        preferred_kex_is_pq_hybrid,
        &quantum_vulnerable_host_keys,
        &pqc_host_keys,
    );
    SshKexProbeResult {
        host: host.to_string(),
        port,
        address,
        banner: identification.line,
        protocol_version: identification.protocol_version,
        software: identification.software,
        comments: identification.comments,
        pre_banner_lines: identification.pre_banner_lines,
        kex_algorithms: kexinit.kex_algorithms,
        server_host_key_algorithms: kexinit.server_host_key_algorithms,
        ciphers_client_to_server: kexinit.ciphers_client_to_server,
        ciphers_server_to_client: kexinit.ciphers_server_to_client,
        macs_client_to_server: kexinit.macs_client_to_server,
        macs_server_to_client: kexinit.macs_server_to_client,
        compression_client_to_server: kexinit.compression_client_to_server,
        compression_server_to_client: kexinit.compression_server_to_client,
        pq_hybrid_kex,
        classical_kex,
        unrecognized_kex,
        kex_extension_markers,
        pq_hybrid_offered,
        preferred_kex,
        preferred_kex_is_pq_hybrid,
        quantum_vulnerable_host_keys,
        pqc_host_keys,
        hndl_exposure,
        notes,
        duration_ms: 0,
        addresses: Vec::new(),
        addresses_differ: false,
        failed_addresses: 0,
    }
}

fn build_notes(
    exposure: SshHndlExposure,
    negotiable_kex: &str,
    preferred_kex_is_pq_hybrid: bool,
    vulnerable_host_keys: &[String],
    pqc_host_keys: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    match exposure {
        SshHndlExposure::High => notes.push(
            "No PQ hybrid key exchange offered: recorded SSH sessions are exposed to harvest-now-decrypt-later. Enable mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512@openssh.com (OpenSSH 8.5+).".to_string(),
        ),
        SshHndlExposure::Partial => notes.push(format!(
            "PQ hybrid key exchange is offered, but classical key exchange remains negotiable ({negotiable_kex}): sessions with clients that lack PQ support are exposed to harvest-now-decrypt-later.",
        )),
        SshHndlExposure::Mitigated => notes.push(
            "Only PQ hybrid key exchange is offered: recorded sessions are protected against harvest-now-decrypt-later.".to_string(),
        ),
    }
    if exposure != SshHndlExposure::High && !preferred_kex_is_pq_hybrid {
        notes.push(
            "The server lists a classical key exchange first. SSH negotiates the client's first mutually supported choice, so PQ-capable OpenSSH clients still pick PQ; list the PQ hybrid first anyway.".to_string(),
        );
    }
    if !vulnerable_host_keys.is_empty() && !pqc_host_keys.is_empty() {
        notes.push(format!(
            "Classical host-key signature algorithms are offered next to PQ ones ({}): clients without PQ host-key support authenticate the server classically. This is an authentication risk once a quantum computer exists, not a harvest-now-decrypt-later exposure.",
            pqc_host_keys.join(", ")
        ));
    } else if !vulnerable_host_keys.is_empty() {
        notes.push(
            "Host-key signature algorithms are classical (quantum-vulnerable). This is an authentication risk once a quantum computer exists, not a harvest-now-decrypt-later exposure; no standard PQ SSH host-key algorithm is deployed yet.".to_string(),
        );
    }
    notes
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "ssh_kex_probe_tests.rs"]
pub(crate) mod tests;
