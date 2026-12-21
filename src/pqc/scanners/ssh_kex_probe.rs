// Live SSH key-exchange PQC probe.
//
// Connects to an SSH server, exchanges identification strings (RFC 4253
// §4.2), reads the server's unencrypted SSH_MSG_KEXINIT (RFC 4253 §7.1) and
// classifies the advertised key-exchange algorithms as PQ hybrid or classical.
// It never authenticates and never completes the key exchange: after KEXINIT
// it sends SSH_MSG_DISCONNECT and closes the connection.

use super::ssh_algorithms::{SshKexClass, classify_kex, is_ssh_pqc_hostkey};
use crate::application::scan_request::ScanRequestNetwork;
use crate::utils::network::{
    Target, connect_with_timeout, normalize_dns_hostname, resolve_hostname,
    resolve_hostname_unsafe, split_target_host_port,
};
use crate::utils::network_runtime;
use crate::{Result, TlsError};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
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
    pub hndl_exposure: SshHndlExposure,
    pub notes: Vec<String>,
    pub duration_ms: u64,
}

impl SshKexProbeResult {
    /// True when recorded sessions can still be harvested (classical kex negotiable).
    pub fn has_findings(&self) -> bool {
        self.hndl_exposure != SshHndlExposure::Mitigated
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
    /// explicit `port` wins over an embedded one; the default is 22.
    pub fn new(target: impl Into<String>, port: Option<u16>, network: ScanRequestNetwork) -> Self {
        Self {
            target: target.into(),
            port,
            network,
            connect_timeout: DEFAULT_SSH_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_SSH_IO_TIMEOUT,
        }
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }

    /// Resolve (SSRF-checked), connect (honouring `--proxy`), read banner and
    /// KEXINIT, disconnect.
    pub async fn run(&self) -> Result<SshKexProbeResult> {
        let started = Instant::now();
        let outcome = network_runtime::scope_proxy(self.network.proxy.clone(), self.probe()).await;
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

    async fn probe(&self) -> Result<SshKexProbeResult> {
        let target = self.resolve().await?;
        let (stream, address) = self.connect(&target).await?;
        let (identification, kexinit) = tokio::time::timeout(self.io_timeout, exchange(stream))
            .await
            .map_err(|_| TlsError::Timeout {
                duration: Some(self.io_timeout),
            })??;
        Ok(build_result(&target, address, identification, kexinit))
    }

    async fn resolve(&self) -> Result<Target> {
        let (host, embedded_port) = split_target_host_port(&self.target)?;
        let port = self.port.or(embedded_port).unwrap_or(DEFAULT_SSH_PORT);
        let hostname = normalize_dns_hostname(host);
        let ips = if self.network.permits_private_resolution() {
            resolve_hostname_unsafe(&hostname).await?
        } else {
            resolve_hostname(&hostname).await?
        };
        self.network.validate_resolved_ips(&ips)?;
        let mut target = Target::with_ips(hostname, port, ips)?;
        target.ip_addresses.retain(|ip| {
            !(self.network.ipv4_only && ip.is_ipv6() || self.network.ipv6_only && ip.is_ipv4())
        });
        if target.ip_addresses.is_empty() {
            return Err(TlsError::InvalidInput {
                message: "No resolved address matches the requested IP family".to_string(),
            });
        }
        Ok(target)
    }

    async fn connect(&self, target: &Target) -> Result<(tokio::net::TcpStream, SocketAddr)> {
        let mut last_error = TlsError::Other("no address to connect".to_string());
        for addr in target.socket_addrs() {
            match connect_with_timeout(addr, self.connect_timeout, None).await {
                Ok(stream) => return Ok((stream, addr)),
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "pqc.ssh_kex_probe.connect_failed", error_code = error.observability_code(), "SSH probe address failed");
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }
}

/// Run the identification + KEXINIT exchange on an established stream.
async fn exchange<S>(stream: S) -> Result<(ServerIdentification, KexInit)>
where
    S: tokio::io::AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut stream = tokio::io::BufReader::new(stream);
    stream.get_mut().write_all(CLIENT_IDENTIFICATION).await?;
    let identification = read_identification(&mut stream).await?;
    let payload = read_kexinit_payload(&mut stream).await?;
    let kexinit = parse_kexinit(&payload)?;
    send_disconnect(stream.get_mut()).await;
    Ok((identification, kexinit))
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
fn log_probe_success(result: &SshKexProbeResult, duration_ms: u64) { tracing::info!(event_name = COMPLETED_EVENT, outcome = "success", duration_ms, pq_hybrid_offered = result.pq_hybrid_offered, kex_count = result.kex_algorithms.len(), hndl_exposure = result.hndl_exposure.as_str(), "SSH key-exchange probe completed"); }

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
    target: &Target,
    address: SocketAddr,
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
    let hndl_exposure = match (pq_hybrid_offered, classical_kex.is_empty()) {
        (false, _) => SshHndlExposure::High,
        (true, false) => SshHndlExposure::Partial,
        (true, true) => SshHndlExposure::Mitigated,
    };
    let notes = build_notes(
        hndl_exposure,
        &classical_kex,
        preferred_kex_is_pq_hybrid,
        &quantum_vulnerable_host_keys,
    );
    SshKexProbeResult {
        host: target.hostname.clone(),
        port: target.port,
        address: address.to_string(),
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
    }
}

fn build_notes(
    exposure: SshHndlExposure,
    classical_kex: &[String],
    preferred_kex_is_pq_hybrid: bool,
    vulnerable_host_keys: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    match exposure {
        SshHndlExposure::High => notes.push(
            "No PQ hybrid key exchange offered: recorded SSH sessions are exposed to harvest-now-decrypt-later. Enable mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 8.5+).".to_string(),
        ),
        SshHndlExposure::Partial => notes.push(format!(
            "PQ hybrid key exchange is offered, but classical key exchange remains negotiable ({}): sessions with clients that lack PQ support are exposed to harvest-now-decrypt-later.",
            classical_kex.join(", ")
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
    if !vulnerable_host_keys.is_empty() {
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
