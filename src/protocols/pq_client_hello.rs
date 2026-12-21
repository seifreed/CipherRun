// Post-quantum ClientHello size and fragmentation tolerance.
//
// A hybrid X25519MLKEM768 key share is 1216 bytes, so a browser ClientHello
// that carries one grows to ~1.8 KB: more than one TCP segment (typical MSS
// 1460 bytes), and when a client or middlebox splits the handshake message,
// more than one TLS record (RFC 8446 §5.1 allows handshake fragmentation).
// Servers, load balancers and middleboxes that assume the whole ClientHello
// arrives in one segment or one record drop, reset or reject such handshakes
// (the 2024 Chrome/Cloudflare "large ClientHello" breakage, tldr.fail).
//
// Three raw probes are sent on fresh connections:
// 1. a baseline TLS 1.3 ClientHello with a classical X25519 key share,
// 2. a large ClientHello with X25519MLKEM768 + X25519 key shares, padded past
//    the MSS, in one TLS record,
// 3. the same large handshake message split across two TLS records.
// Each reply is classified (ServerHello / HelloRetryRequest = accepted, alert,
// timeout, reset, close). A failure of probe 2 or 3 only counts as intolerance
// when the baseline handshake succeeds before and after it.

use crate::constants::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE, EXTENSION_KEY_SHARE, HANDSHAKE_TYPE_SERVER_HELLO,
    TLS_RECORD_HEADER_SIZE, VERSION_TLS_1_2, VERSION_TLS_1_3,
};
use crate::protocols::Protocol;
use crate::protocols::groups::{X25519_MLKEM768, group_name, mlkem768_encapsulation_key};
use crate::protocols::handshake::{ClientHelloBuilder, TLS13_SIGNATURE_ALGORITHMS};
use crate::utils::network::Target;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A connected byte stream (TCP, STARTTLS-upgraded, or a test double).
trait Duplex: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Duplex for T {}

const X25519: u16 = 0x001d;
/// Classical groups offered by every probe (x25519, P-256, P-384).
const CLASSICAL_GROUPS: &[u16] = &[X25519, 0x0017, 0x0018];
const TLS13_CIPHERS: &[u16] = &[0x1301, 0x1302, 0x1303];
/// Typical Ethernet TCP maximum segment size.
pub const TYPICAL_MSS: usize = 1460;
/// Wire size of the large probes, close to a post-quantum browser ClientHello.
pub const LARGE_HELLO_TARGET_LEN: usize = 1800;
/// RFC 8446 §4.1.3: a ServerHello with this random is a HelloRetryRequest.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
const EVENT_PROBE: &str = "pqc.client_hello_tolerance.probe.completed";
const EVENT_DONE: &str = "pqc.client_hello_tolerance.completed";

/// How the server answered one ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloProbeOutcome {
    ServerHello,
    HelloRetryRequest,
    Alert,
    Timeout,
    ConnectionReset,
    ConnectionClosed,
    UnexpectedResponse,
    /// The probe could not be sent (no address, connect or STARTTLS failure).
    NotSent,
}

impl HelloProbeOutcome {
    /// ServerHello or HelloRetryRequest: the server parsed the whole ClientHello.
    pub fn accepted(self) -> bool {
        matches!(self, Self::ServerHello | Self::HelloRetryRequest)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ServerHello => "ServerHello",
            Self::HelloRetryRequest => "HelloRetryRequest",
            Self::Alert => "alert",
            Self::Timeout => "no response (timeout)",
            Self::ConnectionReset => "connection reset",
            Self::ConnectionClosed => "connection closed without reply",
            Self::UnexpectedResponse => "unexpected response",
            Self::NotSent => "not sent",
        }
    }
}

/// Which ClientHello a probe sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloProbeKind {
    /// Classical TLS 1.3 ClientHello (X25519 key share), one record.
    Baseline,
    /// X25519MLKEM768 + X25519 key shares, padded past the MSS, one record.
    LargeSingleRecord,
    /// The large handshake message split across two TLS records.
    LargeFragmented,
    /// A client profile's groups and key shares in its preference order, to
    /// see which group the server negotiates (not a tolerance probe).
    GroupPreference,
}

impl HelloProbeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Baseline => "baseline (classical, one record)",
            Self::LargeSingleRecord => "large PQ hello (one record)",
            Self::LargeFragmented => "large PQ hello (two records)",
            Self::GroupPreference => "client group preference (one record)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloProbeResult {
    pub kind: HelloProbeKind,
    pub outcome: HelloProbeOutcome,
    /// Bytes written to the socket (all records).
    pub client_hello_bytes: usize,
    /// TLS records the handshake message was carried in.
    pub records: usize,
    /// Alert description when the server answered with an alert.
    pub alert: Option<String>,
    /// Key share group the server selected (TLS 1.3 ServerHello/HRR only).
    pub selected_group: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientHelloToleranceVerdict {
    /// Large and fragmented post-quantum ClientHellos are both accepted.
    Tolerant,
    /// The large single-record ClientHello fails while the baseline succeeds:
    /// post-quantum browsers cannot connect.
    Intolerant,
    /// The large hello works in one record but fails when split across records.
    FragmentationIntolerant,
    /// The baseline itself failed or was unstable: nothing can be concluded.
    Inconclusive,
}

impl ClientHelloToleranceVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tolerant => "tolerant",
            Self::Intolerant => "intolerant",
            Self::FragmentationIntolerant => "fragmentation intolerant",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqClientHelloToleranceResult {
    pub verdict: ClientHelloToleranceVerdict,
    pub probes: Vec<HelloProbeResult>,
    pub details: String,
}

/// Raw-socket tester for large and fragmented post-quantum ClientHellos.
pub struct PqClientHelloTester {
    target: Target,
    sni_hostname: Option<String>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    connect_timeout: Duration,
    read_timeout: Duration,
}

impl PqClientHelloTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            connect_timeout: crate::constants::DEFAULT_CONNECT_TIMEOUT,
            read_timeout: crate::constants::DEFAULT_READ_TIMEOUT,
        }
    }

    /// SNI override (`--sni-name`) sent in every probe.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Upgrade every probe connection via STARTTLS before the ClientHello.
    pub fn with_starttls(
        mut self,
        starttls: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
    ) -> Self {
        self.starttls = starttls;
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    pub fn with_timeouts(mut self, connect: Duration, read: Duration) -> Self {
        self.connect_timeout = connect;
        self.read_timeout = read;
        self
    }

    /// Run the baseline, large and fragmented probes and decide the verdict.
    pub async fn test(&self) -> PqClientHelloToleranceResult {
        let started = std::time::Instant::now();
        let baseline = self.probe(HelloProbeKind::Baseline).await;
        let result = if baseline.outcome.accepted() {
            let large = self.probe(HelloProbeKind::LargeSingleRecord).await;
            let fragmented = self.probe(HelloProbeKind::LargeFragmented).await;
            let recheck = if large.outcome.accepted() && fragmented.outcome.accepted() {
                None
            } else {
                Some(self.probe(HelloProbeKind::Baseline).await)
            };
            decide(baseline, large, fragmented, recheck)
        } else {
            decide_without_baseline(baseline)
        };
        log_tolerance_done(&result, started);
        result
    }

    /// Records for one probe; a fresh key pair is generated for each.
    fn records(&self, kind: HelloProbeKind) -> crate::Result<Vec<u8>> {
        if kind == HelloProbeKind::Baseline {
            return self
                .builder(&[(X25519, crate::protocols::handshake::x25519_public_key()?)])?
                .build();
        }
        let mut hybrid = mlkem768_encapsulation_key();
        hybrid.extend_from_slice(&crate::protocols::handshake::x25519_public_key()?);
        let shares = [
            (X25519_MLKEM768, hybrid),
            (X25519, crate::protocols::handshake::x25519_public_key()?),
        ];
        let unpadded = self.builder(&shares)?.build()?.len();
        let mut builder = self.builder(&shares)?;
        // The padding extension header is four bytes.
        builder.add_padding(LARGE_HELLO_TARGET_LEN.saturating_sub(unpadded + 4))?;
        let record = builder.build()?;
        Ok(if kind == HelloProbeKind::LargeFragmented {
            fragment_handshake_record(&record)
        } else {
            record
        })
    }

    fn builder(&self, shares: &[(u16, Vec<u8>)]) -> crate::Result<ClientHelloBuilder> {
        let share_groups: Vec<u16> = shares.iter().map(|(group, _)| *group).collect();
        let classical = CLASSICAL_GROUPS
            .iter()
            .filter(|g| !share_groups.contains(g));
        let groups: Vec<u16> = share_groups.iter().chain(classical).copied().collect();
        self.builder_with_groups(shares, &groups)
    }

    /// ClientHello offering `groups` (supported_groups, in preference order)
    /// with key shares `shares`.
    fn builder_with_groups(
        &self,
        shares: &[(u16, Vec<u8>)],
        groups: &[u16],
    ) -> crate::Result<ClientHelloBuilder> {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS13);
        // TLS 1.2 suites too, so a TLS 1.2-only server still answers and its
        // size tolerance is measured rather than reported as a baseline failure.
        builder.add_ciphers(TLS13_CIPHERS).for_broad_compatibility();
        if let Some(host) = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        ) {
            builder.add_sni(&host)?;
        }
        builder.add_supported_groups(groups)?;
        builder.add_ec_point_formats();
        builder.add_signature_algorithms(TLS13_SIGNATURE_ALGORITHMS)?;
        builder.add_supported_versions(&[VERSION_TLS_1_3, VERSION_TLS_1_2])?;
        builder.add_psk_key_exchange_modes();
        builder.add_extended_master_secret();
        builder.add_renegotiation_info();
        builder.add_key_shares(shares)?;
        Ok(builder)
    }

    /// Send one ClientHello offering `groups` in preference order with key
    /// shares `shares`; the result's `selected_group` is the group the server
    /// chose (ServerHello key_share, or the group a HelloRetryRequest asks for).
    pub async fn probe_group_preference(
        &self,
        groups: &[u16],
        shares: &[(u16, Vec<u8>)],
    ) -> HelloProbeResult {
        let wire = self
            .builder_with_groups(shares, groups)
            .and_then(|builder| builder.build());
        self.probe_wire(HelloProbeKind::GroupPreference, wire).await
    }

    async fn probe(&self, kind: HelloProbeKind) -> HelloProbeResult {
        self.probe_wire(kind, self.records(kind)).await
    }

    async fn probe_wire(
        &self,
        kind: HelloProbeKind,
        wire: crate::Result<Vec<u8>>,
    ) -> HelloProbeResult {
        let result = match wire {
            Ok(wire) => self.send(kind, wire).await,
            Err(error) => HelloProbeResult::not_sent(kind, error.to_string()),
        };
        tracing::debug!(event_name = EVENT_PROBE, probe = ?kind, outcome = ?result.outcome, client_hello_bytes = result.client_hello_bytes, records = result.records, "PQ ClientHello probe completed");
        result
    }

    async fn send(&self, kind: HelloProbeKind, wire: Vec<u8>) -> HelloProbeResult {
        let Some(addr) = self.target.socket_addrs().first().copied() else {
            return HelloProbeResult::not_sent(kind, "no resolved address".to_string());
        };
        let mut stream = match crate::utils::network::connect_with_starttls_target(
            addr,
            self.connect_timeout,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
        {
            Ok(stream) => stream,
            Err(error) => return HelloProbeResult::not_sent(kind, error.to_string()),
        };
        let records = if kind == HelloProbeKind::LargeFragmented {
            2
        } else {
            1
        };
        let (reply, end) = exchange(&mut stream, &wire, self.read_timeout).await;
        let mut result = classify_reply(kind, &reply, end);
        result.client_hello_bytes = wire.len();
        result.records = records;
        result
    }
}

impl HelloProbeResult {
    fn bare(kind: HelloProbeKind, outcome: HelloProbeOutcome) -> Self {
        Self {
            kind,
            outcome,
            client_hello_bytes: 0,
            records: 0,
            alert: None,
            selected_group: None,
            detail: None,
        }
    }

    fn not_sent(kind: HelloProbeKind, detail: String) -> Self {
        Self {
            detail: Some(detail),
            ..Self::bare(kind, HelloProbeOutcome::NotSent)
        }
    }

    /// One-line summary such as `ServerHello (X25519MLKEM768)`.
    pub fn summary(&self) -> String {
        let mut text = self.outcome.label().to_string();
        if let Some(extra) = self.alert.as_ref().or(self.selected_group.as_ref()) {
            text.push_str(&format!(" ({extra})"));
        }
        text
    }
}

/// How reading the first reply record ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadEnd {
    Complete,
    Timeout,
    Closed,
    Reset,
}

/// Write the probe and read the first reply record. A write failure (the
/// peer reset while the hello was still being sent) is itself a rejection of
/// that hello and is reported as a reset.
// ponytail: `dyn` keeps one instantiation, so every branch is measured together.
async fn exchange(
    stream: &mut (dyn Duplex + Send),
    wire: &[u8],
    read_timeout: Duration,
) -> (Vec<u8>, ReadEnd) {
    let mut reply = Vec::new();
    if stream.write_all(wire).await.is_err() {
        return (reply, ReadEnd::Reset);
    }
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(total) = record_total_len(&reply)
            && reply.len() >= total
        {
            reply.truncate(total);
            return (reply, ReadEnd::Complete);
        }
        match tokio::time::timeout(read_timeout, stream.read(&mut chunk)).await {
            Err(_) => return (reply, ReadEnd::Timeout),
            Ok(Ok(0)) => return (reply, ReadEnd::Closed),
            Ok(Ok(n)) => reply.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => return (reply, ReadEnd::Reset),
        }
    }
}

// ponytail: a one-line helper keeps the completion event on a single measurable line.
#[rustfmt::skip]
fn log_tolerance_done(result: &PqClientHelloToleranceResult, started: std::time::Instant) { tracing::info!(event_name = EVENT_DONE, verdict = result.verdict.label(), duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), "PQ ClientHello tolerance test completed"); }

fn record_total_len(reply: &[u8]) -> Option<usize> {
    let header: [u8; TLS_RECORD_HEADER_SIZE] =
        reply.get(..TLS_RECORD_HEADER_SIZE)?.try_into().ok()?;
    // An oversized length cannot be a real record: stop at what was read.
    Some(crate::protocols::tls_record::total_len(&header).unwrap_or(reply.len()))
}

fn classify_reply(kind: HelloProbeKind, reply: &[u8], end: ReadEnd) -> HelloProbeResult {
    let outcome = match (reply.first().copied(), reply.get(5).copied()) {
        (Some(CONTENT_TYPE_ALERT), _) => HelloProbeOutcome::Alert,
        (Some(CONTENT_TYPE_HANDSHAKE), Some(HANDSHAKE_TYPE_SERVER_HELLO))
            if reply.get(11..43) == Some(&HELLO_RETRY_REQUEST_RANDOM[..]) =>
        {
            HelloProbeOutcome::HelloRetryRequest
        }
        (Some(CONTENT_TYPE_HANDSHAKE), Some(HANDSHAKE_TYPE_SERVER_HELLO)) => {
            HelloProbeOutcome::ServerHello
        }
        (Some(_), _) => HelloProbeOutcome::UnexpectedResponse,
        (None, _) => match end {
            ReadEnd::Timeout => HelloProbeOutcome::Timeout,
            ReadEnd::Reset => HelloProbeOutcome::ConnectionReset,
            // Complete never happens with an empty reply.
            ReadEnd::Closed | ReadEnd::Complete => HelloProbeOutcome::ConnectionClosed,
        },
    };
    HelloProbeResult {
        alert: (outcome == HelloProbeOutcome::Alert)
            .then(|| reply.get(6).copied())
            .flatten()
            .map(|code| {
                crate::fingerprint::ServerHelloCapture::get_alert_description(code).to_string()
            }),
        selected_group: outcome
            .accepted()
            .then(|| selected_key_share_group(reply))
            .flatten()
            .map(|group| {
                group_name(group).map_or_else(|| format!("0x{group:04x}"), str::to_string)
            }),
        ..HelloProbeResult::bare(kind, outcome)
    }
}

/// Group of the key_share extension in a TLS 1.3 ServerHello or HRR record.
fn selected_key_share_group(record: &[u8]) -> Option<u16> {
    // Record header (5) + handshake header (4) + version (2) + random (32).
    let session_id_len = usize::from(*record.get(43)?);
    // Session id, cipher suite (2), compression method (1).
    let mut rest = record.get(44 + session_id_len + 3..)?;
    let extensions_len = usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?]));
    rest = rest.get(2..(2 + extensions_len).min(rest.len()))?;
    while let [t0, t1, l0, l1, body @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let data = body.get(..len)?;
        if u16::from_be_bytes([*t0, *t1]) == EXTENSION_KEY_SHARE {
            return Some(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
        }
        rest = &body[len..];
    }
    None
}

/// Split one handshake record into two records carrying halves of the
/// handshake message (RFC 8446 §5.1 handshake fragmentation).
fn fragment_handshake_record(record: &[u8]) -> Vec<u8> {
    let (header, message) = record.split_at(TLS_RECORD_HEADER_SIZE);
    let (first, second) = message.split_at(message.len() / 2);
    let mut wire = Vec::with_capacity(record.len() + TLS_RECORD_HEADER_SIZE);
    for part in [first, second] {
        wire.extend_from_slice(&header[..3]);
        // Each half is shorter than the original u16-length record body.
        wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
        wire.extend_from_slice(part);
    }
    wire
}

fn decide_without_baseline(baseline: HelloProbeResult) -> PqClientHelloToleranceResult {
    PqClientHelloToleranceResult {
        verdict: ClientHelloToleranceVerdict::Inconclusive,
        details: format!(
            "Baseline classical ClientHello failed ({}); large and fragmented probes skipped.",
            baseline.summary()
        ),
        probes: vec![baseline],
    }
}

fn decide(
    baseline: HelloProbeResult,
    large: HelloProbeResult,
    fragmented: HelloProbeResult,
    recheck: Option<HelloProbeResult>,
) -> PqClientHelloToleranceResult {
    use ClientHelloToleranceVerdict as V;
    let large_size = large.client_hello_bytes;
    let not_sent = [&large, &fragmented]
        .iter()
        .any(|probe| probe.outcome == HelloProbeOutcome::NotSent);
    let baseline_unstable = recheck
        .as_ref()
        .is_some_and(|probe| !probe.outcome.accepted());
    let (verdict, details) = if not_sent || baseline_unstable {
        (
            V::Inconclusive,
            "A large probe could not be sent or the baseline handshake stopped succeeding; failures cannot be attributed to ClientHello size.".to_string(),
        )
    } else if !large.outcome.accepted() {
        (
            V::Intolerant,
            format!(
                "A {large_size}-byte ClientHello with an X25519MLKEM768 key share got {} while the classical baseline got {}: post-quantum clients (current Chrome, Firefox, Edge) cannot connect.",
                large.summary(),
                baseline.summary()
            ),
        )
    } else if !fragmented.outcome.accepted() {
        (
            V::FragmentationIntolerant,
            format!(
                "The {large_size}-byte post-quantum ClientHello is accepted in one record but split across two TLS records it got {} (RFC 8446 §5.1 allows handshake fragmentation).",
                fragmented.summary()
            ),
        )
    } else {
        (
            V::Tolerant,
            format!(
                "A {large_size}-byte post-quantum ClientHello is accepted in one record and fragmented across two records ({}).",
                large.summary()
            ),
        )
    };
    let mut probes = vec![baseline, large, fragmented];
    probes.extend(recheck);
    PqClientHelloToleranceResult {
        verdict,
        probes,
        details,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "pq_client_hello/tests.rs"]
mod tests;
