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
// 1. a baseline TLS 1.3 ClientHello with a classical X25519 key share (the
//    hybrid and pure ML-KEM groups listed after the classical ones, so a
//    server accepting only one of them answers with a HelloRetryRequest
//    instead of an alert),
// 2. a large ClientHello with X25519MLKEM768 + X25519 key shares, padded past
//    the MSS, in one TLS record (the other groups listed after them),
// 3. the same large handshake message split across two TLS records.
// Each reply is classified (ServerHello / HelloRetryRequest = accepted, alert,
// timeout, reset, close). A failure of probe 2 or 3 only counts as intolerance
// when the baseline handshake succeeds before and after it.
//
// One tester probes one address (the target's first resolved address). A
// multi-IP scan runs one per-address scan per resolved address, each probing
// its own address, and [`PqClientHelloToleranceResult::merge`] combines them
// conservatively, so a load balancer with one intolerant backend is reported
// as intolerant and the address is named.

use crate::constants::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE, EXTENSION_KEY_SHARE, HANDSHAKE_TYPE_SERVER_HELLO,
    TLS_RECORD_HEADER_SIZE, VERSION_TLS_1_2, VERSION_TLS_1_3,
};
use crate::protocols::Protocol;
use crate::protocols::groups::{X25519_MLKEM768, group_name};
use crate::protocols::handshake::key_share_public_key;
use crate::protocols::handshake::{ClientHelloBuilder, ML_KEM_GROUPS, TLS13_SIGNATURE_ALGORITHMS};
pub use crate::protocols::signatures::server_flight::KeyExchangeFlight;
use crate::protocols::signatures::server_flight::read_key_exchange;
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
const EVENT_MERGED: &str = "pqc.client_hello_tolerance.merged";
/// Verdicts from the most to the least severe: a merge reports the first one
/// any address got, and a duplicated address keeps its most severe result.
const VERDICT_PRECEDENCE: [ClientHelloToleranceVerdict; 4] = [
    ClientHelloToleranceVerdict::Intolerant,
    ClientHelloToleranceVerdict::FragmentationIntolerant,
    ClientHelloToleranceVerdict::Tolerant,
    ClientHelloToleranceVerdict::Inconclusive,
];

/// How the server answered one ClientHello.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    #[default]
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

/// A [`HelloProbeKind::GroupPreference`] probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPreferenceProbe {
    pub hello: HelloProbeResult,
    /// The rest of the server's flight when it answered with a TLS 1.2
    /// ServerHello; `None` for TLS 1.3 or no ServerHello.
    pub tls12_key_exchange: Option<KeyExchangeFlight>,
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
    /// Probes sent to [`Self::address`]; empty in a merged result.
    pub probes: Vec<HelloProbeResult>,
    pub details: String,
    /// Address the probes were sent to (`ip:port`); `None` in a merged result
    /// or when the target had no resolved address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Per-address results, sorted by address, when several addresses were
    /// probed (multi-IP scans, several MX hosts); empty for one address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<PqClientHelloToleranceResult>,
}

impl PqClientHelloToleranceResult {
    /// Combine the results of several addresses conservatively: any
    /// intolerant address makes the whole set intolerant, then any
    /// fragmentation-intolerant one, then any tolerant one; the set is
    /// inconclusive only when no address gave a clean answer. Merged inputs
    /// are flattened, entries are sorted by address and a duplicated address
    /// keeps its most severe result. `None` without input; a single address
    /// is returned unchanged.
    pub fn merge<'a>(results: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        Self::merge_results(results.into_iter().collect())
    }

    /// Non-generic body of [`Self::merge`], so every caller shares one
    /// instantiation.
    fn merge_results(results: Vec<&Self>) -> Option<Self> {
        let mut entries: Vec<Self> = results
            .into_iter()
            .flat_map(|result| {
                if result.addresses.is_empty() {
                    vec![result.clone()]
                } else {
                    result.addresses.clone()
                }
            })
            .collect();
        entries.sort_by_key(|entry| {
            let address = entry.address.as_deref();
            let parsed = address.and_then(|a| a.parse::<std::net::SocketAddr>().ok());
            (
                parsed,
                address.map(str::to_string),
                precedence(entry.verdict),
            )
        });
        entries.dedup_by(|later, kept| later.address == kept.address);
        if entries.len() < 2 {
            return entries.pop();
        }
        // At least two entries here, so the fallback is never the answer.
        let representative = entries
            .iter()
            .min_by_key(|entry| precedence(entry.verdict))
            .unwrap_or(&entries[0]);
        let verdict = representative.verdict;
        let details = format!(
            "{} addresses probed ({}). {}: {}",
            entries.len(),
            verdict_groups(&entries),
            representative.address_label(),
            representative.details
        );
        log_merged(verdict, entries.len());
        Some(Self {
            verdict,
            probes: Vec::new(),
            details,
            address: None,
            addresses: entries,
        })
    }

    /// The probed address, or a placeholder when none was resolved.
    pub fn address_label(&self) -> &str {
        self.address.as_deref().unwrap_or("unresolved address")
    }

    /// The first failed probe, as `kind: outcome`; `None` when all succeeded.
    pub fn first_failure(&self) -> Option<String> {
        self.probes
            .iter()
            .find(|probe| !probe.outcome.accepted())
            .map(|probe| format!("{}: {}", probe.kind.label(), probe.summary()))
    }
}

fn precedence(verdict: ClientHelloToleranceVerdict) -> usize {
    VERDICT_PRECEDENCE
        .iter()
        .position(|candidate| *candidate == verdict)
        .unwrap_or(VERDICT_PRECEDENCE.len())
}

/// `intolerant 192.0.2.1:443; tolerant 192.0.2.2:443, ...` in precedence order.
fn verdict_groups(entries: &[PqClientHelloToleranceResult]) -> String {
    VERDICT_PRECEDENCE
        .iter()
        .filter_map(|verdict| {
            let addresses: Vec<&str> = entries
                .iter()
                .filter(|entry| entry.verdict == *verdict)
                .map(PqClientHelloToleranceResult::address_label)
                .collect();
            (!addresses.is_empty()).then(|| format!("{} {}", verdict.label(), addresses.join(", ")))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

// ponytail: a one-line helper keeps the merge event on a single measurable line.
#[rustfmt::skip]
fn log_merged(verdict: ClientHelloToleranceVerdict, addresses: usize) { tracing::info!(event_name = EVENT_MERGED, verdict = verdict.label(), addresses, "PQ ClientHello tolerance merged across addresses"); }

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
            let throttled = [&large, &fragmented]
                .iter()
                .any(|probe| probe.outcome == HelloProbeOutcome::ConnectionReset)
                && self
                    .target
                    .socket_addrs()
                    .first()
                    .is_some_and(|addr| crate::utils::backend_pacer::resets_throttled(*addr));
            decide(baseline, large, fragmented, recheck, throttled)
        } else {
            decide_without_baseline(baseline)
        };
        let result = PqClientHelloToleranceResult {
            address: self.target.socket_addrs().first().map(ToString::to_string),
            ..result
        };
        log_tolerance_done(&result, started);
        result
    }

    /// Records for one probe; a fresh key pair is generated for each.
    fn records(&self, kind: HelloProbeKind) -> crate::Result<Vec<u8>> {
        if kind == HelloProbeKind::Baseline {
            return self
                .builder(&[(X25519, key_share_public_key(X25519)?)])?
                .build();
        }
        let shares = [
            (X25519_MLKEM768, key_share_public_key(X25519_MLKEM768)?),
            (X25519, key_share_public_key(X25519)?),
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

    /// ClientHello with key shares `shares`, listing their groups first and
    /// then the classical and ML-KEM groups (X25519MLKEM768,
    /// SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) without a
    /// share, so a server accepting only one of those answers with a
    /// HelloRetryRequest instead of refusing every probe.
    fn builder(&self, shares: &[(u16, Vec<u8>)]) -> crate::Result<ClientHelloBuilder> {
        let share_groups: Vec<u16> = shares.iter().map(|(group, _)| *group).collect();
        let others = CLASSICAL_GROUPS
            .iter()
            .chain(ML_KEM_GROUPS)
            .filter(|g| !share_groups.contains(g));
        let groups: Vec<u16> = share_groups.iter().chain(others).copied().collect();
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
    ///
    /// When the server answers with a TLS 1.2 ServerHello (no key_share), the
    /// flight is read on to the ServerKeyExchange, which names the ECDHE curve
    /// or carries the DHE prime.
    pub async fn probe_group_preference(
        &self,
        groups: &[u16],
        shares: &[(u16, Vec<u8>)],
    ) -> GroupPreferenceProbe {
        let wire = self
            .builder_with_groups(shares, groups)
            .and_then(|builder| builder.build());
        let (hello, tls12_key_exchange) =
            self.probe_wire(HelloProbeKind::GroupPreference, wire).await;
        GroupPreferenceProbe {
            hello,
            tls12_key_exchange,
        }
    }

    /// First resolved address as `ip:port`.
    pub fn address(&self) -> Option<String> {
        self.target.socket_addrs().first().map(ToString::to_string)
    }

    async fn probe(&self, kind: HelloProbeKind) -> HelloProbeResult {
        self.probe_wire(kind, self.records(kind)).await.0
    }

    async fn probe_wire(
        &self,
        kind: HelloProbeKind,
        wire: crate::Result<Vec<u8>>,
    ) -> (HelloProbeResult, Option<KeyExchangeFlight>) {
        let (result, key_exchange) = match wire {
            Ok(wire) => self.send(kind, wire).await,
            Err(error) => (HelloProbeResult::not_sent(kind, error.to_string()), None),
        };
        tracing::debug!(event_name = EVENT_PROBE, probe = ?kind, outcome = ?result.outcome, client_hello_bytes = result.client_hello_bytes, records = result.records, "PQ ClientHello probe completed");
        (result, key_exchange)
    }

    /// Send `wire` and, while the backend throttles this client (see
    /// `crate::utils::backend_pacer`), send it again after a reset.
    async fn send(
        &self,
        kind: HelloProbeKind,
        wire: Vec<u8>,
    ) -> (HelloProbeResult, Option<KeyExchangeFlight>) {
        let Some(addr) = self.target.socket_addrs().first().copied() else {
            return (
                HelloProbeResult::not_sent(kind, "no resolved address".to_string()),
                None,
            );
        };
        let mut runs = crate::utils::backend_pacer::ResetRetry::new(addr);
        loop {
            let sent = self.send_once(kind, &wire, addr).await;
            if !runs.again(hello_run(sent.0.outcome)) {
                return sent;
            }
        }
    }

    async fn send_once(
        &self,
        kind: HelloProbeKind,
        wire: &[u8],
        addr: std::net::SocketAddr,
    ) -> (HelloProbeResult, Option<KeyExchangeFlight>) {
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
            Err(error) => return (HelloProbeResult::not_sent(kind, error.to_string()), None),
        };
        let records = if kind == HelloProbeKind::LargeFragmented {
            2
        } else {
            1
        };
        let (reply, end, tail) = exchange(&mut stream, wire, self.read_timeout).await;
        let mut result = classify_reply(kind, &reply, end);
        result.client_hello_bytes = wire.len();
        result.records = records;
        let tls12 = kind == HelloProbeKind::GroupPreference
            && result.outcome == HelloProbeOutcome::ServerHello
            && result.selected_group.is_none();
        let key_exchange = if tls12 {
            let buffered = [reply, tail].concat();
            let mut flight = buffered.as_slice().chain(&mut stream);
            let read = read_key_exchange(&mut flight);
            Some(
                tokio::time::timeout(self.read_timeout, read)
                    .await
                    .unwrap_or(KeyExchangeFlight::Undetermined),
            )
        } else {
            None
        };
        (result, key_exchange)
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
/// that hello and is reported as a reset. Bytes read past the first record
/// are returned as the third element.
// ponytail: `dyn` keeps one instantiation, so every branch is measured together.
async fn exchange(
    stream: &mut (dyn Duplex + Send),
    wire: &[u8],
    read_timeout: Duration,
) -> (Vec<u8>, ReadEnd, Vec<u8>) {
    let mut reply = Vec::new();
    if stream.write_all(wire).await.is_err() {
        return (reply, ReadEnd::Reset, Vec::new());
    }
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(total) = record_total_len(&reply)
            && reply.len() >= total
        {
            let tail = reply.split_off(total);
            return (reply, ReadEnd::Complete, tail);
        }
        let end = match tokio::time::timeout(read_timeout, stream.read(&mut chunk)).await {
            Err(_) => ReadEnd::Timeout,
            Ok(Ok(0)) => ReadEnd::Closed,
            Ok(Ok(n)) => {
                reply.extend_from_slice(&chunk[..n]);
                // A warning alert (unrecognized_name for the SNI) may precede
                // a TLS 1.2 ServerHello without ending the handshake.
                while let Some(skip) =
                    crate::protocols::tls_record::leading_warning_alert_len(&reply)
                {
                    reply.drain(..skip);
                }
                continue;
            }
            Ok(Err(_)) => ReadEnd::Reset,
        };
        return (reply, end, Vec::new());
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
        address: None,
        addresses: Vec::new(),
    }
}

/// How a run of a hello probe ended, for the backend pacer: a reset may be
/// its connection limiter, an answer shows the server read the hello.
fn hello_run(outcome: HelloProbeOutcome) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match outcome {
        HelloProbeOutcome::ConnectionReset => ProbeRun::Reset,
        HelloProbeOutcome::ServerHello
        | HelloProbeOutcome::HelloRetryRequest
        | HelloProbeOutcome::Alert
        | HelloProbeOutcome::UnexpectedResponse => ProbeRun::Answered,
        HelloProbeOutcome::Timeout
        | HelloProbeOutcome::ConnectionClosed
        | HelloProbeOutcome::NotSent => ProbeRun::Failed,
    }
}

/// `throttled`: a large probe was still reset while the backend resets
/// connections past a rate, so its reset may be the limiter's.
fn decide(
    baseline: HelloProbeResult,
    large: HelloProbeResult,
    fragmented: HelloProbeResult,
    recheck: Option<HelloProbeResult>,
    throttled: bool,
) -> PqClientHelloToleranceResult {
    use ClientHelloToleranceVerdict as V;
    let large_size = large.client_hello_bytes;
    let not_sent = [&large, &fragmented]
        .iter()
        .any(|probe| probe.outcome == HelloProbeOutcome::NotSent);
    let baseline_unstable = recheck
        .as_ref()
        .is_some_and(|probe| !probe.outcome.accepted());
    let (verdict, details) = if throttled {
        (
            V::Inconclusive,
            "A large probe was reset while the server resets connections past a connection rate (it throttles this client): the reset cannot be attributed to ClientHello size.".to_string(),
        )
    } else if not_sent || baseline_unstable {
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
        address: None,
        addresses: Vec::new(),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "pq_client_hello/tests.rs"]
pub(crate) mod tests;
