// JARM (TLS Server Active Fingerprinting) implementation
// Based on https://github.com/salesforce/jarm and https://github.com/hdm/jarm-go
//
// JARM sends 10 specially crafted TLS Client Hello packets to a server
// and observes the responses to create a unique 62-character fingerprint.
//
// This is useful for:
// - Server identification and classification
// - Threat detection (malware C2, phishing sites)
// - CDN/Load balancer detection
// - Anycast deployment analysis

use crate::Result;
use crate::error::TlsError;
use crate::utils::byte_parse::slice_range;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

pub use super::jarm_probes::{JarmProbe, JarmProbeOptions, get_probes};

mod fuzzy_hash;
use fuzzy_hash::raw_hash_to_fuzzy_hash;

fn read_u8_at(data: &[u8], offset: usize) -> Option<u8> {
    data.get(offset).copied()
}

/// JARM fingerprint result
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JarmFingerprint {
    /// The 62-character JARM hash
    pub hash: String,

    /// Raw probe responses (for debugging). A probe without a ServerHello is
    /// `|||`, as in the reference jarm.py.
    pub raw_responses: Vec<String>,

    /// Probes that failed in transport (connect, STARTTLS or send failure, or
    /// no answer before the timeout), so their `|||` is not the server's
    /// answer and the hash is partial. A probe the server refused with an
    /// alert or by closing the connection is a complete JARM answer.
    #[serde(default)]
    pub failed_probes: usize,

    /// Matched signature (if any)
    pub signature: Option<JarmSignature>,
}

/// JARM signature from database
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JarmSignature {
    /// JARM hash
    pub hash: String,

    /// Server/service name
    pub name: String,

    /// Server type (CDN, server, load balancer, etc.)
    pub server_type: String,

    /// Additional details
    pub description: Option<String>,

    /// Threat level (if applicable)
    pub threat_level: Option<String>,
}

/// JARM signature database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JarmDatabase {
    signatures: HashMap<String, JarmSignature>,
}

impl JarmDatabase {
    /// Create empty database
    pub fn new() -> Self {
        Self {
            signatures: HashMap::new(),
        }
    }

    /// Load database from JSON file
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let content = super::read_signature_database(path)?;
        Self::parse_json(&content, "Failed to parse JARM database JSON")
    }

    /// Load builtin database.
    pub fn builtin() -> Result<Self> {
        let builtin_json = include_str!("../../data/jarm_signatures.json");
        Self::parse_json(builtin_json, "Failed to parse embedded JARM database")
    }

    fn parse_json(content: &str, error_context: &str) -> Result<Self> {
        let signatures: Vec<JarmSignature> =
            serde_json::from_str(content).map_err(|error| TlsError::ParseError {
                message: format!("{error_context}: {error}"),
            })?;
        Self::from_signatures(signatures)
    }

    fn from_signatures(signatures: Vec<JarmSignature>) -> Result<Self> {
        let mut db = Self::new();
        for sig in signatures {
            if !super::is_lower_hex_hash(&sig.hash, 62) {
                return Err(TlsError::ParseError {
                    message: format!("Invalid JARM signature hash: {}", sig.hash),
                });
            }
            if db.signatures.contains_key(&sig.hash) {
                return Err(TlsError::ParseError {
                    message: format!("Duplicate JARM signature hash: {}", sig.hash),
                });
            }
            db.signatures.insert(sig.hash.clone(), sig);
        }

        Ok(db)
    }

    /// Look up a JARM hash
    pub fn lookup(&self, hash: &str) -> Option<&JarmSignature> {
        self.signatures.get(hash)
    }

    /// Add signature to database
    pub fn add_signature(&mut self, signature: JarmSignature) {
        self.signatures.insert(signature.hash.clone(), signature);
    }

    /// Get all signatures
    pub fn all_signatures(&self) -> Vec<&JarmSignature> {
        self.signatures.values().collect()
    }
}

impl Default for JarmDatabase {
    fn default() -> Self {
        Self::new()
    }
}

/// JARM fingerprinter
pub struct JarmFingerprinter {
    /// Connection timeout
    timeout: Duration,

    /// Signature database
    database: JarmDatabase,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    sni_override: Option<String>,
    /// Rechecks the target when probes go unanswered, so a target that went
    /// silent ends the fingerprint instead of each probe timing out.
    liveness_check: Option<crate::utils::target_liveness::LivenessCheck>,
}

impl JarmFingerprinter {
    /// Create new JARM fingerprinter
    pub fn new(timeout: Duration) -> Result<Self> {
        Ok(Self {
            timeout,
            database: JarmDatabase::builtin()?,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            sni_override: None,
            liveness_check: None,
        })
    }

    /// Create with custom database
    pub fn with_database(timeout: Duration, database: JarmDatabase) -> Self {
        Self {
            timeout,
            database,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            sni_override: None,
            liveness_check: None,
        }
    }

    /// Recheck the target with `check` once probes go unanswered: a target
    /// found gone ends the fingerprint with its error.
    pub(crate) fn with_liveness_check(
        mut self,
        check: crate::utils::target_liveness::LivenessCheck,
    ) -> Self {
        self.liveness_check = Some(check);
        self
    }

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

    /// Put this name (`--sni-name`) in the probes' SNI instead of the host
    /// passed to [`Self::fingerprint`]; STARTTLS still announces that host.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_override = sni;
        self
    }

    /// Fingerprint a target
    #[cfg_attr(coverage_nightly, inline(never))]
    pub async fn fingerprint(&self, addr: SocketAddr, hostname: &str) -> Result<JarmFingerprint> {
        let started = Instant::now();
        let sni = self.sni_override.as_deref().unwrap_or(hostname);
        let probes = get_probes(sni, addr.port())?;
        let mut raw_responses = Vec::new();
        let mut failed_probes = 0;
        let liveness =
            crate::utils::target_liveness::TargetLiveness::new("jarm", self.liveness_check.clone());

        for probe in &probes {
            let response = self.probe_paced(addr, hostname, probe).await?;
            liveness
                .probe_finished("jarm_probe", response.is_none())
                .await?;
            failed_probes += usize::from(response.is_none());
            raw_responses.push(response.unwrap_or_else(|| NO_ANSWER.to_string()));
        }

        let inconclusive_probe_count = raw_responses
            .iter()
            .filter(|response| response.as_str() == NO_ANSWER)
            .count();
        let outcome = if failed_probes == 0 {
            "complete"
        } else if failed_probes == raw_responses.len() {
            "inconclusive"
        } else {
            "partial"
        };
        #[rustfmt::skip]
        tracing::debug!(event_name = "fingerprint.jarm.completed", operation = "active_tls_fingerprint", probe_count = raw_responses.len(), inconclusive_probe_count, failed_probe_count = failed_probes, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome, "JARM fingerprint probes completed");

        let hash = raw_hash_to_fuzzy_hash(&raw_responses.join(","));
        let signature = self.database.lookup(&hash).cloned();

        Ok(JarmFingerprint {
            hash,
            raw_responses,
            failed_probes,
            signature,
        })
    }

    /// Send one probe, again while the backend throttles (a connection
    /// limiter's reset is no answer, see `crate::utils::backend_pacer`). A
    /// reset the server sends itself is its answer, no ServerHello, as in
    /// jarm.py; one a throttling backend still sends after the runs leaves
    /// the probe failed.
    async fn probe_paced(
        &self,
        addr: SocketAddr,
        hostname: &str,
        probe: &JarmProbe,
    ) -> Result<Option<String>> {
        use crate::utils::backend_pacer;
        let reply =
            backend_pacer::retry_resets(addr, probe_run, || self.send_probe(addr, hostname, probe))
                .await;
        match reply {
            Err(error) if backend_pacer::is_connection_reset(&error) => {
                if backend_pacer::resets_throttled(addr) {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "fingerprint.jarm.probe_failed", stage = "receive", error_code = error.observability_code(), "JARM probe still reset by a throttling server");
                    return Ok(None);
                }
                Ok(Some(NO_ANSWER.to_string()))
            }
            reply => reply,
        }
    }

    /// Send one probe and parse the answer: `None` when the probe failed in
    /// transport, `Some("|||")` when the server answered without a ServerHello,
    /// the reset error when the server reset the connection instead.
    async fn send_probe(
        &self,
        addr: SocketAddr,
        hostname: &str,
        probe: &JarmProbe,
    ) -> Result<Option<String>> {
        let hostname = self.starttls_hostname.as_deref().unwrap_or(hostname);

        // Connect with timeout (through `--proxy` when one is configured),
        // optionally upgrading with STARTTLS first.
        let stream = match crate::utils::network::connect_with_starttls(
            addr,
            self.timeout,
            self.starttls,
            hostname,
            self.starttls_server_mode,
        )
        .await
        {
            Ok(stream) => stream,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "fingerprint.jarm.probe_failed", stage = "connect", error_code = error.observability_code(), "JARM probe could not connect");
                return Ok(None);
            }
        };

        Self::send_probe_on_stream(stream, probe, self.timeout).await
    }

    async fn send_probe_on_stream<S>(
        mut stream: S,
        probe: &JarmProbe,
        timeout_duration: Duration,
    ) -> Result<Option<String>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // Build Client Hello packet
        let client_hello = probe.build();

        // Send Client Hello; a probe that never reached the server failed.
        let write_error = match timeout(timeout_duration, stream.write_all(&client_hello)).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        };
        if let Some(error) = write_error {
            tracing::debug!(event_name = "fingerprint.jarm.probe_failed", stage = "send", error_kind = %error.kind(), "JARM probe could not send its ClientHello");
            Self::close_probe_stream(&mut stream).await;
            return Ok(None);
        }

        // Read the full response so fragmented ServerHello records do not get
        // misclassified as empty or truncated.
        let mut buffer = vec![0u8; 1484];
        let read = Self::read_complete_response(&mut stream, &mut buffer, timeout_duration).await;
        Self::close_probe_stream(&mut stream).await;
        let n = match read {
            Ok(n) => n,
            // A reset may be a connection limiter's: returned for
            // `probe_paced` to tell.
            Err(error) if is_reset(&error) => return Err(error.into()),
            // The server closed the connection instead of answering: like
            // jarm.py, that is the server's answer (no ServerHello).
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            // A timeout (jarm.py aborts the whole fingerprint on one) or
            // another read failure leaves the server's answer unknown.
            Err(error) => {
                tracing::debug!(event_name = "fingerprint.jarm.probe_failed", stage = "receive", error_kind = %error.kind(), "JARM probe got no answer");
                return Ok(None);
            }
        };

        buffer.truncate(n);

        // Parse ServerHello
        parse_server_hello(&buffer, probe).map(Some)
    }

    /// Best-effort close once the probe is over: its answer is already read,
    /// so a failed shutdown only matters for diagnostics.
    async fn close_probe_stream<S: AsyncWrite + Unpin>(stream: &mut S) {
        if let Err(error) = stream.shutdown().await {
            tracing::trace!(event_name = "fingerprint.jarm.shutdown_failed", error_kind = %error.kind(), "JARM probe stream shutdown failed");
        }
    }

    async fn read_complete_response<R: AsyncRead + Unpin>(
        stream: &mut R,
        buffer: &mut [u8],
        timeout_duration: Duration,
    ) -> std::io::Result<usize> {
        use std::io::ErrorKind;

        let mut total = 0;
        while total < buffer.len() {
            match timeout(timeout_duration, stream.read(&mut buffer[total..])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    total += n;
                    if crate::protocols::tls_record::first_flight_complete(&buffer[..total]) {
                        break;
                    }
                }
                Ok(Err(err))
                    if total > 0
                        && matches!(
                            err.kind(),
                            ErrorKind::TimedOut
                                | ErrorKind::WouldBlock
                                | ErrorKind::UnexpectedEof
                                | ErrorKind::ConnectionReset
                        ) =>
                {
                    break;
                }
                Ok(Err(err)) => return Err(err),
                Err(_) if total > 0 => break,
                Err(_) => return Err(ErrorKind::TimedOut.into()),
            }
        }

        Ok(total)
    }
}

/// A probe that got no ServerHello, as jarm.py records it.
const NO_ANSWER: &str = "|||";

/// The server (or a connection limiter in front of it) reset the
/// connection after the ClientHello arrived.
fn is_reset(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
    )
}

/// How one run of a JARM probe ended, for
/// [`crate::utils::backend_pacer::retry_resets`].
fn probe_run(reply: &Result<Option<String>>) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match reply {
        Ok(Some(_)) => ProbeRun::Answered,
        Err(error) if crate::utils::backend_pacer::is_connection_reset(error) => ProbeRun::Reset,
        Ok(None) | Err(_) => ProbeRun::Failed,
    }
}

/// Parse ServerHello response
fn parse_server_hello(data: &[u8], _probe: &JarmProbe) -> Result<String> {
    if data.is_empty() {
        return Ok("|||".to_string());
    }

    // Alert indicates failed handshake
    if read_u8_at(data, 0) == Some(21) {
        return Ok("|||".to_string());
    }

    // Not a ServerHello response (should be 22 = handshake, type 2 = server_hello)
    if !(read_u8_at(data, 0) == Some(22) && read_u8_at(data, 5) == Some(2)) {
        return Ok("|||".to_string());
    }

    // The ServerHello type check at byte 5 guarantees bytes 3..5 are present.
    let server_hello_length = u16::from_be_bytes([data[3], data[4]]);
    let server_hello_length = server_hello_length as usize;

    // Too short
    if data.len() < 44 {
        return Ok("|||".to_string());
    }

    // Session ID length
    // The session ID length is one byte, so these offsets cannot overflow usize.
    let counter = data[43];
    let cipher_offset = usize::from(counter) + 44;
    let cipher_end = cipher_offset + 2;
    if data.len() < cipher_end {
        return Ok("|||".to_string());
    }

    let server_cipher = hex::encode(&data[cipher_offset..cipher_end]);
    let server_version = hex::encode(&data[9..11]);

    // Extract extensions
    let server_ext = extract_extension_info(data, counter, server_hello_length)?;

    Ok(format!(
        "{}|{}|{}",
        server_cipher, server_version, server_ext
    ))
}

/// Extract extension information from ServerHello
///
/// `offset` is the session ID length (data[43]), used to compute positions:
///   cipher:     offset + 44 .. offset + 46
///   compress:   offset + 46
///   ext_len:    offset + 47 .. offset + 49
///   ext_data:   offset + 49 ..
fn extract_extension_info(
    data: &[u8],
    session_id_length: u8,
    server_hello_length: usize,
) -> Result<String> {
    // Check if the server sent no extensions by reading the full 2-byte extension length.
    // Previously this only checked data[offset + 47] == 0x0b, which collided with valid
    // extension lengths 0x0B00-0x0BFF (2816-3071 bytes).
    // The session ID length is one byte, so these offsets cannot overflow usize.
    let offset = usize::from(session_id_length);
    let ext_len_offset = offset + 47;
    let ext_len_end = ext_len_offset + 2;
    if data.len() < ext_len_end {
        return Ok("|".to_string());
    }
    let potential_ext_len = u16::from_be_bytes([data[ext_len_offset], data[ext_len_offset + 1]]);
    if potential_ext_len == 0 {
        return Ok("|".to_string());
    }
    if potential_ext_len < 4 {
        return Err(TlsError::ParseError {
            message: format!(
                "Truncated JARM extension list: declared length {} is shorter than an extension header",
                potential_ext_len
            ),
        });
    }
    // If the high byte looks like a Certificate handshake type (0x0b) AND the claimed
    // extension length exceeds available data, the server likely sent no extensions
    // and the next handshake record follows immediately.
    // `ext_len_end` is exactly offset + 49, already checked and bounded above.
    let ecnt_start = ext_len_end;
    if read_u8_at(data, ext_len_offset) == Some(0x0b)
        && ecnt_start.saturating_add(potential_ext_len as usize) > data.len()
    {
        return Ok("|".to_string());
    }

    // S7 fix: `server_hello_length` is read from the *first* TLS record header
    // (bytes 3..5). On fragmented responses — where ServerHello + Certificate
    // span multiple records — this value covers only the first record, so the
    // bound `5 + server_hello_length` truncates the extension region and
    // produces a misaligned JARM fingerprint. The real bound is `data.len()`,
    // and the `emax` computation below (ecnt_start + elen) already gates the
    // extension-iteration loop against the declared extension length.
    let _ = server_hello_length;
    // Check for malformed responses
    let malformed_offset = ecnt_start + 1;
    if slice_range(data, malformed_offset, 3) == Some(&[0x0e, 0xac, 0x0b]) {
        return Ok("|".to_string());
    }
    // Secondary malformed check at fixed offset (original JARM reference)
    if slice_range(data, 82, 3) == Some(&[0x0f, 0xf0, 0x0b]) {
        return Ok("|".to_string());
    }

    let elen = potential_ext_len as usize;

    // Keep length arithmetic total; the final boundary check reports an unrepresentable end.
    let emax = ecnt_start.saturating_add(elen);

    let mut etypes = Vec::new();
    let mut evals = Vec::new();
    let mut ecnt = ecnt_start;

    // Improved bounds checking in extension iteration
    while ecnt < emax && ecnt + 4 <= data.len() {
        // Extension type (2 bytes)
        // The loop requires four bytes to remain before reading this header.
        let ext_type = [data[ecnt], data[ecnt + 1]];
        let ext_len = u16::from_be_bytes([data[ecnt + 2], data[ecnt + 3]]);
        let ext_len = ext_len as usize;

        // Check bounds for extension value
        // Use <= because next_cnt == data.len() is a valid end-of-data position
        let next_cnt = match ecnt.checked_add(4).and_then(|n| n.checked_add(ext_len)) {
            Some(n) if n <= data.len() => n,
            _ => {
                return Err(TlsError::ParseError {
                    message: format!("Truncated JARM extension at offset {}", ecnt),
                });
            }
        };

        // Push type and value together to keep vectors aligned
        etypes.push(ext_type);
        if ext_len == 0 {
            evals.push(Vec::new());
        } else {
            evals.push(data[ecnt + 4..next_cnt].to_vec());
        }
        ecnt = next_cnt;
    }
    if ecnt != emax {
        return Err(TlsError::ParseError {
            message: format!(
                "Truncated JARM extension list: stopped at offset {} before declared end {}",
                ecnt, emax
            ),
        });
    }

    // Extract ALPN (extension type 0x0010)
    let alpn = extract_extension_type(&[0x00, 0x10], &etypes, &evals);

    // Build extension type list
    let etype_list: Vec<String> = etypes.iter().map(hex::encode).collect();

    Ok(format!("{}|{}", alpn, etype_list.join("-")))
}

/// Extract specific extension type value
fn extract_extension_type(ext: &[u8], etypes: &[[u8; 2]], evals: &[Vec<u8>]) -> String {
    for (etype, eval) in etypes.iter().zip(evals) {
        if etype == ext {
            // ALPN extension (0x0010)
            // Format: [2-byte list_len][1-byte proto_len][proto_name...]...
            if ext == [0x00, 0x10] && eval.len() >= 3 {
                let list_len = u16::from_be_bytes([eval[0], eval[1]]) as usize;
                let proto_len = eval[2] as usize;
                let list_end = 2usize.saturating_add(list_len);
                let proto_end = 3usize.saturating_add(proto_len);
                if proto_end <= list_end
                    && list_end == eval.len()
                    && let Some(proto) = eval.get(3..proto_end)
                    && let Ok(proto) = std::str::from_utf8(proto)
                {
                    return proto.to_string();
                }
            }

            return hex::encode(eval);
        }
    }

    String::new()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    /// One scripted reader type for every `read_complete_response` test so the
    /// generic reader loop is exercised through a single instantiation.
    enum ReadStep {
        Data(Vec<u8>),
        Error(std::io::ErrorKind),
        Eof,
    }

    /// Replays `steps` in order and then stays pending forever (a silent peer).
    /// Writes are accepted immediately unless `write_pending` is set, in which
    /// case they never complete (a peer that stopped reading).
    struct ScriptedReader {
        steps: std::collections::VecDeque<ReadStep>,
        write_pending: bool,
        shutdown_fails: bool,
    }

    impl ScriptedReader {
        fn new(steps: impl IntoIterator<Item = ReadStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                write_pending: false,
                shutdown_fails: false,
            }
        }
    }

    impl tokio::io::AsyncWrite for ScriptedReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.write_pending {
                Poll::Pending
            } else {
                Poll::Ready(Ok(buffer.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.shutdown_fails {
                Poll::Ready(Err(std::io::ErrorKind::NotConnected.into()))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            match self.steps.pop_front() {
                Some(ReadStep::Data(bytes)) => {
                    buffer.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                }
                Some(ReadStep::Error(kind)) => {
                    Poll::Ready(Err(std::io::Error::new(kind, "synthetic read failure")))
                }
                Some(ReadStep::Eof) => Poll::Ready(Ok(())),
                None => Poll::Pending,
            }
        }
    }

    const PARTIAL_RECORD: &[u8] = &[0x16, 0x03, 0x03];

    #[tokio::test]
    async fn jarm_completion_event_reports_inconclusive_probes_without_target_data() {
        use std::{
            io::Write,
            sync::{Arc, Mutex},
        };
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Output(Arc<Mutex<Vec<u8>>>);
        struct Writer(Arc<Mutex<Vec<u8>>>);

        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Output {
            type Writer = Writer;

            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should expose address");
        drop(listener);

        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());
        let fingerprint = fingerprinter
            .fingerprint(addr, "private.example.test")
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("refused local connections still produce a JARM fingerprint");

        assert_eq!(fingerprint.failed_probes, 10);
        assert_eq!(fingerprint.raw_responses.len(), 10);
        assert!(
            fingerprint
                .raw_responses
                .iter()
                .all(|response| response == "|||")
        );

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let failures: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "fingerprint.jarm.probe_failed"
            })
            .collect();
        assert_eq!(failures.len(), 10);
        assert!(failures.iter().all(|event| {
            event["level"] == "DEBUG"
                && event["fields"]["stage"] == "connect"
                && event["fields"]["error_code"].is_string()
        }));
        let event: serde_json::Value =
            serde_json::from_str(output.lines().last().unwrap()).unwrap();
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["event_name"], "fingerprint.jarm.completed");
        assert_eq!(event["fields"]["probe_count"], 10);
        assert_eq!(event["fields"]["inconclusive_probe_count"], 10);
        assert_eq!(event["fields"]["failed_probe_count"], 10);
        assert_eq!(event["fields"]["outcome"], "inconclusive");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("private.example.test"));
        assert!(!output.contains(&addr.ip().to_string()));
    }

    #[tokio::test]
    async fn jarm_completion_event_reports_partial_probe_outcome() {
        use std::{
            io::Write,
            sync::{Arc, Mutex},
        };
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Output(Arc<Mutex<Vec<u8>>>);
        struct Writer(Arc<Mutex<Vec<u8>>>);

        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Output {
            type Writer = Writer;

            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should expose address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("first JARM probe should connect");
            let mut client_hello = [0u8; 4096];
            let bytes_read = stream
                .read(&mut client_hello)
                .await
                .expect("client hello should be received");
            assert!(bytes_read > 0);
            stream
                .write_all(&build_server_hello_response())
                .await
                .expect("server hello should be sent");
        });

        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());
        let fingerprint = fingerprinter
            .fingerprint(addr, "partial.example.test")
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("partially responding local server should produce a fingerprint");
        server.await.expect("local probe server should finish");

        assert_eq!(fingerprint.raw_responses.len(), 10);
        assert_eq!(
            fingerprint
                .raw_responses
                .iter()
                .filter(|response| response.as_str() == "|||")
                .count(),
            9
        );
        assert_eq!(fingerprint.failed_probes, 9);

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().last().unwrap()).unwrap();
        assert_eq!(event["fields"]["event_name"], "fingerprint.jarm.completed");
        assert_eq!(event["fields"]["probe_count"], 10);
        assert_eq!(event["fields"]["inconclusive_probe_count"], 9);
        assert_eq!(event["fields"]["failed_probe_count"], 9);
        assert_eq!(event["fields"]["outcome"], "partial");
        assert!(!output.contains("partial.example.test"));
        assert!(!output.contains(&addr.ip().to_string()));
    }

    #[test]
    fn test_database_lookup() {
        let mut db = JarmDatabase::new();

        let sig = JarmSignature {
            hash: "test_hash_123".to_string(),
            name: "Test Server".to_string(),
            server_type: "web".to_string(),
            description: Some("Test description".to_string()),
            threat_level: None,
        };

        db.add_signature(sig.clone());

        let found = db.lookup("test_hash_123");
        assert!(found.is_some());
        assert_eq!(found.unwrap().name, "Test Server");

        let not_found = db.lookup("nonexistent");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_database_default_is_empty() {
        let db = JarmDatabase::default();
        assert!(db.all_signatures().is_empty());
    }

    fn test_jarm_signature(hash: &str) -> JarmSignature {
        JarmSignature {
            hash: hash.to_string(),
            name: "Test Server".to_string(),
            server_type: "web".to_string(),
            description: Some("Test description".to_string()),
            threat_level: None,
        }
    }

    #[test]
    fn test_database_load_rejects_invalid_hash() {
        let err = JarmDatabase::from_signatures(vec![test_jarm_signature("not-a-jarm-hash")])
            .expect_err("invalid JARM hash should fail");

        assert!(err.to_string().contains("Invalid JARM signature hash"));
    }

    #[test]
    fn test_database_load_rejects_duplicate_hashes() {
        let hash = "27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d";
        let err = JarmDatabase::from_signatures(vec![
            test_jarm_signature(hash),
            test_jarm_signature(hash),
        ])
        .expect_err("duplicate JARM hash should fail");

        assert!(err.to_string().contains("Duplicate JARM signature hash"));
    }

    #[test]
    fn test_database_loads_signatures_from_file() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let path = directory.path().join("jarm.json");
        let signature =
            test_jarm_signature("27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d");
        std::fs::write(&path, serde_json::to_vec(&vec![signature.clone()]).unwrap()).unwrap();

        let database = JarmDatabase::from_file(&path).expect("valid database should load");

        assert_eq!(database.lookup(&signature.hash), Some(&signature));
        assert_eq!(database.all_signatures(), vec![&signature]);
    }

    #[test]
    fn test_database_file_errors_preserve_parse_and_io_failures() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let malformed_path = directory.path().join("malformed.json");
        std::fs::write(&malformed_path, "{").unwrap();

        let parse_error = JarmDatabase::from_file(&malformed_path)
            .expect_err("malformed JSON should be rejected");
        assert!(
            parse_error
                .to_string()
                .contains("Failed to parse JARM database JSON")
        );

        let missing_error = JarmDatabase::from_file(directory.path().join("missing.json"))
            .expect_err("missing database should fail to load");
        assert!(missing_error.to_string().contains("File system error"));
    }

    #[tokio::test]
    async fn test_send_probe_classifies_refused_connection_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());
        let probe = get_probes("example.test", port).unwrap().remove(0);

        let response = fingerprinter
            .send_probe(
                SocketAddr::from(([127, 0, 0, 1], port)),
                "example.test",
                &probe,
            )
            .await
            .unwrap();

        assert_eq!(response, None);
    }

    #[tokio::test]
    async fn test_send_probe_classifies_starttls_connection_failure_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new())
                .with_starttls(
                    Some(crate::starttls::StarttlsProtocol::SMTP),
                    Some("override.example.test".to_string()),
                );
        let probe = get_probes("example.test", addr.port()).unwrap().remove(0);

        let response = fingerprinter
            .send_probe(addr, "example.test", &probe)
            .await
            .expect("a failed local STARTTLS connection should remain an inconclusive probe");

        assert_eq!(response, None);
    }

    #[tokio::test]
    async fn test_send_probe_classifies_alert_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            let bytes_read = stream.read(&mut client_hello).await.unwrap();
            assert!(bytes_read > 0);
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .unwrap();
        });
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());
        let probe = get_probes("example.test", addr.port()).unwrap().remove(0);

        let response = fingerprinter
            .send_probe(addr, "example.test", &probe)
            .await
            .unwrap();

        assert_eq!(response.as_deref(), Some("|||"));
        server.await.unwrap();
    }

    /// Regression: a connection limiter's reset was recorded as the
    /// server's "|||" answer, so a throttled scan got a different JARM hash.
    /// The reset probe is sent again after the pacer's pause and the hash is
    /// the one taken without the limiter.
    #[tokio::test]
    async fn a_throttled_reset_probe_is_sent_again_before_it_enters_the_hash() {
        use crate::utils::test_support::{
            fast_backend_pacer, spawn_reset_limiter, spawn_rsa_tls12_server,
        };
        let upstream = spawn_rsa_tls12_server(32, |_| {});
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(2), JarmDatabase::new());
        let direct = fingerprinter
            .fingerprint(upstream, "localhost")
            .await
            .unwrap();
        assert_eq!(direct.failed_probes, 0);

        let (limiter, resets) = spawn_reset_limiter(upstream, 1, Duration::from_millis(15)).await;
        let pacer = fast_backend_pacer(limiter);
        // A connection of another phase takes the limiter's burst.
        drop(std::net::TcpStream::connect(limiter).unwrap());
        let throttled = fingerprinter
            .fingerprint(limiter, "localhost")
            .await
            .unwrap();
        assert!(resets.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        assert_eq!(
            pacer.verdict(),
            crate::utils::backend_pacer::ResetVerdict::Throttling
        );
        assert_eq!(throttled.failed_probes, 0);
        assert_eq!(throttled.raw_responses, direct.raw_responses);
        assert_eq!(throttled.hash, direct.hash);
    }

    /// A reset the server sends itself is its answer, as in jarm.py; one a
    /// throttling backend still sends after the runs is a failed probe.
    #[tokio::test]
    async fn a_reset_kept_by_a_throttling_backend_is_a_failed_probe() {
        use crate::utils::backend_pacer::ResetVerdict;
        let (limiter, _) = crate::utils::test_support::spawn_reset_limiter(
            SocketAddr::from(([127, 0, 0, 1], 9)),
            0,
            Duration::from_secs(60),
        )
        .await;
        let pacer = crate::utils::test_support::fast_backend_pacer(limiter);
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());
        let refused = fingerprinter
            .fingerprint(limiter, "localhost")
            .await
            .unwrap();
        assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
        assert_eq!(refused.failed_probes, 0);
        assert!(
            refused
                .raw_responses
                .iter()
                .all(|response| response == "|||")
        );

        pacer.set_verdict(ResetVerdict::Throttling);
        let throttled = fingerprinter
            .fingerprint(limiter, "localhost")
            .await
            .unwrap();
        assert_eq!(throttled.failed_probes, throttled.raw_responses.len());
    }

    #[tokio::test]
    async fn test_fingerprint_completes_all_probes_against_a_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let probe_count = get_probes("example.test", addr.port()).unwrap().len();
        let server = tokio::spawn(async move {
            for _ in 0..probe_count {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let bytes_read = stream.read(&mut client_hello).await.unwrap();
                assert!(bytes_read > 0);
                stream
                    .write_all(&build_server_hello_response())
                    .await
                    .unwrap();
            }
        });
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());

        let result = fingerprinter
            .fingerprint(addr, "example.test")
            .await
            .expect("local ServerHello responses should produce a fingerprint");

        assert_eq!(result.failed_probes, 0);
        assert_eq!(result.raw_responses.len(), probe_count);
        assert!(
            result
                .raw_responses
                .iter()
                .all(|response| response != "|||")
        );
        assert_eq!(result.hash.len(), 62);
        assert!(result.signature.is_none());
        server.await.unwrap();
    }

    #[test]
    fn test_extract_extension_type_alpn() {
        let etypes = vec![[0x00, 0x10]];
        let evals = vec![vec![0x00, 0x03, 0x02, b'h', b'2']];
        let alpn = extract_extension_type(&[0x00, 0x10], &etypes, &evals);
        assert_eq!(alpn, "h2");
    }

    #[test]
    fn test_extract_extension_type_alpn_rejects_truncated_list() {
        let etypes = vec![[0x00, 0x10]];
        let evals = vec![vec![0x00, 0x01, 0x02, b'h', b'2']];
        let alpn = extract_extension_type(&[0x00, 0x10], &etypes, &evals);
        assert_eq!(alpn, "0001026832");
    }

    #[test]
    fn test_extract_extension_type_alpn_rejects_trailing_bytes() {
        let etypes = vec![[0x00, 0x10]];
        let evals = vec![vec![0x00, 0x02, 0x01, b'h', 0x00]];
        let alpn = extract_extension_type(&[0x00, 0x10], &etypes, &evals);
        assert_eq!(alpn, "0002016800");
    }

    #[test]
    fn test_extract_extension_type_alpn_rejects_invalid_utf8() {
        let etypes = vec![[0x00, 0x10]];
        let evals = vec![vec![0x00, 0x02, 0x01, 0xff]];
        let alpn = extract_extension_type(&[0x00, 0x10], &etypes, &evals);
        assert_eq!(alpn, "000201ff");
    }

    #[test]
    fn test_extract_extension_type_non_alpn_hex() {
        let etypes = vec![[0x00, 0x0a]];
        let evals = vec![vec![0xde, 0xad, 0xbe, 0xef]];
        let value = extract_extension_type(&[0x00, 0x0a], &etypes, &evals);
        assert_eq!(value, "deadbeef");
    }

    #[test]
    fn test_parse_server_hello_rejects_truncated_extension() {
        let probes = get_probes("example.com", 443).expect("JARM probes should build");
        let probe = &probes[0];
        let response = vec![
            0x16, 0x03, 0x03, 0x00, 0x3b, // TLS record
            0x02, 0x00, 0x00, 0x37, // ServerHello handshake
            0x03, 0x03, // version
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, // random
            0x00, // session id length
            0x00, 0x9c, // cipher
            0x00, // compression
            0x00, 0x04, // extensions length
            0x00, 0x10, // NPN extension type
            0x00, 0x02, // extension length
            0x01, // truncated extension data
        ];

        let err = parse_server_hello(&response, probe).unwrap_err();
        assert!(err.to_string().contains("Truncated JARM extension"));
    }

    #[test]
    fn test_parse_server_hello_rejects_truncated_extension_header() {
        let probes = get_probes("example.com", 443).expect("JARM probes should build");
        let probe = &probes[0];
        let response = vec![
            0x16, 0x03, 0x03, 0x00, 0x3a, // TLS record
            0x02, 0x00, 0x00, 0x36, // ServerHello handshake
            0x03, 0x03, // version
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, // random
            0x00, // session id length
            0x00, 0x9c, // cipher
            0x00, // compression
            0x00, 0x03, // extensions length
            0x00, 0x10, 0x00, // truncated extension header
        ];

        let err = parse_server_hello(&response, probe).unwrap_err();
        assert!(err.to_string().contains("Truncated JARM extension list"));
    }

    #[test]
    fn test_parse_server_hello_classifies_incomplete_and_non_handshake_responses() {
        let probe = get_probes("example.com", 443).unwrap().remove(0);
        let cases = [
            Vec::new(),
            vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
            vec![0x17, 0x03, 0x03, 0x00, 0x00, 0x00],
            vec![0x16, 0x03, 0x03, 0x00, 0x00, 0x02],
        ];

        for response in cases {
            assert_eq!(parse_server_hello(&response, &probe).unwrap(), "|||");
        }
    }

    #[test]
    fn test_extract_extension_info_handles_empty_truncated_and_malformed_lists() {
        assert_eq!(extract_extension_info(&[], u8::MAX, 0).unwrap(), "|");
        assert_eq!(extract_extension_info(&[], 0, 0).unwrap(), "|");

        let mut no_extensions = vec![0; 49];
        assert_eq!(extract_extension_info(&no_extensions, 0, 0).unwrap(), "|");

        no_extensions[48] = 3;
        assert!(extract_extension_info(&no_extensions, 0, 0).is_err());

        no_extensions[47] = 0x0b;
        no_extensions[48] = 1;
        assert_eq!(extract_extension_info(&no_extensions, 0, 0).unwrap(), "|");

        let mut malformed = vec![0; 53];
        malformed[48] = 4;
        malformed[50..53].copy_from_slice(&[0x0e, 0xac, 0x0b]);
        assert_eq!(extract_extension_info(&malformed, 0, 0).unwrap(), "|");

        let mut fixed_offset_malformed = vec![0; 85];
        fixed_offset_malformed[48] = 36;
        fixed_offset_malformed[82..85].copy_from_slice(&[0x0f, 0xf0, 0x0b]);
        assert_eq!(
            extract_extension_info(&fixed_offset_malformed, 0, 0).unwrap(),
            "|"
        );
    }

    fn build_server_hello_response() -> Vec<u8> {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        response.extend_from_slice(&[0xAA; 32]);
        response.push(0x00);
        response.extend_from_slice(&[0x00, 0x9c]);
        response.push(0x00);
        response.extend_from_slice(&[0x00, 0x04]);
        response.extend_from_slice(&[0x00, 0x10, 0x00, 0x00]);
        let rec_len = (response.len() - 5) as u16;
        response[3..5].copy_from_slice(&rec_len.to_be_bytes());
        let hs_len = (response.len() - 9) as u32;
        response[6..9].copy_from_slice(&[(hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8]);
        response
    }

    #[tokio::test]
    async fn test_read_complete_response_handles_fragmented_server_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe = get_probes("example.com", 443).unwrap().remove(0);

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let response = build_server_hello_response();
            let split = 19;
            let _ = socket.write_all(&response[..split]).await;
            sleep(Duration::from_millis(50)).await;
            let _ = socket.write_all(&response[split..]).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(&probe.build()).await.unwrap();

        let mut buffer = vec![0u8; 1484];
        let n = JarmFingerprinter::read_complete_response(
            &mut stream,
            &mut buffer,
            Duration::from_secs(2),
        )
        .await
        .expect("read should succeed");

        assert_eq!(n, build_server_hello_response().len());

        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_complete_response_returns_once_the_first_flight_is_complete() {
        // A server that keeps the connection open after its first flight
        // (waiting for the client's next one) answers at once, not after
        // the read timeout; a ServerHello split over two records too. The
        // bytes are the ones the read used to collect by waiting.
        let done = [0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00];
        let server_hello = build_server_hello_response();
        let hello = [&server_hello[..], &done].concat();
        let mut split = server_hello[..20].to_vec();
        split[3..5].copy_from_slice(&15u16.to_be_bytes());
        let rest = &server_hello[20..];
        split.extend_from_slice(&[0x16, 0x03, 0x03]);
        split.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        split.extend_from_slice(rest);
        split.extend_from_slice(&done);
        for (response, steps) in [
            (hello.clone(), vec![ReadStep::Data(hello.clone())]),
            (
                split.clone(),
                vec![
                    ReadStep::Data(split[..22].to_vec()),
                    ReadStep::Data(split[22..].to_vec()),
                ],
            ),
        ] {
            let started = tokio::time::Instant::now();
            let n = JarmFingerprinter::read_complete_response(
                &mut ScriptedReader::new(steps),
                &mut [0u8; 1484],
                Duration::from_secs(5),
            )
            .await
            .expect("the complete first flight is the answer");
            assert_eq!(n, response.len());
            assert_eq!(
                started.elapsed(),
                Duration::ZERO,
                "waited for the read timeout"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_complete_response_reports_timeout_when_peer_is_silent() {
        let read = tokio::spawn(async {
            JarmFingerprinter::read_complete_response(
                &mut ScriptedReader::new([]),
                &mut [0u8; 32],
                Duration::from_secs(1),
            )
            .await
        });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;

        let error = read
            .await
            .unwrap()
            .expect_err("a silent peer is a timeout, not an empty answer");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_complete_response_preserves_partial_bytes_on_timeout() {
        let read = tokio::spawn(async {
            JarmFingerprinter::read_complete_response(
                &mut ScriptedReader::new([ReadStep::Data(PARTIAL_RECORD.to_vec())]),
                &mut [0u8; 32],
                Duration::from_secs(1),
            )
            .await
        });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;

        let bytes_read = read.await.unwrap().unwrap();

        assert_eq!(bytes_read, 3);
    }

    #[tokio::test]
    async fn test_read_complete_response_classifies_io_errors_by_partial_response() {
        use std::io::ErrorKind;

        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let error = JarmFingerprinter::read_complete_response(
                &mut ScriptedReader::new([ReadStep::Error(kind)]),
                &mut [0u8; 32],
                Duration::from_secs(1),
            )
            .await
            .expect_err("an initial timeout or would-block error leaves the answer unknown");
            assert_eq!(error.kind(), kind);
        }

        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
        ] {
            let bytes_read = JarmFingerprinter::read_complete_response(
                &mut ScriptedReader::new([
                    ReadStep::Data(PARTIAL_RECORD.to_vec()),
                    ReadStep::Error(kind),
                ]),
                &mut [0u8; 32],
                Duration::from_secs(1),
            )
            .await
            .expect("a recoverable error after response bytes preserves the partial response");
            assert_eq!(bytes_read, 3);
        }

        let error = JarmFingerprinter::read_complete_response(
            &mut ScriptedReader::new([
                ReadStep::Data(PARTIAL_RECORD.to_vec()),
                ReadStep::Error(ErrorKind::PermissionDenied),
            ]),
            &mut [0u8; 32],
            Duration::from_secs(1),
        )
        .await
        .expect_err("non-recoverable reader errors must propagate");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test(start_paused = true)]
    async fn test_send_probe_on_stream_classifies_write_read_and_parse_outcomes() {
        let probe = get_probes("example.com", 443).unwrap().remove(0);
        let timeout = Duration::from_secs(1);

        let mut blocked_writer = ScriptedReader::new([]);
        blocked_writer.write_pending = true;
        let blocked = JarmFingerprinter::send_probe_on_stream(blocked_writer, &probe, timeout)
            .await
            .unwrap();
        assert_eq!(blocked, None);

        let read_error =
            ScriptedReader::new([ReadStep::Error(std::io::ErrorKind::PermissionDenied)]);
        let failed = JarmFingerprinter::send_probe_on_stream(read_error, &probe, timeout)
            .await
            .unwrap();
        assert_eq!(failed, None);

        let silent =
            JarmFingerprinter::send_probe_on_stream(ScriptedReader::new([]), &probe, timeout)
                .await
                .unwrap();
        assert_eq!(silent, None, "a timeout is a failed probe, not a refusal");

        let closed = JarmFingerprinter::send_probe_on_stream(
            ScriptedReader::new([ReadStep::Error(std::io::ErrorKind::UnexpectedEof)]),
            &probe,
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(
            closed.as_deref(),
            Some("|||"),
            "a close is the server's answer"
        );
        // A reset is returned for the pacer to tell whose it is.
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
        ] {
            let reset = JarmFingerprinter::send_probe_on_stream(
                ScriptedReader::new([ReadStep::Error(kind)]),
                &probe,
                timeout,
            )
            .await
            .unwrap_err();
            assert!(
                crate::utils::backend_pacer::is_connection_reset(&reset),
                "{kind:?}: {reset}"
            );
        }

        // A failed shutdown after the answer was read keeps the answer.
        let mut closed_stream = ScriptedReader::new([ReadStep::Eof]);
        closed_stream.shutdown_fails = true;
        let closed = JarmFingerprinter::send_probe_on_stream(closed_stream, &probe, timeout)
            .await
            .unwrap();
        assert_eq!(closed.as_deref(), Some("|||"));

        let response = build_server_hello_response();
        let expected = parse_server_hello(&response, &probe).unwrap();
        assert_ne!(expected, "|||");
        let answering = ScriptedReader::new([ReadStep::Data(response), ReadStep::Eof]);
        let parsed = JarmFingerprinter::send_probe_on_stream(answering, &probe, timeout)
            .await
            .unwrap();
        assert_eq!(parsed, Some(expected));
    }

    #[tokio::test(start_paused = true)]
    async fn test_send_probe_reports_inconclusive_when_connect_times_out() {
        use socket2::{Domain, Socket, Type};

        // A listener that never accepts stops completing handshakes once its
        // backlog is full, so the probe's next connect hangs until it times out.
        let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        listener
            .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        let mut queued = Vec::new();
        while let Ok(stream) =
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200))
        {
            queued.push(stream);
            assert!(queued.len() < 1024, "listener backlog should fill up");
        }

        let probe = get_probes("example.com", 443).unwrap().remove(0);
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new());

        let response = fingerprinter
            .send_probe(addr, "example.com", &probe)
            .await
            .unwrap();

        assert_eq!(response, None);
        drop(queued);
    }

    #[tokio::test]
    async fn test_read_complete_response_stops_at_peer_close() {
        let bytes_read = JarmFingerprinter::read_complete_response(
            &mut ScriptedReader::new([ReadStep::Data(PARTIAL_RECORD.to_vec()), ReadStep::Eof]),
            &mut [0u8; 32],
            Duration::from_secs(1),
        )
        .await
        .expect("an orderly close after response bytes keeps the partial response");
        assert_eq!(bytes_read, PARTIAL_RECORD.len());
    }
}

#[cfg(test)]
mod production_coverage_tests {
    use super::{
        JarmDatabase, JarmFingerprinter, extract_extension_info, get_probes, parse_server_hello,
    };
    use crate::error::TlsError;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::TcpListener;

    #[test]
    fn signature_json_parse_failure_keeps_database_context() {
        let error = JarmDatabase::parse_json("{", "Failed to parse embedded JARM database")
            .expect_err("malformed signature data must be rejected");

        assert!(matches!(error, TlsError::ParseError { .. }));
        assert!(
            error
                .to_string()
                .contains("Failed to parse embedded JARM database")
        );
    }

    #[test]
    fn extension_parser_handles_bounds_and_complete_lists() {
        assert_eq!(extract_extension_info(&[], u8::MAX, 0).unwrap(), "|");
        assert_eq!(extract_extension_info(&[], 0, 0).unwrap(), "|");

        let mut too_short_length = vec![0; 49];
        too_short_length[48] = 3;
        assert!(matches!(
            extract_extension_info(&too_short_length, 0, 3),
            Err(TlsError::ParseError { .. })
        ));

        let mut extension = vec![0; 53];
        extension[48] = 4;
        extension[49..53].copy_from_slice(&[0x00, 0x11, 0x00, 0x00]);
        assert_eq!(extract_extension_info(&extension, 0, 4).unwrap(), "|0011");

        extension.resize(54, 0xaa);
        extension[48] = 5;
        extension[52] = 1;
        assert_eq!(extract_extension_info(&extension, 0, 5).unwrap(), "|0011");

        extension.truncate(53);
        extension[48] = 5;
        assert!(matches!(
            extract_extension_info(&extension, 0, 5),
            Err(TlsError::ParseError { .. })
        ));
    }

    #[test]
    fn incomplete_server_hello_responses_are_inconclusive() {
        let probe = get_probes("example.test", 443)
            .expect("JARM probes should build")
            .remove(0);
        let mut short_server_hello = vec![0; 43];
        short_server_hello[0] = 22;
        short_server_hello[5] = 2;
        let mut truncated_cipher = vec![0; 44];
        truncated_cipher[0] = 22;
        truncated_cipher[5] = 2;
        truncated_cipher[43] = 1;

        for response in [
            Vec::new(),
            vec![21, 3, 3, 0, 2, 2, 40],
            vec![23, 3, 3, 0, 0, 0],
            short_server_hello,
            truncated_cipher,
        ] {
            assert_eq!(parse_server_hello(&response, &probe).unwrap(), "|||");
        }
    }

    #[tokio::test]
    async fn starttls_connection_failure_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local listener should bind");
        let address = listener
            .local_addr()
            .expect("local listener should have an address");
        drop(listener);

        let probe = get_probes("example.test", address.port())
            .expect("JARM probes should build")
            .remove(0);
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(1), JarmDatabase::new())
                .with_starttls(
                    Some(crate::starttls::StarttlsProtocol::SMTP),
                    Some("override.example.test".to_string()),
                );

        let response = fingerprinter
            .send_probe(address, "example.test", &probe)
            .await
            .expect("failed STARTTLS should produce an inconclusive probe");

        assert_eq!(response, None);
    }

    #[test]
    fn truncated_server_hello_extension_header_is_rejected() {
        let probe = get_probes("example.test", 443)
            .expect("JARM probes should build")
            .remove(0);
        let response = vec![
            0x16, 0x03, 0x03, 0x00, 0x3a, // TLS record
            0x02, 0x00, 0x00, 0x36, // ServerHello handshake
            0x03, 0x03, // version
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, // random
            0x00, // session id length
            0x00, 0x9c, // cipher
            0x00, // compression
            0x00, 0x05, // extensions length exceeds remaining bytes
            0x00, 0x10, 0x00, // truncated extension header
        ];

        let error = parse_server_hello(&response, &probe)
            .expect_err("incomplete extension headers should fail");
        assert!(
            error.to_string().contains("stopped at offset"),
            "unexpected JARM parser error: {error}"
        );
    }

    #[tokio::test]
    async fn probe_write_timeout_closes_stream_and_returns_inconclusive() {
        let probe = get_probes("example.test", 443)
            .expect("JARM probes should build")
            .remove(0);
        let (stream, _peer) = duplex(1);

        let result = JarmFingerprinter::send_probe_on_stream(stream, &probe, Duration::ZERO)
            .await
            .expect("write timeout is an inconclusive probe result");

        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn probe_write_error_from_closed_peer_returns_inconclusive() {
        // The server closed the connection before the ClientHello went out:
        // the write fails, so the probe has no answer rather than an empty one.
        let probe = get_probes("example.test", 443)
            .expect("JARM probes should build")
            .remove(0);
        let (stream, peer) = duplex(64);
        drop(peer);

        let result =
            JarmFingerprinter::send_probe_on_stream(stream, &probe, Duration::from_secs(5))
                .await
                .expect("write error is an inconclusive probe result");

        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn successful_starttls_negotiation_reaches_probe_stream() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local SMTP listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("probe should connect");
            stream
                .write_all(b"220 ready\r\n")
                .await
                .expect("SMTP greeting should be written");
            let mut command = [0; 256];
            let _ = stream
                .read(&mut command)
                .await
                .expect("EHLO should be read");
            stream
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .expect("SMTP capabilities should be written");
            let _ = stream
                .read(&mut command)
                .await
                .expect("STARTTLS command should be read");
            stream
                .write_all(b"220 Ready to start TLS\r\n")
                .await
                .expect("STARTTLS success should be written");
            let _ = stream
                .read(&mut command)
                .await
                .expect("JARM ClientHello should be written");
        });
        let probe = get_probes("example.test", address.port())
            .expect("JARM probes should build")
            .remove(0);
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(2), JarmDatabase::new())
                .with_starttls(
                    Some(crate::starttls::StarttlsProtocol::SMTP),
                    Some("example.test".to_string()),
                );

        // The server closes (or resets) the connection on the ClientHello.
        let response = fingerprinter
            .probe_paced(address, "example.test", &probe)
            .await
            .expect("successful STARTTLS should continue to the probe stream");
        server.await.expect("local SMTP server should finish");

        assert_eq!(response.as_deref(), Some("|||"));
    }

    /// Behind `--proxy` every JARM probe must use the proxy, like the STARTTLS
    /// branch already did; a direct connect bypasses the user's proxy.
    #[tokio::test]
    async fn jarm_probes_tunnel_through_the_configured_proxy() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut connects = Vec::new();
            for _ in 0..10 {
                let (mut socket, _) = proxy.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut chunk = [0_u8; 512];
                    let read = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(read, 0, "client closed before finishing CONNECT");
                    request.extend_from_slice(&chunk[..read]);
                }
                socket
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                connects.push(String::from_utf8(request).unwrap());
            }
            connects
        });
        let fingerprinter =
            JarmFingerprinter::with_database(Duration::from_secs(2), JarmDatabase::new());
        let target: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();

        let fingerprint = crate::utils::network_runtime::scope_proxy(
            Some(format!("127.0.0.1:{proxy_port}")),
            fingerprinter.fingerprint(target, "proxied.example.test"),
        )
        .await
        .unwrap();

        assert_eq!(fingerprint.raw_responses.len(), 10);
        let connects = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("every JARM probe must reach the proxy")
            .unwrap();
        assert!(
            connects
                .iter()
                .all(|c| c.starts_with("CONNECT 192.0.2.1:443 "))
        );
    }
}
