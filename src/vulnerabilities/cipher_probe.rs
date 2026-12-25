//! Shared raw-handshake cipher-suite probe for vulnerability checks.
//!
//! The vendored OpenSSL build is compiled without legacy/weak ciphers (RC4,
//! 3DES, DES, export, Blowfish), so `SslContextBuilder::set_cipher_list`
//! rejects their names with "no cipher match". An OpenSSL-based probe therefore
//! reports those suites unsupported regardless of the server — a structural
//! false negative for the very weaknesses these checks exist to detect.
//!
//! Probing by wire cipher-suite ID over a raw ClientHello is unaffected by the
//! local OpenSSL cipher availability: the bytes go on the wire as-is and the
//! server's ServerHello (or alert) is the authority.

use crate::constants::{
    BUFFER_SIZE_MAX_WITH_OVERHEAD, CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_SERVER_HELLO, TLS_RECORD_HEADER_SIZE,
};
use crate::protocols::Protocol;
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod client_hello;
mod model;

pub(crate) use model::{CipherProbeOptions, CipherProbeStatus};

/// Connect timeout for a single cipher probe.
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Read timeout for a single cipher probe.
const PROBE_READ_TIMEOUT: Duration = Duration::from_secs(3);

/// Record header (5), handshake header (4), version (2), random (32),
/// session_id length (1) and an empty session_id: the selected cipher suite
/// starts here.
const SERVER_HELLO_SESSION_ID_LEN_OFFSET: usize = 43;

/// Shortest ServerHello record that still carries its cipher suite.
const MIN_SERVER_HELLO_LEN: usize = SERVER_HELLO_SESSION_ID_LEN_OFFSET + 3;

/// Probe a single cipher suite by its wire ID across the given protocol
/// versions.
///
/// Returns `Supported` as soon as any version yields a ServerHello;
/// `NotSupported` only if at least one version conclusively rejected the suite
/// and none were inconclusive; otherwise `Inconclusive` so a transport anomaly
/// is never reported as "not vulnerable".
/// Every TLS 1.0-1.2 CBC-mode suite of the cipher mapping (AES, Camellia,
/// ARIA, SEED, IDEA, 3DES, DES and RC2; export, anonymous, static (EC)DH, DSS,
/// PSK, SRP and Kerberos key exchange included), probed by wire ID: the list
/// testssl.sh's LUCKY13 check offers. The vendored OpenSSL cannot offer most of
/// them, so an OpenSSL handshake reported a 3DES- or export-only server as
/// having no CBC suites.
pub(crate) const CBC_SUITES: &[u16] = &[
    0xc028, 0xc024, 0xc014, 0xc00a, 0xc022, 0xc021, 0xc020, 0x00b7, 0x00b3, 0x0091, 0xc09b, 0xc099,
    0xc097, 0x00af, 0xc095, 0x006b, 0x006a, 0x0069, 0x0068, 0x0039, 0x0038, 0x0037, 0x0036, 0xc077,
    0xc073, 0x00c4, 0x00c3, 0x00c2, 0x00c1, 0x0088, 0x0087, 0x0086, 0x0085, 0xc019, 0x006d, 0x003a,
    0x00c5, 0x0089, 0xc02a, 0xc026, 0xc00f, 0xc005, 0xc079, 0xc075, 0x003d, 0x0035, 0x00c0, 0xc038,
    0xc036, 0x0084, 0x0095, 0x008d, 0xc03d, 0xc03f, 0xc041, 0xc043, 0xc045, 0xc047, 0xc049, 0xc04b,
    0xc04d, 0xc04f, 0xc065, 0xc067, 0xc069, 0xc071, 0xc027, 0xc023, 0xc013, 0xc009, 0xc01f, 0xc01e,
    0xc01d, 0x0067, 0x0040, 0x003f, 0x003e, 0x0033, 0x0032, 0x0031, 0x0030, 0xc076, 0xc072, 0x00be,
    0x00bd, 0x00bc, 0x00bb, 0x009a, 0x0099, 0x0098, 0x0097, 0x0045, 0x0044, 0x0043, 0x0042, 0xc018,
    0x006c, 0x0034, 0x00bf, 0x009b, 0x0046, 0xc029, 0xc025, 0xc00e, 0xc004, 0xc078, 0xc074, 0x003c,
    0x002f, 0x00ba, 0xc037, 0xc035, 0x00b6, 0x00b2, 0x0090, 0x0096, 0x0041, 0xc09a, 0xc098, 0xc096,
    0x00ae, 0xc094, 0x0007, 0x0094, 0x008c, 0x0021, 0x0025, 0xc03c, 0xc03e, 0xc040, 0xc042, 0xc044,
    0xc046, 0xc048, 0xc04a, 0xc04c, 0xc04e, 0xc064, 0xc066, 0xc068, 0xc070, 0xc012, 0xc008, 0xc01c,
    0xc01b, 0xc01a, 0x0016, 0x0013, 0x0010, 0x000d, 0xc017, 0x001b, 0xc00d, 0xc003, 0x000a, 0x0093,
    0x008b, 0x001f, 0x0023, 0xc034, 0x008f, 0xfeff, 0xffe0, 0x0063, 0x0015, 0x0012, 0x000f, 0x000c,
    0x001a, 0x0062, 0x0009, 0x0061, 0x001e, 0x0022, 0xfefe, 0xffe1, 0x0014, 0x0011, 0x0019, 0x0008,
    0x0006, 0x0027, 0x0026, 0x002a, 0x0029, 0x000b, 0x000e,
];

/// Most suites one probe ClientHello offers: some servers (old Cisco ASAs) fail
/// a ClientHello with 128 or more cipher suites, so testssl.sh sends its CBC
/// list in two hellos (`SERVER_SIZE_LIMIT_BUG`).
const MAX_SUITES_PER_HELLO: usize = 127;

/// Probe whether the server accepts any of `suites` (offered together, at most
/// [`MAX_SUITES_PER_HELLO`] per ClientHello, for each protocol version).
pub(crate) async fn probe_any_suite(
    target: &Target,
    suites: &[u16],
    protocols: &[Protocol],
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let mut saw_inconclusive = false;
    for &protocol in protocols {
        for hello_suites in suites.chunks(MAX_SUITES_PER_HELLO) {
            match probe_cipher_at_protocol(target, hello_suites, protocol, options).await {
                CipherProbeStatus::Supported => return CipherProbeStatus::Supported,
                CipherProbeStatus::NotSupported => {}
                CipherProbeStatus::Inconclusive => saw_inconclusive = true,
            }
        }
    }

    if saw_inconclusive {
        CipherProbeStatus::Inconclusive
    } else {
        CipherProbeStatus::NotSupported
    }
}

pub(crate) async fn probe_cipher_suite(
    target: &Target,
    hexcode: u16,
    protocols: &[Protocol],
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let mut saw_inconclusive = false;
    for &protocol in protocols {
        match probe_cipher_at_protocol(target, &[hexcode], protocol, options).await {
            CipherProbeStatus::Supported => return CipherProbeStatus::Supported,
            CipherProbeStatus::NotSupported => {}
            CipherProbeStatus::Inconclusive => saw_inconclusive = true,
        }
    }

    if saw_inconclusive {
        CipherProbeStatus::Inconclusive
    } else {
        CipherProbeStatus::NotSupported
    }
}

/// Probe a list of named cipher suites and collect which the server supports.
///
/// Returns `(supported_names, saw_inconclusive)`. A suite is included in
/// `supported_names` only when a ServerHello confirmed it; `saw_inconclusive` is
/// set when any suite could not be classified, so callers can avoid reporting a
/// clean "not vulnerable" verdict on a transport anomaly. This is the shared
/// engine behind the weak-cipher vulnerability checks (RC4, NULL, SWEET32) —
/// necessary because the vendored OpenSSL build cannot offer these legacy
/// ciphers and the default cipher enumeration deliberately excludes them.
///
/// One ClientHello per protocol first offers the whole family: a server shares
/// one of them or refuses, so a refusal at every protocol settles the common
/// "none supported" case without a connection per suite, which keeps the full
/// suite families affordable. Only otherwise is each suite probed to name it; a
/// family accepted as a whole but by no single suite stays inconclusive.
pub(crate) async fn probe_supported_suites(
    target: &Target,
    suites: &[(u16, &str)],
    protocols: &[Protocol],
    options: CipherProbeOptions<'_>,
) -> (Vec<String>, bool) {
    let ids: Vec<u16> = suites.iter().map(|(id, _)| *id).collect();
    let family = probe_any_suite(target, &ids, protocols, options).await;
    if family == CipherProbeStatus::NotSupported {
        return (Vec::new(), false);
    }
    // A target that refuses TCP answers no suite: probing each one would only
    // collect more refusals (each about 2 s on Windows, which retries a
    // refused SYN before failing the connect).
    if family == CipherProbeStatus::Inconclusive && target_refuses_tcp(target).await {
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_probe.target_refused_tcp", suites = suites.len(), outcome = "inconclusive", "Target refused TCP; not probing each suite");
        return (Vec::new(), true);
    }
    let mut supported = Vec::new();
    let mut inconclusive = false;
    for (hexcode, name) in suites {
        match probe_cipher_suite(target, *hexcode, protocols, options).await {
            CipherProbeStatus::Supported => supported.push((*name).to_string()),
            CipherProbeStatus::NotSupported => {}
            CipherProbeStatus::Inconclusive => inconclusive = true,
        }
    }
    let unnamed = family == CipherProbeStatus::Supported && supported.is_empty();
    (supported, inconclusive || unnamed)
}

/// Whether the target's first address refuses a TCP connection, the sign
/// that nothing listens there. Any other outcome (accepted, timed out, no
/// address) says nothing about the suites and is not a refusal.
async fn target_refuses_tcp(target: &Target) -> bool {
    let Ok(addr) = crate::utils::target_addrs::first_socket_addr(target) else {
        return false;
    };
    matches!(
        crate::utils::network::connect_with_timeout(addr, PROBE_CONNECT_TIMEOUT, None).await,
        Err(crate::TlsError::ConnectionRefused { .. })
    )
}

async fn probe_cipher_at_protocol(
    target: &Target,
    suites: &[u16],
    protocol: Protocol,
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let Ok(addr) = crate::utils::target_addrs::first_socket_addr(target) else {
        return CipherProbeStatus::Inconclusive;
    };
    let status = probe_cipher_at_protocol_on_addr(target, addr, suites, protocol, options).await;
    if status == CipherProbeStatus::Inconclusive && options.refused_protocols.contains(&protocol) {
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_probe.refused_protocol", protocol = %protocol, outcome = "not_supported", "Unanswered cipher probe in a protocol the server refuses counts as refused");
        return CipherProbeStatus::NotSupported;
    }
    status
}

/// A probe the server resets is run again while the backend throttles (see
/// `crate::utils::backend_pacer`); a reset it keeps stays inconclusive.
async fn probe_cipher_at_protocol_on_addr(
    target: &Target,
    addr: std::net::SocketAddr,
    suites: &[u16],
    protocol: Protocol,
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let outcome = crate::utils::backend_pacer::retry_resets(
        addr,
        crate::utils::backend_pacer::error_run,
        || probe_cipher_once(target, addr, suites, protocol, options),
    )
    .await;
    match outcome {
        Ok(status) => status,
        Err(error) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher_probe.failed", protocol = %protocol, error_code = error.observability_code(), outcome = "inconclusive", "Cipher probe failed");
            CipherProbeStatus::Inconclusive
        }
    }
}

async fn probe_cipher_once(
    target: &Target,
    addr: std::net::SocketAddr,
    suites: &[u16],
    protocol: Protocol,
    options: CipherProbeOptions<'_>,
) -> crate::Result<CipherProbeStatus> {
    // STARTTLS negotiation hostname (e.g. XMPP stream `to=`, SMTP EHLO): honor
    // the explicit override (--xmpphost) when set, else the target hostname.
    let starttls_host = options
        .starttls_hostname
        .unwrap_or(target.hostname.as_str());
    let mut stream = match crate::utils::network::connect_with_starttls(
        addr,
        PROBE_CONNECT_TIMEOUT,
        options.starttls,
        starttls_host,
        options.starttls_server_mode,
    )
    .await
    {
        Ok(s) => s,
        Err(_) => return Ok(CipherProbeStatus::Inconclusive),
    };

    let sni =
        crate::utils::network::sni_hostname_for_target(&target.hostname, options.sni_override);
    let client_hello = match client_hello::cipher_list(protocol, suites, sni.as_deref()) {
        Ok(hello) => hello,
        Err(_) => return Ok(CipherProbeStatus::Inconclusive),
    };

    let exchange = tokio::time::timeout(PROBE_READ_TIMEOUT, async {
        stream.write_all(&client_hello).await?;
        loop {
            let mut header = [0u8; 5];
            if let Err(error) = stream.read_exact(&mut header).await {
                return reset_or_no_reply(error);
            }

            let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let total_len = TLS_RECORD_HEADER_SIZE + record_len;
            if total_len > BUFFER_SIZE_MAX_WITH_OVERHEAD {
                return Ok::<_, crate::TlsError>((Vec::new(), 0));
            }

            let mut response = vec![0u8; total_len];
            response[..TLS_RECORD_HEADER_SIZE].copy_from_slice(&header);
            if let Err(error) = stream
                .read_exact(&mut response[TLS_RECORD_HEADER_SIZE..])
                .await
            {
                return reset_or_no_reply(error);
            }
            // A warning alert (unrecognized_name for the SNI) precedes the
            // ServerHello without refusing the offer.
            if crate::protocols::tls_record::leading_warning_alert_len(&response) != Some(total_len)
            {
                return Ok::<_, crate::TlsError>((response, total_len));
            }
        }
    })
    .await;

    match exchange {
        Ok(Ok((response, n))) => Ok(classify_probe_response(&response, n, suites, protocol)),
        // A reset (of the write or a read) is handed to the reset handling.
        Ok(Err(error)) if crate::utils::backend_pacer::is_connection_reset(&error) => Err(error),
        _ => Ok(CipherProbeStatus::Inconclusive),
    }
}

/// A failed read of the probe's reply: a reset is returned as such, any
/// other failure as no reply (inconclusive).
fn reset_or_no_reply(error: std::io::Error) -> crate::Result<(Vec<u8>, usize)> {
    let error = crate::TlsError::from(error);
    if crate::utils::backend_pacer::is_connection_reset(&error) {
        Err(error)
    } else {
        Ok((Vec::new(), 0))
    }
}

/// Classify a probe response: a ServerHello selecting one of the `offered`
/// suites means the server accepted it (`Supported`); a TLS alert means it
/// rejected them (`NotSupported`); anything else (truncated, closed, non-TLS,
/// or a ServerHello selecting a suite that was not offered) is `Inconclusive`.
///
/// RFC 5246 §7.4.1.3: the server's cipher_suite must be one the client
/// offered, and a client receiving another aborts. Such a ServerHello is a
/// protocol violation, not support for the offered suites, so it settles
/// nothing about them.
fn classify_probe_response(
    response: &[u8],
    n: usize,
    offered: &[u16],
    protocol: Protocol,
) -> CipherProbeStatus {
    let Some(response) = response.get(..n) else {
        return CipherProbeStatus::Inconclusive;
    };

    if n >= MIN_SERVER_HELLO_LEN && response.first() == Some(&CONTENT_TYPE_HANDSHAKE) {
        let record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
        let handshake_len = u32::from_be_bytes([0, response[6], response[7], response[8]]) as usize;
        let record_end = record_len + 5;
        if response.get(5) == Some(&HANDSHAKE_TYPE_SERVER_HELLO)
            && record_end <= n
            && handshake_len + 9 <= record_end
        {
            return match server_hello_cipher(response) {
                Some(selected) if offered.contains(&selected) => {
                    server_hello_version_status(response, protocol, selected)
                }
                Some(selected) => {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "vulnerability.cipher_probe.unoffered_suite", protocol = %protocol, selected_suite = selected, offered_suites = offered.len(), outcome = "inconclusive", "ServerHello selected a cipher suite that was not offered");
                    CipherProbeStatus::Inconclusive
                }
                None => CipherProbeStatus::Inconclusive,
            };
        }
    }

    if n >= 7 && response.first() == Some(&CONTENT_TYPE_ALERT) {
        let alert_record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
        if alert_record_len != 2 {
            return CipherProbeStatus::Inconclusive;
        }
        if n != 5 + alert_record_len {
            return CipherProbeStatus::Inconclusive;
        }
        CipherProbeStatus::NotSupported
    } else {
        CipherProbeStatus::Inconclusive
    }
}

/// A ServerHello selecting an offered suite proves support in the probed
/// `protocol` only when it also negotiates that version: a server answering
/// a TLS 1.0 offer with a TLS 1.2 ServerHello (RFC 5246 Appendix E.1 forbids
/// a version above the client's) or a TLS 1.2 offer with a TLS 1.0 one did
/// not accept the suite in the probed protocol, so the probe is
/// inconclusive. TLS 1.3 carries its version in an extension, so only the
/// suite is checked there.
fn server_hello_version_status(
    response: &[u8],
    protocol: Protocol,
    selected: u16,
) -> CipherProbeStatus {
    let version = u16::from_be_bytes([response[9], response[10]]);
    if protocol == Protocol::TLS13 || version == protocol.as_hex() {
        return CipherProbeStatus::Supported;
    }
    #[rustfmt::skip]
    tracing::warn!(event_name = "vulnerability.cipher_probe.version_mismatch", protocol = %protocol, server_version = version, selected_suite = selected, outcome = "inconclusive", "ServerHello negotiated a different protocol version than the one probed");
    CipherProbeStatus::Inconclusive
}

/// The cipher suite selected by the ServerHello that opens `flight` (the
/// server's first bytes): `None` when the flight does not start with a
/// ServerHello, or when its handshake message or record ends before the suite.
pub(crate) fn server_hello_cipher(flight: &[u8]) -> Option<u16> {
    if flight.first() != Some(&CONTENT_TYPE_HANDSHAKE)
        || flight.get(5) != Some(&HANDSHAKE_TYPE_SERVER_HELLO)
    {
        return None;
    }
    let record_len = flight.get(3..5)?;
    let handshake_len = flight.get(6..9)?;
    let record_end =
        TLS_RECORD_HEADER_SIZE + usize::from(u16::from_be_bytes([record_len[0], record_len[1]]));
    let handshake_end = 9
        + (usize::from(handshake_len[0]) << 16
            | usize::from(handshake_len[1]) << 8
            | usize::from(handshake_len[2]));
    let message = flight.get(..handshake_end.min(record_end))?;
    let cipher_offset = SERVER_HELLO_SESSION_ID_LEN_OFFSET
        + 1
        + usize::from(*message.get(SERVER_HELLO_SESSION_ID_LEN_OFFSET)?);
    let cipher = message.get(cipher_offset..cipher_offset + 2)?;
    Some(u16::from_be_bytes([cipher[0], cipher[1]]))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::BUFFER_SIZE_DEFAULT;
    use crate::utils::network::Target;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A target with no address to connect to is not a refusal: nothing was
    /// tried, so the per-suite probes still run and report their own failures.
    #[tokio::test]
    async fn a_target_without_an_address_does_not_refuse_tcp() {
        let target = Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        assert!(!target_refuses_tcp(&target).await);
    }

    fn set_byte(response: &mut [u8], offset: usize, value: u8) {
        *response
            .get_mut(offset)
            .expect("test response should contain byte offset") = value;
    }

    fn set_u16_be(response: &mut [u8], offset: usize, value: u16) {
        response
            .get_mut(offset..offset + 2)
            .expect("test response should contain u16 offset")
            .copy_from_slice(&value.to_be_bytes());
    }

    fn set_u24_be(response: &mut [u8], offset: usize, value: usize) {
        response
            .get_mut(offset..offset + 3)
            .expect("test response should contain u24 offset")
            .copy_from_slice(&[
                ((value >> 16) & 0xff) as u8,
                ((value >> 8) & 0xff) as u8,
                (value & 0xff) as u8,
            ]);
    }

    /// ServerHello record (empty session_id, null compression) selecting
    /// `cipher`.
    fn server_hello_record(protocol: Protocol, cipher: u16) -> Vec<u8> {
        let len = MIN_SERVER_HELLO_LEN + 1;
        let mut response = vec![0u8; len];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, (len - 5) as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, len - 9);
        set_u16_be(&mut response, 9, protocol.as_hex());
        set_u16_be(
            &mut response,
            SERVER_HELLO_SESSION_ID_LEN_OFFSET + 1,
            cipher,
        );
        response
    }

    fn large_server_hello_record(protocol: Protocol, cipher: u16) -> Vec<u8> {
        let mut response = vec![0u8; TLS_RECORD_HEADER_SIZE + BUFFER_SIZE_DEFAULT];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, BUFFER_SIZE_DEFAULT as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, MIN_SERVER_HELLO_LEN + 1 - 9);
        set_u16_be(&mut response, 9, protocol.as_hex());
        set_u16_be(
            &mut response,
            SERVER_HELLO_SESSION_ID_LEN_OFFSET + 1,
            cipher,
        );
        response
    }

    fn classify(response: &[u8], offered: &[u16]) -> CipherProbeStatus {
        classify_probe_response(response, response.len(), offered, Protocol::TLS12)
    }

    #[test]
    fn test_classify_serverhello_is_supported() {
        let response = server_hello_record(Protocol::TLS12, 0x000a);
        assert_eq!(
            classify(&response, &[0x0005, 0x000a]),
            CipherProbeStatus::Supported
        );
    }

    #[test]
    fn test_classify_serverhello_reads_the_suite_after_the_session_id() {
        let mut response = server_hello_record(Protocol::TLS12, 0x0000);
        // 32-byte session_id, then the selected suite.
        response.splice(
            SERVER_HELLO_SESSION_ID_LEN_OFFSET + 1..SERVER_HELLO_SESSION_ID_LEN_OFFSET + 1,
            [0xaa; 32],
        );
        set_byte(&mut response, SERVER_HELLO_SESSION_ID_LEN_OFFSET, 32);
        set_u16_be(
            &mut response,
            SERVER_HELLO_SESSION_ID_LEN_OFFSET + 33,
            0x000a,
        );
        let len = response.len();
        set_u16_be(&mut response, 3, (len - 5) as u16);
        set_u24_be(&mut response, 6, len - 9);
        assert_eq!(classify(&response, &[0x000a]), CipherProbeStatus::Supported);
        assert_eq!(
            classify(&response, &[0xaaaa]),
            CipherProbeStatus::Inconclusive
        );
    }

    #[test]
    fn test_classify_serverhello_selecting_an_unoffered_suite_is_inconclusive() {
        let response = server_hello_record(Protocol::TLS12, 0xc02f);
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || CapturedWriter(Arc::clone(&writer)))
            .finish();
        let status = crate::test_tracing::with_subscriber(subscriber, || {
            classify(&response, &[0x000a, 0x0016])
        });

        assert_eq!(status, CipherProbeStatus::Inconclusive);
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(logs.lines().next().unwrap()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "vulnerability.cipher_probe.unoffered_suite"
        );
        assert_eq!(event["fields"]["selected_suite"], 0xc02f);
        assert_eq!(event["fields"]["offered_suites"], 2);
        assert_eq!(event["fields"]["protocol"], "TLS 1.2");
        assert_eq!(event["fields"]["outcome"], "inconclusive");
    }

    #[test]
    fn test_classify_serverhello_at_another_version_is_inconclusive() {
        // A TLS 1.2 answer to a TLS 1.0 offer, and a TLS 1.0 answer to a
        // TLS 1.2 offer, prove nothing about the suite in the probed protocol.
        let tls12 = server_hello_record(Protocol::TLS12, 0x000a);
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || CapturedWriter(Arc::clone(&writer)))
            .finish();
        let status = crate::test_tracing::with_subscriber(subscriber, || {
            classify_probe_response(&tls12, tls12.len(), &[0x000a], Protocol::TLS10)
        });

        assert_eq!(status, CipherProbeStatus::Inconclusive);
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(logs.lines().next().unwrap()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "vulnerability.cipher_probe.version_mismatch"
        );
        assert_eq!(event["fields"]["protocol"], "TLS 1.0");
        assert_eq!(event["fields"]["server_version"], 0x0303);
        assert_eq!(event["fields"]["selected_suite"], 0x000a);
        assert_eq!(event["fields"]["outcome"], "inconclusive");

        let tls10 = server_hello_record(Protocol::TLS10, 0x000a);
        assert_eq!(
            classify_probe_response(&tls10, tls10.len(), &[0x000a], Protocol::TLS12),
            CipherProbeStatus::Inconclusive
        );
        let ssl3 = server_hello_record(Protocol::TLS10, 0x000a);
        assert_eq!(
            classify_probe_response(&ssl3, ssl3.len(), &[0x000a], Protocol::SSLv3),
            CipherProbeStatus::Inconclusive
        );
        assert_eq!(
            classify_probe_response(&tls10, tls10.len(), &[0x000a], Protocol::TLS10),
            CipherProbeStatus::Supported
        );
        // TLS 1.3 negotiates its version in supported_versions, not here.
        assert_eq!(
            classify_probe_response(&tls12, tls12.len(), &[0x000a], Protocol::TLS13),
            CipherProbeStatus::Supported
        );
    }

    #[test]
    fn test_classify_serverhello_ending_before_its_cipher_suite_is_inconclusive() {
        let mut response = server_hello_record(Protocol::TLS12, 0x000a);
        // The handshake message stops right after the session_id length.
        set_u24_be(&mut response, 6, SERVER_HELLO_SESSION_ID_LEN_OFFSET + 1 - 9);
        set_u16_be(
            &mut response,
            3,
            (SERVER_HELLO_SESSION_ID_LEN_OFFSET + 1 - 5) as u16,
        );
        assert_eq!(
            classify(&response, &[0x000a]),
            CipherProbeStatus::Inconclusive
        );
        // A session_id running past the message hides the suite too.
        let mut response = server_hello_record(Protocol::TLS12, 0x000a);
        set_byte(&mut response, SERVER_HELLO_SESSION_ID_LEN_OFFSET, 32);
        assert_eq!(
            classify(&response, &[0x000a]),
            CipherProbeStatus::Inconclusive
        );
    }

    #[test]
    fn server_hello_cipher_reads_only_a_complete_leading_server_hello() {
        let hello = server_hello_record(Protocol::TLS12, 0x002f);
        assert_eq!(server_hello_cipher(&hello), Some(0x002f));
        // Followed by more handshake records (Certificate, ...).
        let mut flight = hello.clone();
        flight.extend_from_slice(&[
            CONTENT_TYPE_HANDSHAKE,
            0x03,
            0x03,
            0x00,
            0x04,
            0x0e,
            0,
            0,
            0,
        ]);
        assert_eq!(server_hello_cipher(&flight), Some(0x002f));
        // Not a ServerHello, or cut short before the lengths or the suite.
        assert_eq!(
            server_hello_cipher(&[CONTENT_TYPE_ALERT, 3, 3, 0, 2, 2, 40]),
            None
        );
        let mut certificate = hello.clone();
        set_byte(&mut certificate, 5, 0x0b);
        assert_eq!(server_hello_cipher(&certificate), None);
        assert_eq!(server_hello_cipher(&hello[..8]), None);
        assert_eq!(server_hello_cipher(&hello[..hello.len() - 2]), None);
    }

    #[derive(Clone)]
    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_classify_alert_is_not_supported() {
        let mut response = vec![0u8; 7];
        set_byte(&mut response, 0, CONTENT_TYPE_ALERT);
        set_u16_be(&mut response, 3, 2);
        set_byte(&mut response, 5, 0x02);
        set_byte(&mut response, 6, 0x46);
        assert_eq!(
            classify(&response, &[0x000a]),
            CipherProbeStatus::NotSupported
        );
    }

    #[test]
    fn test_classify_malformed_responses_are_inconclusive() {
        for response in [
            vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00],
            {
                let mut response = vec![0u8; 7];
                set_byte(&mut response, 0, CONTENT_TYPE_ALERT);
                set_u16_be(&mut response, 3, 3);
                response
            },
            vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02],
            {
                let mut response = vec![0u8; 16];
                set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
                set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO + 1);
                response
            },
            {
                let mut response = vec![0u8; 16];
                set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
                set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
                response
            },
        ] {
            assert_eq!(
                classify(&response, &[0x000a]),
                CipherProbeStatus::Inconclusive
            );
        }
    }

    #[test]
    fn test_classify_serverhello_rejects_handshake_length_past_record() {
        let mut response = vec![0u8; MIN_SERVER_HELLO_LEN + 32];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, (MIN_SERVER_HELLO_LEN - 5) as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, MIN_SERVER_HELLO_LEN);
        assert_eq!(
            classify(&response, &[0x000a]),
            CipherProbeStatus::Inconclusive
        );
    }

    #[test]
    fn test_classify_closed_connection_is_inconclusive() {
        assert_eq!(
            classify_probe_response(&[], 0, &[0x000a], Protocol::TLS12),
            CipherProbeStatus::Inconclusive
        );
        assert_eq!(
            classify_probe_response(&[CONTENT_TYPE_ALERT], 2, &[0x000a], Protocol::TLS12),
            CipherProbeStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn probe_cipher_rejects_an_oversized_sni_override() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
        });
        let target = Target::with_ips(
            "example.test".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();
        let sni_override = "x".repeat(usize::from(u16::MAX) + 1);

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: Some(&sni_override),
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Inconclusive);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_cipher_treats_oversized_and_truncated_records_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for record_len in [BUFFER_SIZE_MAX_WITH_OVERHEAD as u16, 2] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await.unwrap();
                socket
                    .write_all(&[
                        CONTENT_TYPE_HANDSHAKE,
                        0x03,
                        0x03,
                        (record_len >> 8) as u8,
                        record_len as u8,
                    ])
                    .await
                    .unwrap();
            }
        });
        let target = Target::with_ips(
            "example.test".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();

        for _ in 0..2 {
            let status = probe_cipher_at_protocol(
                &target,
                &[0x1301],
                Protocol::TLS12,
                CipherProbeOptions {
                    starttls: None,
                    sni_override: None,
                    starttls_hostname: None,
                    starttls_server_mode: false,
                    refused_protocols: &[],
                },
            )
            .await;
            assert_eq!(status, CipherProbeStatus::Inconclusive);
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_cipher_read_timeout_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            let _ = socket.read(&mut client_hello).await.unwrap();
            tokio::time::sleep(PROBE_READ_TIMEOUT + Duration::from_millis(100)).await;
        });
        let target = Target::with_ips(
            "example.test".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Inconclusive);
        server.await.unwrap();
    }

    /// A closed port is not probed suite by suite once the family probe
    /// fails: the refused TCP connect already says no suite can answer.
    #[tokio::test]
    async fn a_target_refusing_tcp_is_not_probed_suite_by_suite() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        let (logs, guard) = crate::test_tracing::capture_json_logs();

        let (supported, inconclusive) = probe_supported_suites(
            &target,
            &[
                (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
                (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
            ],
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        drop(guard);
        assert!(supported.is_empty());
        assert!(inconclusive);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let refused = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "cipher_probe.target_refused_tcp")
            .unwrap_or_else(|| panic!("the refusal should be logged: {logs}"));
        assert_eq!(refused["level"], "DEBUG", "{refused}");
        assert_eq!(refused["fields"]["suites"], 2, "{refused}");
        assert_eq!(refused["fields"]["outcome"], "inconclusive", "{refused}");
        // Nothing is probed after the refusal is found.
        assert_eq!(events.last(), Some(refused), "{logs}");
    }

    #[tokio::test]
    async fn probe_supported_suites_keeps_supported_names_and_reports_inconclusive_probes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for response in [
                // Screening ClientHello offering the whole family.
                server_hello_record(Protocol::TLS12, 0x1301),
                server_hello_record(Protocol::TLS12, 0x1301),
                vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46],
                Vec::new(),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await.unwrap();
                socket.write_all(&response).await.unwrap();
            }
        });

        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        let (supported, saw_inconclusive) = probe_supported_suites(
            &target,
            &[
                (0x1301, "TLS_AES_128_GCM_SHA256"),
                (0x1302, "TLS_AES_256_GCM_SHA384"),
                (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
            ],
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(supported, ["TLS_AES_128_GCM_SHA256"]);
        assert!(saw_inconclusive);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_reads_past_a_warning_alert_before_the_server_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) was classified as
        // a refusal, so every weak-cipher check (Lucky13, SWEET32, RC4, NULL,
        // export) reported the server as offering none of its suites.
        let mut response = vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70];
        response.extend_from_slice(&server_hello_record(Protocol::TLS12, 0x000a));
        let (target, server) = serve_responses(vec![response]).await;
        let status = probe_cipher_suite(
            &target,
            0x000a,
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;
        assert_eq!(status, CipherProbeStatus::Supported);
        server.await.unwrap();
    }

    async fn serve_responses(responses: Vec<Vec<u8>>) -> (Target, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for response in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await.unwrap();
                socket.write_all(&response).await.unwrap();
            }
        });
        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        (target, server)
    }

    #[test]
    fn cbc_suites_are_every_tls_cbc_suite_of_the_cipher_mapping() {
        let db = crate::data::cipher_mapping::cipher_db().unwrap();
        let mut mapped: Vec<u16> = db
            .all_ciphers()
            .filter(|cipher| {
                cipher.hexcode.len() == 4
                    && [&cipher.openssl_name, &cipher.iana_name]
                        .iter()
                        .any(|name| name.contains("CBC"))
            })
            .map(|cipher| u16::from_str_radix(&cipher.hexcode, 16).unwrap())
            .collect();
        mapped.sort_unstable();
        let mut listed = CBC_SUITES.to_vec();
        listed.sort_unstable();
        assert_eq!(listed, mapped);
    }

    /// Cipher suites a ClientHello record offers.
    fn offered_suites(record: &[u8]) -> Vec<u16> {
        let session_id_end = 44 + usize::from(record[43]);
        let suites_len = usize::from(u16::from_be_bytes([
            record[session_id_end],
            record[session_id_end + 1],
        ]));
        record[session_id_end + 2..session_id_end + 2 + suites_len]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect()
    }

    #[tokio::test]
    async fn an_export_only_cbc_server_supports_cbc_and_no_hello_offers_128_suites() {
        // Regression: the CBC list held 29 AES/3DES/DES/Camellia/SEED/IDEA
        // suites, so a server accepting only EXP-DES-CBC-SHA (BEAST and
        // SWEET32 found its CBC suites) was "Not vulnerable - server does not
        // support CBC cipher suites" for Lucky13 and the POODLE variants.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut hello_sizes = Vec::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 5];
                socket.read_exact(&mut header).await.unwrap();
                let mut record = header.to_vec();
                record.resize(
                    5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
                    0,
                );
                socket.read_exact(&mut record[5..]).await.unwrap();
                let suites = offered_suites(&record);
                hello_sizes.push(suites.len());
                if suites.contains(&0x0008) {
                    let hello = server_hello_record(Protocol::TLS12, 0x0008);
                    socket.write_all(&hello).await.unwrap();
                    return hello_sizes;
                }
                let alert = [CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
                socket.write_all(&alert).await.unwrap();
            }
        });
        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();

        let status = probe_any_suite(
            &target,
            CBC_SUITES,
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Supported);
        let hello_sizes = server.await.unwrap();
        assert_eq!(
            hello_sizes,
            vec![
                MAX_SUITES_PER_HELLO,
                CBC_SUITES.len() - MAX_SUITES_PER_HELLO
            ]
        );
    }

    #[tokio::test]
    async fn probe_supported_suites_settles_a_refused_family_with_one_hello_per_protocol() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        // Exactly one connection per protocol: a per-suite probe would hang
        // waiting for a connection the server never accepts.
        let (target, server) = serve_responses(vec![alert.clone(), alert]).await;
        let options = CipherProbeOptions {
            starttls: None,
            sni_override: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            refused_protocols: &[],
        };

        let result = probe_supported_suites(
            &target,
            &[(0x000a, "DES-CBC3-SHA"), (0x0007, "IDEA-CBC-SHA")],
            &[Protocol::TLS12, Protocol::TLS10],
            options,
        )
        .await;

        assert_eq!(result, (Vec::<String>::new(), false));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_supported_suites_keeps_an_unnamed_accepted_family_inconclusive() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let (target, server) =
            serve_responses(vec![server_hello_record(Protocol::TLS12, 0x000a), alert]).await;

        let result = probe_supported_suites(
            &target,
            &[(0x000a, "DES-CBC3-SHA")],
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(result, (Vec::<String>::new(), true));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_supported_suites_does_not_report_suites_a_server_answered_with_another() {
        // A server that answers every ClientHello by selecting AES-GCM
        // (0xc02f), which was never offered: the 3DES suites are not proven.
        let hello = server_hello_record(Protocol::TLS12, 0xc02f);
        let (target, server) = serve_responses(vec![hello.clone(), hello.clone(), hello]).await;

        let result = probe_supported_suites(
            &target,
            &[(0x000a, "DES-CBC3-SHA"), (0x0016, "EDH-RSA-DES-CBC3-SHA")],
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(result, (Vec::<String>::new(), true));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_cipher_at_protocol_without_addresses_is_inconclusive() {
        let target = Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_probe_cipher_at_protocol_reads_fragmented_serverhello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            let response = server_hello_record(Protocol::TLS12, 0x1301);
            let split = 6;
            socket.write_all(&response[..split]).await.unwrap();
            socket.write_all(&response[split..]).await.unwrap();
        });

        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Supported);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_probe_cipher_at_protocol_accepts_large_serverhello_record() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            let response = large_server_hello_record(Protocol::TLS12, 0x1301);
            socket.write_all(&response).await.unwrap();
        });

        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Supported);
        server.await.unwrap();
    }

    /// Closes every TLS 1.0 hello unanswered, refuses the others with a
    /// handshake_failure alert, or (with `accept_tls10`) answers TLS 1.0 with
    /// a ServerHello selecting `0x000a`.
    async fn spawn_tls10_closer(accept_tls10: bool) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let hello =
                    crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                let reply = match (&hello[9..11], accept_tls10) {
                    ([3, 1], true) => server_hello_record(Protocol::TLS10, 0x000a),
                    ([3, 1], false) => Vec::new(),
                    _ => vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
                };
                socket.write_all(&reply).await.unwrap();
            }
        });
        addr
    }

    /// A server that closes every TLS 1.0 hello left the suite inconclusive;
    /// once the protocol scan found TLS 1.0 refused, the unanswered probe
    /// is a refusal and the TLS 1.2 alert decides. A ServerHello in a
    /// refused protocol still proves support.
    #[tokio::test]
    async fn an_unanswered_probe_in_a_refused_protocol_is_a_refusal() {
        let options = |refused_protocols| CipherProbeOptions {
            starttls: None,
            sni_override: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            refused_protocols,
        };
        let protocols = [Protocol::TLS12, Protocol::TLS10];
        let closer = spawn_tls10_closer(false).await;
        let target =
            Target::with_ips("localhost".to_string(), closer.port(), vec![closer.ip()]).unwrap();
        assert_eq!(
            probe_cipher_suite(&target, 0x000a, &protocols, options(&[])).await,
            CipherProbeStatus::Inconclusive
        );
        assert_eq!(
            probe_cipher_suite(&target, 0x000a, &protocols, options(&[Protocol::TLS10])).await,
            CipherProbeStatus::NotSupported
        );

        let acceptor = spawn_tls10_closer(true).await;
        let target = Target::with_ips(
            "localhost".to_string(),
            acceptor.port(),
            vec![acceptor.ip()],
        )
        .unwrap();
        assert_eq!(
            probe_cipher_suite(&target, 0x000a, &protocols, options(&[Protocol::TLS10])).await,
            CipherProbeStatus::Supported
        );
    }

    /// A reset the backend does not throttle (no pacer) stays inconclusive.
    #[tokio::test]
    async fn a_reset_probe_without_throttling_is_inconclusive() {
        let (addr, resets) = crate::utils::test_support::spawn_reset_limiter(
            std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            0,
            std::time::Duration::from_secs(60),
        )
        .await;
        let target =
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        let status = probe_cipher_suite(
            &target,
            0x000a,
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
                refused_protocols: &[],
            },
        )
        .await;
        assert_eq!(status, CipherProbeStatus::Inconclusive);
        assert_eq!(resets.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(reset_or_no_reply(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)).is_ok());
    }
}
