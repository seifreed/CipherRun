// Encrypted CBC record probe shared by the POODLE padding-oracle checks
//
// A padding oracle only shows on records the server actually decrypts, so
// every oracle check (Zombie POODLE, GOLDENDOODLE, Sleeping POODLE and the
// OpenSSL 0-Length check, see `record_builder.rs` for the record vectors)
// completes a real TLS 1.0-1.2 handshake with a CBC suite of one family
// (`raw_handshake.rs`), writes one crafted encrypted application_data record
// and records how the server reacts: which alert it sends (decrypted with the
// server write key), whether it sends application data, whether it closes the
// connection, and how long the first reaction took.

use crate::Result;
use crate::constants::{CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, TLS_HANDSHAKE_TIMEOUT};
use crate::utils::network::Target;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::time::{Duration, Instant};

use super::cbc_suites::{CbcFamily, CbcProtocol, CbcSuite, suites_excluding};
use super::network_probes::ProbeOptions;
use super::raw_handshake;
use super::record_builder::{CraftedRecord, application_request, crafted_plaintext};
use super::record_layer::SessionKeys;

/// How long the probe waits for the server to react to the crafted record.
pub(super) const OBSERVE_WINDOW: Duration = Duration::from_secs(3);

/// How the server reacted to one crafted record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordReaction {
    /// An alert record came back.
    pub alerted: bool,
    /// The first alert's description, decrypted with the server write key;
    /// `None` without an alert or when the alert could not be decrypted.
    pub alert_description: Option<u8>,
    /// Application data came back (the server accepted the record).
    pub app_data: bool,
    /// The connection was closed (EOF or reset) within the observation window.
    pub closed: bool,
}

/// A reaction and the time from writing the record to the server's first
/// reaction (the whole window when it stayed silent).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RecordObservation {
    pub reaction: RecordReaction,
    pub response_ms: f64,
}

/// Read until the server closes or `window` elapses.
fn observe_reaction(
    stream: &mut StdTcpStream,
    window: Duration,
    keys: &mut SessionKeys,
) -> Result<RecordObservation> {
    let start = Instant::now();
    let deadline = start + window;
    let mut first_reaction = None;
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let closed = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break false;
        }
        crate::utils::socket_options::set_read_timeout(stream, Some(remaining))?;
        let read = stream.read(&mut buf);
        // A read timeout means the connection stayed open; any other error
        // (reset, abort) means the server tore it down.
        let timed_out = matches!(&read, Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut));
        if !timed_out {
            first_reaction.get_or_insert_with(|| start.elapsed());
        }
        match read {
            Ok(0) => break true,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(_) => break !timed_out,
        }
    };
    let mut reaction = classify_records(&received, keys)?;
    reaction.closed = closed;
    Ok(RecordObservation {
        reaction,
        response_ms: first_reaction.unwrap_or(window).as_secs_f64() * 1000.0,
    })
}

/// Classify the records the server sent (alerts are encrypted after the
/// handshake, so their description needs the server write key).
fn classify_records(bytes: &[u8], keys: &mut SessionKeys) -> Result<RecordReaction> {
    let mut reaction = RecordReaction {
        alerted: false,
        alert_description: None,
        app_data: false,
        closed: false,
    };
    let mut rest = bytes;
    while let [content_type, _, _, len_hi, len_lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        let fragment = tail.get(..len).unwrap_or(tail);
        match *content_type {
            CONTENT_TYPE_ALERT if !reaction.alerted => {
                reaction.alerted = true;
                reaction.alert_description = keys.alert_description(fragment)?;
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                reaction.app_data = true;
                // TLS 1.0: the record still advances the server's CBC chain.
                keys.open_server(fragment)?;
            }
            _ => {}
        }
        rest = tail.get(len..).unwrap_or_default();
    }
    Ok(reaction)
}

/// Handshake with a suite of `family`, send one crafted record and observe
/// the reaction. `Ok(None)`: the server negotiated none of its suites.
fn probe_blocking(
    mut stream: StdTcpStream,
    host: &str,
    sni: Option<&str>,
    family: CbcFamily,
    record: CraftedRecord,
    starttls: bool,
    window: Duration,
) -> Result<Option<RecordObservation>> {
    let Some(mut keys) =
        raw_handshake::establish(&mut stream, sni, family.protocol, &family.suites())?
    else {
        log_no_usable_suite(family);
        return Ok(None);
    };
    let request = application_request(host, starttls, keys.suite.mac.len(), keys.block_len());
    let plaintext = crafted_plaintext(record, &keys, &request)?;
    let bytes = keys.encrypt_record(&plaintext)?;
    stream.write_all(&bytes)?;
    observe_reaction(&mut stream, window, &mut keys).map(Some)
}

/// A blocking connection to `target` (STARTTLS negotiated), the hostname the
/// application request names and the SNI to send.
fn target_addr(target: &Target) -> Result<std::net::SocketAddr> {
    target
        .socket_addrs()
        .first()
        .copied()
        .ok_or(crate::TlsError::NoSocketAddresses)
}

async fn connect(
    target: &Target,
    options: ProbeOptions<'_>,
) -> Result<(StdTcpStream, String, Option<String>)> {
    let addr = target_addr(target)?;
    let starttls_host = options
        .starttls_hostname
        .unwrap_or(target.hostname.as_str());
    let stream = crate::utils::network::connect_with_starttls(
        addr,
        TLS_HANDSHAKE_TIMEOUT,
        options.starttls,
        starttls_host,
        options.starttls_server_mode,
    )
    .await?;
    let stream = crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;
    let sni = crate::utils::network::sni_hostname_for_target(
        &target.hostname,
        options.sni_hostname.or(options.starttls_hostname),
    );
    let host = sni.clone().unwrap_or_else(|| target.hostname.clone());
    Ok((stream, host, sni))
}

/// Send one crafted encrypted record to `target` and observe the reaction.
/// `Ok(None)`: the server negotiated no suite of `family`.
pub(super) async fn crafted_record_reaction(
    target: &Target,
    record: CraftedRecord,
    family: CbcFamily,
    options: ProbeOptions<'_>,
    window: Duration,
) -> Result<Option<RecordObservation>> {
    let (stream, host, sni) = connect(target, options).await?;
    let starttls = options.starttls.is_some();
    crate::utils::task::spawn_blocking_with_current_span(move || {
        probe_blocking(
            stream,
            &host,
            sni.as_deref(),
            family,
            record,
            starttls,
            window,
        )
    })
    .await?
}

/// The family of the suite the server picks over `protocol` among every
/// offerable CBC suite outside `excluded`; `Ok(None)` when it refuses them
/// all (or none is left to offer).
pub(super) async fn accepted_family(
    target: &Target,
    protocol: CbcProtocol,
    excluded: &[CbcFamily],
    options: ProbeOptions<'_>,
) -> Result<Option<CbcFamily>> {
    use crate::utils::backend_pacer;
    let offered = suites_excluding(protocol, excluded);
    if offered.is_empty() {
        return Ok(None);
    }
    let addr = target_addr(target)?;
    // A hello the server resets is sent again while the backend throttles.
    let outcome = backend_pacer::retry_resets(addr, backend_pacer::error_run, || {
        negotiate_family(target, protocol, offered.clone(), options)
    })
    .await;
    match outcome {
        // The server resets that hello itself: it refuses the suites.
        Err(error)
            if backend_pacer::is_connection_reset(&error)
                && !backend_pacer::resets_throttled(addr) =>
        {
            Ok(None)
        }
        outcome => outcome,
    }
}

async fn negotiate_family(
    target: &Target,
    protocol: CbcProtocol,
    offered: Vec<&'static CbcSuite>,
    options: ProbeOptions<'_>,
) -> Result<Option<CbcFamily>> {
    let (mut stream, _, sni) = connect(target, options).await?;
    let suite = crate::utils::task::spawn_blocking_with_current_span(move || {
        raw_handshake::negotiate(&mut stream, sni.as_deref(), protocol, &offered)
    })
    .await??;
    Ok(suite.map(|suite| CbcFamily::of(protocol, suite)))
}

fn log_no_usable_suite(family: CbcFamily) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.poodle.crafted_record.no_usable_suite", family = %family, "POODLE crafted-record handshake found no usable CBC suite");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "encrypted_probe_tests.rs"]
mod tests;
