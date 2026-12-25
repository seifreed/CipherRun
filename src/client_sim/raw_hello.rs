// Client simulation - replaying a profile's captured ClientHello

//! The rustls simulator can only offer AEAD ECDHE and TLS 1.3 suites. When a
//! server refuses that subset and the profile also lists suites or groups
//! rustls cannot send (DHE, CBC, static RSA, FFDHE, ...), the profile's
//! captured ClientHello (`handshakebytes`) is sent as is, with only its
//! server_name rewritten for the target, as testssl.sh and SSL Labs do. The
//! server's answer decides the result: the protocol, suite and key exchange
//! it selects, the profile's DH, RSA, ECDSA and SHA-2 limits applied to its
//! DH prime and certificates, or the alert/close that refuses the client.

use super::profile_alpn::Reader;
use super::profile_limits::{ValidatedChain, certificate_rejection, limit};
use super::raw_flight::{NegotiatedFlight, RawFlight, flight_error};
use super::simulator::{ClientSimulator, HandshakeInfo};
use crate::data::client_data::ClientProfile;
use crate::protocols::Protocol;
use crate::protocols::signatures::server_flight::Tls12KeyExchangeGroup;

const SERVER_NAME_EXTENSION: usize = 0x0000;
const PADDING_EXTENSION: usize = 0x0015;
const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_PROTOCOL_VERSION: u8 = 70;
const ALERT_INSUFFICIENT_SECURITY: u8 = 71;

/// What the server made of the captured ClientHello.
#[derive(Debug)]
pub(super) enum RawOutcome {
    /// Parameters were agreed (the client may still reject them, see
    /// [`HandshakeInfo::client_rejection`]).
    Handshake(HandshakeInfo),
    /// The server refused the client; the reason says how.
    Refused(String),
}

/// `profile`'s captured ClientHello record with its server_name naming `sni`
/// (removed when `None`), or `None` when there is no capture or it is not a
/// TLS ClientHello record (e.g. an SSLv2-format hello).
pub(super) fn captured_client_hello(profile: &ClientProfile, sni: Option<&str>) -> Option<Vec<u8>> {
    let capture = profile.handshake_bytes.as_deref()?;
    let rewritten = hex::decode(capture)
        .ok()
        .and_then(|record| rewrite_server_name(&record, sni));
    if rewritten.is_none() {
        tracing::warn!(event_name = "client_sim.capture_unusable", client = %profile.short_id, "Client profile ClientHello capture could not be parsed; it cannot be replayed");
    }
    rewritten
}

fn u16_bytes(len: usize) -> Option<[u8; 2]> {
    u16::try_from(len).ok().map(u16::to_be_bytes)
}

fn server_name_body(name: &str) -> Option<Vec<u8>> {
    let mut entry = vec![0u8];
    entry.extend_from_slice(&u16_bytes(name.len())?);
    entry.extend_from_slice(name.as_bytes());
    let mut body = u16_bytes(entry.len())?.to_vec();
    body.extend_from_slice(&entry);
    Some(body)
}

/// Rewrite the server_name extension of a ClientHello record and fix every
/// length. A padding extension is resized so the hello keeps its size (the
/// padding exists to keep it out of the 256-511 byte range some servers
/// mishandle).
fn rewrite_server_name(record: &[u8], sni: Option<&str>) -> Option<Vec<u8>> {
    let mut reader = Reader { bytes: record };
    if reader.u8()? != 22 {
        return None;
    }
    let record_version = reader.take(2)?;
    reader.take(2)?;
    if reader.u8()? != 1 {
        return None;
    }
    reader.take(3)?;
    let fixed_start = record.len() - reader.bytes.len();
    reader.take(34)?;
    reader.vec_u8()?;
    reader.vec_u16()?;
    reader.vec_u8()?;
    let fixed = &record[fixed_start..record.len() - reader.bytes.len()];

    let mut body = fixed.to_vec();
    if !reader.bytes.is_empty() {
        let mut extensions = Reader {
            bytes: reader.vec_u16()?,
        };
        let original_len = extensions.bytes.len();
        let mut rewritten: Vec<(usize, Vec<u8>)> = Vec::new();
        while !extensions.bytes.is_empty() {
            let kind = extensions.u16()?;
            let ext = extensions.vec_u16()?.to_vec();
            if kind != SERVER_NAME_EXTENSION {
                rewritten.push((kind, ext));
            } else if let Some(name) = sni {
                rewritten.push((kind, server_name_body(name)?));
            }
        }
        let encoded_len =
            |list: &[(usize, Vec<u8>)]| list.iter().map(|(_, ext)| 4 + ext.len()).sum::<usize>();
        let new_len = encoded_len(&rewritten);
        if let Some((_, padding)) = rewritten
            .iter_mut()
            .find(|(kind, _)| *kind == PADDING_EXTENSION)
        {
            let padding_len = (padding.len() + original_len).saturating_sub(new_len);
            *padding = vec![0u8; padding_len];
        }
        let mut block = Vec::new();
        for (kind, ext) in &rewritten {
            block.extend_from_slice(&u16_bytes(*kind)?);
            block.extend_from_slice(&u16_bytes(ext.len())?);
            block.extend_from_slice(ext);
        }
        body.extend_from_slice(&u16_bytes(block.len())?);
        body.extend_from_slice(&block);
    }

    let mut handshake = vec![1u8];
    handshake.extend_from_slice(&u32::try_from(body.len()).ok()?.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut out = vec![22u8];
    out.extend_from_slice(record_version);
    out.extend_from_slice(&u16_bytes(handshake.len())?);
    out.extend_from_slice(&handshake);
    Some(out)
}

/// Judge the server's answer the way the profile's client would.
pub(super) fn evaluate(
    profile: &ClientProfile,
    flight: RawFlight,
    validated: &[ValidatedChain],
) -> crate::Result<RawOutcome> {
    match flight {
        RawFlight::Closed => Ok(RawOutcome::Refused(
            "Server closed the connection on the client's ClientHello: no cipher suite or protocol version in common".to_string(),
        )),
        RawFlight::Alert(description) => Ok(RawOutcome::Refused(alert_reason(description))),
        RawFlight::Negotiated(flight) => negotiated(profile, flight, validated),
    }
}

fn alert_reason(description: u8) -> String {
    let alert = rustls::AlertDescription::from(description);
    let meaning = match description {
        ALERT_HANDSHAKE_FAILURE | ALERT_INSUFFICIENT_SECURITY => {
            ": no cipher suite, group or signature algorithm in common"
        }
        ALERT_PROTOCOL_VERSION => ": no protocol version in common",
        _ => "",
    };
    format!("Server refused the client's ClientHello with a {alert:?} alert{meaning}")
}

fn protocol(version: u16) -> crate::Result<Protocol> {
    match version {
        0x0300 => Ok(Protocol::SSLv3),
        0x0301 => Ok(Protocol::TLS10),
        0x0302 => Ok(Protocol::TLS11),
        0x0303 => Ok(Protocol::TLS12),
        0x0304 => Ok(Protocol::TLS13),
        other => Err(flight_error(format_args!("protocol version 0x{other:04X}"))),
    }
}

/// RFC 7919 named FFDHE group sizes.
fn ffdhe_bits(group: u16) -> Option<usize> {
    match group {
        0x0100 => Some(2048),
        0x0101 => Some(3072),
        0x0102 => Some(4096),
        0x0103 => Some(6144),
        0x0104 => Some(8192),
        _ => None,
    }
}

fn group_name(group: u16) -> String {
    match ffdhe_bits(group) {
        Some(bits) => format!("DH {bits}"),
        None => format!("ECDH {:?}", rustls::NamedGroup::from(group)),
    }
}

fn dh_bits(flight: &NegotiatedFlight) -> Option<usize> {
    match flight.key_exchange {
        Some(Tls12KeyExchangeGroup::FiniteField { bits, .. }) => Some(bits),
        _ => flight.group.and_then(ffdhe_bits),
    }
}

fn dh_rejection(profile: &ClientProfile, bits: usize) -> Option<String> {
    if let Some(min) = limit(profile.min_dh_bits).filter(|min| bits < *min) {
        return Some(format!(
            "Client rejects the server's {bits}-bit DH group: below its {min}-bit minimum"
        ));
    }
    limit(profile.max_dh_bits)
        .filter(|max| bits > *max)
        .map(|max| {
            format!("Client rejects the server's {bits}-bit DH group: above its {max}-bit maximum")
        })
}

fn negotiated(
    profile: &ClientProfile,
    flight: NegotiatedFlight,
    validated: &[ValidatedChain],
) -> crate::Result<RawOutcome> {
    let protocol = protocol(flight.version)?;
    if let Some(minimum) =
        ClientSimulator::parse_highest_protocol(profile.lowest_protocol.as_deref())?
            .filter(|minimum| protocol < *minimum)
    {
        return Ok(RawOutcome::Refused(format!(
            "Server selected {protocol}, below the client's minimum {minimum}"
        )));
    }
    let db = crate::data::cipher_mapping::cipher_db()?;
    let suite = db.get_by_hexcode_ref(&format!("{:04x}", flight.cipher));
    let cipher = suite.map_or_else(
        || format!("0x{:04X}", flight.cipher),
        |suite| {
            if suite.iana_name == "-" {
                suite.openssl_name.clone()
            } else {
                suite.iana_name.clone()
            }
        },
    );
    let key_exchange = match (flight.key_exchange, flight.group) {
        (Some(Tls12KeyExchangeGroup::FiniteField { bits, .. }), _) => Some(format!("DH {bits}")),
        (Some(Tls12KeyExchangeGroup::NamedCurve(group)), _) | (None, Some(group)) => {
            Some(group_name(group))
        }
        (Some(Tls12KeyExchangeGroup::ExplicitCurve), _) => Some("ECDH explicit curve".to_string()),
        (None, None) => suite
            .filter(|suite| suite.key_exchange == "RSA")
            .map(|_| "RSA".to_string()),
    };
    let certificates: Vec<rustls_pki_types::CertificateDer<'_>> = flight
        .certificates
        .iter()
        .map(|der| rustls_pki_types::CertificateDer::from(der.as_slice()))
        .collect();
    let certificate_type = certificates
        .first()
        .and_then(ClientSimulator::extract_certificate_info);
    let certificate_limits = certificate_rejection(profile, &certificates, validated)?;
    let client_rejection = dh_bits(&flight)
        .and_then(|bits| dh_rejection(profile, bits))
        .or(certificate_limits);
    let alpn = flight
        .alpn
        .as_deref()
        .map(ClientSimulator::parse_alpn_protocol)
        .transpose()?;
    Ok(RawOutcome::Handshake(HandshakeInfo {
        protocol,
        cipher: Some(cipher),
        alpn,
        key_exchange,
        certificate_type,
        client_rejection,
    }))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "raw_hello_tests.rs"]
mod tests;
