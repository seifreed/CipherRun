//! A real TLS 1.2 session ticket, taken from a full OpenSSL handshake.
//!
//! A server sends NewSessionTicket only after the client's Finished, so a
//! probe that stops at ServerHelloDone never sees one: the ticket has to come
//! from a completed handshake.

use crate::Result;
use openssl::ssl::{SslConnector, SslMethod, SslSessionRef, SslVerifyMode, SslVersion};

const SEQUENCE_TAG: u8 = 0x30;
const OCTET_STRING_TAG: u8 = 0x04;
/// `tlsext_tick [10] EXPLICIT OCTET STRING` in OpenSSL's SSL_SESSION encoding.
const TLSEXT_TICK_TAG: u8 = 0xaa;

/// Completes a TLS 1.2 handshake on `stream` and returns the session ticket
/// the server issued, or `None` when it issued none.
pub(super) fn full_handshake_ticket(
    stream: std::net::TcpStream,
    hostname: &str,
    use_sni: bool,
) -> Result<Option<Vec<u8>>> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // Certificate validity does not affect ticket handling; a verifying
    // connector would leave bad-certificate hosts untested.
    builder.set_verify(SslVerifyMode::NONE);
    // Ticketbleed is an RFC 5077 (TLS 1.2) ticket bug.
    builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    let ssl_stream = builder
        .build()
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)?;
    let session = ssl_stream.ssl().session();
    let der = session.map(SslSessionRef::to_der).transpose()?;
    Ok(der.as_deref().and_then(ticket_from_session_der))
}

/// The non-empty `tlsext_tick` of a DER-encoded SSL_SESSION.
fn ticket_from_session_der(der: &[u8]) -> Option<Vec<u8>> {
    let (tag, mut fields, _) = der_element(der)?;
    if tag != SEQUENCE_TAG {
        return None;
    }
    while !fields.is_empty() {
        let (tag, content, rest) = der_element(fields)?;
        if tag == TLSEXT_TICK_TAG {
            let (inner_tag, ticket, _) = der_element(content)?;
            return (inner_tag == OCTET_STRING_TAG && !ticket.is_empty()).then(|| ticket.to_vec());
        }
        fields = rest;
    }
    None
}

/// Splits one DER element off `input`: (tag, contents, remainder).
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&length_byte, rest) = rest.split_first()?;
    let (length, rest) = if length_byte < 0x80 {
        (usize::from(length_byte), rest)
    } else {
        let count = usize::from(length_byte & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (length_bytes, rest) = rest.split_at(count);
        let length = length_bytes
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (content, rest) = rest.split_at(length);
    Some((tag, content, rest))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ticket_after_other_session_fields() {
        let der = [
            0x30, 0x0b, // SEQUENCE
            0x02, 0x01, 0x01, // version INTEGER
            0xa9, 0x00, // [9] lifetime hint, empty
            0xaa, 0x04, 0x04, 0x02, 0xbe, 0xef, // [10] { OCTET STRING beef }
        ];

        assert_eq!(ticket_from_session_der(&der), Some(vec![0xbe, 0xef]));
    }

    #[test]
    fn reads_long_form_lengths() {
        let mut der = vec![0x30, 0x81, 0x85, 0xaa, 0x81, 0x82, 0x04, 0x81, 0x7f];
        der.extend([0x42; 0x7f]);

        assert_eq!(ticket_from_session_der(&der), Some(vec![0x42; 0x7f]));
    }

    #[test]
    fn rejects_missing_empty_and_malformed_tickets() {
        for der in [
            &[][..],
            &[0x30][..],                               // no length
            &[0x02, 0x01, 0x01][..],                   // not a SEQUENCE
            &[0x30, 0x03, 0x02, 0x01, 0x01][..],       // no ticket field
            &[0x30, 0x04, 0xaa, 0x02, 0x04, 0x00][..], // empty ticket
            &[0x30, 0x04, 0xaa, 0x02, 0x02, 0x00][..], // ticket not an OCTET STRING
            &[0x30, 0x02, 0xaa, 0x00][..],             // ticket field without contents
            &[0x30, 0x02, 0x02, 0x05][..],             // field longer than the SEQUENCE
            &[0x30, 0x05][..],                         // SEQUENCE longer than the input
            &[0x30, 0x80, 0x00, 0x00][..],             // indefinite length
            &[0x30, 0x85, 1, 0, 0, 0, 0][..],          // length of more than 4 bytes
            &[0x30, 0x82, 0x01][..],                   // truncated long-form length
        ] {
            assert_eq!(ticket_from_session_der(der), None, "{der:02x?}");
        }
    }
}
