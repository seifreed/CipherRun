//! A real TLS 1.0-1.2 session ticket, taken from a full OpenSSL handshake.
//!
//! A server sends NewSessionTicket only after the client's Finished, so a
//! probe that stops at ServerHelloDone never sees one: the ticket has to come
//! from a completed handshake.

use crate::Result;
use openssl::ssl::{
    HandshakeError, SslConnector, SslMethod, SslSessionRef, SslVerifyMode, SslVersion,
};

const SEQUENCE_TAG: u8 = 0x30;
const OCTET_STRING_TAG: u8 = 0x04;
/// `tlsext_tick [10] EXPLICIT OCTET STRING` in OpenSSL's SSL_SESSION encoding.
const TLSEXT_TICK_TAG: u8 = 0xaa;

/// OpenSSL's reason code for a received protocol_version alert:
/// `SSL_AD_REASON_OFFSET` (1000) + `SSL_AD_PROTOCOL_VERSION` (70).
const SSL_R_TLSV1_ALERT_PROTOCOL_VERSION: i32 = 1070;

/// What the full TLS 1.2 handshake yielded.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum TicketSource {
    /// The session ticket the server issued and the cipher suite of the
    /// session it resumes, which the resuming ClientHello must offer.
    Ticket { ticket: Vec<u8>, cipher_suite: u16 },
    /// The handshake completed without a ticket.
    NoTicket,
    /// The server refused TLS 1.2 and lower with a protocol_version alert.
    ProtocolRefused,
}

/// Completes a TLS 1.2 handshake on `stream` and returns the session ticket
/// the server issued, if any.
pub(super) fn full_handshake_ticket(
    stream: std::net::TcpStream,
    hostname: &str,
    use_sni: bool,
) -> Result<TicketSource> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // Certificate validity does not affect ticket handling; a verifying
    // connector would leave bad-certificate hosts untested.
    builder.set_verify(SslVerifyMode::NONE);
    // Offer every suite at security level 0, so a server with only legacy suites or a
    // 1024-bit DH group is not left untested by OpenSSL's local policy.
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
    // Ticketbleed is an RFC 5077 (TLS 1.2) ticket bug.
    builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    let ssl_stream = match builder
        .build()
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)
    {
        Ok(ssl_stream) => ssl_stream,
        Err(error) if is_protocol_version_refusal(&error) => {
            return Ok(TicketSource::ProtocolRefused);
        }
        Err(error) => return Err(error.into()),
    };
    let ssl = ssl_stream.ssl();
    let der = ssl.session().map(SslSessionRef::to_der).transpose()?;
    let ticket = der.as_deref().and_then(ticket_from_session_der);
    Ok(match (ticket, ssl.current_cipher()) {
        (Some(ticket), Some(cipher)) => TicketSource::Ticket {
            ticket,
            cipher_suite: u16::from_be_bytes(cipher.protocol_id()),
        },
        _ => TicketSource::NoTicket,
    })
}

/// Whether the handshake failed on a protocol_version alert from the server.
fn is_protocol_version_refusal(error: &HandshakeError<std::net::TcpStream>) -> bool {
    let HandshakeError::Failure(stream) = error else {
        return false;
    };
    stream.error().ssl_error().is_some_and(|stack| {
        stack
            .errors()
            .iter()
            .any(|error| error.reason_code() == SSL_R_TLSV1_ALERT_PROTOCOL_VERSION)
    })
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

    /// Runs the full handshake against a server that answers the ClientHello
    /// with a fatal alert of `description`.
    fn handshake_against_alert(description: u8) -> Result<TicketSource> {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = vec![0u8; 4096];
            let _ = stream.read(&mut hello).unwrap();
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description])
                .unwrap();
        });
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let result = full_handshake_ticket(stream, "localhost", true);
        server.join().unwrap();
        result
    }

    #[test]
    fn protocol_version_alert_is_a_refusal_and_other_alerts_are_errors() {
        assert_eq!(
            handshake_against_alert(70).expect("refusal is a result"),
            TicketSource::ProtocolRefused
        );
        assert!(handshake_against_alert(40).is_err());
    }

    #[test]
    fn legacy_cipher_only_server_issues_its_ticket() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            SslVersion::TLS1_2,
            "AECDH-AES128-SHA",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut tls = acceptor.accept(socket).unwrap();
            let mut buf = [0u8; 1];
            let _ = std::io::Read::read(&mut tls, &mut buf);
        });
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let result = full_handshake_ticket(stream, "localhost", true).unwrap();
        server.join().unwrap();
        // AECDH-AES128-SHA: the session's suite, for the resuming hello.
        assert!(
            matches!(
                result,
                TicketSource::Ticket {
                    cipher_suite: 0xc018,
                    ..
                }
            ),
            "{result:?}"
        );
    }

    #[test]
    fn setup_failures_are_not_refusals() {
        let error =
            HandshakeError::<std::net::TcpStream>::SetupFailure(openssl::error::ErrorStack::get());

        assert!(!is_protocol_version_refusal(&error));
    }
}
