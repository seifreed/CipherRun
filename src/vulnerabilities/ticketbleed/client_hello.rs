use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;

/// Distinctive 16-byte Session ID sent in the resumption ClientHello.
///
/// A Ticketbleed-vulnerable F5 BIG-IP echoes a full 32-byte Session ID in its
/// ServerHello, beginning with this marker and padding the remainder with
/// uninitialized memory.
pub(super) const SESSION_ID_MARKER: [u8; 16] = [
    0xca, 0xfe, 0xba, 0xbe, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

/// Groups and signature schemes ECDHE and ECDSA servers need to answer.
const SUPPORTED_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018];
const SIGNATURE_ALGORITHMS: &[(u8, u8)] = &[
    (0x04, 0x03),
    (0x05, 0x03),
    (0x08, 0x04),
    (0x08, 0x05),
    (0x04, 0x01),
    (0x05, 0x01),
];

/// ClientHello offering TLS 1.2, the broad probe suites and an empty session
/// ticket, so the server answers with its highest protocol and, if it will
/// issue a ticket, an empty SessionTicket extension (RFC 5077 §3.2).
pub(super) fn announcing_ticket(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(crate::protocols::handshake::BROAD_PROBE_CIPHERS);
    if let Some(host) = sni {
        builder.add_sni(host)?;
    }
    builder.add_supported_groups(SUPPORTED_GROUPS)?;
    builder.add_ec_point_formats();
    builder.add_signature_algorithms(SIGNATURE_ALGORITHMS)?;
    builder.add_renegotiation_info();
    builder.add_session_ticket();
    builder.build()
}

/// TLS 1.2 ClientHello resuming `ticket` with the 16-byte marker Session ID.
///
/// It offers `cipher_suite`, the suite of the session the ticket resumes,
/// first (a server resumes a session only when the client offers its suite,
/// RFC 5246 section 7.4.1.2), then the broad probe suites, and
/// extended_master_secret, without which a server must not resume a session
/// that used it (RFC 7627): only a resumed ticket reaches the vulnerable code.
pub(super) fn resuming_ticket(
    ticket: &[u8],
    cipher_suite: u16,
    sni: Option<&str>,
) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_cipher(cipher_suite);
    for suite in crate::protocols::handshake::BROAD_PROBE_CIPHERS {
        if *suite != cipher_suite {
            builder.add_cipher(*suite);
        }
    }
    if let Some(host) = sni {
        builder.add_sni(host)?;
    }
    builder.add_supported_groups(SUPPORTED_GROUPS)?;
    builder.add_ec_point_formats();
    builder.add_signature_algorithms(SIGNATURE_ALGORITHMS)?;
    builder.add_extended_master_secret();
    builder.add_renegotiation_info();
    builder.add_session_ticket_with_data(ticket);
    builder.set_session_id(&SESSION_ID_MARKER);
    builder.build()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{SESSION_ID_MARKER, resuming_ticket};

    #[test]
    fn resumption_hello_carries_ticket_marker_and_sni() {
        let ticket = [0x12, 0x34, 0x56, 0x78];
        let hello = resuming_ticket(&ticket, 0xc028, Some("example.com"))
            .expect("ClientHello should build");

        // Session ID: length 16 then the marker, right after the random.
        assert_eq!(hello[43], 16);
        assert_eq!(&hello[44..60], &SESSION_ID_MARKER);
        // session_ticket extension (0x0023) carrying the ticket.
        assert!(
            hello
                .windows(8)
                .any(|w| w == [0x00, 0x23, 0x00, 0x04, 0x12, 0x34, 0x56, 0x78])
        );
        assert!(hello.windows(11).any(|w| w == b"example.com"));
        // extended_master_secret (0x0017).
        assert!(hello.windows(4).any(|w| w == [0x00, 0x17, 0x00, 0x00]));
    }

    #[test]
    fn resumption_hello_without_sni_omits_server_name() {
        let hello = resuming_ticket(&[0x01], 0xc02f, None).expect("ClientHello should build");

        assert!(!hello.windows(4).any(|w| w == [0x00, 0x00, 0x00, 0x10]));
    }
}
