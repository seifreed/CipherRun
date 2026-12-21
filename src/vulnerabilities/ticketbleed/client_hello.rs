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

/// TLS 1.2 vulnerability-testing builder carrying `sni` when there is one.
fn builder_with_sni(sni: Option<&str>) -> Result<ClientHelloBuilder> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.for_vulnerability_testing();
    if let Some(host) = sni {
        builder.add_sni(host)?;
    }
    Ok(builder)
}

pub(super) fn with_empty_session_ticket(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = builder_with_sni(sni)?;
    builder.add_session_ticket();
    builder.build()
}

pub(super) fn with_received_ticket(
    server_response: &[u8],
    extract_ticket: impl FnOnce(&[u8]) -> Result<Option<Vec<u8>>>,
    sni: Option<&str>,
) -> Result<Vec<u8>> {
    with_ticket_result(extract_ticket(server_response), sni)
}

fn with_ticket_result(ticket: Result<Option<Vec<u8>>>, sni: Option<&str>) -> Result<Vec<u8>> {
    let ticket = ticket?;
    let mut builder = builder_with_sni(sni)?;

    if let Some(ticket_data) = ticket {
        builder.add_session_ticket_with_data(&ticket_data);
        builder.set_session_id(&SESSION_ID_MARKER);
    } else {
        builder.add_session_ticket();
    }

    builder.build()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{SESSION_ID_MARKER, with_empty_session_ticket, with_received_ticket};

    #[test]
    fn empty_session_ticket_client_hello_contains_ticket_extension() {
        let hello = with_empty_session_ticket(None).expect("ClientHello should build");

        assert!(hello.windows(2).any(|window| window == [0x00, 0x23]));
    }

    #[test]
    fn received_ticket_is_reused_with_marker_session_id() {
        let ticket = [0x12, 0x34, 0x56];
        let hello = with_received_ticket(b"server response", |_| Ok(Some(ticket.to_vec())), None)
            .expect("ClientHello should build");

        assert!(
            hello
                .windows(SESSION_ID_MARKER.len())
                .any(|w| w == SESSION_ID_MARKER)
        );
        assert!(hello.windows(ticket.len()).any(|w| w == ticket));
    }

    #[test]
    fn missing_ticket_uses_empty_ticket_extension() {
        let hello = with_received_ticket(b"server response", |_| Ok(None), None)
            .expect("ClientHello should build");

        assert!(
            !hello
                .windows(SESSION_ID_MARKER.len())
                .any(|w| w == SESSION_ID_MARKER)
        );
        assert!(hello.windows(2).any(|w| w == [0x00, 0x23]));
    }

    #[test]
    fn ticket_extraction_error_is_propagated() {
        let error = with_received_ticket(
            b"server response",
            |_| {
                Err(crate::TlsError::ParseError {
                    message: "malformed ticket".to_string(),
                })
            },
            None,
        )
        .expect_err("ticket extraction errors must be returned");

        assert!(error.to_string().contains("malformed ticket"));
    }

    #[test]
    fn oversized_received_ticket_build_error_is_propagated() {
        let ticket = vec![0; u16::MAX as usize + 1];
        let result = with_received_ticket(b"server response", |_| Ok(Some(ticket)), None);

        assert!(result.is_err(), "oversized ticket data must be rejected");
    }

    #[test]
    fn both_hellos_carry_the_requested_sni() {
        use crate::vulnerabilities::test_support::client_hello_sni;

        let first = with_empty_session_ticket(Some("vhost.example.test"))
            .expect("ClientHello should build");
        let resumption = with_received_ticket(
            b"server response",
            |_| Ok(Some(vec![1, 2, 3])),
            Some("vhost.example.test"),
        )
        .expect("ClientHello should build");
        for hello in [first, resumption] {
            assert_eq!(
                client_hello_sni(&hello).as_deref(),
                Some("vhost.example.test")
            );
        }
        assert_eq!(
            client_hello_sni(&with_empty_session_ticket(None).expect("ClientHello should build")),
            None
        );
        assert!(with_empty_session_ticket(Some(&"a".repeat(70_000))).is_err());
    }
}
