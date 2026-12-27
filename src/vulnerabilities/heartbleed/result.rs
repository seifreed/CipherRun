/// Heartbleed detection result with detailed information.
#[derive(Debug, Clone)]
pub struct HeartbleedResult {
    pub vulnerable: bool,
    pub bytes_received: usize,
    pub bytes_sent: usize,
    pub details: String,
    /// Whether the test was actually performed (false if connection/parsing failed)
    pub tested: bool,
    /// Whether the server refused the probed protocol version with a
    /// protocol_version alert.
    pub protocol_refused: bool,
    /// Whether the server answered the ClientHello without a ServerHello
    /// (any alert, a close, or a reset it sends itself): it does not take
    /// that hello, so the protocol leaves nothing to test.
    pub(super) declined: bool,
    /// The version the server's ServerHello negotiated, when one answered.
    pub(super) negotiated: Option<crate::protocols::Protocol>,
}

impl HeartbleedResult {
    /// The verdict after TLS 1.0-1.2 showed no leak: not vulnerable only
    /// when every protocol the server takes was tested; `failed` lists the
    /// protocols whose probe failed (a timeout, a connection failure, an
    /// unreadable answer), which may hide a leak.
    /// `answered` lists the versions the server negotiated in the tested
    /// probes (an SSL 3.0-only server answers every TLS hello in SSL 3.0).
    pub(super) fn aggregate_clean(
        any_tested: bool,
        failed: &[crate::protocols::Protocol],
        answered: &[crate::protocols::Protocol],
    ) -> Self {
        let names = |protocols: &[crate::protocols::Protocol]| {
            protocols
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let tested = any_tested && failed.is_empty();
        Self {
            vulnerable: false,
            bytes_received: 0,
            bytes_sent: 3,
            details: if tested {
                format!(
                    "Not vulnerable - No memory leak detected over {}",
                    names(answered)
                )
            } else if any_tested {
                format!(
                    "Unable to test {} - the probe failed (inconclusive); no memory leak over the protocols tested",
                    names(failed)
                )
            } else {
                "Unable to test - No TLS protocol connection succeeded (inconclusive)".to_string()
            },
            tested,
            protocol_refused: false,
            declined: false,
            negotiated: None,
        }
    }

    /// The server refused TLS 1.0, 1.1 and 1.2 alike (a TLS 1.3-only
    /// server), so no TLS 1.2-and-lower heartbeat can reach it; testssl.sh
    /// and SSL Labs report such servers as not vulnerable.
    pub(super) fn tls12_and_lower_refused() -> Self {
        Self {
            vulnerable: false,
            bytes_received: 0,
            bytes_sent: 0,
            details: "Not vulnerable - server refuses TLS 1.2 and lower (protocol_version alert)"
                .to_string(),
            tested: true,
            protocol_refused: true,
            declined: true,
            negotiated: None,
        }
    }

    pub(super) fn protocol_refused() -> Self {
        Self {
            protocol_refused: true,
            declined: true,
            ..Self::untested("Server refused the probed protocol version", 0, 0)
        }
    }

    /// The server closed or reset (itself) the connection on the
    /// ClientHello instead of answering it.
    pub(super) fn hello_declined() -> Self {
        Self {
            declined: true,
            ..Self::untested(
                "Server closed or reset the connection on the ClientHello (no ServerHello)",
                0,
                0,
            )
        }
    }

    pub(super) fn connection_failed() -> Self {
        Self::untested(
            "Connection failed - Vulnerability status UNKNOWN (unable to test)",
            0,
            0,
        )
    }

    pub(super) fn server_hello_timeout() -> Self {
        Self::untested("ServerHello timeout or empty response", 0, 0)
    }

    /// A reply that is no ServerHello; an alert declines the hello.
    pub(super) fn unexpected_server_hello(response: &[u8]) -> Self {
        Self {
            declined: response.first() == Some(&crate::constants::CONTENT_TYPE_ALERT),
            ..Self::untested(
                "Unable to test - unexpected TLS response while probing heartbeat extension",
                response.len(),
                0,
            )
        }
    }

    pub(super) fn heartbeat_not_supported() -> Self {
        Self {
            vulnerable: false,
            bytes_received: 0,
            bytes_sent: 0,
            details: "Heartbeat extension not supported by server".to_string(),
            tested: true,
            protocol_refused: false,
            declined: false,
            negotiated: None,
        }
    }

    pub(super) fn malformed_server_hello(error: crate::TlsError) -> Self {
        Self::untested(
            format!("Unable to test - malformed ServerHello: {}", error),
            0,
            0,
        )
    }

    /// The server negotiated the heartbeat extension but did not answer the
    /// oversized request. RFC 6520 requires such a message to be discarded
    /// silently, which is what patched implementations do; a vulnerable one
    /// answers immediately with leaked memory. sslscan and testssl.sh report
    /// this outcome as not vulnerable.
    pub(super) fn heartbeat_timeout(bytes_sent: usize) -> Self {
        Self {
            vulnerable: false,
            bytes_received: 0,
            bytes_sent,
            details: "Not vulnerable - server silently discarded the oversized heartbeat request \
                (RFC 6520)"
                .to_string(),
            tested: true,
            protocol_refused: false,
            declined: false,
            negotiated: None,
        }
    }

    pub(super) fn heartbeat_connection_error(bytes_sent: usize) -> Self {
        Self::untested(
            "Connection error during heartbeat test - server may have closed connection",
            0,
            bytes_sent,
        )
    }

    fn untested(details: impl Into<String>, bytes_received: usize, bytes_sent: usize) -> Self {
        Self {
            vulnerable: false,
            bytes_received,
            bytes_sent,
            details: details.into(),
            tested: false,
            protocol_refused: false,
            declined: false,
            negotiated: None,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_clean_preserves_inconclusive_when_no_protocol_was_tested() {
        let result = HeartbleedResult::aggregate_clean(false, &[], &[]);

        assert!(!result.vulnerable);
        assert!(!result.tested);
        assert!(result.details.contains("Unable to test"));
    }

    #[test]
    fn heartbeat_not_supported_is_a_completed_clean_test() {
        let result = HeartbleedResult::heartbeat_not_supported();

        assert!(!result.vulnerable);
        assert!(result.tested);
        assert!(result.details.contains("not supported"));
    }

    #[test]
    fn silent_heartbeat_discard_is_a_completed_clean_test() {
        let result = HeartbleedResult::heartbeat_timeout(7);

        assert!(!result.vulnerable);
        assert!(result.tested);
        assert_eq!(result.bytes_sent, 7);
        assert!(result.details.contains("silently discarded"));
    }

    #[test]
    fn failure_constructors_preserve_diagnostics_and_byte_counts() {
        let clean = HeartbleedResult::aggregate_clean(
            true,
            &[],
            &[
                crate::protocols::Protocol::TLS10,
                crate::protocols::Protocol::TLS12,
            ],
        );
        assert!(clean.tested);
        assert_eq!(clean.bytes_sent, 3);
        assert_eq!(
            clean.details,
            "Not vulnerable - No memory leak detected over TLS 1.0, TLS 1.2"
        );

        let cases = [
            (
                HeartbleedResult::connection_failed(),
                "Connection failed",
                0,
                0,
            ),
            (
                HeartbleedResult::server_hello_timeout(),
                "ServerHello timeout",
                0,
                0,
            ),
            (
                HeartbleedResult::unexpected_server_hello(&[0x16; 5]),
                "unexpected TLS response",
                5,
                0,
            ),
            (
                HeartbleedResult::malformed_server_hello(crate::TlsError::ParseError {
                    message: "truncated handshake".to_string(),
                }),
                "truncated handshake",
                0,
                0,
            ),
            (
                HeartbleedResult::heartbeat_connection_error(9),
                "Connection error",
                0,
                9,
            ),
        ];

        for (result, expected_detail, received, sent) in cases {
            assert!(!result.vulnerable);
            assert!(!result.tested);
            assert_eq!(result.bytes_received, received);
            assert_eq!(result.bytes_sent, sent);
            assert!(result.details.contains(expected_detail));
        }
    }
}
