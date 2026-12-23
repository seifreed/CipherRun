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
}

impl HeartbleedResult {
    pub(super) fn aggregate_clean(any_tested: bool) -> Self {
        Self {
            vulnerable: false,
            bytes_received: 0,
            bytes_sent: 3,
            details: if any_tested {
                "Not vulnerable - No memory leak detected across TLS 1.0/1.1/1.2".to_string()
            } else {
                "Unable to test - No TLS protocol connection succeeded (inconclusive)".to_string()
            },
            tested: any_tested,
            protocol_refused: false,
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
        }
    }

    pub(super) fn protocol_refused() -> Self {
        Self {
            protocol_refused: true,
            ..Self::untested("Server refused the probed protocol version", 0, 0)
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

    pub(super) fn unexpected_server_hello(bytes_received: usize) -> Self {
        Self::untested(
            "Unable to test - unexpected TLS response while probing heartbeat extension",
            bytes_received,
            0,
        )
    }

    pub(super) fn heartbeat_not_supported() -> Self {
        Self {
            vulnerable: false,
            bytes_received: 0,
            bytes_sent: 0,
            details: "Heartbeat extension not supported by server".to_string(),
            tested: true,
            protocol_refused: false,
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
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_clean_preserves_inconclusive_when_no_protocol_was_tested() {
        let result = HeartbleedResult::aggregate_clean(false);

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
        let clean = HeartbleedResult::aggregate_clean(true);
        assert!(clean.tested);
        assert_eq!(clean.bytes_sent, 3);
        assert!(clean.details.contains("No memory leak detected"));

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
                HeartbleedResult::unexpected_server_hello(5),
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
