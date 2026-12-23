// LDAP STARTTLS Negotiator

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use crate::Result;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Most characters of a server diagnosticMessage quoted in an error.
const MAX_DIAGNOSTIC_CHARS: usize = 200;

/// LDAPResult resultCode names (RFC 4511 section 4.1.9).
const RESULT_CODE_NAMES: &[(u8, &str)] = &[
    (0, "success"),
    (1, "operationsError"),
    (2, "protocolError"),
    (3, "timeLimitExceeded"),
    (4, "sizeLimitExceeded"),
    (5, "compareFalse"),
    (6, "compareTrue"),
    (7, "authMethodNotSupported"),
    (8, "strongerAuthRequired"),
    (10, "referral"),
    (11, "adminLimitExceeded"),
    (12, "unavailableCriticalExtension"),
    (13, "confidentialityRequired"),
    (14, "saslBindInProgress"),
    (16, "noSuchAttribute"),
    (17, "undefinedAttributeType"),
    (18, "inappropriateMatching"),
    (19, "constraintViolation"),
    (20, "attributeOrValueExists"),
    (21, "invalidAttributeSyntax"),
    (32, "noSuchObject"),
    (33, "aliasProblem"),
    (34, "invalidDNSyntax"),
    (36, "aliasDereferencingProblem"),
    (48, "inappropriateAuthentication"),
    (49, "invalidCredentials"),
    (50, "insufficientAccessRights"),
    (51, "busy"),
    (52, "unavailable"),
    (53, "unwillingToPerform"),
    (54, "loopDetect"),
    (64, "namingViolation"),
    (65, "objectClassViolation"),
    (66, "notAllowedOnNonLeaf"),
    (67, "notAllowedOnRDN"),
    (68, "entryAlreadyExists"),
    (69, "objectClassModsProhibited"),
    (71, "affectsMultipleDSAs"),
    (80, "other"),
];

/// responseName of the Notice of Disconnection (RFC 4511 section 4.4.1).
const NOTICE_OF_DISCONNECTION_OID: &[u8] = b"1.3.6.1.4.1.1466.20036";

/// The resultCode and diagnosticMessage of a StartTLS ExtendedResponse.
#[derive(Debug, PartialEq, Eq)]
struct LdapResult {
    code: u8,
    diagnostic: Vec<u8>,
    /// `Some(responseName)` when the response is an unsolicited notification
    /// (messageID 0, RFC 4511 section 4.4) rather than the StartTLS answer;
    /// empty when the notification carries no responseName.
    unsolicited: Option<Vec<u8>>,
}

impl LdapResult {
    /// How the server ended the exchange, as quoted in errors.
    fn failure(&self) -> String {
        match self.unsolicited.as_deref() {
            None => self.refusal(),
            Some(NOTICE_OF_DISCONNECTION_OID) => format!(
                "server sent a Notice of Disconnection with {}",
                self.result_text()
            ),
            Some(name) => format!(
                "server sent an unsolicited notification ({}) with {}",
                super::response::reply_for_display(&String::from_utf8_lossy(name)),
                self.result_text()
            ),
        }
    }

    /// The refusal as quoted in errors: code, RFC 4511 name and the server's
    /// diagnosticMessage without control characters, truncated.
    fn refusal(&self) -> String {
        format!("StartTLS refused with {}", self.result_text())
    }

    fn result_text(&self) -> String {
        let name = RESULT_CODE_NAMES
            .iter()
            .find(|(code, _)| *code == self.code)
            .map_or("unknown", |(_, name)| name);
        let text = String::from_utf8_lossy(&self.diagnostic);
        let mut diagnostic: String = text.chars().take(MAX_DIAGNOSTIC_CHARS).collect();
        if text.chars().count() > MAX_DIAGNOSTIC_CHARS {
            diagnostic.push_str("...");
        }
        let diagnostic = super::response::reply_for_display(&diagnostic);
        if diagnostic.is_empty() {
            format!("resultCode {} ({name})", self.code)
        } else {
            format!("resultCode {} ({name}): {diagnostic}", self.code)
        }
    }
}

/// LDAP STARTTLS negotiator
#[derive(Default)]
pub struct LdapNegotiator;

impl LdapNegotiator {
    pub fn new() -> Self {
        Self
    }

    /// Create LDAP StartTLS extended request
    fn create_starttls_request() -> Vec<u8> {
        // LDAP StartTLS Extended Request
        // OID: 1.3.6.1.4.1.1466.20037 (STARTTLS)

        // Simplified LDAP BER encoding for StartTLS request
        // Sequence, messageID=1, ExtendedRequest with StartTLS OID
        vec![
            0x30, 0x1d, // SEQUENCE, length 29
            0x02, 0x01, 0x01, // INTEGER messageID = 1
            0x77, 0x18, // ExtendedRequest [23], length 24
            0x80, 0x16, // requestName [0] (OID), length 22
            // OID 1.3.6.1.4.1.1466.20037
            0x31, 0x2e, 0x33, 0x2e, 0x36, 0x2e, 0x31, 0x2e, 0x34, 0x2e, 0x31, 0x2e, 0x31, 0x34,
            0x36, 0x36, 0x2e, 0x32, 0x30, 0x30, 0x33, 0x37,
        ]
    }

    fn read_ber_length(
        bytes: &[u8],
        offset: usize,
        context: &str,
    ) -> Result<Option<(usize, usize)>> {
        let Some(&first) = bytes.get(offset) else {
            return Ok(None);
        };

        if first & 0x80 == 0 {
            return Ok(Some((first as usize, 1)));
        }

        let len_bytes = (first & 0x7f) as usize;
        if len_bytes == 0 {
            return Err(crate::error::TlsError::ParseError {
                message: format!("{context} uses indefinite length"),
            });
        }

        let end = offset + 1 + len_bytes;
        let Some(length_bytes) = bytes.get(offset + 1..end) else {
            return Ok(None);
        };

        let mut len = 0usize;
        for &byte in length_bytes {
            len = len
                .checked_mul(256)
                .and_then(|value| value.checked_add(byte as usize))
                .ok_or_else(|| crate::error::TlsError::ParseError {
                    message: format!("{context} length overflow"),
                })?;
        }

        Ok(Some((len, 1 + len_bytes)))
    }

    fn parse_starttls_response(bytes: &[u8]) -> Result<Option<LdapResult>> {
        if bytes.len() < 2 {
            return Ok(None);
        }

        if bytes[0] != 0x30 {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response is not a sequence".to_string(),
            });
        }

        // A long-form length whose bytes have not all arrived yet is incomplete.
        let Some((seq_len, seq_len_bytes)) =
            Self::read_ber_length(bytes, 1, "LDAP sequence length")?
        else {
            return Ok(None);
        };
        let content_start = 1 + seq_len_bytes;
        let seq_end = content_start.checked_add(seq_len).ok_or_else(|| {
            crate::error::TlsError::ParseError {
                message: "LDAP sequence length overflow".to_string(),
            }
        })?;

        if bytes.len() < seq_end {
            return Ok(None);
        }
        if bytes.len() > seq_end {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response contains trailing bytes".to_string(),
            });
        }

        let mut offset = content_start;
        if bytes.get(offset) != Some(&0x02) {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response is missing messageID".to_string(),
            });
        }
        offset += 1;

        let Some((msg_len, msg_len_bytes)) =
            Self::read_ber_length(bytes, offset, "LDAP messageID length")?
        else {
            return Ok(None);
        };
        if msg_len == 0 {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP messageID has zero length".to_string(),
            });
        }
        offset += msg_len_bytes;
        let msg_start = offset;
        offset = offset
            .checked_add(msg_len)
            .ok_or_else(|| crate::error::TlsError::ParseError {
                message: "LDAP messageID length overflow".to_string(),
            })?;
        if offset > seq_end {
            return Ok(None);
        }
        // messageID 0 is reserved for unsolicited notifications such as the
        // Notice of Disconnection (RFC 4511 sections 4.1.1.1 and 4.4).
        let unsolicited = bytes.get(msg_start..offset) == Some(&[0x00]);
        if !unsolicited && bytes.get(msg_start..offset) != Some(&[0x01]) {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response messageID does not match request".to_string(),
            });
        }

        if bytes.get(offset) != Some(&0x78) {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response is not an extended response".to_string(),
            });
        }
        offset += 1;

        let Some((ext_len, ext_len_bytes)) =
            Self::read_ber_length(bytes, offset, "LDAP extended response length")?
        else {
            return Ok(None);
        };
        offset += ext_len_bytes;
        let ext_end =
            offset
                .checked_add(ext_len)
                .ok_or_else(|| crate::error::TlsError::ParseError {
                    message: "LDAP extended response length overflow".to_string(),
                })?;
        if ext_end > seq_end {
            return Ok(None);
        }

        if bytes.get(offset) != Some(&0x0a) {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response is missing resultCode".to_string(),
            });
        }
        offset += 1;

        let Some((result_len, result_len_bytes)) =
            Self::read_ber_length(bytes, offset, "LDAP resultCode length")?
        else {
            return Ok(None);
        };
        if result_len == 0 {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP resultCode has zero length".to_string(),
            });
        }
        if result_len != 1 {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP resultCode length must be 1".to_string(),
            });
        }
        offset += result_len_bytes;
        let result_end = offset + result_len;
        if result_end > ext_end {
            return Ok(None);
        }
        let result_code = bytes[offset];
        offset = result_end;

        if bytes.get(offset) != Some(&0x04) {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response is missing matchedDN".to_string(),
            });
        }
        offset += 1;

        let Some((dn_len, dn_len_bytes)) =
            Self::read_ber_length(bytes, offset, "LDAP matchedDN length")?
        else {
            return Ok(None);
        };
        offset += dn_len_bytes;
        offset = offset
            .checked_add(dn_len)
            .ok_or_else(|| crate::error::TlsError::ParseError {
                message: "LDAP matchedDN length overflow".to_string(),
            })?;
        if offset > ext_end {
            return Ok(None);
        }

        if bytes.get(offset) != Some(&0x04) {
            return Err(crate::error::TlsError::ParseError {
                message: "LDAP STARTTLS response is missing diagnosticMessage".to_string(),
            });
        }
        offset += 1;

        let Some((diag_len, diag_len_bytes)) =
            Self::read_ber_length(bytes, offset, "LDAP diagnosticMessage length")?
        else {
            return Ok(None);
        };
        offset += diag_len_bytes;
        let diag_start = offset;
        offset =
            offset
                .checked_add(diag_len)
                .ok_or_else(|| crate::error::TlsError::ParseError {
                    message: "LDAP diagnosticMessage length overflow".to_string(),
                })?;
        if offset > ext_end {
            return Ok(None);
        }
        let diagnostic = bytes[diag_start..offset].to_vec();

        let unsolicited = if unsolicited {
            Some(Self::parse_response_name(&bytes[offset..ext_end])?)
        } else {
            None
        };
        Ok(Some(LdapResult {
            code: result_code,
            diagnostic,
            unsolicited,
        }))
    }

    /// The responseName [10] of an ExtendedResponse, from the fields after
    /// diagnosticMessage (an optional referral [3] comes first); empty when
    /// the response has none.
    fn parse_response_name(fields: &[u8]) -> Result<Vec<u8>> {
        let mut offset = 0;
        while let Some(&tag) = fields.get(offset) {
            let (len, len_bytes) =
                Self::read_ber_length(fields, offset + 1, "LDAP ExtendedResponse field length")?
                    .ok_or_else(|| crate::error::TlsError::ParseError {
                        message: "LDAP ExtendedResponse field is truncated".to_string(),
                    })?;
            let start = offset + 1 + len_bytes;
            let value = start
                .checked_add(len)
                .and_then(|end| fields.get(start..end))
                .ok_or_else(|| crate::error::TlsError::ParseError {
                    message: "LDAP ExtendedResponse field is truncated".to_string(),
                })?;
            if tag == 0x8a {
                return Ok(value.to_vec());
            }
            offset = start + len;
        }
        Ok(Vec::new())
    }
}

#[async_trait]
impl StarttlsNegotiator for LdapNegotiator {
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        // Send LDAP StartTLS extended request
        let starttls_request = Self::create_starttls_request();
        stream.write_all(&starttls_request).await?;
        stream.flush().await?;

        let mut response = Vec::with_capacity(64);
        let mut chunk = [0u8; 256];
        const MAX_RESPONSE_LEN: usize = 4096;

        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(crate::error::TlsError::ConnectionClosed {
                    details: "LDAP server closed connection".to_string(),
                });
            }

            response.extend_from_slice(&chunk[..n]);
            if response.len() > MAX_RESPONSE_LEN {
                return Err(crate::error::TlsError::ParseError {
                    message: "LDAP STARTTLS response exceeds maximum length".to_string(),
                });
            }

            match Self::parse_starttls_response(&response)? {
                Some(result) if result.code == 0 && result.unsolicited.is_none() => {
                    return Ok(());
                }
                // RFC 4511 section 4.14.2: a non-zero resultCode refuses
                // StartTLS, and a Notice of Disconnection (section 4.4.1)
                // ends the session; quote why so the cause is diagnosable.
                Some(result) => {
                    return Err(crate::error::TlsError::StarttlsError {
                        protocol: "LDAP".to_string(),
                        details: result.failure(),
                    });
                }
                None => continue,
            }
        }
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::LDAP
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_ldap_negotiator_creation() {
        let negotiator = LdapNegotiator::new();
        assert_eq!(negotiator.protocol(), StarttlsProtocol::LDAP);
    }

    #[test]
    fn test_starttls_request_format() {
        let request = LdapNegotiator::create_starttls_request();
        assert!(!request.is_empty());
        assert_eq!(request[0], 0x30); // SEQUENCE tag
    }

    #[test]
    fn test_starttls_request_contains_oid_tail() {
        let request = LdapNegotiator::create_starttls_request();
        assert!(request.ends_with(&[0x33, 0x37])); // "...20037"
    }

    #[tokio::test]
    async fn test_ldap_negotiate_starttls_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = stream.read(&mut buf).await.unwrap();

            // LDAP ExtendedResponse with resultCode=0 (success), empty matchedDN,
            // and empty diagnosticMessage.
            let response = [
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ];
            stream.write_all(&response).await.unwrap();
            // Ensure all data is sent before the socket is closed
            let _ = stream.flush().await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let negotiator = LdapNegotiator::new();
        negotiator.negotiate_starttls(&mut client).await.unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ldap_negotiate_starttls_rejects_malformed_success_shape() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = stream.read(&mut buf).await.unwrap();

            // This payload had previously been accepted by the fixed-offset check
            // even though the outer tag is wrong.
            let response = [
                0x31, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ];
            stream.write_all(&response).await.unwrap();
            let _ = stream.flush().await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let negotiator = LdapNegotiator::new();
        let result = negotiator.negotiate_starttls(&mut client).await;

        assert!(result.is_err(), "Expected malformed LDAP response to fail");

        server.await.unwrap();
    }

    #[test]
    fn test_ldap_parse_rejects_multi_byte_result_code() {
        let response = [
            0x30, 0x0d, // SEQUENCE, length 13
            0x02, 0x01, 0x01, // messageID = 1
            0x78, 0x08, // ExtendedResponse, length 8
            0x0a, 0x02, 0x00, 0x00, // malformed resultCode length 2
            0x04, 0x00, // matchedDN
            0x04, 0x00, // diagnosticMessage
        ];

        let err = LdapNegotiator::parse_starttls_response(&response)
            .expect_err("multi-byte LDAP resultCode should fail");

        assert!(err.to_string().contains("resultCode length"));
    }

    #[test]
    fn test_ldap_parse_rejects_mismatched_message_id() {
        let response = [
            0x30, 0x0c, // SEQUENCE, length 12
            0x02, 0x01, 0x02, // messageID = 2, but request used 1
            0x78, 0x07, // ExtendedResponse, length 7
            0x0a, 0x01, 0x00, // success
            0x04, 0x00, // matchedDN
            0x04, 0x00, // diagnosticMessage
        ];

        let err = LdapNegotiator::parse_starttls_response(&response)
            .expect_err("mismatched LDAP messageID should fail");

        assert!(err.to_string().contains("messageID"));
    }

    #[test]
    fn test_read_ber_length_handles_short_long_incomplete_and_malformed_values() {
        assert_eq!(
            LdapNegotiator::read_ber_length(&[], 0, "test").unwrap(),
            None
        );
        assert_eq!(
            LdapNegotiator::read_ber_length(&[0x7f], 0, "test").unwrap(),
            Some((127, 1))
        );
        assert_eq!(
            LdapNegotiator::read_ber_length(&[0x82, 0x01], 0, "test").unwrap(),
            None
        );
        assert!(
            LdapNegotiator::read_ber_length(&[0x80], 0, "test")
                .unwrap_err()
                .to_string()
                .contains("indefinite")
        );

        let mut overflow = vec![0x89];
        overflow.extend([0xff; 9]);
        assert!(
            LdapNegotiator::read_ber_length(&overflow, 0, "test")
                .unwrap_err()
                .to_string()
                .contains("overflow")
        );
    }

    #[test]
    fn test_ldap_parser_handles_incomplete_and_rejected_response_shapes() {
        let success = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(LdapNegotiator::parse_starttls_response(&[]).unwrap(), None);
        assert_eq!(
            LdapNegotiator::parse_starttls_response(&success[..1]).unwrap(),
            None
        );
        assert_eq!(
            LdapNegotiator::parse_starttls_response(&success[..success.len() - 1]).unwrap(),
            None
        );
        assert!(
            LdapNegotiator::parse_starttls_response(&[success.as_slice(), &[0]].concat())
                .unwrap_err()
                .to_string()
                .contains("trailing bytes")
        );

        let mut rejected = success;
        rejected[9] = 2;
        assert_eq!(
            LdapNegotiator::parse_starttls_response(&rejected).unwrap(),
            Some(LdapResult {
                code: 2,
                diagnostic: Vec::new(),
                unsolicited: None,
            })
        );

        let cases: &[(&[u8], &str)] = &[
            (&[0x30, 0x02, 0x01, 0x00], "missing messageID"),
            (&[0x30, 0x03, 0x02, 0x00, 0x78], "zero length"),
            (&[0x30, 0x03, 0x02, 0x01, 0x01], "extended response"),
            (
                &[0x30, 0x07, 0x02, 0x01, 0x01, 0x78, 0x02, 0x04, 0x00],
                "missing resultCode",
            ),
        ];
        for (response, expected) in cases {
            let err = LdapNegotiator::parse_starttls_response(response)
                .expect_err("malformed response should fail");
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    #[test]
    fn test_ldap_parser_returns_incomplete_for_truncated_ber_boundaries() {
        let cases: &[&[u8]] = &[
            // Long-form sequence length split across reads (server-controlled).
            &[0x30, 0x82],
            &[0x30, 0x82, 0x00],
            &[0x30, 0x01, 0x02],
            &[0x30, 0x02, 0x02, 0x01],
            &[0x30, 0x04, 0x02, 0x01, 0x01, 0x78],
            &[0x30, 0x05, 0x02, 0x01, 0x01, 0x78, 0x7f],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x78, 0x01, 0x0a],
            &[0x30, 0x07, 0x02, 0x01, 0x01, 0x78, 0x02, 0x0a, 0x01],
            &[
                0x30, 0x09, 0x02, 0x01, 0x01, 0x78, 0x04, 0x0a, 0x01, 0x00, 0x04,
            ],
            &[
                0x30, 0x0a, 0x02, 0x01, 0x01, 0x78, 0x05, 0x0a, 0x01, 0x00, 0x04, 0x01,
            ],
            &[
                0x30, 0x0b, 0x02, 0x01, 0x01, 0x78, 0x06, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04,
            ],
            &[
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x01,
            ],
        ];

        for response in cases {
            let result = LdapNegotiator::parse_starttls_response(response);
            assert!(matches!(&result, Ok(None)), "{response:02x?}: {result:?}");
        }
    }

    #[test]
    fn test_ldap_parser_rejects_matched_dn_and_diagnostic_length_overflow() {
        let mut matched_dn_overflow = vec![
            0x30, 0x12, 0x02, 0x01, 0x01, 0x78, 0x0d, 0x0a, 0x01, 0x00, 0x04, 0x88,
        ];
        matched_dn_overflow.extend([0xff; 8]);
        assert!(
            LdapNegotiator::parse_starttls_response(&matched_dn_overflow)
                .unwrap_err()
                .to_string()
                .contains("matchedDN length overflow")
        );

        let mut diagnostic_overflow = vec![
            0x30, 0x14, 0x02, 0x01, 0x01, 0x78, 0x0f, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x88,
        ];
        diagnostic_overflow.extend([0xff; 8]);
        assert!(
            LdapNegotiator::parse_starttls_response(&diagnostic_overflow)
                .unwrap_err()
                .to_string()
                .contains("diagnosticMessage length overflow")
        );
    }

    #[test]
    fn test_ldap_parser_rejects_length_overflow_and_missing_response_fields() {
        let mut sequence_overflow = vec![0x30, 0x88];
        sequence_overflow.extend([0xff; 8]);
        assert!(
            LdapNegotiator::parse_starttls_response(&sequence_overflow)
                .unwrap_err()
                .to_string()
                .contains("sequence length overflow")
        );

        let mut message_id_overflow = vec![0x30, 0x0a, 0x02, 0x88];
        message_id_overflow.extend([0xff; 8]);
        assert!(
            LdapNegotiator::parse_starttls_response(&message_id_overflow)
                .unwrap_err()
                .to_string()
                .contains("messageID length overflow")
        );

        let mut extended_response_overflow = vec![0x30, 0x0d, 0x02, 0x01, 0x01, 0x78, 0x88];
        extended_response_overflow.extend([0xff; 8]);
        assert!(
            LdapNegotiator::parse_starttls_response(&extended_response_overflow)
                .unwrap_err()
                .to_string()
                .contains("extended response length overflow")
        );

        for (response, reason) in [
            (
                &[
                    0x30, 0x0b, 0x02, 0x01, 0x01, 0x78, 0x06, 0x0a, 0x00, 0x04, 0x00, 0x04, 0x00,
                ][..],
                "resultCode has zero length",
            ),
            (
                &[
                    0x30, 0x0a, 0x02, 0x01, 0x01, 0x78, 0x05, 0x0a, 0x01, 0x00, 0x05, 0x00,
                ][..],
                "missing matchedDN",
            ),
            (
                &[
                    0x30, 0x0a, 0x02, 0x01, 0x01, 0x78, 0x05, 0x0a, 0x01, 0x00, 0x04, 0x00,
                ][..],
                "missing diagnosticMessage",
            ),
        ] {
            let err = LdapNegotiator::parse_starttls_response(response)
                .expect_err("malformed response should be rejected");
            assert!(err.to_string().contains(reason), "{err}");
        }
    }

    #[tokio::test]
    async fn test_ldap_negotiate_starttls_succeeds_with_fragmented_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64];
            let _ = stream.read(&mut buf).await.unwrap();

            let first_half = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x78];
            let second_half = [0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];
            stream.write_all(&first_half).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            stream.write_all(&second_half).await.unwrap();
            let _ = stream.flush().await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let negotiator = LdapNegotiator::new();
        negotiator.negotiate_starttls(&mut client).await.unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ldap_negotiate_starttls_connection_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            // Immediately drop - server closes connection without response
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let negotiator = LdapNegotiator::new();
        let result = negotiator.negotiate_starttls(&mut client).await;

        // Should fail because server closed connection
        assert!(result.is_err(), "Expected error for closed connection");
        let err = result.unwrap_err();
        let err_str = err.to_string();
        // Error could be: "connection reset", "connection closed", "STARTTLS", or "LDAP"
        assert!(
            err_str.contains("closed")
                || err_str.contains("reset")
                || err_str.contains("STARTTLS")
                || err_str.contains("LDAP")
                || err_str.contains("Connection"),
            "Unexpected error message: {}",
            err_str
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ldap_negotiate_starttls_rejects_oversized_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 64];
            let _ = stream.read(&mut request).await.unwrap();
            let mut response = vec![0; 4097];
            response[..4].copy_from_slice(&[0x30, 0x82, 0x10, 0x02]);
            stream.write_all(&response).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = LdapNegotiator::new()
            .negotiate_starttls(&mut client)
            .await
            .expect_err("oversized response should be rejected");
        assert!(err.to_string().contains("exceeds maximum length"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ldap_refusal_reports_result_code_name_and_diagnostic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 64];
            let _ = stream.read(&mut request).await.unwrap();
            // ExtendedResponse resultCode=52 (unavailable), matchedDN "",
            // diagnosticMessage "TLS off\r\n\x1b[2J".
            let diagnostic = b"TLS off\r\n\x1b[2J";
            let mut response = vec![
                0x30,
                0x0c + diagnostic.len() as u8,
                0x02,
                0x01,
                0x01,
                0x78,
                0x07 + diagnostic.len() as u8,
                0x0a,
                0x01,
                52,
                0x04,
                0x00,
                0x04,
                diagnostic.len() as u8,
            ];
            response.extend_from_slice(diagnostic);
            stream.write_all(&response).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = LdapNegotiator::new()
            .negotiate_starttls(&mut client)
            .await
            .expect_err("resultCode 52 must refuse StartTLS")
            .to_string();
        server.await.unwrap();
        assert!(
            err.contains(
                "StartTLS refused with resultCode 52 (unavailable): TLS off\\r\\n\\u{1b}[2J"
            ),
            "{err}"
        );
        assert!(!err.contains(['\r', '\n', '\x1b']), "{err:?}");
    }

    /// An unsolicited ExtendedResponse (messageID 0) with `fields` after
    /// diagnosticMessage.
    fn unsolicited_response(code: u8, diagnostic: &[u8], fields: &[u8]) -> Vec<u8> {
        let mut extended = vec![0x0a, 0x01, code, 0x04, 0x00, 0x04, diagnostic.len() as u8];
        extended.extend_from_slice(diagnostic);
        extended.extend_from_slice(fields);
        let mut message = vec![0x02, 0x01, 0x00, 0x78, extended.len() as u8];
        message.extend_from_slice(&extended);
        let mut response = vec![0x30, message.len() as u8];
        response.extend_from_slice(&message);
        response
    }

    fn response_name(oid: &[u8]) -> Vec<u8> {
        let mut field = vec![0x8a, oid.len() as u8];
        field.extend_from_slice(oid);
        field
    }

    #[tokio::test]
    async fn test_ldap_notice_of_disconnection_is_reported_as_such() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 64];
            let _ = stream.read(&mut request).await.unwrap();
            let notice = unsolicited_response(
                52,
                b"shutting down\r\n\x1b[2J",
                &response_name(NOTICE_OF_DISCONNECTION_OID),
            );
            stream.write_all(&notice).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = LdapNegotiator::new()
            .negotiate_starttls(&mut client)
            .await
            .expect_err("a Notice of Disconnection ends the session")
            .to_string();
        server.await.unwrap();
        assert!(
            err.contains(
                "server sent a Notice of Disconnection with resultCode 52 (unavailable): shutting down\\r\\n\\u{1b}[2J"
            ),
            "{err}"
        );
        assert!(!err.contains("messageID"), "{err}");
        assert!(!err.contains(['\r', '\n', '\x1b']), "{err:?}");
    }

    #[test]
    fn test_ldap_unsolicited_notifications_are_never_a_starttls_success() {
        let referral = [0xa3, 0x02, 0x04, 0x00];
        let other = unsolicited_response(
            0,
            b"",
            &[referral.as_slice(), &response_name(b"1.2\x1b3")].concat(),
        );
        let result = LdapNegotiator::parse_starttls_response(&other)
            .unwrap()
            .expect("complete notification");
        assert_eq!(result.unsolicited.as_deref(), Some(b"1.2\x1b3".as_slice()));
        assert_eq!(
            result.failure(),
            "server sent an unsolicited notification (1.2\\u{1b}3) with resultCode 0 (success)"
        );

        let unnamed = LdapNegotiator::parse_starttls_response(&unsolicited_response(2, b"", &[]))
            .unwrap()
            .expect("complete notification");
        assert_eq!(unnamed.unsolicited.as_deref(), Some(&[][..]));

        for fields in [&[0x8a][..], &[0x8a, 0x05, b'1']] {
            let err =
                LdapNegotiator::parse_starttls_response(&unsolicited_response(2, b"", fields))
                    .expect_err("truncated responseName must fail");
            assert!(err.to_string().contains("field is truncated"), "{err}");
        }
    }

    #[test]
    fn test_ldap_refusal_names_unknown_codes_omits_empty_and_truncates_diagnostics() {
        let unknown = LdapResult {
            code: 99,
            diagnostic: Vec::new(),
            unsolicited: None,
        };
        assert_eq!(
            unknown.refusal(),
            "StartTLS refused with resultCode 99 (unknown)"
        );

        let long = LdapResult {
            code: 1,
            diagnostic: vec![b'x'; MAX_DIAGNOSTIC_CHARS + 50],
            unsolicited: None,
        };
        let refusal = long.refusal();
        assert!(refusal.starts_with("StartTLS refused with resultCode 1 (operationsError): xxx"));
        assert!(refusal.ends_with(&format!("{}...", "x".repeat(10))));
        assert_eq!(refusal.matches('x').count(), MAX_DIAGNOSTIC_CHARS);

        let exact = LdapResult {
            code: 2,
            diagnostic: vec![b'y'; MAX_DIAGNOSTIC_CHARS],
            unsolicited: None,
        };
        assert!(!exact.refusal().ends_with("..."));
        assert!(exact.refusal().contains("(protocolError)"));
    }
}
