use super::{OcspStaplingResult, RevocationChecker, RevocationStatus, parse_x509_der_exact};
use crate::Result;
use crate::certificates::parser::CertificateInfo;
use crate::utils::result_byte_parse;
use tracing::trace;
use x509_parser::prelude::*;

impl RevocationChecker {
    fn slice_range<'a>(
        data: &'a [u8],
        start: usize,
        len: usize,
        context: &str,
    ) -> Result<&'a [u8]> {
        let end = start
            .checked_add(len)
            .ok_or_else(|| crate::TlsError::ParseError {
                message: format!("{context} length overflow"),
            })?;
        data.get(start..end)
            .ok_or_else(|| crate::TlsError::ParseError {
                message: format!("{context} length exceeds available data"),
            })
    }

    /// Check if certificate has OCSP Must-Staple extension
    #[cfg_attr(coverage_nightly, inline(never))]
    pub(crate) fn check_must_staple(&self, cert: &CertificateInfo) -> Result<bool> {
        // Handle empty DER bytes gracefully
        if cert.der_bytes.is_empty() {
            return Ok(false);
        }

        let parsed_cert = parse_x509_der_exact(&cert.der_bytes, "certificate")?;

        // Look for TLS Feature extension (OCSP Must-Staple)
        // OID: 1.3.6.1.5.5.7.1.24
        use x509_parser::der_parser::oid::Oid;
        let tls_feature_oid =
            Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 24]).expect("TLS Feature OID is valid");

        if let Some(ext) = parsed_cert
            .get_extension_unique(&tls_feature_oid)
            .map_err(|error| crate::TlsError::ParseError {
                message: format!("Failed to parse TLS Feature extension: {error}"),
            })?
        {
            // Parse the TLS Feature extension value to check for Must-Staple.
            // The value is ASN.1: SEQUENCE OF INTEGER.
            // Feature ID 5 = status_request (OCSP Must-Staple, RFC 7633).
            // We must verify the extension actually contains feature 5,
            // not just assume any TLS Feature extension means Must-Staple.
            let ext_value = ext.value;
            let (rest, seq) = der_parser::der::parse_der_sequence(ext_value).map_err(|error| {
                crate::TlsError::ParseError {
                    message: format!("Failed to parse TLS Feature extension: {error}"),
                }
            })?;
            if !rest.is_empty() {
                return Err(crate::TlsError::ParseError {
                    message: "Failed to parse TLS Feature extension: trailing bytes".to_string(),
                });
            }
            let items = seq
                .as_sequence()
                .expect("parse_der_sequence returns a sequence");
            for item in items {
                let val = item.as_u64().map_err(|error| crate::TlsError::ParseError {
                    message: format!("Failed to parse TLS Feature extension: {error}"),
                })?;
                if val == 5 {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    /// Check OCSP stapling support by analyzing TLS handshake data
    ///
    /// This function parses the TLS handshake to detect:
    /// 1. status_request extension (0x0005) in ServerHello - indicates server CAN staple
    /// 2. Certificate Status message (type 22) - indicates server DID staple
    ///
    /// # Arguments
    /// * `tls_handshake_data` - Raw bytes from the TLS handshake (ServerHello and subsequent messages)
    ///
    /// # Returns
    /// * `OcspStaplingResult` with detection results
    pub fn check_ocsp_stapling(&self, tls_handshake_data: &[u8]) -> Result<OcspStaplingResult> {
        Ok(self.read_ocsp_stapling(tls_handshake_data)?.0)
    }

    /// [`Self::check_ocsp_stapling`], also returning the stapled OCSPResponse
    /// (DER) of the CertificateStatus message, when well formed.
    pub(crate) fn read_ocsp_stapling<'a>(
        &self,
        tls_handshake_data: &'a [u8],
    ) -> Result<(OcspStaplingResult, Option<&'a [u8]>)> {
        let mut staple = None;
        let mut result = OcspStaplingResult {
            stapling_supported: false,
            stapled_response_present: false,
            stapled_response_valid: None,
            details: String::new(),
        };

        // TLS Handshake message types
        const HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;
        const HANDSHAKE_TYPE_CERTIFICATE_STATUS: u8 = 0x16; // 22 decimal

        // Extension type for status_request (OCSP stapling)
        const EXTENSION_STATUS_REQUEST: u16 = 0x0005;

        // Parse through the handshake data looking for ServerHello
        let mut offset = 0usize;
        while offset + 5 <= tls_handshake_data.len() {
            let header_end = offset + 5;
            // TLS record header: type (1) + version (2) + length (2)
            let record_type =
                result_byte_parse::read_u8_at(tls_handshake_data, offset, "TLS record header")?;
            let record_len_offset = offset + 3;
            let record_len = result_byte_parse::read_u16_at(
                tls_handshake_data,
                record_len_offset,
                "TLS record length",
            )? as usize;
            let record_end = header_end + record_len;

            // Skip non-handshake records by reading their full record header and length
            if record_type != 0x16 {
                // Handshake
                // Read the 5-byte TLS record header to skip the entire record
                if record_end > tls_handshake_data.len() {
                    return Err(crate::TlsError::ParseError {
                        message: "TLS record length exceeds available data".to_string(),
                    });
                }
                offset = record_end;
                continue;
            }

            if record_end > tls_handshake_data.len() {
                return Err(crate::TlsError::ParseError {
                    message: "TLS record length exceeds available data".to_string(),
                });
            }

            let handshake_start = header_end;
            let handshake_end = record_end;
            let handshake_data = Self::slice_range(
                tls_handshake_data,
                handshake_start,
                record_len,
                "TLS handshake record",
            )?;

            // Parse handshake messages within this record
            let mut msg_offset = 0usize;
            while msg_offset + 4 <= handshake_data.len() {
                let msg_body_start = msg_offset + 4;
                let msg_type = result_byte_parse::read_u8_at(
                    handshake_data,
                    msg_offset,
                    "Handshake message type",
                )?;
                let msg_len_offset = msg_offset + 1;
                let msg_len = result_byte_parse::read_u24_at(
                    handshake_data,
                    msg_len_offset,
                    "Handshake message length",
                )?;

                let msg_end = msg_body_start + msg_len;
                if msg_end > handshake_data.len() {
                    return Err(crate::TlsError::ParseError {
                        message: "Handshake message length exceeds available data".to_string(),
                    });
                }

                match msg_type {
                    HANDSHAKE_TYPE_SERVER_HELLO => {
                        // Check for status_request extension in ServerHello
                        let body = Self::slice_range(
                            handshake_data,
                            msg_body_start,
                            msg_len,
                            "ServerHello body",
                        )?;
                        let has_extension =
                            Self::parse_server_hello_extensions(body, EXTENSION_STATUS_REQUEST)?;
                        result.stapling_supported = has_extension;
                        if has_extension {
                            result.details.push_str("Server advertised OCSP stapling support (status_request extension). ");
                        }
                    }
                    HANDSHAKE_TYPE_CERTIFICATE_STATUS => {
                        // Certificate Status message indicates stapled OCSP response
                        result.stapled_response_present = true;
                        result
                            .details
                            .push_str("Stapled OCSP response found (Certificate Status message). ");

                        // Try to validate the response structure
                        // Certificate Status body: status_type (1 byte) + response_length (3 bytes) = 4 bytes minimum
                        // Body starts at msg_offset + 4 (after 4-byte handshake header)
                        if msg_len >= 4 && msg_end <= handshake_data.len() {
                            // Skip status_type (1 byte at msg_offset+4), read response_length (3 bytes at msg_offset+5..8)
                            let response_len_offset = msg_offset + 5;
                            let response_len = result_byte_parse::read_u24_at(
                                handshake_data,
                                response_len_offset,
                                "OCSP response length",
                            )?;

                            // Certificate Status structure: status_type (1 byte) + response_length (3 bytes) + response
                            // Total overhead is 4 bytes, so check response_len + 4 <= msg_len
                            if response_len > 0 && response_len + 4 == msg_len {
                                result.stapled_response_valid = Some(true);
                                staple = handshake_data.get(msg_offset + 8..msg_end);
                                result.details.push_str(&format!(
                                    "OCSP response length: {} bytes. ",
                                    response_len
                                ));
                            } else {
                                result.stapled_response_valid = Some(false);
                                result.details.push_str("Invalid OCSP response structure. ");
                            }
                        }
                    }
                    _ => {
                        #[rustfmt::skip]
                        trace!(event_name = "certificate.ocsp_stapling.message.skipped", message_type = msg_type, reason = "unknown_handshake_message", "Skipping unknown stapling handshake message");
                    }
                }

                msg_offset = msg_end;
            }
            if msg_offset != handshake_data.len() {
                return Err(crate::TlsError::ParseError {
                    message: "Handshake message header truncated".to_string(),
                });
            }

            offset = handshake_end;
        }
        if offset != tls_handshake_data.len() {
            return Err(crate::TlsError::ParseError {
                message: "TLS record header truncated".to_string(),
            });
        }

        // Finalize result
        if result.details.is_empty() {
            result.details = "No OCSP stapling detected in TLS handshake".to_string();
        }

        if result.stapling_supported && !result.stapled_response_present {
            result.details.push_str("(Note: Server supports stapling but did not provide stapled response - may be intentional or first connection)");
        }

        Ok((result, staple))
    }

    /// Verify a stapled OCSP response as a fetched one is verified: signed by
    /// the issuer or a responder it delegated, for the leaf's CertID, and
    /// inside its thisUpdate/nextUpdate window. Records the verdict in
    /// `stapling` (unverifiable without the issuer) and returns the status
    /// the staple proves, `Good` or `Revoked`. A staple that fails these
    /// checks proves nothing: clients reject it (Firefox hard-fails).
    pub(crate) fn verify_staple(
        &self,
        stapling: &mut OcspStaplingResult,
        response: &[u8],
        leaf: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
    ) -> Option<RevocationStatus> {
        let Some(issuer) = issuer else {
            stapling.stapled_response_valid = None;
            stapling
                .details
                .push_str("Stapled response not verified: the issuer certificate is unavailable. ");
            return None;
        };
        let (valid, proven, note) = match self.parse_ocsp_response(response, leaf, Some(issuer)) {
            Ok(status @ RevocationStatus::Good) => (
                true,
                Some(status),
                "verified, certificate status good".to_string(),
            ),
            Ok(status @ RevocationStatus::Revoked) => (
                true,
                Some(status),
                "verified, certificate status REVOKED".to_string(),
            ),
            Ok(RevocationStatus::Unknown) => (
                false,
                None,
                "carries no good or revoked status for this certificate".to_string(),
            ),
            Ok(_) => (
                false,
                None,
                "failed verification (responder signature or validity window)".to_string(),
            ),
            Err(error) => (false, None, format!("is unreadable ({error})")),
        };
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.ocsp_stapling.verified", valid, status = ?proven, "Stapled OCSP response checked");
        stapling.stapled_response_valid = Some(valid);
        stapling
            .details
            .push_str(&format!("Stapled OCSP response {note}. "));
        proven
    }

    /// Judge the OCSP response an OpenSSL handshake that requested stapling
    /// (status_request) received. TLS 1.3 servers staple inside the encrypted
    /// Certificate message, where `check_ocsp_stapling` cannot see it; a
    /// server only answers status_request there when it staples, so an
    /// absent response is no stapling.
    pub(crate) fn check_stapled_response(&self, staple: Option<&[u8]>) -> OcspStaplingResult {
        match staple {
            Some(response) => OcspStaplingResult {
                stapling_supported: true,
                stapled_response_present: true,
                stapled_response_valid: Some(!response.is_empty()),
                details: format!(
                    "Stapled OCSP response found (status_request answered in an encrypted handshake). OCSP response length: {} bytes. ",
                    response.len()
                ),
            },
            None => OcspStaplingResult {
                stapling_supported: false,
                stapled_response_present: false,
                stapled_response_valid: None,
                details: "No OCSP stapling detected in TLS handshake".to_string(),
            },
        }
    }

    /// Parse ServerHello to find specific extension
    fn parse_server_hello_extensions(server_hello: &[u8], extension_type: u16) -> Result<bool> {
        // ServerHello structure: version (2) + random (32) + session_id_len (1) +
        // session_id (variable) + cipher_suites_len (2) + cipher_suites (variable) +
        // compression_method (1) + extensions_len (2) + extensions (variable)

        // Offsets remain within the input slice; wire lengths are at most 16 bits.
        let mut offset = 0usize;

        // Version (2 bytes)
        let mut end = offset + 2;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before version".to_string(),
            });
        }
        offset = end;

        // Random (32 bytes)
        end = offset + 32;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before random".to_string(),
            });
        }
        offset = end;

        // Session ID length
        end = offset + 1;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before session ID length".to_string(),
            });
        }
        let session_id_len =
            result_byte_parse::read_u8_at(server_hello, offset, "ServerHello session ID length")?
                as usize;
        offset = end;

        // Session ID
        end = offset + session_id_len;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before session ID".to_string(),
            });
        }
        offset = end;

        // Cipher suite (2 bytes)
        end = offset + 2;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before cipher suite".to_string(),
            });
        }
        offset = end;

        // Compression method (1 byte)
        end = offset + 1;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before compression".to_string(),
            });
        }
        offset = end;

        if offset == server_hello.len() {
            return Ok(false);
        }

        // Extensions length (2 bytes)
        end = offset + 2;
        if end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated before extensions length".to_string(),
            });
        }
        let extensions_len =
            result_byte_parse::read_u16_at(server_hello, offset, "ServerHello extensions length")?
                as usize;
        offset = end;

        // Parse extensions
        let extensions_end = offset + extensions_len;
        if extensions_end > server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated in extensions".to_string(),
            });
        }
        if extensions_end != server_hello.len() {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello extension block contains trailing bytes".to_string(),
            });
        }

        while offset + 4 <= extensions_end {
            let ext_header_end = offset + 4;
            let ext_type =
                result_byte_parse::read_u16_at(server_hello, offset, "ServerHello extension type")?;
            let ext_len_offset = offset + 2;
            let ext_len = result_byte_parse::read_u16_at(
                server_hello,
                ext_len_offset,
                "ServerHello extension length",
            )? as usize;

            if ext_type == extension_type {
                return Ok(true);
            }

            let ext_end = ext_header_end + ext_len;
            if ext_end > extensions_end {
                return Err(crate::TlsError::ParseError {
                    message: "ServerHello truncated in extension data".to_string(),
                });
            }
            offset = ext_end;
        }
        if offset != extensions_end {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello extension block contains truncated header".to_string(),
            });
        }

        Ok(false)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::{
        cert_with_raw_extension_der, cert_with_raw_extensions_der,
    };

    fn server_hello_body(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0x00, 0x00, 0x9c, 0x00]);
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(extensions);
        body
    }

    #[test]
    fn slice_range_rejects_overflow_and_out_of_bounds() {
        let overflow = RevocationChecker::slice_range(&[], usize::MAX, 1, "fixture")
            .expect_err("range addition must be checked");
        assert!(overflow.to_string().contains("length overflow"));

        let out_of_bounds = RevocationChecker::slice_range(&[1, 2], 1, 2, "fixture")
            .expect_err("ranges past the input must be rejected");
        assert!(out_of_bounds.to_string().contains("exceeds available data"));
    }

    #[test]
    fn must_staple_parses_feature_sequences_and_ignores_other_features() {
        let checker = RevocationChecker::new(false);
        let must_staple =
            cert_with_raw_extension_der("1.3.6.1.5.5.7.1.24", b"\x30\x03\x02\x01\x05");
        let other_feature =
            cert_with_raw_extension_der("1.3.6.1.5.5.7.1.24", b"\x30\x03\x02\x01\x0a");

        assert!(checker.check_must_staple(&must_staple).unwrap());
        assert!(!checker.check_must_staple(&other_feature).unwrap());
    }

    #[test]
    fn server_hello_extension_parser_distinguishes_status_request_and_other_extensions() {
        assert!(
            RevocationChecker::parse_server_hello_extensions(
                &server_hello_body(&[0x00, 0x05, 0x00, 0x00]),
                0x0005,
            )
            .unwrap()
        );
        assert!(
            !RevocationChecker::parse_server_hello_extensions(
                &server_hello_body(&[0x00, 0x0a, 0x00, 0x00]),
                0x0005,
            )
            .unwrap()
        );

        let error = RevocationChecker::parse_server_hello_extensions(
            &server_hello_body(&[0x00, 0x05]),
            0x0005,
        )
        .expect_err("partial extension headers must be rejected");
        assert!(error.to_string().contains("truncated header"));
    }

    #[test]
    fn server_hello_extension_parser_rejects_truncated_required_fields() {
        let mut missing_session_length = vec![0x03, 0x03];
        missing_session_length.extend_from_slice(&[0; 32]);
        let mut missing_session = missing_session_length.clone();
        missing_session.push(1);
        let mut missing_cipher = missing_session_length.clone();
        missing_cipher.push(0);
        let mut missing_compression = missing_cipher.clone();
        missing_compression.extend_from_slice(&[0x00, 0x9c]);
        let mut missing_extensions_length = missing_compression.clone();
        missing_extensions_length.push(0);
        missing_extensions_length.push(0);

        let cases = [
            (&[][..], "truncated before version"),
            (&[0x03, 0x03][..], "truncated before random"),
            (
                &missing_session_length,
                "truncated before session ID length",
            ),
            (&missing_session, "truncated before session ID"),
            (&missing_cipher, "truncated before cipher suite"),
            (&missing_compression, "truncated before compression"),
            (
                &missing_extensions_length,
                "truncated before extensions length",
            ),
        ];
        for (body, expected) in cases {
            let error = RevocationChecker::parse_server_hello_extensions(body, 0x0005)
                .expect_err("incomplete ServerHello fields must be rejected");
            assert!(error.to_string().contains(expected));
        }
    }

    #[test]
    fn ocsp_stapling_parses_valid_status_and_skips_unknown_handshake_messages() {
        let checker = RevocationChecker::new(false);
        let mut record = vec![0x16, 0x03, 0x03, 0x00, 0x0d];
        record.extend_from_slice(&[0xfe, 0x00, 0x00, 0x00]);
        record.extend_from_slice(&[0x16, 0x00, 0x00, 0x05]);
        record.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0xaa]);

        let result = checker.check_ocsp_stapling(&record).unwrap();

        assert!(result.stapled_response_present);
        assert_eq!(result.stapled_response_valid, Some(true));
        assert!(result.details.contains("1 bytes"));
    }

    #[test]
    fn test_ocsp_stapling_empty_data() {
        let checker = RevocationChecker::new(true);
        let result = checker.check_ocsp_stapling(&[]).unwrap();
        assert!(!result.stapling_supported);
        assert!(!result.stapled_response_present);
        assert!(result.details.contains("No OCSP stapling"));
    }

    #[test]
    fn ocsp_stapling_rejects_truncated_handshake_structures() {
        let checker = RevocationChecker::new(false);
        let cases = [
            (
                &[0x02, 0x00, 0x00][..],
                "Handshake message header truncated",
            ),
            (
                &[0x02, 0x00, 0x00, 0x01][..],
                "Handshake message length exceeds available data",
            ),
            (
                &[0xfe, 0x00, 0x00, 0x00, 0x00, 0x00][..],
                "Handshake message header truncated",
            ),
        ];

        for (payload, expected) in cases {
            let mut record = vec![0x16, 0x03, 0x03];
            record.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
            record.extend_from_slice(payload);

            let error = checker
                .check_ocsp_stapling(&record)
                .expect_err("malformed handshake structures must be rejected");
            assert!(error.to_string().contains(expected));
        }
    }

    #[test]
    fn ocsp_stapling_reports_supported_without_response_and_short_status_messages() {
        let checker = RevocationChecker::new(false);
        let body = server_hello_body(&[0x00, 0x05, 0x00, 0x00]);
        let mut server_hello = vec![0x02];
        let body_len = u32::try_from(body.len()).unwrap().to_be_bytes();
        server_hello.extend_from_slice(&body_len[1..]);
        server_hello.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&u16::try_from(server_hello.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&server_hello);

        let result = checker.check_ocsp_stapling(&record).unwrap();
        assert!(result.stapling_supported);
        assert!(!result.stapled_response_present);
        assert!(result.details.contains("did not provide stapled response"));

        let mut short_status = vec![0x16, 0x03, 0x03, 0x00, 0x07, 0x16, 0x00, 0x00, 0x03];
        short_status.extend_from_slice(&[0x01, 0x00, 0x00]);
        let result = checker.check_ocsp_stapling(&short_status).unwrap();
        assert!(result.stapled_response_present);
        assert_eq!(result.stapled_response_valid, None);

        let mut empty_status = vec![0x16, 0x03, 0x03, 0x00, 0x08, 0x16, 0x00, 0x00, 0x04];
        empty_status.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        let result = checker.check_ocsp_stapling(&empty_status).unwrap();
        assert_eq!(result.stapled_response_valid, Some(false));
    }

    #[test]
    fn ocsp_stapling_skips_complete_non_handshake_records_and_rejects_partial_headers() {
        let checker = RevocationChecker::new(false);
        let result = checker
            .check_ocsp_stapling(&[0x15, 0x03, 0x03, 0x00, 0x00])
            .expect("a complete alert record should be skipped");
        assert!(result.details.contains("No OCSP stapling"));

        let error = checker
            .check_ocsp_stapling(&[0x16, 0x03, 0x03])
            .expect_err("a partial TLS record header must fail");
        assert!(error.to_string().contains("TLS record header truncated"));
    }

    #[test]
    fn server_hello_extension_parser_rejects_truncated_unknown_extension_payload() {
        let error = RevocationChecker::parse_server_hello_extensions(
            &server_hello_body(&[0x00, 0x0a, 0x00, 0x02]),
            0x0005,
        )
        .expect_err("extension data must fit inside the declared extension block");

        assert!(
            error
                .to_string()
                .contains("ServerHello truncated in extension data")
        );
    }

    #[test]
    fn test_check_ocsp_stapling_rejects_truncated_server_hello_extension() {
        let checker = RevocationChecker::new(true);
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x31, // TLS record, length 49
            0x02, 0x00, 0x00, 0x2d, // ServerHello, length 45
            0x03, 0x03, // version
        ];
        data.extend_from_slice(&[0x00; 32]); // random
        data.push(0x00); // session id len
        data.extend_from_slice(&[0x00, 0x9c]); // cipher
        data.push(0x00); // compression
        data.extend_from_slice(&[0x00, 0x07]); // extensions len
        data.extend_from_slice(&[0x00, 0x05]); // status_request
        data.extend_from_slice(&[0x00, 0x02]); // ext len claims 2
        data.push(0x01); // truncated ext data (1 byte instead of 2)

        let err = checker.check_ocsp_stapling(&data).unwrap_err();
        assert!(err.to_string().contains("truncated"));
    }

    #[test]
    fn test_check_ocsp_stapling_accepts_server_hello_without_extensions() {
        let checker = RevocationChecker::new(true);
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x2a, // TLS record, length 42
            0x02, 0x00, 0x00, 0x26, // ServerHello, length 38
            0x03, 0x03, // version
        ];
        data.extend_from_slice(&[0x00; 32]);
        data.push(0x00);
        data.extend_from_slice(&[0x00, 0x9c]);
        data.push(0x00);

        let result = checker.check_ocsp_stapling(&data).unwrap();
        assert!(!result.stapling_supported);
        assert!(!result.stapled_response_present);
    }

    #[test]
    fn check_stapled_response_reports_the_received_staple() {
        let checker = RevocationChecker::new(false);
        let stapled = checker.check_stapled_response(Some(&[0x30, 0x03, 0x0a, 0x01, 0x00]));
        assert!(stapled.stapling_supported && stapled.stapled_response_present);
        assert_eq!(stapled.stapled_response_valid, Some(true));
        assert!(stapled.details.contains("5 bytes"));
        assert_eq!(
            checker
                .check_stapled_response(Some(&[]))
                .stapled_response_valid,
            Some(false)
        );
        let none = checker.check_stapled_response(None);
        assert!(!none.stapling_supported && !none.stapled_response_present);
        assert_eq!(none.stapled_response_valid, None);
        assert_eq!(none.details, "No OCSP stapling detected in TLS handshake");
    }

    fn ocsp_fixture(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/src/certificates/revocation/testdata/ocsp/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).expect("OCSP fixture")
    }

    fn fixture_cert(name: &str) -> CertificateInfo {
        CertificateInfo {
            der_bytes: ocsp_fixture(name),
            ..Default::default()
        }
    }

    /// A TLS 1.2 handshake record holding a CertificateStatus message that
    /// staples `response`.
    fn certificate_status_record(response: &[u8]) -> Vec<u8> {
        let mut body = vec![1];
        body.extend_from_slice(&(response.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(response);
        let mut message = vec![0x16];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }

    #[test]
    fn stapled_responses_are_verified_for_the_leaf() {
        let checker = RevocationChecker::new(false);
        let leaf = fixture_cert("leaf.der");
        let issuer = fixture_cert("issuer.der");
        let verify = |response: &[u8], leaf: &CertificateInfo, issuer: Option<&CertificateInfo>| {
            let flight = certificate_status_record(response);
            let (mut stapling, staple) = checker.read_ocsp_stapling(&flight).expect("flight");
            assert_eq!(staple, Some(response));
            let proven = checker.verify_staple(&mut stapling, response, leaf, issuer);
            (proven, stapling.stapled_response_valid, stapling.details)
        };

        let (proven, valid, details) =
            verify(&ocsp_fixture("revoked-response.der"), &leaf, Some(&issuer));
        assert_eq!(
            (proven, valid),
            (Some(RevocationStatus::Revoked), Some(true))
        );
        assert!(details.contains("REVOKED"), "{details}");
        let (proven, valid, _) = verify(&ocsp_fixture("good-response.der"), &leaf, Some(&issuer));
        assert_eq!((proven, valid), (Some(RevocationStatus::Good), Some(true)));

        // A staple for another certificate, a forged or stale one, and bytes
        // that are no OCSP response prove nothing and are not valid.
        let unlisted = fixture_cert("unlisted-leaf.der");
        for (response, leaf) in [
            (ocsp_fixture("good-response.der"), &unlisted),
            (ocsp_fixture("bad-signature-response.der"), &leaf),
            (vec![0x30, 0x03, 0x0a, 0x01, 0x00], &leaf),
        ] {
            let (proven, valid, details) = verify(&response, leaf, Some(&issuer));
            assert_eq!((proven, valid), (None, Some(false)), "{details}");
        }
        let stale_leaf = fixture_cert("stale-leaf.der");
        let stale_issuer = fixture_cert("stale-issuer.der");
        let (proven, valid, details) = verify(
            &ocsp_fixture("stale-response.der"),
            &stale_leaf,
            Some(&stale_issuer),
        );
        assert_eq!((proven, valid), (None, Some(false)));
        assert!(details.contains("failed verification"), "{details}");

        // Without the issuer the staple cannot be verified either way.
        let (proven, valid, details) = verify(&ocsp_fixture("good-response.der"), &leaf, None);
        assert_eq!((proven, valid), (None, None));
        assert!(
            details.contains("issuer certificate is unavailable"),
            "{details}"
        );
    }

    #[test]
    fn check_ocsp_stapling_ignores_server_hello_without_status_request() {
        let checker = RevocationChecker::new(false);
        let body = server_hello_body(&[0x00, 0x0a, 0x00, 0x00]);
        let mut server_hello = vec![0x02];
        let body_len = u32::try_from(body.len()).unwrap().to_be_bytes();
        server_hello.extend_from_slice(&body_len[1..]);
        server_hello.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&u16::try_from(server_hello.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&server_hello);

        let result = checker.check_ocsp_stapling(&record).unwrap();

        assert!(!result.stapling_supported);
        assert!(!result.stapled_response_present);
        assert!(result.details.contains("No OCSP stapling detected"));
    }

    #[test]
    fn test_check_ocsp_stapling_rejects_server_hello_extension_trailing_bytes() {
        let checker = RevocationChecker::new(true);
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x2d, // TLS record, length 45
            0x02, 0x00, 0x00, 0x29, // ServerHello, length 41
            0x03, 0x03, // version
        ];
        data.extend_from_slice(&[0x00; 32]);
        data.push(0x00);
        data.extend_from_slice(&[0x00, 0x9c]);
        data.push(0x00);
        data.extend_from_slice(&[0x00, 0x00, 0xff]);

        let err = checker.check_ocsp_stapling(&data).unwrap_err();
        assert!(
            err.to_string()
                .contains("ServerHello extension block contains trailing bytes")
        );
    }

    #[test]
    fn test_check_ocsp_stapling_rejects_truncated_record() {
        let checker = RevocationChecker::new(true);
        let data = vec![0x16, 0x03, 0x03, 0x00, 0x10, 0x02, 0x00];

        let err = checker.check_ocsp_stapling(&data).unwrap_err();
        assert!(
            err.to_string()
                .contains("TLS record length exceeds available data")
        );
    }

    #[test]
    fn test_check_ocsp_stapling_rejects_truncated_alert_record() {
        let checker = RevocationChecker::new(true);
        let data = vec![0x15, 0x03, 0x03, 0x00, 0x05, 0x02];

        let err = checker.check_ocsp_stapling(&data).unwrap_err();
        assert!(
            err.to_string()
                .contains("TLS record length exceeds available data")
        );
    }

    #[test]
    fn test_check_ocsp_stapling_rejects_trailing_certificate_status_bytes() {
        let checker = RevocationChecker::new(true);
        let data = vec![
            0x16, 0x03, 0x03, 0x00, 0x0a, // TLS record, length 10
            0x16, 0x00, 0x00, 0x06, // CertificateStatus, length 6
            0x01, // status_type: ocsp
            0x00, 0x00, 0x01, // response length: 1
            0xaa, // response byte
            0xbb, // trailing byte not covered by response length
        ];

        let result = checker.check_ocsp_stapling(&data).unwrap();
        assert!(result.stapled_response_present);
        assert_eq!(result.stapled_response_valid, Some(false));
    }

    #[test]
    fn test_ocsp_stapling_result_structure() {
        let result = OcspStaplingResult {
            stapling_supported: true,
            stapled_response_present: true,
            stapled_response_valid: Some(true),
            details: "Test details".to_string(),
        };
        assert!(result.stapling_supported);
        assert!(result.stapled_response_present);
        assert!(result.stapled_response_valid.unwrap_or(false));
    }

    #[test]
    fn test_check_must_staple_empty_der() {
        let checker = RevocationChecker::new(true);
        let cert = CertificateInfo {
            der_bytes: vec![],
            ..Default::default()
        };
        assert!(!checker.check_must_staple(&cert).unwrap());
    }

    #[test]
    fn test_check_must_staple_returns_false_without_tls_feature_extension() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");

        assert!(!checker.check_must_staple(&cert).unwrap());
    }

    #[test]
    fn test_check_must_staple_rejects_duplicate_tls_feature_extensions() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extensions_der(&[
            ("1.3.6.1.5.5.7.1.24", b"\x30\x03\x02\x01\x05"),
            ("1.3.6.1.5.5.7.1.24", b"\x30\x03\x02\x01\x0a"),
        ]);

        let error = checker
            .check_must_staple(&cert)
            .expect_err("duplicate TLS Feature extensions must be rejected");
        assert!(error.to_string().contains("TLS Feature extension"));
    }

    #[test]
    fn test_check_must_staple_invalid_der_returns_error() {
        let checker = RevocationChecker::new(false);
        let cert = CertificateInfo {
            der_bytes: vec![0x30, 0x01, 0x00],
            ..Default::default()
        };

        let err = checker.check_must_staple(&cert).unwrap_err();
        assert!(format!("{err}").contains("Failed to parse certificate"));
    }

    #[test]
    fn test_check_must_staple_malformed_tls_feature_returns_error() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.3.6.1.5.5.7.1.24", b"\x05\x00");

        let err = checker.check_must_staple(&cert).unwrap_err();
        assert!(format!("{err}").contains("TLS Feature extension"));
    }

    #[test]
    fn test_check_must_staple_rejects_truncated_sequence_and_non_integer_features() {
        let checker = RevocationChecker::new(false);
        for value in [b"\x30\x80".as_slice(), b"\x30\x02\x05\x00"] {
            let cert = cert_with_raw_extension_der("1.3.6.1.5.5.7.1.24", value);
            let error = checker
                .check_must_staple(&cert)
                .expect_err("malformed TLS Feature values must fail");
            assert!(error.to_string().contains("TLS Feature extension"));
        }
    }

    #[test]
    fn test_check_must_staple_rejects_trailing_tls_feature_bytes() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.3.6.1.5.5.7.1.24", b"\x30\x03\x02\x01\x05\x00");

        let err = checker.check_must_staple(&cert).unwrap_err();
        assert!(format!("{err}").contains("trailing bytes"));
    }
}
