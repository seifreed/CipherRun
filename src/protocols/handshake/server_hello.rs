use crate::Result;
use crate::constants::{CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_SERVER_HELLO};
use crate::protocols::{Extension, Protocol};
use crate::utils::result_byte_parse as parse_bytes;

pub struct ServerHelloParser;

fn checked_end(start: usize, len: usize, message: &'static str) -> Result<usize> {
    start
        .checked_add(len)
        .ok_or_else(|| crate::TlsError::ParseError {
            message: message.to_string(),
        })
}

impl ServerHelloParser {
    fn protocol_from_server_hello_version(value: u16) -> Result<Protocol> {
        match value {
            0x0300 => Ok(Protocol::SSLv3),
            0x0301 => Ok(Protocol::TLS10),
            0x0302 => Ok(Protocol::TLS11),
            0x0303 => Ok(Protocol::TLS12),
            0x0304 => Ok(Protocol::TLS13),
            _ => crate::tls_bail!("Unknown ServerHello protocol version 0x{:04x}", value),
        }
    }

    pub fn parse(data: &[u8]) -> Result<ServerHello> {
        // Minimum ServerHello: 5 (record header) + 4 (handshake header) + 2 (version) + 32 (random) = 43 bytes
        if data.len() < 43 {
            crate::tls_bail!("ServerHello too short");
        }

        let mut offset = 0;

        if parse_bytes::read_u8_at(data, 0, "TLS record type")? != CONTENT_TYPE_HANDSHAKE {
            crate::tls_bail!("Not a handshake record");
        }
        // Compute record boundary from the TLS record header length field
        let record_len = parse_bytes::read_u16_at(data, 3, "TLS record length")? as usize;
        let record_end = 5 + record_len;
        if record_end > data.len() {
            crate::tls_bail!("ServerHello record length exceeds available data");
        }
        let record = parse_bytes::slice_range(data, 0, record_end, "TLS record")?;
        offset += 5;

        if parse_bytes::read_u8_at(record, offset, "Handshake message type")?
            != HANDSHAKE_TYPE_SERVER_HELLO
        {
            crate::tls_bail!("Not a ServerHello");
        }
        let hs_len = parse_bytes::read_u24_at(record, offset + 1, "Handshake message length")?;
        let hs_body_start = checked_end(offset, 4, "Handshake body offset overflow")?;
        let hs_end = checked_end(hs_body_start, hs_len, "Handshake message length overflow")?;
        if hs_end > record.len() {
            crate::tls_bail!("ServerHello handshake length exceeds record length");
        }
        // Bytes after the ServerHello message are the next handshake messages
        // (Certificate, ServerKeyExchange, ...) coalesced into the same record,
        // as RFC 5246 §6.2.1 and RFC 8446 §5.1 allow (rustls and BoringSSL do
        // it); they are not part of the ServerHello and are not parsed.
        let record = parse_bytes::slice_range(record, 0, hs_end, "ServerHello handshake")?;
        offset = hs_body_start;

        let version = parse_bytes::read_u16_at(record, offset, "ServerHello version")?;
        offset += 2;

        let mut random = [0u8; 32];
        random.copy_from_slice(parse_bytes::slice_range(
            record,
            offset,
            32,
            "ServerHello random",
        )?);
        offset += 32;

        // Session ID length with bounds check
        if offset >= record.len() {
            crate::tls_bail!("ServerHello truncated before session_id_len");
        }
        let session_id_len =
            parse_bytes::read_u8_at(record, offset, "ServerHello session ID length")? as usize;
        offset += 1;

        // Validate session_id_len before using it
        let session_id_end = checked_end(
            offset,
            session_id_len,
            "ServerHello session_id length overflow",
        )?;
        if session_id_end > record.len() {
            crate::tls_bail!("ServerHello session_id extends beyond data");
        }
        let session_id =
            parse_bytes::slice_range(record, offset, session_id_len, "ServerHello session ID")?
                .to_vec();
        offset = session_id_end;

        // Cipher suite (2 bytes)
        let cipher_end = checked_end(offset, 2, "ServerHello cipher_suite offset overflow")?;
        if cipher_end > record.len() {
            crate::tls_bail!("ServerHello truncated before cipher_suite");
        }
        let cipher_suite = parse_bytes::read_u16_at(record, offset, "ServerHello cipher suite")?;
        offset = cipher_end;

        // Compression method (1 byte)
        if offset >= record.len() {
            crate::tls_bail!("ServerHello truncated before compression");
        }
        let compression = parse_bytes::read_u8_at(record, offset, "ServerHello compression")?;
        offset += 1;

        let mut extensions = Vec::new();
        let mut ocsp_stapling_detected = None;
        let mut heartbeat_enabled = None;
        let mut secure_renegotiation = None;
        // For TLS 1.3 the negotiated version lives in the supported_versions
        // extension (0x002b); the legacy `version` field above is pinned to
        // 0x0303 (TLS 1.2). Track the real negotiated version here.
        let mut negotiated_version = None;

        let remaining = record.len().saturating_sub(offset);
        if remaining == 1 {
            crate::tls_bail!("ServerHello truncated before extensions length");
        }

        if let Some(ext_len_end) = offset.checked_add(2).filter(|&end| end <= record.len()) {
            let ext_len =
                parse_bytes::read_u16_at(record, offset, "ServerHello extensions length")? as usize;
            offset = ext_len_end;

            let ext_end = checked_end(offset, ext_len, "ServerHello extensions length overflow")?;
            if ext_end > record.len() {
                crate::tls_bail!("ServerHello extension block extends beyond declared length");
            }
            if ext_end != record.len() {
                crate::tls_bail!("ServerHello extension block contains trailing bytes");
            }
            while offset < ext_end {
                let Some(ext_header_end) = offset.checked_add(4).filter(|&end| end <= ext_end)
                else {
                    crate::tls_bail!("ServerHello truncated before extension header");
                };
                let ext_type =
                    parse_bytes::read_u16_at(record, offset, "ServerHello extension type")?;
                offset = checked_end(offset, 2, "ServerHello extension type offset overflow")?;

                let ext_data_len =
                    parse_bytes::read_u16_at(record, offset, "ServerHello extension length")?
                        as usize;
                offset = ext_header_end;

                let ext_data_end = checked_end(
                    offset,
                    ext_data_len,
                    "ServerHello extension length overflow",
                )?;

                if ext_data_end <= ext_end {
                    let ext_data = parse_bytes::slice_range(
                        record,
                        offset,
                        ext_data_len,
                        "ServerHello extension",
                    )?
                    .to_vec();

                    if ext_type == 0x0005 {
                        ocsp_stapling_detected = Some(true);
                    }

                    if ext_type == 0x000f {
                        heartbeat_enabled = Some(true);
                    }

                    if ext_type == 0xff01 {
                        secure_renegotiation = Some(true);
                    }

                    // supported_versions in a ServerHello carries exactly one
                    // 2-byte selected version (RFC 8446 §4.2.1).
                    if ext_type == 0x002b {
                        if ext_data.len() != 2 {
                            crate::tls_bail!(
                                "ServerHello supported_versions extension must contain exactly 2 bytes"
                            );
                        }
                        negotiated_version = Some(parse_bytes::read_u16_at(
                            &ext_data,
                            0,
                            "supported_versions",
                        )?);
                    }

                    extensions.push(Extension::new(ext_type, ext_data));
                    offset = ext_data_end;
                } else {
                    crate::tls_bail!("ServerHello extension data extends beyond declared length");
                }
            }
        }

        if !extensions.is_empty() && ocsp_stapling_detected.is_none() {
            ocsp_stapling_detected = Some(false);
        }
        if !extensions.is_empty() && heartbeat_enabled.is_none() {
            heartbeat_enabled = Some(false);
        }
        if !extensions.is_empty() && secure_renegotiation.is_none() {
            secure_renegotiation = Some(false);
        }

        let version =
            Self::protocol_from_server_hello_version(negotiated_version.unwrap_or(version))?;

        Ok(ServerHello {
            version,
            random,
            session_id,
            cipher_suite,
            compression,
            extensions,
            ocsp_stapling_detected,
            heartbeat_enabled,
            secure_renegotiation,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServerHello {
    pub version: Protocol,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub compression: u8,
    pub extensions: Vec<Extension>,
    pub ocsp_stapling_detected: Option<bool>,
    pub heartbeat_enabled: Option<bool>,
    pub secure_renegotiation: Option<bool>,
}

impl ServerHello {
    pub fn cipher_hex(&self) -> String {
        format!("{:04x}", self.cipher_suite)
    }

    pub fn has_extension(&self, ext_type: u16) -> bool {
        self.extensions.iter().any(|e| e.extension_type == ext_type)
    }

    pub fn supports_ocsp_stapling(&self) -> Option<bool> {
        self.ocsp_stapling_detected
    }

    pub fn supports_heartbeat(&self) -> Option<bool> {
        self.heartbeat_enabled
    }

    pub fn supports_secure_renegotiation(&self) -> Option<bool> {
        self.secure_renegotiation
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_hello_checked_end_preserves_overflow_errors() {
        let error = checked_end(usize::MAX, 1, "test offset overflow").unwrap_err();
        assert!(error.to_string().contains("test offset overflow"));
    }

    fn patch_lengths(server_hello: &mut [u8]) {
        let record_len = (server_hello.len() - 5) as u16;
        server_hello[3] = (record_len >> 8) as u8;
        server_hello[4] = (record_len & 0xff) as u8;
        let hs_len = (server_hello.len() - 9) as u32;
        server_hello[6] = ((hs_len >> 16) & 0xff) as u8;
        server_hello[7] = ((hs_len >> 8) & 0xff) as u8;
        server_hello[8] = (hs_len & 0xff) as u8;
    }

    fn server_hello_with_tail(tail: &[u8]) -> Vec<u8> {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x4A, 0x02, 0x00, 0x00, 0x46, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(tail);
        patch_lengths(&mut server_hello);
        server_hello
    }

    #[test]
    fn test_server_hello_ocsp_stapling_detected() {
        let server_hello = server_hello_with_tail(&[0x00, 0x05, 0x00, 0x05, 0x00, 0x01, 0x00]);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.ocsp_stapling_detected, Some(true));
        assert!(parsed.supports_ocsp_stapling().unwrap());
        assert!(parsed.has_extension(0x0005));
        assert_eq!(parsed.cipher_hex(), "c02f");
    }

    #[test]
    fn test_server_hello_no_ocsp_stapling() {
        let server_hello =
            server_hello_with_tail(&[0x00, 0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00]);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.ocsp_stapling_detected, Some(false));
        assert!(!parsed.supports_ocsp_stapling().unwrap());
        assert!(!parsed.has_extension(0x0005));
        assert_eq!(parsed.supports_secure_renegotiation(), Some(false));
    }

    #[test]
    fn test_server_hello_no_extensions() {
        let server_hello = server_hello_with_tail(&[]);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.ocsp_stapling_detected, None);
        assert!(parsed.supports_ocsp_stapling().is_none());
        assert_eq!(parsed.heartbeat_enabled, None);
        assert!(parsed.supports_heartbeat().is_none());
    }

    #[test]
    fn test_server_hello_ignores_messages_coalesced_after_the_handshake() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);
        patch_lengths(&mut server_hello);

        let handshake_len = [server_hello[6], server_hello[7], server_hello[8]];
        server_hello.extend_from_slice(&[0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01]);
        let record_len = (server_hello.len() - 5) as u16;
        server_hello[3] = (record_len >> 8) as u8;
        server_hello[4] = (record_len & 0xff) as u8;
        server_hello[6..9].copy_from_slice(&handshake_len);

        // Regression: a record carrying the ServerHello and the messages
        // after it was rejected, so every raw probe of such a server
        // (rustls) came out inconclusive. The next message is not parsed
        // as ServerHello extensions.
        let parsed = ServerHelloParser::parse(&server_hello)
            .expect("a ServerHello followed by more handshake data should parse");
        assert_eq!(parsed.cipher_suite, 0xc02f);
        assert_eq!(parsed.ocsp_stapling_detected, None);
    }

    #[test]
    fn test_server_hello_rejects_truncated_extensions_length() {
        let server_hello = server_hello_with_tail(&[0x00]);

        let err = ServerHelloParser::parse(&server_hello).expect_err("parser should reject");
        assert!(err.to_string().contains("extensions length"));
    }

    #[test]
    fn test_server_hello_rejects_truncated_extension_header() {
        let server_hello = server_hello_with_tail(&[0x00, 0x03, 0x00, 0x05, 0x00]);

        let err = ServerHelloParser::parse(&server_hello).expect_err("parser should reject");
        assert!(err.to_string().contains("extension header"));
    }

    #[test]
    fn test_server_hello_rejects_extension_block_trailing_bytes() {
        let server_hello = server_hello_with_tail(&[0x00, 0x00, 0x00]);

        let err = ServerHelloParser::parse(&server_hello).expect_err("parser should reject");
        assert!(err.to_string().contains("trailing bytes"));
    }

    #[test]
    fn test_server_hello_heartbeat_detected() {
        let server_hello = server_hello_with_tail(&[0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01]);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.heartbeat_enabled, Some(true));
        assert!(parsed.supports_heartbeat().unwrap());
        assert!(parsed.has_extension(0x000f));
    }

    #[test]
    fn test_server_hello_no_heartbeat() {
        let server_hello =
            server_hello_with_tail(&[0x00, 0x08, 0x00, 0x0b, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00]);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.heartbeat_enabled, Some(false));
        assert!(!parsed.has_extension(0x000f));
    }

    #[test]
    fn test_server_hello_tls13_version_from_supported_versions_extension() {
        // Legacy version field is 0x0303 (TLS 1.2), but supported_versions
        // (0x002b) selects 0x0304 (TLS 1.3). The parsed version must be TLS 1.3.
        // record_len 0x0032 (50), handshake_len 0x00002e (46), legacy version 0x0303
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x32, 0x02, 0x00, 0x00, 0x2e, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00); // session_id length
        server_hello.extend_from_slice(&[0x13, 0x01]); // cipher suite
        server_hello.push(0x00); // compression
        // extensions: length 6, supported_versions (0x002b) body 0x0304
        server_hello.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        patch_lengths(&mut server_hello);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.version, Protocol::TLS13);
        assert!(parsed.has_extension(0x002b));
    }

    #[test]
    fn test_server_hello_rejects_unknown_legacy_version() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x44, 0x02, 0x00, 0x00, 0x40, 0x12, 0x34,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);
        patch_lengths(&mut server_hello);

        let err = ServerHelloParser::parse(&server_hello).expect_err("parser should reject");
        assert!(
            err.to_string()
                .contains("Unknown ServerHello protocol version")
        );
    }

    #[test]
    fn test_server_hello_rejects_unknown_supported_version() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x32, 0x02, 0x00, 0x00, 0x2e, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0x13, 0x01]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x12, 0x34]);
        patch_lengths(&mut server_hello);

        let err = ServerHelloParser::parse(&server_hello).expect_err("parser should reject");
        assert!(
            err.to_string()
                .contains("Unknown ServerHello protocol version")
        );
    }

    #[test]
    fn test_server_hello_rejects_malformed_supported_versions_length() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0x13, 0x01]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x03, 0x04, 0x00]);
        patch_lengths(&mut server_hello);

        let err = ServerHelloParser::parse(&server_hello).unwrap_err();

        assert!(format!("{err}").contains("supported_versions extension must contain exactly 2"));
    }

    #[test]
    fn test_server_hello_heartbeat_and_ocsp() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x4f, 0x02, 0x00, 0x00, 0x4b, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[
            0x00, 0x0a, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x0f, 0x00, 0x01, 0x01,
        ]);
        patch_lengths(&mut server_hello);

        let parsed =
            ServerHelloParser::parse(&server_hello).expect("test assertion should succeed");
        assert_eq!(parsed.ocsp_stapling_detected, Some(true));
        assert_eq!(parsed.heartbeat_enabled, Some(true));
        assert!(parsed.supports_ocsp_stapling().unwrap());
        assert!(parsed.supports_heartbeat().unwrap());
    }

    #[test]
    fn test_server_hello_rejects_truncated_extension_data() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x4A, 0x02, 0x00, 0x00, 0x46, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0x00, 0x05, 0x00, 0x05, 0x00, 0x02, 0x01]);
        patch_lengths(&mut server_hello);

        let err = ServerHelloParser::parse(&server_hello).unwrap_err();
        assert!(format!("{err}").contains("extension data extends beyond declared length"));
    }

    #[test]
    fn test_server_hello_rejects_truncated_extension_block() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0x00, 0x06, 0x00, 0x0f, 0x00, 0x01]); // claims 6 bytes, only 4 follow

        let rec_len = (server_hello.len() - 5) as u16;
        server_hello[3] = (rec_len >> 8) as u8;
        server_hello[4] = (rec_len & 0xff) as u8;
        let hs_len = (server_hello.len() - 9) as u32;
        server_hello[6] = ((hs_len >> 16) & 0xff) as u8;
        server_hello[7] = ((hs_len >> 8) & 0xff) as u8;
        server_hello[8] = (hs_len & 0xff) as u8;

        let err = ServerHelloParser::parse(&server_hello).unwrap_err();
        assert!(format!("{err}").contains("extension block extends beyond declared length"));
    }

    #[test]
    fn test_server_hello_rejects_inflated_record_length() {
        let mut server_hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00, 0x3c, 0x03, 0x03,
        ];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.push(0x00);
        server_hello.extend_from_slice(&[0xc0, 0x2f]);
        server_hello.push(0x00);

        let err = ServerHelloParser::parse(&server_hello).unwrap_err();
        assert!(format!("{err}").contains("record length exceeds available data"));
    }

    #[test]
    fn test_server_hello_rejects_wrong_record_and_handshake_types() {
        let valid = server_hello_with_tail(&[]);

        let mut wrong_record = valid.clone();
        wrong_record[0] = 0x15;
        assert!(
            ServerHelloParser::parse(&wrong_record)
                .unwrap_err()
                .to_string()
                .contains("Not a handshake record")
        );

        let mut wrong_handshake = valid;
        wrong_handshake[5] = 0x01;
        assert!(
            ServerHelloParser::parse(&wrong_handshake)
                .unwrap_err()
                .to_string()
                .contains("Not a ServerHello")
        );
    }

    #[test]
    fn test_server_hello_rejects_handshake_length_beyond_record() {
        let mut server_hello = server_hello_with_tail(&[]);
        server_hello[6..9].copy_from_slice(&[0x00, 0xff, 0xff]);

        assert!(
            ServerHelloParser::parse(&server_hello)
                .unwrap_err()
                .to_string()
                .contains("handshake length exceeds record length")
        );
    }

    #[test]
    fn test_server_hello_rejects_truncated_session_id_cipher_and_compression() {
        let mut truncated_session_id_length = server_hello_with_tail(&[]);
        truncated_session_id_length.truncate(43);
        patch_lengths(&mut truncated_session_id_length);
        assert!(
            ServerHelloParser::parse(&truncated_session_id_length)
                .unwrap_err()
                .to_string()
                .contains("truncated before session_id_len")
        );

        let mut truncated_session_id = server_hello_with_tail(&[]);
        truncated_session_id[43] = u8::MAX;
        assert!(
            ServerHelloParser::parse(&truncated_session_id)
                .unwrap_err()
                .to_string()
                .contains("session_id extends beyond data")
        );

        let mut truncated_cipher = server_hello_with_tail(&[]);
        truncated_cipher.truncate(44);
        patch_lengths(&mut truncated_cipher);
        assert!(
            ServerHelloParser::parse(&truncated_cipher)
                .unwrap_err()
                .to_string()
                .contains("truncated before cipher_suite")
        );

        let mut truncated_compression = server_hello_with_tail(&[]);
        truncated_compression.truncate(46);
        patch_lengths(&mut truncated_compression);
        assert!(
            ServerHelloParser::parse(&truncated_compression)
                .unwrap_err()
                .to_string()
                .contains("truncated before compression")
        );
    }

    #[test]
    fn test_server_hello_reports_tls_11_legacy_version() {
        let mut server_hello = server_hello_with_tail(&[]);
        server_hello[9..11].copy_from_slice(&0x0302u16.to_be_bytes());

        let parsed = ServerHelloParser::parse(&server_hello).expect("ServerHello should parse");

        assert_eq!(parsed.version, Protocol::TLS11);
    }

    #[test]
    fn test_server_hello_detects_secure_renegotiation() {
        let server_hello = server_hello_with_tail(&[0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00]);

        let parsed = ServerHelloParser::parse(&server_hello).expect("ServerHello should parse");

        assert_eq!(parsed.supports_secure_renegotiation(), Some(true));
        assert!(parsed.has_extension(0xff01));
    }
}
