// ClientHello Capture and Parsing
// Captures and parses TLS ClientHello messages for JA3 fingerprinting

use crate::constants::{
    CONTENT_TYPE_HANDSHAKE, EXTENSION_EC_POINT_FORMATS, EXTENSION_SERVER_NAME,
    EXTENSION_SUPPORTED_GROUPS, HANDSHAKE_TYPE_CLIENT_HELLO, RANDOM_BYTES_SIZE,
    TLS_RECORD_HEADER_SIZE,
};
use crate::utils::parse_length as length;
use crate::{Result, TlsError};
use serde::{Deserialize, Serialize};

/// TLS Extension
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extension {
    /// Extension type ID
    pub extension_type: u16,

    /// Extension data
    pub data: Vec<u8>,
}

/// Captured ClientHello message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHelloCapture {
    /// TLS version from ClientHello
    pub version: u16,

    /// Random bytes (32 bytes)
    pub random: [u8; 32],

    /// Session ID
    pub session_id: Vec<u8>,

    /// Cipher suites
    pub cipher_suites: Vec<u16>,

    /// Compression methods
    pub compression_methods: Vec<u8>,

    /// Extensions
    pub extensions: Vec<Extension>,
}

impl ClientHelloCapture {
    fn read_u8_at(data: &[u8], offset: usize, context: &str) -> Result<u8> {
        data.get(offset)
            .copied()
            .ok_or_else(|| TlsError::ParseError {
                message: format!("{context} too short"),
            })
    }

    fn read_u16_at(data: &[u8], offset: usize, context: &str) -> Result<u16> {
        let end = offset.checked_add(2).ok_or_else(|| TlsError::ParseError {
            message: format!("{context} length overflow"),
        })?;
        let bytes = data
            .get(offset..end)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
            .ok_or_else(|| TlsError::ParseError {
                message: format!("{context} too short"),
            })?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn read_u24_at(data: &[u8], offset: usize, context: &str) -> Result<usize> {
        let end = offset.checked_add(3).ok_or_else(|| TlsError::ParseError {
            message: format!("{context} length overflow"),
        })?;
        let [high, mid, low] = data
            .get(offset..end)
            .and_then(|bytes| <[u8; 3]>::try_from(bytes).ok())
            .ok_or_else(|| TlsError::ParseError {
                message: format!("{context} too short"),
            })?;
        Ok(((high as usize) << 16) | ((mid as usize) << 8) | low as usize)
    }

    fn slice_range<'a>(
        data: &'a [u8],
        start: usize,
        len: usize,
        context: &str,
    ) -> Result<&'a [u8]> {
        let end = start.checked_add(len).ok_or_else(|| TlsError::ParseError {
            message: format!("{context} length overflow"),
        })?;
        data.get(start..end).ok_or_else(|| TlsError::ParseError {
            message: format!("{context} too short"),
        })
    }

    /// Parse ClientHello from raw TLS record
    #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut cursor = 0;

        // Parse TLS record layer
        if data.len() < TLS_RECORD_HEADER_SIZE {
            return Err(TlsError::ParseError {
                message: "Data too short for TLS record header".to_string(),
            });
        }

        let record_type = Self::read_u8_at(data, cursor, "TLS record")?;
        cursor += 1;

        if record_type != CONTENT_TYPE_HANDSHAKE {
            return Err(TlsError::ParseError {
                message: format!("Not a handshake record (type: 0x{:02x})", record_type),
            });
        }

        let record_len = Self::read_u16_at(data, 3, "TLS record length")? as usize;
        // The record length is a 16-bit wire value, so this offset addition cannot overflow.
        let record_end = TLS_RECORD_HEADER_SIZE + record_len;
        if record_end > data.len() {
            return Err(TlsError::ParseError {
                message: "TLS record length exceeds available data".to_string(),
            });
        }

        // Skip TLS version (2 bytes) and length (2 bytes)
        cursor += 4;

        // Parse handshake protocol
        if data.len() < cursor + 4 {
            return Err(TlsError::ParseError {
                message: "Data too short for handshake header".to_string(),
            });
        }

        let handshake_type = Self::read_u8_at(data, cursor, "Handshake header")?;
        cursor += 1;

        if handshake_type != HANDSHAKE_TYPE_CLIENT_HELLO {
            return Err(TlsError::ParseError {
                message: format!("Not a ClientHello (type: 0x{:02x})", handshake_type),
            });
        }

        let handshake_len = Self::read_u24_at(data, cursor, "Handshake length")?;
        // The 24-bit handshake length plus a valid slice offset fits in `usize` on 32-bit targets.
        let handshake_end = cursor + 3 + handshake_len;
        if handshake_end > record_end {
            return Err(TlsError::ParseError {
                message: "Handshake length exceeds record length".to_string(),
            });
        }
        if handshake_end != record_end {
            return Err(TlsError::ParseError {
                message: "ClientHello record contains trailing bytes after handshake".to_string(),
            });
        }
        // `handshake_end` has already been checked against `record_end`, and
        // `record_end` against `data.len()` above.
        let data = &data[..handshake_end];

        // Skip handshake length (3 bytes)
        cursor += 3;

        // Parse ClientHello
        if data.len() < cursor + 2 {
            return Err(TlsError::ParseError {
                message: "Data too short for ClientHello version".to_string(),
            });
        }

        let version = Self::read_u16_at(data, cursor, "ClientHello version")?;
        cursor += 2;

        // Random (32 bytes)
        if data.len() < cursor + RANDOM_BYTES_SIZE {
            return Err(TlsError::ParseError {
                message: "Data too short for random".to_string(),
            });
        }

        let mut random = [0u8; RANDOM_BYTES_SIZE];
        random.copy_from_slice(Self::slice_range(
            data,
            cursor,
            RANDOM_BYTES_SIZE,
            "ClientHello random",
        )?);
        cursor += RANDOM_BYTES_SIZE;

        // Session ID
        if data.len() < cursor + 1 {
            return Err(TlsError::ParseError {
                message: "Data too short for session ID length".to_string(),
            });
        }

        let session_id_len = Self::read_u8_at(data, cursor, "Session ID length")? as usize;
        cursor += 1;

        if data.len() < cursor + session_id_len {
            return Err(TlsError::ParseError {
                message: "Data too short for session ID".to_string(),
            });
        }

        let session_id = Self::slice_range(data, cursor, session_id_len, "Session ID")?.to_vec();
        cursor += session_id_len;

        // Cipher suites
        if data.len() < cursor + 2 {
            return Err(TlsError::ParseError {
                message: "Data too short for cipher suites length".to_string(),
            });
        }

        let cipher_suites_len = Self::read_u16_at(data, cursor, "Cipher suites length")? as usize;
        cursor += 2;

        // Validate cipher suites length is even (each cipher suite is 2 bytes)
        if !cipher_suites_len.is_multiple_of(2) {
            return Err(TlsError::ParseError {
                message: format!(
                    "Invalid cipher suites length: {} (must be even, each cipher is 2 bytes)",
                    cipher_suites_len
                ),
            });
        }

        if data.len() < cursor + cipher_suites_len {
            return Err(TlsError::ParseError {
                message: "Data too short for cipher suites".to_string(),
            });
        }

        let mut cipher_suites = Vec::new();
        for chunk in
            Self::slice_range(data, cursor, cipher_suites_len, "Cipher suites")?.chunks_exact(2)
        {
            cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        cursor += cipher_suites_len;

        // Compression methods
        if data.len() < cursor + 1 {
            return Err(TlsError::ParseError {
                message: "Data too short for compression methods length".to_string(),
            });
        }

        let compression_methods_len =
            Self::read_u8_at(data, cursor, "Compression methods length")? as usize;
        cursor += 1;

        if data.len() < cursor + compression_methods_len {
            return Err(TlsError::ParseError {
                message: "Data too short for compression methods".to_string(),
            });
        }

        let compression_methods =
            Self::slice_range(data, cursor, compression_methods_len, "Compression methods")?
                .to_vec();
        cursor += compression_methods_len;

        let extensions = Self::parse_extensions(data, cursor)?;

        Ok(Self {
            version,
            random,
            session_id,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }

    fn parse_extensions(data: &[u8], mut cursor: usize) -> Result<Vec<Extension>> {
        let mut extensions = Vec::new();
        if cursor == data.len() {
            return Ok(extensions);
        }

        if data.len() < cursor + 2 {
            return Err(TlsError::ParseError {
                message: "Data too short for extensions length".to_string(),
            });
        }

        let extensions_len = Self::read_u16_at(data, cursor, "Extensions length")? as usize;
        cursor += 2;

        let extensions_end = cursor + extensions_len;
        if data.len() < extensions_end {
            return Err(TlsError::ParseError {
                message: "Data too short for extensions".to_string(),
            });
        }
        if extensions_end != data.len() {
            return Err(TlsError::ParseError {
                message: "ClientHello extension block contains trailing bytes".to_string(),
            });
        }

        while cursor < extensions_end {
            if cursor + 4 > extensions_end {
                return Err(TlsError::ParseError {
                    message: "Data too short for extension header".to_string(),
                });
            }

            let extension_type = Self::read_u16_at(data, cursor, "Extension type")?;
            cursor += 2;

            let extension_len = Self::read_u16_at(data, cursor, "Extension length")? as usize;
            cursor += 2;

            if cursor + extension_len > extensions_end {
                return Err(TlsError::ParseError {
                    message: "Data too short for extension data".to_string(),
                });
            }

            let extension_data =
                Self::slice_range(data, cursor, extension_len, "Extension data")?.to_vec();
            cursor += extension_len;

            extensions.push(Extension {
                extension_type,
                data: extension_data,
            });
        }

        Ok(extensions)
    }

    /// Create a synthetic ClientHello for testing
    pub fn synthetic(
        version: u16,
        cipher_suites: Vec<u16>,
        extensions: Vec<(u16, Vec<u8>)>,
    ) -> Self {
        let random = [0u8; 32];
        let session_id = vec![];
        let compression_methods = vec![0]; // No compression

        let extensions = extensions
            .into_iter()
            .map(|(extension_type, data)| Extension {
                extension_type,
                data,
            })
            .collect();

        Self {
            version,
            random,
            session_id,
            cipher_suites,
            compression_methods,
            extensions,
        }
    }

    /// Get supported groups (curves) from extensions
    pub fn get_supported_groups(&self) -> Result<Vec<u16>> {
        for ext in &self.extensions {
            if ext.extension_type == EXTENSION_SUPPORTED_GROUPS {
                return Self::parse_supported_groups(&ext.data);
            }
        }
        Ok(vec![])
    }

    /// Parse supported groups extension data
    #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
    fn parse_supported_groups(data: &[u8]) -> Result<Vec<u16>> {
        let list_len = Self::read_u16_at(data, 0, "Supported groups length")? as usize;

        let list_end = 2 + list_len;
        if !list_len.is_multiple_of(2) || list_end != data.len() {
            return Err(TlsError::ParseError {
                message: "Invalid supported groups length".to_string(),
            });
        }
        let groups = Self::slice_range(data, 2, list_len, "Supported groups")?
            .chunks_exact(2)
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect();
        Ok(groups)
    }

    /// Get EC point formats from extensions
    pub fn get_point_formats(&self) -> Result<Vec<u8>> {
        for ext in &self.extensions {
            if ext.extension_type == EXTENSION_EC_POINT_FORMATS {
                return Self::parse_point_formats(&ext.data);
            }
        }
        Ok(vec![])
    }

    /// Parse EC point formats extension data
    fn parse_point_formats(data: &[u8]) -> Result<Vec<u8>> {
        if data.is_empty() {
            return Err(TlsError::ParseError {
                message: "EC point formats length too short".to_string(),
            });
        }

        let list_len = Self::read_u8_at(data, 0, "EC point formats length")? as usize;
        let list_end = 1 + list_len;
        if list_end != data.len() {
            return Err(TlsError::ParseError {
                message: "Invalid EC point formats length".to_string(),
            });
        }
        Ok(Self::slice_range(data, 1, list_len, "EC point formats")?.to_vec())
    }

    /// Convert ClientHello to bytes (for storage/transmission)
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();

        // TLS Record Header — always use TLS 1.0 (0x0301) for record layer compatibility
        bytes.push(CONTENT_TYPE_HANDSHAKE);
        bytes.extend_from_slice(&0x0301u16.to_be_bytes());

        // Placeholder for record length (will update later)
        let record_len_pos = bytes.len();
        bytes.extend_from_slice(&[0u8, 0u8]);

        // Handshake Header
        bytes.push(HANDSHAKE_TYPE_CLIENT_HELLO);

        // Placeholder for handshake length (will update later)
        let handshake_len_pos = bytes.len();
        bytes.extend_from_slice(&[0u8, 0u8, 0u8]);

        // ClientHello version
        bytes.extend_from_slice(&self.version.to_be_bytes());

        // Random
        bytes.extend_from_slice(&self.random);

        // Session ID
        bytes.push(length::u8_len(self.session_id.len(), "Session ID")?);
        bytes.extend_from_slice(&self.session_id);

        // Cipher Suites
        let cipher_suites_len = length::u16_byte_len(self.cipher_suites.len(), "Cipher suites")?;
        bytes.extend_from_slice(&cipher_suites_len.to_be_bytes());
        for cipher in &self.cipher_suites {
            bytes.extend_from_slice(&cipher.to_be_bytes());
        }

        // Compression Methods
        bytes.push(length::u8_len(
            self.compression_methods.len(),
            "Compression methods",
        )?);
        bytes.extend_from_slice(&self.compression_methods);

        // Extensions
        if !self.extensions.is_empty() {
            let mut extensions_bytes = Vec::new();

            for ext in &self.extensions {
                extensions_bytes.extend_from_slice(&ext.extension_type.to_be_bytes());
                let ext_data_len = length::u16_len(ext.data.len(), "Extension data")?;
                extensions_bytes.extend_from_slice(&ext_data_len.to_be_bytes());
                extensions_bytes.extend_from_slice(&ext.data);
            }

            let extensions_len = length::u16_len(extensions_bytes.len(), "Extensions")?;
            bytes.extend_from_slice(&extensions_len.to_be_bytes());
            bytes.extend_from_slice(&extensions_bytes);
        }

        // Update handshake length
        let handshake_len = length::u24_len(bytes.len() - handshake_len_pos - 3, "Handshake")?;
        bytes[handshake_len_pos..handshake_len_pos + 3].copy_from_slice(&handshake_len);

        // Update record length
        let record_len = length::u16_len(bytes.len() - record_len_pos - 2, "TLS record")?;
        bytes[record_len_pos..record_len_pos + 2].copy_from_slice(&record_len.to_be_bytes());

        Ok(bytes)
    }

    /// Get SNI (Server Name Indication) from extensions
    pub fn get_sni(&self) -> Result<Option<String>> {
        for ext in &self.extensions {
            if ext.extension_type == EXTENSION_SERVER_NAME {
                return Self::parse_sni(&ext.data);
            }
        }
        Ok(None)
    }

    /// Parse SNI extension data
    fn parse_sni(data: &[u8]) -> Result<Option<String>> {
        if data.len() < 5 {
            return Err(TlsError::ParseError {
                message: "SNI extension too short".to_string(),
            });
        }

        let list_len = Self::read_u16_at(data, 0, "SNI server name list length")? as usize;
        // The list length is a 16-bit wire value, so this cannot overflow `usize`.
        let list_end = 2 + list_len;
        if list_end != data.len() {
            return Err(TlsError::ParseError {
                message: "Invalid SNI server name list length".to_string(),
            });
        }

        let mut cursor = 2;

        // Server name type (1 byte, should be 0 for hostname)
        let name_type = Self::read_u8_at(data, cursor, "SNI name type")?;
        if name_type != 0 {
            return Err(TlsError::ParseError {
                message: format!("Invalid SNI name type: {}", name_type),
            });
        }
        cursor += 1;

        // Server name length (2 bytes)
        let name_len = Self::read_u16_at(data, cursor, "SNI name length")? as usize;
        cursor += 2;

        // The name length is a 16-bit wire value and `cursor` is bounded by the
        // extension length, so this cannot overflow `usize`.
        let name_end = cursor + name_len;
        if name_end > list_end {
            return Err(TlsError::ParseError {
                message: "SNI name length exceeds extension data".to_string(),
            });
        }
        if name_end != list_end {
            return Err(TlsError::ParseError {
                message: "SNI server name list contains trailing bytes".to_string(),
            });
        }

        // Server name
        let name_bytes = Self::slice_range(data, cursor, name_len, "SNI name")?;
        let sni = String::from_utf8(name_bytes.to_vec()).map_err(|error| TlsError::ParseError {
            message: format!("Invalid SNI UTF-8: {}", error),
        })?;
        Ok(Some(sni))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn tls_record(handshake_type: u8, handshake_length: usize, body: &[u8]) -> Vec<u8> {
        let record_length = 4 + body.len();
        let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03];
        record.extend_from_slice(&(record_length as u16).to_be_bytes());
        record.push(handshake_type);
        record.extend_from_slice(&[
            (handshake_length >> 16) as u8,
            (handshake_length >> 8) as u8,
            handshake_length as u8,
        ]);
        record.extend_from_slice(body);
        record
    }

    fn client_hello_body() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; RANDOM_BYTES_SIZE]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body
    }

    #[test]
    fn bounded_read_helpers_report_short_input_and_overflow() {
        assert!(
            ClientHelloCapture::read_u8_at(&[], 0, "u8")
                .unwrap_err()
                .to_string()
                .contains("u8 too short")
        );
        assert!(
            ClientHelloCapture::read_u16_at(&[], usize::MAX, "u16")
                .unwrap_err()
                .to_string()
                .contains("u16 length overflow")
        );
        assert!(
            ClientHelloCapture::read_u16_at(&[], 0, "u16")
                .unwrap_err()
                .to_string()
                .contains("u16 too short")
        );
        assert!(
            ClientHelloCapture::read_u24_at(&[], usize::MAX, "u24")
                .unwrap_err()
                .to_string()
                .contains("u24 length overflow")
        );
        assert!(
            ClientHelloCapture::read_u24_at(&[], 0, "u24")
                .unwrap_err()
                .to_string()
                .contains("u24 too short")
        );
        assert!(
            ClientHelloCapture::slice_range(&[], usize::MAX, 1, "slice")
                .unwrap_err()
                .to_string()
                .contains("slice length overflow")
        );
        assert!(
            ClientHelloCapture::slice_range(&[], 0, 1, "slice")
                .unwrap_err()
                .to_string()
                .contains("slice too short")
        );
    }

    #[test]
    fn parser_rejects_truncated_record_and_client_hello_fields() {
        let complete_body = client_hello_body();
        let mut wrong_record_type = tls_record(
            HANDSHAKE_TYPE_CLIENT_HELLO,
            complete_body.len(),
            &complete_body,
        );
        wrong_record_type[0] = 0x15;

        let mut excessive_record_length = tls_record(
            HANDSHAKE_TYPE_CLIENT_HELLO,
            complete_body.len(),
            &complete_body,
        );
        excessive_record_length[3..5].copy_from_slice(&u16::MAX.to_be_bytes());

        let mut odd_cipher_suites = complete_body.clone();
        odd_cipher_suites.truncate(35);
        odd_cipher_suites.extend_from_slice(&[0, 1]);

        let mut truncated_cipher_suite = complete_body.clone();
        truncated_cipher_suite.truncate(35);
        truncated_cipher_suite.extend_from_slice(&[0, 2, 0x13]);

        let mut truncated_compression_length = complete_body.clone();
        truncated_compression_length.truncate(39);

        let mut truncated_compression = complete_body.clone();
        truncated_compression.truncate(40);

        let short_handshake_header = vec![
            CONTENT_TYPE_HANDSHAKE,
            0x03,
            0x03,
            0x00,
            0x03,
            HANDSHAKE_TYPE_CLIENT_HELLO,
            0,
            0,
        ];

        let mut missing_extensions_length = complete_body.clone();
        missing_extensions_length.push(0);

        let cases = [
            (Vec::new(), "Data too short for TLS record header"),
            (wrong_record_type, "Not a handshake record"),
            (
                excessive_record_length,
                "TLS record length exceeds available data",
            ),
            (
                short_handshake_header,
                "Data too short for handshake header",
            ),
            (tls_record(2, 0, &[]), "Not a ClientHello"),
            (
                tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, 1, &[]),
                "Handshake length exceeds record length",
            ),
            (
                tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, 0, &[0]),
                "trailing bytes after handshake",
            ),
            (
                tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, 0, &[]),
                "Data too short for ClientHello version",
            ),
            (
                tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, 2, &[0x03, 0x03]),
                "Data too short for random",
            ),
            (
                tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, 34, &complete_body[..34]),
                "Data too short for session ID length",
            ),
            (
                tls_record(
                    HANDSHAKE_TYPE_CLIENT_HELLO,
                    35,
                    &complete_body[..34]
                        .iter()
                        .copied()
                        .chain([1])
                        .collect::<Vec<_>>(),
                ),
                "Data too short for session ID",
            ),
            (
                tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, 35, &complete_body[..35]),
                "Data too short for cipher suites length",
            ),
            (
                tls_record(
                    HANDSHAKE_TYPE_CLIENT_HELLO,
                    odd_cipher_suites.len(),
                    &odd_cipher_suites,
                ),
                "must be even",
            ),
            (
                tls_record(
                    HANDSHAKE_TYPE_CLIENT_HELLO,
                    truncated_cipher_suite.len(),
                    &truncated_cipher_suite,
                ),
                "Data too short for cipher suites",
            ),
            (
                tls_record(
                    HANDSHAKE_TYPE_CLIENT_HELLO,
                    truncated_compression_length.len(),
                    &truncated_compression_length,
                ),
                "Data too short for compression methods length",
            ),
            (
                tls_record(
                    HANDSHAKE_TYPE_CLIENT_HELLO,
                    truncated_compression.len(),
                    &truncated_compression,
                ),
                "Data too short for compression methods",
            ),
            (
                tls_record(
                    HANDSHAKE_TYPE_CLIENT_HELLO,
                    missing_extensions_length.len(),
                    &missing_extensions_length,
                ),
                "Data too short for extensions length",
            ),
        ];

        for (record, expected) in cases {
            let error = ClientHelloCapture::parse(&record)
                .expect_err("malformed ClientHello input should be rejected");
            assert!(
                error.to_string().contains(expected),
                "{error}: expected {expected}"
            );
        }
    }

    #[test]
    fn client_hello_without_extensions_block_parses_with_no_extensions() {
        let body = client_hello_body();
        let record = tls_record(HANDSHAKE_TYPE_CLIENT_HELLO, body.len(), &body);

        let capture = ClientHelloCapture::parse(&record).expect("extension-less hello is valid");

        assert!(capture.extensions.is_empty());
        assert_eq!(capture.cipher_suites, vec![0x1301]);
    }

    #[test]
    fn sni_lookup_skips_other_extensions() {
        let capture =
            ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![(0x000a, vec![0, 0])]);

        assert_eq!(capture.get_sni().unwrap(), None);
    }

    #[test]
    fn absent_extensions_return_empty_values() {
        let capture = ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![]);

        assert!(capture.get_supported_groups().unwrap().is_empty());
        assert!(capture.get_point_formats().unwrap().is_empty());
        assert_eq!(capture.get_sni().unwrap(), None);
    }

    #[test]
    fn supported_group_point_format_and_sni_lengths_are_validated() {
        assert!(
            ClientHelloCapture::parse_supported_groups(&[])
                .unwrap_err()
                .to_string()
                .contains("Supported groups length too short")
        );
        assert!(
            ClientHelloCapture::parse_supported_groups(&[0, 1, 0x17])
                .unwrap_err()
                .to_string()
                .contains("Invalid supported groups length")
        );
        assert!(
            ClientHelloCapture::parse_point_formats(&[])
                .unwrap_err()
                .to_string()
                .contains("EC point formats length too short")
        );

        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![],
            vec![(EXTENSION_SERVER_NAME, vec![0, 0, 0, 0])],
        );
        assert!(
            capture
                .get_sni()
                .unwrap_err()
                .to_string()
                .contains("SNI extension too short")
        );
    }

    #[test]
    fn test_synthetic_client_hello() {
        let client_hello = ClientHelloCapture::synthetic(
            0x0303, // TLS 1.2
            vec![0xc02f, 0xc030, 0x009e, 0x009f],
            vec![
                (0, vec![]),                    // server_name (empty for test)
                (10, vec![0, 4, 0, 23, 0, 24]), // supported_groups: secp256r1, secp384r1
                (11, vec![1, 0]),               // ec_point_formats: uncompressed
            ],
        );

        assert_eq!(client_hello.version, 0x0303);
        assert_eq!(client_hello.cipher_suites.len(), 4);
        assert_eq!(client_hello.extensions.len(), 3);

        let groups = client_hello
            .get_supported_groups()
            .expect("supported groups should parse");
        assert_eq!(groups, vec![23, 24]);

        let formats = client_hello
            .get_point_formats()
            .expect("point formats should parse");
        assert_eq!(formats, vec![0]);
    }

    #[test]
    fn client_hello_round_trips_cipher_suites_and_sni() {
        let hostname = b"example.test";
        let mut sni_data = vec![0, (hostname.len() + 3) as u8, 0];
        sni_data.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(hostname);
        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301, 0x1302],
            vec![(EXTENSION_SERVER_NAME, sni_data)],
        );

        let encoded = capture.to_bytes().expect("ClientHello should serialize");
        let parsed = ClientHelloCapture::parse(&encoded).expect("ClientHello should parse");

        assert_eq!(parsed.cipher_suites, vec![0x1301, 0x1302]);
        assert_eq!(parsed.extensions.len(), 1);
        assert_eq!(
            parsed.get_sni().expect("SNI should parse").as_deref(),
            Some("example.test")
        );
    }

    #[test]
    fn test_supported_groups_parsing() {
        let data = vec![0, 4, 0, 23, 0, 24]; // Length: 4, Groups: 23, 24
        let groups = ClientHelloCapture::parse_supported_groups(&data)
            .expect("supported groups should parse");
        assert_eq!(groups, vec![23, 24]);
    }

    #[test]
    fn test_supported_groups_rejects_trailing_byte() {
        let data = vec![0, 3, 0, 23, 0];
        let err = ClientHelloCapture::parse_supported_groups(&data)
            .expect_err("trailing byte should fail");
        assert!(err.to_string().contains("Invalid supported groups length"));
    }

    #[test]
    fn test_point_formats_parsing() {
        let data = vec![1, 0]; // Length: 1, Format: 0 (uncompressed)
        let formats =
            ClientHelloCapture::parse_point_formats(&data).expect("point formats should parse");
        assert_eq!(formats, vec![0]);
    }

    #[test]
    fn test_point_formats_rejects_trailing_byte() {
        let data = vec![1, 0, 1];
        let err =
            ClientHelloCapture::parse_point_formats(&data).expect_err("trailing byte should fail");
        assert!(err.to_string().contains("Invalid EC point formats length"));
    }

    #[test]
    fn test_parse_rejects_malformed_extension_length() {
        let capture = ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![(0x0000, vec![])]);
        let mut bytes = capture.to_bytes().expect("ClientHello should serialize");

        let ext_len_pos = bytes.len() - 2;
        bytes[ext_len_pos] = 0x00;
        bytes[ext_len_pos + 1] = 0x01;

        let err = ClientHelloCapture::parse(&bytes).expect_err("malformed extension should fail");
        assert!(
            err.to_string()
                .contains("Data too short for extension data")
        );
    }

    #[test]
    fn test_parse_rejects_extension_block_trailing_bytes() {
        let capture = ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![(0x0000, vec![])]);
        let mut bytes = capture.to_bytes().expect("ClientHello should serialize");

        let ext_block_len_pos = bytes.len() - 6;
        bytes[ext_block_len_pos..ext_block_len_pos + 2].copy_from_slice(&[0x00, 0x00]);

        let err =
            ClientHelloCapture::parse(&bytes).expect_err("trailing extension bytes should fail");
        assert!(
            err.to_string()
                .contains("ClientHello extension block contains trailing bytes")
        );
    }

    #[test]
    fn parser_rejects_truncated_extension_block_and_header() {
        let mut truncated_block = client_hello_body();
        truncated_block.extend_from_slice(&[0x00, 0x05, 0x00, 0x00, 0x00, 0x00]);
        let error = ClientHelloCapture::parse(&tls_record(
            HANDSHAKE_TYPE_CLIENT_HELLO,
            truncated_block.len(),
            &truncated_block,
        ))
        .expect_err("declared extension block beyond the record should fail");
        assert!(error.to_string().contains("Data too short for extensions"));

        let mut truncated_header = client_hello_body();
        truncated_header.extend_from_slice(&[0x00, 0x03, 0x00, 0x00, 0x00]);
        let error = ClientHelloCapture::parse(&tls_record(
            HANDSHAKE_TYPE_CLIENT_HELLO,
            truncated_header.len(),
            &truncated_header,
        ))
        .expect_err("extension header shorter than four bytes should fail");
        assert!(
            error
                .to_string()
                .contains("Data too short for extension header")
        );
    }

    #[test]
    fn test_parse_rejects_body_after_handshake_end() {
        let capture = ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![]);
        let mut bytes = capture.to_bytes().expect("ClientHello should serialize");
        bytes[6..9].copy_from_slice(&[0x00, 0x00, 0x00]);

        let err =
            ClientHelloCapture::parse(&bytes).expect_err("truncated handshake body must fail");
        assert!(err.to_string().contains("trailing bytes after handshake"));
    }

    #[test]
    fn test_parse_rejects_trailing_bytes_after_handshake_end() {
        let capture = ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![(0x0000, vec![])]);
        let mut bytes = capture.to_bytes().expect("ClientHello should serialize");
        bytes[6..9].copy_from_slice(&[0x00, 0x00, 0x29]);

        let err = ClientHelloCapture::parse(&bytes)
            .expect_err("trailing bytes after ClientHello handshake should fail");
        assert!(err.to_string().contains("trailing bytes after handshake"));
    }

    #[test]
    fn test_to_bytes_rejects_oversized_cipher_suite_list() {
        let capture = ClientHelloCapture::synthetic(0x0303, vec![0x1301; 32768], vec![]);
        let err = capture
            .to_bytes()
            .expect_err("oversized cipher list should fail");

        assert!(
            err.to_string()
                .contains("Cipher suites length is too large")
        );
    }

    #[test]
    fn test_to_bytes_rejects_oversized_session_compression_and_extension_lengths() {
        let oversized_session_id = ClientHelloCapture {
            session_id: vec![0; 256],
            ..ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![])
        };
        assert!(
            oversized_session_id
                .to_bytes()
                .unwrap_err()
                .to_string()
                .contains("Session ID length is too large")
        );

        let oversized_compression = ClientHelloCapture {
            compression_methods: vec![0; 256],
            ..ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![])
        };
        assert!(
            oversized_compression
                .to_bytes()
                .unwrap_err()
                .to_string()
                .contains("Compression methods length is too large")
        );

        let oversized_extension_data = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(0x1234, vec![0; usize::from(u16::MAX) + 1])],
        );
        assert!(
            oversized_extension_data
                .to_bytes()
                .unwrap_err()
                .to_string()
                .contains("Extension data length is too large")
        );

        let oversized_extension_block = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(0x1234, vec![0; 32_763]), (0x5678, vec![0; 32_764])],
        );
        assert!(
            oversized_extension_block
                .to_bytes()
                .unwrap_err()
                .to_string()
                .contains("TLS record length is too large")
        );
    }

    #[test]
    fn test_get_sni_rejects_invalid_utf8() {
        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(
                EXTENSION_SERVER_NAME,
                vec![0x00, 0x04, 0x00, 0x00, 0x01, 0xff],
            )],
        );

        let err = capture.get_sni().unwrap_err();
        assert!(err.to_string().contains("Invalid SNI UTF-8"));
    }

    #[test]
    fn test_get_sni_rejects_invalid_name_type() {
        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(
                EXTENSION_SERVER_NAME,
                vec![0x00, 0x04, 0x01, 0x00, 0x01, b'a'],
            )],
        );

        let err = capture.get_sni().expect_err("invalid SNI type should fail");
        assert!(err.to_string().contains("Invalid SNI name type"));
    }

    #[test]
    fn test_get_sni_rejects_trailing_bytes_after_declared_list() {
        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(
                EXTENSION_SERVER_NAME,
                vec![0x00, 0x04, 0x00, 0x00, 0x01, b'a', b'b'],
            )],
        );

        let err = capture
            .get_sni()
            .expect_err("SNI list trailing bytes should fail");
        assert!(
            err.to_string()
                .contains("Invalid SNI server name list length")
        );
    }

    #[test]
    fn test_get_sni_rejects_trailing_bytes_after_name() {
        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(
                EXTENSION_SERVER_NAME,
                vec![0x00, 0x05, 0x00, 0x00, 0x01, b'a', b'b'],
            )],
        );

        let err = capture
            .get_sni()
            .expect_err("SNI name trailing bytes should fail");
        assert!(
            err.to_string()
                .contains("SNI server name list contains trailing bytes")
        );
    }

    #[test]
    fn test_get_sni_rejects_name_beyond_declared_list() {
        let capture = ClientHelloCapture::synthetic(
            0x0303,
            vec![0x1301],
            vec![(
                EXTENSION_SERVER_NAME,
                vec![0x00, 0x04, 0x00, 0x00, 0x02, b'a'],
            )],
        );

        let err = capture
            .get_sni()
            .expect_err("SNI name beyond list should fail");
        assert!(err.to_string().contains("SNI name length exceeds"));
    }

    #[test]
    fn test_round_trip_serialization() {
        let client_hello = ClientHelloCapture::synthetic(
            0x0303,
            vec![0xc02f, 0xc030],
            vec![(10, vec![0, 2, 0, 23])],
        );

        let bytes = client_hello
            .to_bytes()
            .expect("ClientHello should serialize");
        assert!(!bytes.is_empty());

        // Should be able to parse back
        let parsed = ClientHelloCapture::parse(&bytes);
        assert!(parsed.is_ok());

        let parsed = parsed.expect("test assertion should succeed");
        assert_eq!(parsed.version, client_hello.version);
        assert_eq!(parsed.cipher_suites, client_hello.cipher_suites);
    }
}
