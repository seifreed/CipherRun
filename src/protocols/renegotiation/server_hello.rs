use super::bytes;
use crate::Result;
use crate::constants::{CONTENT_TYPE_HANDSHAKE, EXTENSION_RENEGOTIATION_INFO};

pub(super) fn has_renegotiation_info_extension(response: &[u8]) -> Result<bool> {
    const HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;

    if response.first() != Some(&CONTENT_TYPE_HANDSHAKE)
        || bytes::read_u8_at(response, 5, "ServerHello handshake type")?
            != HANDSHAKE_TYPE_SERVER_HELLO
    {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello handshake type missing or invalid".to_string(),
        });
    }

    if response.len() < 44 {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello truncated before minimum renegotiation extension length"
                .to_string(),
        });
    }

    let record_len = bytes::read_u16_at(response, 3, "TLS record length")? as usize;
    let record_end = 5 + record_len;
    if record_end > response.len() {
        return Err(crate::TlsError::ParseError {
            message: "TLS record length exceeds available data".to_string(),
        });
    }
    let handshake_len = bytes::read_u24_at(response, 6, "ServerHello handshake length")?;
    let handshake_end = 9 + handshake_len;
    if handshake_end > record_end {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello handshake length exceeds record length".to_string(),
        });
    }

    let sid_len_offset = 5 + 4 + 2 + 32;
    if sid_len_offset >= handshake_end {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello truncated before session_id_len".to_string(),
        });
    }
    let sid_len =
        bytes::read_u8_at(response, sid_len_offset, "ServerHello session_id_len")? as usize;

    let ext_len_offset = sid_len_offset + 4 + sid_len;
    // RFC 5246 7.4.1.3: the extensions field is optional. A ServerHello that
    // ends after compression_method carries no renegotiation_info, which RFC
    // 5746 3.4 reads as "secure renegotiation not supported" (typical of the
    // pre-RFC 5746 servers CVE-2009-3555 is about).
    if ext_len_offset == handshake_end {
        return Ok(false);
    }
    let ext_start = ext_len_offset + 2;
    if ext_start > handshake_end {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello truncated before extensions length".to_string(),
        });
    }
    let ext_total =
        bytes::read_u16_at(response, ext_len_offset, "ServerHello extensions length")? as usize;

    let ext_end = ext_start + ext_total;
    if ext_end > handshake_end {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello extension block extends beyond declared length".to_string(),
        });
    }
    if ext_end != handshake_end {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello extension block contains trailing bytes".to_string(),
        });
    }
    if ext_start >= ext_end {
        return Ok(false);
    }

    let mut pos = ext_start;
    while pos + 4 <= ext_end {
        let ext_header_end = pos + 4;
        let ext_type = bytes::read_u16_at(response, pos, "ServerHello extension type")?;
        let ext_len_offset = pos + 2;
        let ext_len =
            bytes::read_u16_at(response, ext_len_offset, "ServerHello extension length")? as usize;
        let ext_data_end = ext_header_end + ext_len;
        if ext_data_end > ext_end {
            return Err(crate::TlsError::ParseError {
                message: "ServerHello truncated in renegotiation extension data".to_string(),
            });
        }
        if ext_type == EXTENSION_RENEGOTIATION_INFO {
            return Ok(true);
        }
        pos = ext_data_end;
    }
    if pos != ext_end {
        return Err(crate::TlsError::ParseError {
            message: "ServerHello extension block contains trailing bytes".to_string(),
        });
    }
    Ok(false)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::has_renegotiation_info_extension;

    fn server_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.push(0); // Empty session ID.
        body.extend_from_slice(&[0xc0, 0x2f, 0]); // Cipher suite and compression.
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);

        let handshake_len = body.len();
        let record_len = handshake_len + 4;
        let mut response = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03];
        response.extend_from_slice(&(record_len as u16).to_be_bytes());
        response.push(0x02);
        response.extend_from_slice(&[
            ((handshake_len >> 16) & 0xff) as u8,
            ((handshake_len >> 8) & 0xff) as u8,
            (handshake_len & 0xff) as u8,
        ]);
        response.extend_from_slice(&body);
        response
    }

    use crate::constants::CONTENT_TYPE_HANDSHAKE;

    #[test]
    fn finds_renegotiation_extension_and_accepts_other_extensions() {
        assert!(
            has_renegotiation_info_extension(&server_hello(&[0xff, 0x01, 0x00, 0x01, 0x00,]))
                .unwrap()
        );
        assert!(
            !has_renegotiation_info_extension(&server_hello(&[0x00, 0x00, 0x00, 0x01, 0x01,]))
                .unwrap()
        );
        assert!(!has_renegotiation_info_extension(&server_hello(&[])).unwrap());
    }

    #[test]
    fn rejects_malformed_server_hello_lengths_and_types() {
        let response = server_hello(&[]);

        let mut invalid_content_type = response.clone();
        invalid_content_type[0] = 0x15;
        assert!(has_renegotiation_info_extension(&invalid_content_type).is_err());

        let mut invalid_handshake_type = response.clone();
        invalid_handshake_type[5] = 0x01;
        assert!(has_renegotiation_info_extension(&invalid_handshake_type).is_err());

        assert!(has_renegotiation_info_extension(&response[..43]).is_err());

        let mut oversized_record = response.clone();
        oversized_record[3..5].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(has_renegotiation_info_extension(&oversized_record).is_err());

        let mut oversized_handshake = response.clone();
        oversized_handshake[6..9].copy_from_slice(&[0xff; 3]);
        assert!(has_renegotiation_info_extension(&oversized_handshake).is_err());

        // A handshake that ends after compression_method has no extensions
        // (the record's remaining bytes belong to the next message).
        let mut no_extensions = response.clone();
        no_extensions[6..9].copy_from_slice(&[0, 0, 38]);
        assert!(!has_renegotiation_info_extension(&no_extensions).unwrap());

        let mut short_handshake = response.clone();
        short_handshake[6..9].copy_from_slice(&[0, 0, 37]);
        assert!(has_renegotiation_info_extension(&short_handshake).is_err());

        let mut missing_session_id = response.clone();
        missing_session_id[6..9].copy_from_slice(&[0, 0, 34]);
        assert!(has_renegotiation_info_extension(&missing_session_id).is_err());

        let mut extensions_beyond_handshake = response.clone();
        extensions_beyond_handshake[43] = 32;
        extensions_beyond_handshake[6..9].copy_from_slice(&[0, 0, 35]);
        assert!(has_renegotiation_info_extension(&extensions_beyond_handshake).is_err());

        let mut oversized_extensions = response;
        oversized_extensions[47..49].copy_from_slice(&1u16.to_be_bytes());
        assert!(has_renegotiation_info_extension(&oversized_extensions).is_err());
    }
}
