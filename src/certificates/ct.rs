// Certificate Transparency (CT): embedded SCT counting
// RFC 6962 - Certificate Transparency

use crate::Result;

/// Count SCTs given the raw certificate-extension value bytes.
///
/// RFC 6962 §3.3: after x509-parser strips the mandatory extnValue OCTET
/// STRING, the SCT extension still wraps the SignedCertificateTimestampList
/// in an inner DER OCTET STRING. It must be unwrapped first; counting against
/// the raw value would read the inner OCTET STRING tag/length as the SCT-list
/// length and yield a wrong (usually zero) count.
pub(crate) fn count_scts_in_extension_value(ext_value: &[u8]) -> Result<usize> {
    let parsed_inner = x509_parser::der_parser::der::parse_der_octetstring(ext_value);
    let sct_list: &[u8] = match &parsed_inner {
        Ok((rest, _)) if !rest.is_empty() => {
            return Err(crate::TlsError::ParseError {
                message: "Malformed SCT extension: trailing bytes after inner OCTET STRING"
                    .to_string(),
            });
        }
        Ok((_, obj)) => obj.as_slice().unwrap_or(ext_value),
        Err(error) if ext_value.first() == Some(&0x04) => {
            return Err(crate::TlsError::ParseError {
                message: format!("Malformed SCT extension: invalid inner OCTET STRING: {error}"),
            });
        }
        Err(_) => ext_value,
    };

    count_scts_in_list(sct_list)
}

/// Count SCTs in SCT list
fn count_scts_in_list(sct_list: &[u8]) -> Result<usize> {
    if sct_list.len() < 2 {
        return Err(crate::error::TlsError::ParseError {
            message: "Malformed SCT list: too short".to_string(),
        });
    }

    // Read total length (big-endian u16)
    let total_len = u16::from_be_bytes([sct_list[0], sct_list[1]]) as usize;

    // Validate that we have enough data for the declared length
    // The total_len represents the number of bytes that follow the 2-byte length field
    if total_len + 2 > sct_list.len() {
        return Err(crate::error::TlsError::ParseError {
            message: format!(
                "Malformed SCT list: declared length {} exceeds data length {}",
                total_len + 2,
                sct_list.len()
            ),
        });
    }
    if total_len + 2 != sct_list.len() {
        return Err(crate::error::TlsError::ParseError {
            message: "Malformed SCT list: trailing bytes after declared length".to_string(),
        });
    }

    let mut count = 0;
    let mut pos = 2usize;
    let end_pos = 2 + total_len;

    // Parse each SCT entry within the declared length
    while pos + 2 <= end_pos {
        // Each SCT starts with 2-byte length
        let sct_len = u16::from_be_bytes([sct_list[pos], sct_list[pos + 1]]) as usize;
        pos += 2;

        let next_pos = pos + sct_len;

        if next_pos > end_pos {
            return Err(crate::error::TlsError::ParseError {
                message: format!(
                    "Malformed SCT entry: SCT at offset {} with length {} extends past list end {}",
                    pos, sct_len, end_pos
                ),
            });
        }

        // Skip SCT data
        pos = next_pos;
        count += 1;
    }
    if pos != end_pos {
        return Err(crate::error::TlsError::ParseError {
            message: "Malformed SCT entry: trailing bytes in SCT list".to_string(),
        });
    }

    Ok(count)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_count_scts_in_list() {
        let sct_list = vec![
            0x00, 0x0c, // total length
            0x00, 0x03, 0x01, 0x02, 0x03, // entry 1
            0x00, 0x05, 0x04, 0x05, 0x06, 0x07, 0x08, // entry 2
        ];
        let count = count_scts_in_list(&sct_list).expect("test assertion should succeed");
        assert_eq!(count, 2);
    }

    #[test]
    fn test_count_scts_in_extension_value_unwraps_der_octet_string() {
        // Inner SignedCertificateTimestampList: 2-byte total length + 2 entries.
        let sct_list = [
            0x00, 0x0c, // total length
            0x00, 0x03, 0x01, 0x02, 0x03, // entry 1
            0x00, 0x05, 0x04, 0x05, 0x06, 0x07, 0x08, // entry 2
        ];
        // RFC 6962 double-wrap: the extension value is a DER OCTET STRING
        // (tag 0x04, length 14) wrapping the SCT list.
        let mut ext_value = vec![0x04, sct_list.len() as u8];
        ext_value.extend_from_slice(&sct_list);

        let count =
            count_scts_in_extension_value(&ext_value).expect("test assertion should succeed");
        assert_eq!(
            count, 2,
            "must unwrap the inner OCTET STRING before counting"
        );
    }

    #[test]
    fn test_count_scts_in_extension_value_accepts_unwrapped_sct_list() {
        let unwrapped_sct_list = [0x00, 0x04, 0x00, 0x02, 0xaa, 0xbb];

        assert_eq!(
            count_scts_in_extension_value(&unwrapped_sct_list)
                .expect("an unwrapped SCT list should be accepted"),
            1
        );
    }

    #[test]
    fn test_count_scts_in_extension_value_rejects_malformed_inputs() {
        for (ext_value, expected) in [
            (vec![0x04, 0x02, 0x00, 0x00, 0xff], "trailing bytes"),
            (vec![0x04, 0x01, 0x00], "too short"),
            (vec![0x04, 0x82, 0x00], "invalid inner OCTET STRING"),
        ] {
            let err = count_scts_in_extension_value(&ext_value)
                .expect_err("malformed SCT extension value should fail");

            assert!(err.to_string().contains(expected));
        }
    }

    #[test]
    fn test_count_scts_in_list_rejects_malformed_inputs() {
        for sct_list in [vec![], vec![0x00]] {
            let err =
                count_scts_in_list(&sct_list).expect_err("truncated SCT list header should fail");
            assert!(err.to_string().contains("too short"));
        }

        for (sct_list, expected) in [
            (vec![0x00, 0x04, 0x00, 0x05, 0x01], "declared length"),
            (vec![0x00, 0x03, 0x00, 0x04, 0xaa], "extends past list end"),
            (
                vec![0x00, 0x04, 0x00, 0x01, 0xaa, 0xff],
                "trailing bytes in SCT list",
            ),
            (
                vec![0x00, 0x05, 0x00, 0x03, 0x01, 0x02, 0x03, 0xff],
                "trailing bytes",
            ),
            (
                vec![0x00, 0x06, 0x00, 0x03, 0x01, 0x02, 0x03, 0xff],
                "trailing bytes",
            ),
        ] {
            let err = count_scts_in_list(&sct_list).expect_err("malformed SCT list should fail");
            assert!(err.to_string().contains(expected));
        }
    }
}
