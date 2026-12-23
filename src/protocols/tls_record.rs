use crate::constants::{BUFFER_SIZE_MAX_WITH_OVERHEAD, TLS_RECORD_HEADER_SIZE};

pub(crate) fn total_len(header: &[u8; TLS_RECORD_HEADER_SIZE]) -> Option<usize> {
    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let total_len = TLS_RECORD_HEADER_SIZE + record_len;
    if total_len > BUFFER_SIZE_MAX_WITH_OVERHEAD {
        return None;
    }
    Some(total_len)
}

/// Whether `response` starts with a protocol_version alert: the server
/// refuses every version the ClientHello offered (RFC 8446 section 4.2.1,
/// RFC 5246 appendix E.1). To a hello offering at most TLS 1.2 this is how
/// TLS 1.3-only servers answer, which leaves nothing for a TLS 1.2-and-lower
/// attack to target.
pub(crate) fn is_protocol_version_alert(response: &[u8]) -> bool {
    response.first() == Some(&crate::constants::CONTENT_TYPE_ALERT)
        && response.get(6) == Some(&crate::constants::ALERT_PROTOCOL_VERSION)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_record() {
        let max_record_len = BUFFER_SIZE_MAX_WITH_OVERHEAD - TLS_RECORD_HEADER_SIZE;
        let allowed = max_record_len as u16;
        let rejected = (max_record_len + 1) as u16;

        let allowed_header = [0x16, 0x03, 0x03, (allowed >> 8) as u8, allowed as u8];
        assert_eq!(
            total_len(&allowed_header),
            Some(BUFFER_SIZE_MAX_WITH_OVERHEAD)
        );

        let rejected_header = [0x16, 0x03, 0x03, (rejected >> 8) as u8, rejected as u8];
        assert_eq!(total_len(&rejected_header), None);
    }

    #[test]
    fn protocol_version_alert_is_recognised() {
        assert!(is_protocol_version_alert(&[
            0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46
        ]));
        assert!(!is_protocol_version_alert(&[
            0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28
        ]));
        assert!(!is_protocol_version_alert(&[
            0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46
        ]));
        assert!(!is_protocol_version_alert(&[0x15, 0x03, 0x03]));
    }
}
