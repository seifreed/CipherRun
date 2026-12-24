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

/// Length of the warning-level alert record that starts `buffer`, if any.
///
/// A warning alert does not end the connection (RFC 5246 section 7.2): a
/// server that does not know the requested name may send a warning
/// `unrecognized_name` (RFC 6066 section 3) and go on with its ServerHello,
/// as Apache and `openssl s_server -servername` do. close_notify is left
/// alone, since it does end the connection.
pub(crate) fn leading_warning_alert_len(buffer: &[u8]) -> Option<usize> {
    const WARNING_ALERT_RECORD_LEN: usize = TLS_RECORD_HEADER_SIZE + 2;
    let is_warning = buffer.len() >= WARNING_ALERT_RECORD_LEN
        && buffer[0] == crate::constants::CONTENT_TYPE_ALERT
        && buffer[3..5] == [0x00, 0x02]
        && is_non_closing_warning(&buffer[5..WARNING_ALERT_RECORD_LEN]);
    is_warning.then_some(WARNING_ALERT_RECORD_LEN)
}

/// Whether an alert record's body is a warning that leaves the handshake
/// going (see [`leading_warning_alert_len`]).
pub(crate) fn is_non_closing_warning(alert_body: &[u8]) -> bool {
    matches!(
        alert_body,
        [crate::constants::ALERT_LEVEL_WARNING, description]
            if *description != crate::constants::ALERT_CLOSE_NOTIFY
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_warning_alert_len_skips_only_complete_non_closing_warnings() {
        let unrecognized_name = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70, 0x16];
        assert_eq!(leading_warning_alert_len(&unrecognized_name), Some(7));
        // Fatal alerts, close_notify, incomplete records and other content
        // types are not skipped.
        for buffer in [
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28][..],
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00][..],
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x01][..],
            &[0x15, 0x03, 0x03, 0x00, 0x03, 0x01, 0x70][..],
            &[0x16, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70][..],
        ] {
            assert_eq!(leading_warning_alert_len(buffer), None, "{buffer:02x?}");
        }
    }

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
