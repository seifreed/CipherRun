use super::TestStatus;
use crate::constants::{CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE};

pub(super) fn alert_is_complete(buffer: &[u8], n: usize) -> bool {
    if n < 7 || n != buffer.len() || buffer.first() != Some(&CONTENT_TYPE_ALERT) {
        return false;
    }
    let alert_record_len = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
    alert_record_len == 2 && n == 5 + alert_record_len
}

/// Alert descriptions a server sends when it fails to decrypt a record:
/// bad_record_mac, decryption_failed and record_overflow.
const DECRYPTION_FAILURE_ALERTS: [u8; 3] = [0x14, 0x15, 0x16];

/// Verdict for an alert answering the premature CCS (`second_ccs_sent ==
/// false`) or the follow-up CCS. Any alert to the first CCS is a rejection; to
/// the second, only a decryption failure shows the first one was accepted.
pub(super) fn classify_alert(description: u8, second_ccs_sent: bool) -> TestStatus {
    match (second_ccs_sent, description) {
        (false, _) | (true, 0x0a | 0x28) => TestStatus::NotVulnerable,
        (true, d) if DECRYPTION_FAILURE_ALERTS.contains(&d) => TestStatus::Vulnerable,
        (true, _) => TestStatus::Inconclusive,
    }
}

pub(super) fn handshake_is_normal_continuation(record: &[u8], record_len: usize) -> bool {
    if record.first() != Some(&CONTENT_TYPE_HANDSHAKE) || record.len() != 5 + record_len {
        return false;
    }
    if record_len < 4 {
        return false;
    }
    matches!(
        record.get(5).copied(),
        Some(0x02 | 0x0B | 0x0C | 0x0D | 0x0E | 0x16)
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_are_classified_by_probe_stage() {
        // Any alert to the premature CCS itself is a rejection.
        assert_eq!(classify_alert(0x14, false), TestStatus::NotVulnerable);
        assert_eq!(classify_alert(0x0a, false), TestStatus::NotVulnerable);
        // To the second CCS: decryption failures prove the first was accepted.
        for description in [0x14, 0x15, 0x16] {
            assert_eq!(classify_alert(description, true), TestStatus::Vulnerable);
        }
        assert_eq!(classify_alert(0x0a, true), TestStatus::NotVulnerable);
        assert_eq!(classify_alert(0x28, true), TestStatus::NotVulnerable);
        assert_eq!(classify_alert(0x46, true), TestStatus::Inconclusive);
    }
}
