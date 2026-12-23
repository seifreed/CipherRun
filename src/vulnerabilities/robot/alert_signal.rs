use crate::utils::byte_parse::read_u16_at;
use std::collections::HashSet;

/// What the server did after the malformed ClientKeyExchange flight. Besides
/// the first record it sent, the way it ended the connection is itself a
/// Bleichenbacher oracle signal: the ROBOT paper and robot-detect classify a
/// timeout, a reset and a close without alert as distinct responses (F5, Cisco
/// ACE and others answered one padding class with an alert and another with
/// silence or a reset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RobotResponse {
    Record(Vec<u8>),
    ConnectionClosed,
    ConnectionReset,
    Timeout,
}

/// Deterministic per-vector signal compared across ROBOT vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Signal {
    Alert(u8),
    /// Any record other than a well-formed alert; the record bytes themselves
    /// are compared by the response-pattern analysis.
    OtherRecord,
    ConnectionClosed,
    ConnectionReset,
    Timeout,
}

fn signal(response: &RobotResponse) -> Signal {
    match response {
        RobotResponse::Record(record) => {
            alert_description_code(record).map_or(Signal::OtherRecord, Signal::Alert)
        }
        RobotResponse::ConnectionClosed => Signal::ConnectionClosed,
        RobotResponse::ConnectionReset => Signal::ConnectionReset,
        RobotResponse::Timeout => Signal::Timeout,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CodeSignal {
    ConfirmedOracle,
    Inconclusive,
    None,
}

/// Extract the description byte from a TLS alert record only if the record is
/// structurally complete.
pub(super) fn alert_description_code(response: &[u8]) -> Option<u8> {
    if response.len() >= 7 && response.first() == Some(&0x15) {
        let record_len = usize::from(read_u16_at(response, 3)?);
        if record_len == 2 && response.len() == 5 + record_len {
            return response.get(6).copied();
        }
    }
    None
}

pub(super) fn classify(
    per_vector: &[Vec<RobotResponse>],
    confirmation_rounds: usize,
) -> CodeSignal {
    let mut stable_codes: HashSet<Signal> = HashSet::new();
    let mut missing_confirmation = false;
    for probes in per_vector {
        // A vector with fewer answers than rounds, none at all included, was
        // not measured deterministically: it cannot rule out an oracle.
        if probes.len() < confirmation_rounds {
            missing_confirmation = true;
            continue;
        }
        let codes: HashSet<Signal> = probes.iter().map(signal).collect();
        match codes.len() {
            1 => stable_codes.extend(codes),
            _ => return CodeSignal::Inconclusive,
        }
    }

    if stable_codes.len() > 1 {
        CodeSignal::ConfirmedOracle
    } else if missing_confirmation {
        CodeSignal::Inconclusive
    } else {
        CodeSignal::None
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_alert_record_with_trailing_bytes() {
        let response = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00];
        assert_eq!(alert_description_code(&response), None);
    }

    fn alert(description: u8) -> RobotResponse {
        RobotResponse::Record(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description])
    }

    #[test]
    fn requires_confirmed_samples() {
        let alert_46 = alert(0x46);
        let alert_47 = alert(0x47);
        let per_vector = vec![vec![alert_46], vec![alert_47]];

        assert_eq!(classify(&per_vector, 2), CodeSignal::Inconclusive);
    }

    #[test]
    fn a_vector_without_answers_is_unconfirmed() {
        // Both rounds of one padding class failed transiently while the
        // others answered alike: that class was never measured, so the
        // probe cannot claim there is no oracle.
        let answered = vec![alert(0x28), alert(0x28)];
        assert_eq!(
            classify(&[Vec::new(), answered.clone(), answered.clone()], 2),
            CodeSignal::Inconclusive
        );
        // An oracle confirmed among the measured vectors still stands.
        assert_eq!(
            classify(
                &[
                    Vec::new(),
                    answered,
                    vec![RobotResponse::Timeout, RobotResponse::Timeout]
                ],
                2
            ),
            CodeSignal::ConfirmedOracle
        );
    }

    #[test]
    fn ignores_non_alerts_and_rejects_mixed_alerts() {
        let non_alert = [0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        assert_eq!(alert_description_code(&non_alert), None);
        assert_eq!(
            classify(&[vec![RobotResponse::Record(non_alert.to_vec())]], 1),
            CodeSignal::None
        );

        assert_eq!(
            classify(&[vec![alert(0x46), alert(0x47)]], 2),
            CodeSignal::Inconclusive
        );
    }

    #[test]
    fn connection_endings_are_oracle_signals() {
        // Alert for one padding class, silence for another: the classic
        // ROBOT "alert vs timeout" oracle.
        for ending in [
            RobotResponse::Timeout,
            RobotResponse::ConnectionClosed,
            RobotResponse::ConnectionReset,
        ] {
            assert_eq!(
                classify(
                    &[
                        vec![ending.clone(), ending.clone()],
                        vec![alert(0x28), alert(0x28)],
                    ],
                    2
                ),
                CodeSignal::ConfirmedOracle,
                "{ending:?}"
            );
            // An ending that flips between rounds is not deterministic.
            assert_eq!(
                classify(&[vec![ending.clone(), alert(0x28)]], 2),
                CodeSignal::Inconclusive,
                "{ending:?}"
            );
        }
        // The same ending for every vector is no oracle.
        assert_eq!(
            classify(
                &[
                    vec![RobotResponse::Timeout, RobotResponse::Timeout],
                    vec![RobotResponse::Timeout, RobotResponse::Timeout],
                ],
                2
            ),
            CodeSignal::None
        );
    }
}
