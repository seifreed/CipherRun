use super::{EarlyDataSizeInfo, EarlyDataSupportStatus, ReplayTestResult};

/// Classify the two replay-phase 0-RTT probes. They run only after 0-RTT
/// acceptance was established, and each uses a distinct single-use ticket, so
/// no outcome can show anti-replay protection: RFC 8446 Section 8 defences
/// (single-use tickets, ClientHello recording, freshness windows) all accept a
/// fresh ticket. A rejected probe only means that ticket was not used for
/// 0-RTT (the server issued fewer tickets, or declined early data).
pub(super) fn classify_pair(
    first: EarlyDataSupportStatus,
    second: EarlyDataSupportStatus,
) -> ReplayTestResult {
    use EarlyDataSupportStatus::{NotSupported, Supported};
    match (first, second) {
        (Supported, Supported) => ReplayTestResult {
            tested: true,
            vulnerable: true,
            inconclusive: true,
            details: "Server accepted 0-RTT data on two resumed connections using distinct \
                session tickets; a byte-identical replay was not attempted, so anti-replay \
                protection is unverified"
                .to_string(),
        },
        (Supported, _) | (_, Supported) => ReplayTestResult {
            tested: true,
            vulnerable: true,
            inconclusive: true,
            details: "Server accepted 0-RTT data on one of two resumed connections; a \
                byte-identical replay was not attempted, and declining early data on a \
                distinct ticket is no anti-replay evidence, so anti-replay protection is \
                unverified"
                .to_string(),
        },
        (NotSupported, NotSupported) => ReplayTestResult {
            tested: true,
            vulnerable: false,
            inconclusive: true,
            details: "Server declined 0-RTT data on both replay probes after accepting it \
                earlier; anti-replay protection cannot be inferred from declined distinct \
                tickets"
                .to_string(),
        },
        _ => ReplayTestResult {
            tested: false,
            vulnerable: false,
            inconclusive: true,
            details: "Early Data replay test inconclusive - no probe result".to_string(),
        },
    }
}

pub(super) fn inconclusive_with_size(info: &EarlyDataSizeInfo) -> ReplayTestResult {
    ReplayTestResult {
        tested: false,
        vulnerable: false,
        inconclusive: true,
        details: format!(
            "Early Data replay test inconclusive (max: {} bytes, estimated: {})",
            info.max_early_data_size
                .map(|size| size.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            info.is_estimated
        ),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_repeated_early_data_acceptance_as_potential_exposure() {
        let result = classify_pair(
            EarlyDataSupportStatus::Supported,
            EarlyDataSupportStatus::Supported,
        );
        assert!(result.tested);
        assert!(result.vulnerable);
        // Two acceptances with distinct tickets do not prove a replay.
        assert!(result.inconclusive);
        assert!(result.details.contains("distinct session tickets"));
    }

    #[test]
    fn declined_second_probe_is_still_potential_exposure() {
        // A server issuing one ticket leaves the second probe without one; that
        // is not anti-replay protection.
        for (first, second) in [
            (
                EarlyDataSupportStatus::Supported,
                EarlyDataSupportStatus::NotSupported,
            ),
            (
                EarlyDataSupportStatus::NotSupported,
                EarlyDataSupportStatus::Supported,
            ),
            (
                EarlyDataSupportStatus::Supported,
                EarlyDataSupportStatus::Inconclusive,
            ),
        ] {
            let result = classify_pair(first, second);
            assert!(result.tested);
            assert!(result.vulnerable);
            assert!(result.inconclusive);
            assert!(result.details.contains("one of two resumed connections"));
        }
    }

    #[test]
    fn both_declined_probes_are_inconclusive() {
        let result = classify_pair(
            EarlyDataSupportStatus::NotSupported,
            EarlyDataSupportStatus::NotSupported,
        );
        assert!(result.tested);
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.contains("cannot be inferred"));
    }

    #[test]
    fn includes_size_context_for_inconclusive_results() {
        let info = EarlyDataSizeInfo {
            tls13_supported: true,
            early_data_supported: true,
            max_early_data_size: Some(16384),
            is_estimated: true,
            inconclusive: false,
        };

        let result = inconclusive_with_size(&info);
        assert!(result.inconclusive);
        assert!(result.details.contains("16384"));
    }

    #[test]
    fn classifies_missing_probe_results() {
        let missing = classify_pair(
            EarlyDataSupportStatus::NotSupported,
            EarlyDataSupportStatus::Inconclusive,
        );
        assert!(!missing.tested);
        assert!(!missing.vulnerable);
        assert!(missing.inconclusive);
        assert!(missing.details.contains("no probe result"));
    }

    #[test]
    fn inconclusive_size_context_reports_unknown_when_size_is_missing() {
        let info = EarlyDataSizeInfo {
            tls13_supported: true,
            early_data_supported: true,
            max_early_data_size: None,
            is_estimated: false,
            inconclusive: true,
        };

        let result = inconclusive_with_size(&info);
        assert!(result.details.contains("max: unknown"));
        assert!(result.details.contains("estimated: false"));
    }
}
