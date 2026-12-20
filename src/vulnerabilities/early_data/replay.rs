use super::{EarlyDataSizeInfo, EarlyDataSupportStatus, ReplayTestResult};

pub(super) fn classify_pair(
    first: EarlyDataSupportStatus,
    second: EarlyDataSupportStatus,
) -> ReplayTestResult {
    match (first, second) {
        (EarlyDataSupportStatus::Supported, EarlyDataSupportStatus::Supported) => {
            ReplayTestResult {
                tested: true,
                vulnerable: true,
                inconclusive: true,
                details: "Server accepted 0-RTT data on two resumed connections using distinct \
                    session tickets; a byte-identical replay was not attempted, so anti-replay \
                    protection is unverified"
                    .to_string(),
            }
        }
        (EarlyDataSupportStatus::Supported, EarlyDataSupportStatus::NotSupported) => {
            ReplayTestResult {
                tested: true,
                vulnerable: false,
                inconclusive: false,
                details:
                    "Server accepted initial 0-RTT data but rejected early data on a subsequent resumption"
                        .to_string(),
            }
        }
        (EarlyDataSupportStatus::NotSupported, _) => ReplayTestResult {
            tested: true,
            vulnerable: false,
            inconclusive: false,
            details: "Server did not accept resumed 0-RTT data during replay probe".to_string(),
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
    fn classifies_rejected_replay_as_not_vulnerable() {
        let result = classify_pair(
            EarlyDataSupportStatus::Supported,
            EarlyDataSupportStatus::NotSupported,
        );
        assert!(result.tested);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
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
    fn classifies_unsupported_and_missing_probe_results() {
        let unsupported = classify_pair(
            EarlyDataSupportStatus::NotSupported,
            EarlyDataSupportStatus::Supported,
        );
        assert!(unsupported.tested);
        assert!(!unsupported.vulnerable);
        assert!(!unsupported.inconclusive);
        assert!(unsupported.details.contains("did not accept"));

        let missing = classify_pair(
            EarlyDataSupportStatus::Supported,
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
