use super::{EarlyDataSizeInfo, EarlyDataTestResult, ReplayTestResult};

pub(super) fn early_data_support_inconclusive() -> EarlyDataTestResult {
    EarlyDataTestResult {
        vulnerable: false,
        supports_early_data: false,
        accepts_replayed_data: false,
        max_early_data_size: None,
        issues: vec![
            "Early Data test inconclusive - unable to determine TLS 1.3 early_data support"
                .to_string(),
        ],
        details: "Early Data test inconclusive - target did not provide a usable TLS response"
            .to_string(),
        inconclusive: true,
    }
}

pub(super) fn early_data_not_supported() -> EarlyDataTestResult {
    EarlyDataTestResult {
        vulnerable: false,
        supports_early_data: false,
        accepts_replayed_data: false,
        max_early_data_size: None,
        issues: vec!["Server does not support TLS 1.3 early_data extension".to_string()],
        details: "Not vulnerable - Server does not support 0-RTT / early data".to_string(),
        inconclusive: false,
    }
}

pub(super) fn supported_early_data_result(
    early_data_info: &EarlyDataSizeInfo,
    replay_result: &ReplayTestResult,
) -> EarlyDataTestResult {
    let mut issues = vec!["Server supports TLS 1.3 early_data extension (0x002a)".to_string()];
    add_size_issue(&mut issues, early_data_info);
    add_replay_issue(&mut issues, replay_result);

    EarlyDataTestResult {
        vulnerable: replay_result.vulnerable,
        supports_early_data: true,
        accepts_replayed_data: replay_result.vulnerable && !replay_result.inconclusive,
        max_early_data_size: early_data_info.max_early_data_size,
        issues,
        details: details(early_data_info, replay_result),
        // 0-RTT is accepted here, and no replay probe outcome shows anti-replay
        // protection, so only a confirmed replay is a conclusive verdict.
        inconclusive: replay_result.inconclusive || !replay_result.vulnerable,
    }
}

fn add_size_issue(issues: &mut Vec<String>, early_data_info: &EarlyDataSizeInfo) {
    let Some(size) = early_data_info.max_early_data_size.filter(|size| *size > 0) else {
        return;
    };

    if early_data_info.is_estimated {
        issues.push(format!(
            "Server likely accepts up to {} bytes of early data (estimated, actual value requires session ticket parsing)",
            size
        ));
    } else {
        issues.push(format!("Server accepts up to {} bytes of early data", size));
    }
}

fn add_replay_issue(issues: &mut Vec<String>, replay_result: &ReplayTestResult) {
    if replay_result.vulnerable && !replay_result.inconclusive {
        issues.push(
            "⚠️ Server accepts replayed 0-RTT data without proper anti-replay protection"
                .to_string(),
        );
        issues.push("This can allow replay attacks on sensitive operations".to_string());
    } else {
        issues
            .push("⚠️ 0-RTT replay test is inconclusive - manual testing recommended".to_string());
        issues.push(replay_result.details.clone());
    }
}

fn details(early_data_info: &EarlyDataSizeInfo, replay_result: &ReplayTestResult) -> String {
    let max_size = early_data_info
        .max_early_data_size
        .map(|size| size.to_string())
        .unwrap_or_else(|| "unknown".to_string());

    if replay_result.vulnerable && replay_result.inconclusive {
        return format!(
            "Potential 0-RTT replay exposure - Server accepts TLS 1.3 early data on resumed \
            sessions (max_early_data_size: {}). A byte-identical replay was not attempted, so \
            anti-replay protection is unverified; ensure the server or application rejects \
            replayed non-idempotent 0-RTT requests (RFC 8446 Section 8, RFC 8470).",
            max_size
        );
    }

    if replay_result.vulnerable {
        return format!(
            "Vulnerable to 0-RTT replay attacks - Server supports early_data and accepts replayed requests. \
            max_early_data_size: {}. Server should implement anti-replay mechanisms (single-use tickets, \
            time-based checks, or nonce tracking).",
            max_size
        );
    }

    format!(
        "Inconclusive 0-RTT replay test - Server supports TLS 1.3 with early_data (max: {}). \
        Full replay testing was not performed. Potential vulnerability exists if server \
        lacks anti-replay mechanisms (single-use tickets, time-based checks, nonce tracking).",
        max_size
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn early_data_info() -> EarlyDataSizeInfo {
        EarlyDataSizeInfo {
            tls13_supported: true,
            early_data_supported: true,
            max_early_data_size: Some(16_384),
            is_estimated: true,
            inconclusive: false,
        }
    }

    #[test]
    fn unsupported_result_is_not_vulnerable() {
        let result = early_data_not_supported();

        assert!(!result.vulnerable);
        assert!(!result.supports_early_data);
        assert!(!result.inconclusive);
    }

    #[test]
    fn vulnerable_replay_sets_vulnerable_result() {
        let replay = ReplayTestResult {
            tested: true,
            vulnerable: true,
            inconclusive: false,
            details: "replayed".to_string(),
        };

        let result = supported_early_data_result(&early_data_info(), &replay);

        assert!(result.vulnerable);
        assert!(result.accepts_replayed_data);
        assert!(result.details.contains("Vulnerable to 0-RTT"));
    }

    #[test]
    fn unverified_replay_is_reported_as_potential_exposure() {
        let replay = ReplayTestResult {
            tested: true,
            vulnerable: true,
            inconclusive: true,
            details: "accepted with distinct tickets".to_string(),
        };

        let result = supported_early_data_result(&early_data_info(), &replay);

        assert!(result.vulnerable);
        assert!(result.inconclusive);
        assert!(!result.accepts_replayed_data);
        assert!(
            result
                .details
                .starts_with("Potential 0-RTT replay exposure")
        );
        assert!(!result.details.contains("accepts replayed requests"));
    }

    #[test]
    fn inconclusive_replay_keeps_manual_testing_issue() {
        let replay = ReplayTestResult {
            tested: false,
            vulnerable: false,
            inconclusive: true,
            details: "could not replay".to_string(),
        };

        let result = supported_early_data_result(&early_data_info(), &replay);

        assert!(result.inconclusive);
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("manual testing"))
        );
    }

    #[test]
    fn declined_replay_is_never_described_as_protected() {
        // 0-RTT was accepted; a replay probe that was declined (or skipped)
        // does not show anti-replay protection.
        let info = EarlyDataSizeInfo {
            max_early_data_size: None,
            is_estimated: false,
            ..early_data_info()
        };
        let replay = ReplayTestResult {
            tested: true,
            vulnerable: false,
            inconclusive: false,
            details: "replay rejected".to_string(),
        };

        let result = supported_early_data_result(&info, &replay);

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
        assert!(result.details.contains("Inconclusive 0-RTT replay test"));
        assert!(!result.details.contains("anti-replay protection enabled"));
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("manual testing"))
        );
    }

    #[test]
    fn inconclusive_replay_without_reported_size_uses_unknown_size() {
        let info = EarlyDataSizeInfo {
            max_early_data_size: None,
            ..early_data_info()
        };
        let replay = ReplayTestResult {
            tested: false,
            vulnerable: false,
            inconclusive: true,
            details: "could not replay".to_string(),
        };

        let result = supported_early_data_result(&info, &replay);

        assert!(result.details.contains("max: unknown"));
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("manual testing"))
        );
    }

    #[test]
    fn known_non_estimated_size_uses_confirmed_size_message() {
        let info = EarlyDataSizeInfo {
            is_estimated: false,
            ..early_data_info()
        };
        let replay = ReplayTestResult {
            tested: false,
            vulnerable: false,
            inconclusive: false,
            details: String::new(),
        };

        let result = supported_early_data_result(&info, &replay);

        assert!(
            result
                .issues
                .iter()
                .any(|issue| { issue == "Server accepts up to 16384 bytes of early data" })
        );
        assert!(result.inconclusive);
    }
}
