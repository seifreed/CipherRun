use std::net::IpAddr;

/// Per-IP Winshock classification.
///
/// Winshock (MS14-066) cannot be confirmed remotely without exploiting it, so
/// there is no "vulnerable" outcome: an IP is shown not to run an affected
/// Schannel build, looks like an unpatched Schannel build (`Suspect`, reported
/// inconclusive), or gave no conclusive answer (`Unknown`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WinshockIpVerdict {
    NotVulnerable(String),
    Suspect(String),
    Unknown(String),
}

impl WinshockIpVerdict {
    fn details(&self) -> &str {
        match self {
            Self::NotVulnerable(details) | Self::Suspect(details) | Self::Unknown(details) => {
                details
            }
        }
    }
}

/// Winshock test result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinshockTestResult {
    pub inconclusive: bool,
    pub details: String,
}

impl WinshockTestResult {
    /// Combine per-IP verdicts like the other multi-IP detectors: any IP that
    /// looks like an unpatched Schannel build keeps the target inconclusive,
    /// IPs without a conclusive answer are ignored when another IP gave one,
    /// and the target is inconclusive when no IP answered conclusively.
    pub(super) fn from_ip_verdicts(verdicts: Vec<(IpAddr, WinshockIpVerdict)>) -> Self {
        let suspect = verdicts
            .iter()
            .any(|(_, verdict)| matches!(verdict, WinshockIpVerdict::Suspect(_)));
        let cleared = verdicts
            .iter()
            .any(|(_, verdict)| matches!(verdict, WinshockIpVerdict::NotVulnerable(_)));
        let inconclusive = suspect || !cleared;
        let details = match verdicts.as_slice() {
            [(_, verdict)] => verdict.details().to_string(),
            _ => verdicts
                .iter()
                .map(|(ip, verdict)| format!("{ip}: {}", verdict.details()))
                .collect::<Vec<_>>()
                .join("; "),
        };
        Self {
            inconclusive,
            details,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_ip_result_keeps_the_ip_details() {
        let result = WinshockTestResult::from_ip_verdicts(vec![(
            IpAddr::from([127, 0, 0, 1]),
            WinshockIpVerdict::NotVulnerable("clean".to_string()),
        )]);

        assert!(!result.inconclusive);
        assert_eq!(result.details, "clean");
    }

    #[test]
    fn a_suspect_ip_keeps_the_target_inconclusive() {
        let result = WinshockTestResult::from_ip_verdicts(vec![
            (
                IpAddr::from([127, 0, 0, 1]),
                WinshockIpVerdict::NotVulnerable("clean".to_string()),
            ),
            (
                IpAddr::from([127, 0, 0, 2]),
                WinshockIpVerdict::Suspect("schannel".to_string()),
            ),
        ]);

        assert!(result.inconclusive);
        assert_eq!(result.details, "127.0.0.1: clean; 127.0.0.2: schannel");
    }

    #[test]
    fn unanswered_ips_only_matter_when_no_ip_answered() {
        let unknown = || {
            (
                IpAddr::from([127, 0, 0, 2]),
                WinshockIpVerdict::Unknown("unknown".to_string()),
            )
        };
        let cleared = WinshockTestResult::from_ip_verdicts(vec![
            (
                IpAddr::from([127, 0, 0, 1]),
                WinshockIpVerdict::NotVulnerable("clean".to_string()),
            ),
            unknown(),
        ]);
        assert!(!cleared.inconclusive);

        let unanswered = WinshockTestResult::from_ip_verdicts(vec![unknown()]);
        assert!(unanswered.inconclusive);
        assert_eq!(unanswered.details, "unknown");
    }

    #[test]
    fn all_clean_ips_make_the_target_not_vulnerable() {
        let result = WinshockTestResult::from_ip_verdicts(vec![
            (
                IpAddr::from([127, 0, 0, 1]),
                WinshockIpVerdict::NotVulnerable("a".to_string()),
            ),
            (
                IpAddr::from([127, 0, 0, 2]),
                WinshockIpVerdict::NotVulnerable("b".to_string()),
            ),
        ]);

        assert!(!result.inconclusive);
    }
}
