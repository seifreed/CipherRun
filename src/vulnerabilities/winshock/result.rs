/// Winshock classification of the probed address.
///
/// Winshock (MS14-066) cannot be confirmed remotely without exploiting it, so
/// there is no "vulnerable" outcome: the address is shown not to run an
/// affected Schannel build, looks like an unpatched Schannel build (`Suspect`,
/// reported inconclusive), or gave no conclusive answer (`Unknown`).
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
    /// Only a proof that the stack is not an affected Schannel build clears
    /// the target; a Schannel-looking stack or no conclusive answer keeps it
    /// inconclusive.
    pub(super) fn from_verdict(verdict: WinshockIpVerdict) -> Self {
        Self {
            inconclusive: !matches!(verdict, WinshockIpVerdict::NotVulnerable(_)),
            details: verdict.details().to_string(),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_not_vulnerable_verdict_clears_the_target() {
        let cleared =
            WinshockTestResult::from_verdict(WinshockIpVerdict::NotVulnerable("clean".to_string()));
        assert!(!cleared.inconclusive);
        assert_eq!(cleared.details, "clean");

        let suspect =
            WinshockTestResult::from_verdict(WinshockIpVerdict::Suspect("schannel".to_string()));
        assert!(suspect.inconclusive);
        assert_eq!(suspect.details, "schannel");

        let unknown =
            WinshockTestResult::from_verdict(WinshockIpVerdict::Unknown("unknown".to_string()));
        assert!(unknown.inconclusive);
        assert_eq!(unknown.details, "unknown");
    }
}
