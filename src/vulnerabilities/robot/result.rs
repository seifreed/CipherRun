/// ROBOT status.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RobotStatus {
    Vulnerable,
    WeakOracle,
    NotVulnerable,
    /// The server refused every RSA key-exchange suite, so no RSA decryption
    /// oracle can be reached.
    RsaKeyExchangeNotSupported,
    Inconclusive,
}

impl RobotStatus {
    fn details(self) -> String {
        match self {
            Self::Vulnerable => {
                "Vulnerable to ROBOT attack - Server responds differently to invalid RSA padding"
                    .to_string()
            }
            Self::WeakOracle => {
                "Potentially vulnerable - Weak oracle detected, may be exploitable".to_string()
            }
            Self::NotVulnerable => {
                "Not vulnerable - No RSA padding oracle detected".to_string()
            }
            Self::RsaKeyExchangeNotSupported => {
                "Not vulnerable - server does not accept RSA key exchange (TLS 1.0-1.2)".to_string()
            }
            Self::Inconclusive => {
                "ROBOT test inconclusive - transport or handshake failures prevented a reliable oracle comparison".to_string()
            }
        }
    }
}

/// ROBOT test result.
#[derive(Debug, Clone)]
pub struct RobotTestResult {
    pub vulnerable: bool,
    pub status: RobotStatus,
    pub details: String,
}

impl RobotTestResult {
    pub(super) fn from_status(status: RobotStatus) -> Self {
        // Only a clear oracle is a confirmed verdict. WeakOracle can come from
        // response-byte divergence across independent connections on healthy servers.
        Self {
            vulnerable: matches!(status, RobotStatus::Vulnerable),
            status,
            details: status.details(),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_oracle_is_not_confirmed_vulnerable() {
        let result = RobotTestResult::from_status(RobotStatus::WeakOracle);

        assert!(!result.vulnerable);
        assert!(result.details.contains("Potentially vulnerable"));
    }

    #[test]
    fn vulnerable_status_sets_confirmed_flag() {
        let result = RobotTestResult::from_status(RobotStatus::Vulnerable);

        assert!(result.vulnerable);
        assert!(result.details.contains("ROBOT attack"));
    }

    #[test]
    fn negative_and_inconclusive_statuses_are_not_confirmed_vulnerable() {
        let not_vulnerable = RobotTestResult::from_status(RobotStatus::NotVulnerable);
        let inconclusive = RobotTestResult::from_status(RobotStatus::Inconclusive);

        assert!(!not_vulnerable.vulnerable);
        assert!(not_vulnerable.details.contains("No RSA padding oracle"));
        assert!(!inconclusive.vulnerable);
        assert!(inconclusive.details.contains("inconclusive"));
    }
}
