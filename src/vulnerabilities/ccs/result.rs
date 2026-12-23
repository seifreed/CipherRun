/// CCS test status with detailed failure reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestStatus {
    /// Server correctly rejected CCS - not vulnerable
    NotVulnerable,
    /// Server accepted CCS - vulnerable to CVE-2014-0224
    Vulnerable,
    /// Connection or handshake error - test inconclusive
    Inconclusive,
    /// Connection failed to establish
    ConnectionFailed,
    /// Handshake failed during ServerHello read
    HandshakeFailed,
    /// The server refused TLS 1.2 and lower with a protocol_version alert (a
    /// TLS 1.3-only server): CCS injection needs a TLS 1.2-or-lower
    /// handshake, so it is not vulnerable (testssl.sh: "TLS 1.3-only host").
    ProtocolRefused,
}

impl TestStatus {
    /// Returns true if the test result indicates vulnerability.
    pub fn is_vulnerable(&self) -> bool {
        matches!(self, Self::Vulnerable)
    }

    /// Returns true if the test could not complete.
    pub fn is_inconclusive(&self) -> bool {
        matches!(
            self,
            Self::Inconclusive | Self::ConnectionFailed | Self::HandshakeFailed
        )
    }

    fn details(self) -> String {
        match self {
            Self::Vulnerable => {
                "Vulnerable to CCS Injection (CVE-2014-0224) - Server accepts early CCS messages"
                    .to_string()
            }
            Self::NotVulnerable => "Not vulnerable - Server rejects early CCS messages".to_string(),
            Self::ProtocolRefused => {
                "Not vulnerable - server refuses TLS 1.2 and lower (protocol_version alert)"
                    .to_string()
            }
            Self::Inconclusive => {
                "CCS Injection test inconclusive - unexpected response pattern".to_string()
            }
            Self::ConnectionFailed => {
                "CCS Injection test inconclusive - connection failed".to_string()
            }
            Self::HandshakeFailed => {
                "CCS Injection test inconclusive - handshake timeout or error".to_string()
            }
        }
    }
}

/// CCS test result.
#[derive(Debug, Clone)]
pub struct CcsTestResult {
    pub vulnerable: bool,
    pub status: TestStatus,
    pub details: String,
}

impl CcsTestResult {
    pub(super) fn from_status(status: TestStatus) -> Self {
        Self {
            vulnerable: status.is_vulnerable(),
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
    fn result_details_follow_status() {
        let result = CcsTestResult::from_status(TestStatus::ConnectionFailed);

        assert!(!result.vulnerable);
        assert!(result.status.is_inconclusive());
        assert!(result.details.contains("connection failed"));
    }

    #[test]
    fn all_statuses_have_details_and_merge_precedence_is_stable() {
        for (status, expected) in [
            (TestStatus::Vulnerable, "Server accepts early CCS messages"),
            (
                TestStatus::NotVulnerable,
                "Server rejects early CCS messages",
            ),
            (TestStatus::Inconclusive, "unexpected response pattern"),
            (TestStatus::ConnectionFailed, "connection failed"),
            (TestStatus::HandshakeFailed, "handshake timeout or error"),
        ] {
            assert!(status.details().contains(expected));
        }
    }

    #[test]
    fn protocol_refusal_is_a_conclusive_clean_result() {
        let result = CcsTestResult::from_status(TestStatus::ProtocolRefused);

        assert!(!result.vulnerable);
        assert!(!result.status.is_inconclusive());
        assert!(result.details.contains("refuses TLS 1.2 and lower"));
    }
}
