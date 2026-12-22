#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpossumStatus {
    Vulnerable,
    NotVulnerable,
    Inconclusive,
}

impl OpossumStatus {
    pub(super) fn merge(self, next: Self) -> Self {
        match (self, next) {
            (Self::Vulnerable, _) | (_, Self::Vulnerable) => Self::Vulnerable,
            (Self::Inconclusive, _) | (_, Self::Inconclusive) => Self::Inconclusive,
            _ => Self::NotVulnerable,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpossumTestResult {
    pub vulnerable: bool,
    pub inconclusive: bool,
    pub status: OpossumStatus,
    pub details: String,
}

impl OpossumTestResult {
    /// Build the verdict from the merged per-address status and the evidence
    /// each address produced (`"<ip>: <what port N answered>"`).
    pub(super) fn from_probe(
        status: OpossumStatus,
        http_port: u16,
        tls_port: u16,
        evidence: &str,
    ) -> Self {
        let summary = match status {
            OpossumStatus::Vulnerable => format!(
                "Opossum precondition met (CVE-2025-49812): cleartext port {http_port} accepts \
                 an RFC 2817 `Upgrade: TLS/1.0` request while port {tls_port} serves implicit \
                 TLS. A man-in-the-middle can redirect clients between the two to desynchronize \
                 HTTP responses. Disable the HTTP TLS upgrade (Apache: avoid `SSLEngine optional`)."
            ),
            OpossumStatus::NotVulnerable => format!(
                "Not vulnerable to Opossum: cleartext port {http_port} does not offer an RFC 2817 \
                 TLS upgrade."
            ),
            OpossumStatus::Inconclusive => format!(
                "Opossum inconclusive: could not tell whether cleartext port {http_port} accepts \
                 an RFC 2817 TLS upgrade."
            ),
        };
        Self {
            vulnerable: status == OpossumStatus::Vulnerable,
            inconclusive: status == OpossumStatus::Inconclusive,
            status,
            details: format!("{summary} Evidence: {evidence}"),
        }
    }

    /// The probe pairs a cleartext HTTP port with the implicit-TLS port being
    /// scanned; a target it cannot pair is reported untested, never clean.
    pub(super) fn not_tested(reason: &str) -> Self {
        Self {
            vulnerable: false,
            inconclusive: true,
            status: OpossumStatus::Inconclusive,
            details: format!("Opossum not tested: {reason}"),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_merge_preserves_the_highest_severity() {
        assert_eq!(
            OpossumStatus::NotVulnerable.merge(OpossumStatus::NotVulnerable),
            OpossumStatus::NotVulnerable
        );
        assert_eq!(
            OpossumStatus::Inconclusive.merge(OpossumStatus::NotVulnerable),
            OpossumStatus::Inconclusive
        );
        assert_eq!(
            OpossumStatus::NotVulnerable.merge(OpossumStatus::Vulnerable),
            OpossumStatus::Vulnerable
        );
        assert_eq!(
            OpossumStatus::Vulnerable.merge(OpossumStatus::Inconclusive),
            OpossumStatus::Vulnerable
        );
    }

    #[test]
    fn verdicts_carry_their_flags_and_evidence() {
        let vulnerable = OpossumTestResult::from_probe(
            OpossumStatus::Vulnerable,
            80,
            443,
            "192.0.2.1: HTTP/1.1 101 Switching Protocols",
        );
        assert!(vulnerable.vulnerable && !vulnerable.inconclusive);
        assert!(vulnerable.details.contains("CVE-2025-49812"));
        assert!(vulnerable.details.contains("101 Switching Protocols"));

        let clean = OpossumTestResult::from_probe(
            OpossumStatus::NotVulnerable,
            80,
            443,
            "192.0.2.1: HTTP/1.1 301",
        );
        assert!(!clean.vulnerable && !clean.inconclusive);
        assert!(clean.details.contains("does not offer"));

        let unknown =
            OpossumTestResult::from_probe(OpossumStatus::Inconclusive, 80, 443, "timeout");
        assert!(!unknown.vulnerable && unknown.inconclusive);

        let untested = OpossumTestResult::not_tested("STARTTLS");
        assert!(untested.inconclusive && !untested.vulnerable);
        assert_eq!(untested.status, OpossumStatus::Inconclusive);
    }
}
