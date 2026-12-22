/// Internal verdict from `test_session_ticket_leak` that separates conclusive
/// results from probe failures. Connection/timeout failures must be reported as
/// inconclusive rather than "not vulnerable".
#[derive(Debug)]
pub(super) enum TicketbleedProbeOutcome {
    Vulnerable,
    NotVulnerable(&'static str),
    Inconclusive(&'static str),
}

impl TicketbleedProbeOutcome {
    pub(super) fn into_test_result(self) -> TicketbleedTestResult {
        match self {
            Self::Vulnerable => TicketbleedTestResult {
                vulnerable: true,
                inconclusive: false,
                details: "Vulnerable to Ticketbleed (CVE-2016-9244) - Server leaks memory in session ticket responses".to_string(),
            },
            Self::NotVulnerable(reason) => TicketbleedTestResult {
                vulnerable: false,
                inconclusive: false,
                details: format!("Not vulnerable - {}", reason),
            },
            Self::Inconclusive(reason) => TicketbleedTestResult {
                vulnerable: false,
                inconclusive: true,
                details: format!("Inconclusive - {}", reason),
            },
        }
    }
}

/// Ticketbleed test result
#[derive(Debug, Clone)]
pub struct TicketbleedTestResult {
    pub vulnerable: bool,
    /// True when the probe could not reach a conclusive verdict (e.g., TCP
    /// connect failed, handshake timed out, follow-up ClientHello produced no
    /// response). Callers must not treat inconclusive results as "clean".
    pub inconclusive: bool,
    pub details: String,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_converts_to_public_result() {
        let result = TicketbleedProbeOutcome::Inconclusive("timeout").into_test_result();

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert_eq!(result.details, "Inconclusive - timeout");
    }

    #[test]
    fn vulnerable_and_clean_outcomes_convert_to_public_results() {
        let vulnerable = TicketbleedProbeOutcome::Vulnerable.into_test_result();
        assert!(vulnerable.vulnerable);
        assert!(!vulnerable.inconclusive);
        assert!(vulnerable.details.contains("CVE-2016-9244"));

        let clean = TicketbleedProbeOutcome::NotVulnerable("no leak").into_test_result();
        assert!(!clean.vulnerable);
        assert!(!clean.inconclusive);
        assert_eq!(clean.details, "Not vulnerable - no leak");
    }
}
