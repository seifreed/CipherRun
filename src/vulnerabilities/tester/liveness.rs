// Which vulnerability test outcomes count as unanswered for the target
// liveness recheck (`crate::utils::target_liveness`).

use super::VulnerabilityResult;
use crate::Result;

/// Whether a test that produced `result` ended without an answer: an error or
/// an inconclusive verdict.
pub(super) fn single_unanswered(result: &Result<VulnerabilityResult>) -> bool {
    result.as_ref().map_or(true, |result| result.inconclusive)
}

/// [`single_unanswered`] for a test with several verdicts: all inconclusive
/// (none at all is no answer either way).
pub(super) fn many_unanswered(result: &Result<Vec<VulnerabilityResult>>) -> bool {
    result.as_ref().map_or(true, |results| {
        !results.is_empty() && results.iter().all(|result| result.inconclusive)
    })
}

/// [`single_unanswered`] for a test that may not apply (`None`: not run).
pub(super) fn optional_unanswered(result: &Result<Option<VulnerabilityResult>>) -> bool {
    result.as_ref().map_or(true, |result| {
        result.as_ref().is_some_and(|result| result.inconclusive)
    })
}

/// Whether a test's outcome left any verdict unsettled: an error or an
/// inconclusive verdict, also one of several. A test that ran before the
/// server was found to serve one connection at a time runs again when this
/// holds, since its own unanswered probes may have left just some of its
/// verdicts open (the POODLE oracles' CBC family discovery timing out while
/// Sleeping POODLE settled).
pub(super) trait Unsettled {
    fn unsettled(&self) -> bool;
}

impl Unsettled for Result<VulnerabilityResult> {
    fn unsettled(&self) -> bool {
        single_unanswered(self)
    }
}

impl Unsettled for Result<Vec<VulnerabilityResult>> {
    fn unsettled(&self) -> bool {
        self.as_ref().map_or(true, |results| {
            results.iter().any(|result| result.inconclusive)
        })
    }
}

impl Unsettled for Result<Option<VulnerabilityResult>> {
    fn unsettled(&self) -> bool {
        optional_unanswered(self)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::TlsError;
    use crate::vulnerabilities::{Severity, VulnerabilityType};

    fn verdict(inconclusive: bool) -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable: false,
            not_executed: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: Severity::Info,
        }
    }

    #[test]
    fn unanswered_tests_are_errors_and_inconclusive_verdicts() {
        let error = || TlsError::Other("timed out".to_string());
        assert!(single_unanswered(&Err(error())));
        assert!(single_unanswered(&Ok(verdict(true))));
        assert!(!single_unanswered(&Ok(verdict(false))));

        assert!(many_unanswered(&Err(error())));
        assert!(many_unanswered(&Ok(vec![verdict(true), verdict(true)])));
        assert!(!many_unanswered(&Ok(vec![verdict(true), verdict(false)])));
        assert!(!many_unanswered(&Ok(Vec::new())));

        assert!(optional_unanswered(&Err(error())));
        assert!(optional_unanswered(&Ok(Some(verdict(true)))));
        assert!(!optional_unanswered(&Ok(Some(verdict(false)))));
        assert!(!optional_unanswered(&Ok(None)));
    }

    #[test]
    fn a_test_with_any_inconclusive_verdict_is_unsettled() {
        let error = || TlsError::Other("timed out".to_string());
        assert!(Unsettled::unsettled(
            &Err::<VulnerabilityResult, _>(error())
        ));
        assert!(Ok(verdict(true)).unsettled());
        assert!(!Ok(verdict(false)).unsettled());

        assert!(Err::<Vec<VulnerabilityResult>, _>(error()).unsettled());
        assert!(Ok(vec![verdict(true), verdict(false)]).unsettled());
        assert!(!Ok(vec![verdict(false), verdict(false)]).unsettled());
        assert!(!Ok(Vec::<VulnerabilityResult>::new()).unsettled());

        assert!(Err::<Option<VulnerabilityResult>, _>(error()).unsettled());
        assert!(Ok(Some(verdict(true))).unsettled());
        assert!(!Ok(Some(verdict(false))).unsettled());
        assert!(!Ok(None::<VulnerabilityResult>).unsettled());
    }
}
