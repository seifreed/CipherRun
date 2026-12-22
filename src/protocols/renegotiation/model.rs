pub use super::client_initiated::RenegotiationAttempt;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RenegotiationSupport {
    /// The server signals RFC 5746 secure renegotiation.
    SecureRenegotiation,
    /// No RFC 5746 support and the server performed an insecure
    /// client-initiated renegotiation (CVE-2009-3555).
    InsecureRenegotiation,
    /// No RFC 5746 support; the server did not perform an insecure
    /// renegotiation (or that could not be determined, see `inconclusive`).
    NotSupported,
    /// The RFC 5746 probe itself did not complete.
    Inconclusive,
}

pub(super) fn merge_secure_extension_probe(
    current: Option<bool>,
    next: Option<bool>,
) -> Option<bool> {
    match (current, next) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (None, _) | (_, None) => None,
        _ => Some(false),
    }
}

/// Verdict of the client-initiated renegotiation finding (CVE-2011-1473).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInitiatedVerdict {
    pub vulnerable: bool,
    pub inconclusive: bool,
    pub details: String,
}

/// Renegotiation test result.
#[derive(Debug, Clone)]
pub struct RenegotiationTestResult {
    pub support: RenegotiationSupport,
    pub secure_extension: bool,
    /// Outcome of the client-initiated renegotiation attempt (insecure when
    /// RFC 5746 is missing, secure otherwise); `None` when not attempted.
    pub client_initiated: Option<RenegotiationAttempt>,
    pub vulnerable: bool,
    pub inconclusive: bool,
    /// Indicates the test result is inconclusive and requires manual verification.
    pub needs_verification: bool,
    pub details: String,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::merge_secure_extension_probe;

    #[test]
    fn secure_extension_merge_prioritizes_positive_then_unknown() {
        let outcomes = [Some(true), Some(false), None];
        for current in outcomes {
            for next in outcomes {
                let expected = if current == Some(true) || next == Some(true) {
                    Some(true)
                } else if current.is_none() || next.is_none() {
                    None
                } else {
                    Some(false)
                };
                assert_eq!(merge_secure_extension_probe(current, next), expected);
            }
        }
    }
}
