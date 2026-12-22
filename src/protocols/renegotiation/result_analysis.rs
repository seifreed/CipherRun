use super::client_initiated::RENEGOTIATION_ATTEMPTS;
use super::{RenegotiationAttempt, RenegotiationSupport, RenegotiationTestResult};

/// The RFC 5746 probe did not complete, so nothing is known.
pub(super) fn failed_secure_extension_probe() -> RenegotiationTestResult {
    RenegotiationTestResult {
        support: RenegotiationSupport::Inconclusive,
        secure_extension: false,
        client_initiated: None,
        vulnerable: false,
        needs_verification: true,
        inconclusive: true,
        details: "Renegotiation support unclear - secure extension probe did not complete"
            .to_string(),
    }
}

/// The server signals RFC 5746. Client-initiated renegotiation being
/// accepted (CVE-2011-1473) is a DoS-amplification warning, not a
/// vulnerability: SSL Labs does not cap the grade for it either.
pub(super) fn secure_result(client_initiated: RenegotiationAttempt) -> RenegotiationTestResult {
    RenegotiationTestResult {
        support: RenegotiationSupport::SecureRenegotiation,
        secure_extension: true,
        client_initiated: Some(client_initiated),
        vulnerable: false,
        needs_verification: false,
        inconclusive: false,
        details: format!(
            "Secure renegotiation supported (RFC 5746); {}",
            client_initiated_details(client_initiated)
        ),
    }
}

/// The server does not signal RFC 5746 (no renegotiation_info, no SCSV
/// echo). That alone is definitive; whether CVE-2009-3555 is exploitable
/// depends on the server performing an insecure renegotiation.
pub(super) fn insecure_result(insecure_attempt: RenegotiationAttempt) -> RenegotiationTestResult {
    let (support, inconclusive, outcome) = match insecure_attempt {
        RenegotiationAttempt::Accepted(_) => (
            RenegotiationSupport::InsecureRenegotiation,
            false,
            "the server performed an insecure client-initiated renegotiation. VULNERABLE (CVE-2009-3555)",
        ),
        RenegotiationAttempt::Refused => (
            RenegotiationSupport::NotSupported,
            false,
            "the server refused insecure client-initiated renegotiation",
        ),
        RenegotiationAttempt::Ignored => (
            RenegotiationSupport::NotSupported,
            false,
            "the server ignored the insecure client-initiated renegotiation request",
        ),
        RenegotiationAttempt::Inconclusive => (
            RenegotiationSupport::NotSupported,
            true,
            "an insecure renegotiation could not be attempted - manual verification recommended for CVE-2009-3555",
        ),
    };
    RenegotiationTestResult {
        support,
        secure_extension: false,
        client_initiated: Some(insecure_attempt),
        vulnerable: matches!(support, RenegotiationSupport::InsecureRenegotiation),
        needs_verification: inconclusive,
        inconclusive,
        details: format!("Secure renegotiation (RFC 5746) not supported; {outcome}"),
    }
}

fn client_initiated_details(attempt: RenegotiationAttempt) -> String {
    match attempt {
        RenegotiationAttempt::Accepted(n) if n >= RENEGOTIATION_ATTEMPTS => format!(
            "client-initiated renegotiation accepted {n}/{RENEGOTIATION_ATTEMPTS} times (CVE-2011-1473, DoS amplification risk)"
        ),
        RenegotiationAttempt::Accepted(n) => format!(
            "client-initiated renegotiation accepted {n} time(s), then refused (rate-limited; CVE-2011-1473)"
        ),
        RenegotiationAttempt::Refused => "client-initiated renegotiation refused".to_string(),
        RenegotiationAttempt::Ignored => {
            "client-initiated renegotiation ignored by the server".to_string()
        }
        RenegotiationAttempt::Inconclusive => {
            "client-initiated renegotiation could not be tested".to_string()
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_extension_probe_is_inconclusive() {
        let result = failed_secure_extension_probe();
        assert_eq!(result.support, RenegotiationSupport::Inconclusive);
        assert!(result.inconclusive && result.needs_verification && !result.vulnerable);
        assert!(result.details.contains("did not complete"));
    }

    #[test]
    fn secure_server_is_never_vulnerable_and_reports_client_initiated_outcome() {
        let cases = [
            (
                RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS),
                "accepted 3/3 times (CVE-2011-1473",
            ),
            (
                RenegotiationAttempt::Accepted(1),
                "accepted 1 time(s), then refused",
            ),
            (
                RenegotiationAttempt::Refused,
                "client-initiated renegotiation refused",
            ),
            (RenegotiationAttempt::Ignored, "ignored by the server"),
            (RenegotiationAttempt::Inconclusive, "could not be tested"),
        ];
        for (attempt, expected) in cases {
            let result = secure_result(attempt);
            assert_eq!(result.support, RenegotiationSupport::SecureRenegotiation);
            assert!(!result.vulnerable && !result.inconclusive, "{attempt:?}");
            assert!(
                result
                    .details
                    .starts_with("Secure renegotiation supported (RFC 5746)")
            );
            assert!(result.details.contains(expected), "{}", result.details);
        }
    }

    #[test]
    fn missing_rfc5746_is_vulnerable_only_when_insecure_renegotiation_happens() {
        let accepted = insecure_result(RenegotiationAttempt::Accepted(1));
        assert_eq!(
            accepted.support,
            RenegotiationSupport::InsecureRenegotiation
        );
        assert!(accepted.vulnerable && !accepted.inconclusive);
        assert!(accepted.details.contains("VULNERABLE (CVE-2009-3555)"));

        for (attempt, expected) in [
            (RenegotiationAttempt::Refused, "refused insecure"),
            (RenegotiationAttempt::Ignored, "ignored the insecure"),
        ] {
            let result = insecure_result(attempt);
            assert_eq!(result.support, RenegotiationSupport::NotSupported);
            assert!(!result.vulnerable && !result.inconclusive);
            assert!(
                result
                    .details
                    .starts_with("Secure renegotiation (RFC 5746) not supported")
            );
            assert!(result.details.contains(expected));
        }

        let unknown = insecure_result(RenegotiationAttempt::Inconclusive);
        assert!(!unknown.vulnerable && unknown.inconclusive && unknown.needs_verification);
        assert!(unknown.details.contains("manual verification"));
    }
}
