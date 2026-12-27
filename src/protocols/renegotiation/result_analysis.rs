use super::client_initiated::RENEGOTIATION_ATTEMPTS;
use super::{
    ClientInitiatedVerdict, RenegotiationAttempt, RenegotiationSupport, RenegotiationTestResult,
};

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

/// The server refuses TLS 1.2 and lower (a TLS 1.3-only server). TLS 1.3
/// removed renegotiation (RFC 8446 section 4.1.2), so neither renegotiation
/// attack applies; testssl.sh reports such servers as not vulnerable.
pub(super) fn tls12_refused_result() -> RenegotiationTestResult {
    RenegotiationTestResult {
        support: RenegotiationSupport::NotApplicable,
        secure_extension: false,
        client_initiated: None,
        vulnerable: false,
        needs_verification: false,
        inconclusive: false,
        details: TLS12_REFUSED.to_string(),
    }
}

const TLS12_REFUSED: &str = "Not vulnerable - server refuses TLS 1.2 and lower \
    (protocol_version alert); TLS 1.3 has no renegotiation";

/// The server signals RFC 5746. Whether it accepts client-initiated
/// renegotiation (CVE-2011-1473) is reported as its own finding, see
/// [`client_initiated_verdict`].
pub(super) fn secure_result(client_initiated: RenegotiationAttempt) -> RenegotiationTestResult {
    RenegotiationTestResult {
        support: RenegotiationSupport::SecureRenegotiation,
        secure_extension: true,
        client_initiated: Some(client_initiated),
        vulnerable: false,
        needs_verification: false,
        inconclusive: false,
        details: "Secure renegotiation supported (RFC 5746)".to_string(),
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

/// Client-initiated renegotiation verdict (CVE-2011-1473), worded like
/// testssl.sh: a server that renegotiates on every request is a DoS threat,
/// one that stops after the first ones is mitigated, a refused or ignored
/// request is not vulnerable. Like SSL Labs, it never changes the grade.
pub fn client_initiated_verdict(result: &RenegotiationTestResult) -> ClientInitiatedVerdict {
    if result.support == RenegotiationSupport::NotApplicable {
        return ClientInitiatedVerdict {
            vulnerable: false,
            inconclusive: false,
            details: TLS12_REFUSED.to_string(),
        };
    }
    attempt_verdict(result.client_initiated)
}

fn attempt_verdict(attempt: Option<RenegotiationAttempt>) -> ClientInitiatedVerdict {
    let (vulnerable, inconclusive, details) = match attempt {
        Some(RenegotiationAttempt::Accepted(n)) if n >= RENEGOTIATION_ATTEMPTS => (
            true,
            false,
            format!(
                "client-initiated renegotiation accepted {n}/{RENEGOTIATION_ATTEMPTS} times. VULNERABLE, DoS threat (CVE-2011-1473)"
            ),
        ),
        Some(RenegotiationAttempt::Accepted(n)) => (
            false,
            false,
            format!(
                "client-initiated renegotiation accepted {n}/{RENEGOTIATION_ATTEMPTS} times, then refused: not vulnerable, mitigated (rate-limited)"
            ),
        ),
        Some(RenegotiationAttempt::Refused) => (
            false,
            false,
            "client-initiated renegotiation refused: not vulnerable".to_string(),
        ),
        Some(RenegotiationAttempt::Ignored) => (
            false,
            false,
            "client-initiated renegotiation ignored by the server: not vulnerable".to_string(),
        ),
        Some(RenegotiationAttempt::Inconclusive) => (
            false,
            true,
            "client-initiated renegotiation could not be tested (no TLS 1.0-1.2 session; the bundled OpenSSL has no SSL 3.0 and TLS 1.3 has no renegotiation)".to_string(),
        ),
        None => (
            false,
            true,
            "client-initiated renegotiation not tested: the renegotiation probe did not complete".to_string(),
        ),
    };
    ClientInitiatedVerdict {
        vulnerable,
        inconclusive,
        details,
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
    fn secure_server_is_never_vulnerable_and_leaves_client_initiated_to_its_own_finding() {
        let result = secure_result(RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS));
        assert_eq!(result.support, RenegotiationSupport::SecureRenegotiation);
        assert!(!result.vulnerable && !result.inconclusive);
        assert_eq!(result.details, "Secure renegotiation supported (RFC 5746)");
        assert!(!result.details.contains("CVE-2011-1473"));
        assert_eq!(
            result.client_initiated,
            Some(RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS))
        );
    }

    #[test]
    fn client_initiated_verdict_follows_testssl_wording() {
        let cases = [
            (
                Some(RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS)),
                true,
                false,
                "accepted 3/3 times. VULNERABLE, DoS threat (CVE-2011-1473)",
            ),
            (
                Some(RenegotiationAttempt::Accepted(1)),
                false,
                false,
                "accepted 1/3 times, then refused: not vulnerable, mitigated",
            ),
            (
                Some(RenegotiationAttempt::Refused),
                false,
                false,
                "refused: not vulnerable",
            ),
            (
                Some(RenegotiationAttempt::Ignored),
                false,
                false,
                "ignored by the server: not vulnerable",
            ),
            (
                Some(RenegotiationAttempt::Inconclusive),
                false,
                true,
                "could not be tested (no TLS 1.0-1.2 session; the bundled OpenSSL has no SSL 3.0",
            ),
            (None, false, true, "probe did not complete"),
        ];
        for (attempt, vulnerable, inconclusive, expected) in cases {
            let verdict = attempt_verdict(attempt);
            assert_eq!(verdict.vulnerable, vulnerable, "{attempt:?}");
            assert_eq!(verdict.inconclusive, inconclusive, "{attempt:?}");
            assert!(verdict.details.contains(expected), "{}", verdict.details);
        }
    }

    #[test]
    fn tls12_refusal_makes_both_findings_not_applicable() {
        let result = tls12_refused_result();
        assert_eq!(result.support, RenegotiationSupport::NotApplicable);
        assert!(!result.vulnerable && !result.inconclusive && !result.needs_verification);
        assert!(result.details.contains("refuses TLS 1.2 and lower"));

        let verdict = client_initiated_verdict(&result);
        assert!(!verdict.vulnerable && !verdict.inconclusive);
        assert!(verdict.details.contains("TLS 1.3 has no renegotiation"));

        let tested = secure_result(RenegotiationAttempt::Refused);
        assert!(
            client_initiated_verdict(&tested)
                .details
                .contains("refused: not vulnerable")
        );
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
