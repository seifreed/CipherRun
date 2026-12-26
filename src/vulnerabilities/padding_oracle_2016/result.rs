use super::{CbcSupportStatus, FamilyVerdict, RecordProbeOutcome, rejection_name};

/// Padding Oracle 2016 test result.
#[derive(Debug, Clone)]
pub struct PaddingOracle2016Result {
    pub vulnerable: bool,
    pub inconclusive: bool,
    pub cbc_supported: bool,
    pub details: String,
}

impl PaddingOracle2016Result {
    pub(super) fn from_cbc_status(cbc_status: CbcSupportStatus) -> Self {
        match cbc_status {
            CbcSupportStatus::Inconclusive => Self {
                vulnerable: false,
                inconclusive: true,
                cbc_supported: false,
                details:
                    "INCONCLUSIVE: unable to determine AES-CBC cipher support for CVE-2016-2107"
                        .to_string(),
            },
            CbcSupportStatus::NotSupported => Self {
                vulnerable: false,
                inconclusive: false,
                cbc_supported: false,
                details: "Not vulnerable - the server accepts no AES-CBC suite over TLS 1.0-1.2, where CVE-2016-2107 lies".to_string(),
            },
            CbcSupportStatus::Supported => {
                unreachable!("supported CBC status requires the record probe")
            }
        }
    }

    /// Vulnerable when any family is, else inconclusive when any family is
    /// (or none could be tested), else not vulnerable.
    pub(super) fn from_record_probe(outcome: RecordProbeOutcome) -> Self {
        let families = &outcome.families;
        let per_family = families
            .iter()
            .map(|(family, verdict)| match verdict {
                FamilyVerdict::Vulnerable => format!("{family} record_overflow"),
                FamilyVerdict::NotVulnerable(description) => {
                    format!("{family} {}", rejection_name(*description))
                }
                FamilyVerdict::Inconclusive(reason) => format!("{family} inconclusive: {reason}"),
            })
            .collect::<Vec<_>>()
            .join("; ");
        let vulnerable = families
            .iter()
            .any(|(_, verdict)| *verdict == FamilyVerdict::Vulnerable);
        let inconclusive = !vulnerable
            && (families.is_empty()
                || families
                    .iter()
                    .any(|(_, verdict)| matches!(verdict, FamilyVerdict::Inconclusive(_))));
        let details = if vulnerable {
            format!(
                "VULNERABLE to CVE-2016-2107 (OpenSSL AES-NI padding oracle): a record of valid \
                 padding with no room for a MAC was answered record_overflow on two connections, \
                 where a patched server answers bad_record_mac ({per_family})"
            )
        } else if families.is_empty() {
            "INCONCLUSIVE: the server accepted AES-CBC but negotiated no AES-CBC suite with a \
             SHA-1 or SHA-256 MAC (the suites with stitched AES-NI code) in the CVE-2016-2107 \
             record probe"
                .to_string()
        } else if inconclusive {
            format!("INCONCLUSIVE: CVE-2016-2107 record probe ({per_family})")
        } else {
            format!(
                "Not vulnerable to CVE-2016-2107: a record of valid padding with no room for a \
                 MAC was rejected with bad_record_mac or decryption_failed ({per_family})"
            )
        };
        Self {
            vulnerable,
            inconclusive,
            cbc_supported: true,
            details,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::STITCHED_FAMILIES;
    use super::*;

    #[test]
    fn inconclusive_cbc_status_marks_result_inconclusive() {
        let result = PaddingOracle2016Result::from_cbc_status(CbcSupportStatus::Inconclusive);

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(!result.cbc_supported);
    }

    #[test]
    fn unsupported_cbc_is_a_conclusive_clean_result() {
        let result = PaddingOracle2016Result::from_cbc_status(CbcSupportStatus::NotSupported);

        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(!result.cbc_supported);
        assert!(result.details.contains("no AES-CBC suite over TLS 1.0-1.2"));
        // A 3DES-only server (3des.badssl.com) has no AEAD suite either.
        assert!(!result.details.contains("AEAD"), "{}", result.details);
    }

    #[test]
    #[should_panic(expected = "supported CBC status requires the record probe")]
    fn supported_cbc_requires_the_record_probe() {
        PaddingOracle2016Result::from_cbc_status(CbcSupportStatus::Supported);
    }

    fn outcome(verdicts: &[FamilyVerdict]) -> PaddingOracle2016Result {
        PaddingOracle2016Result::from_record_probe(RecordProbeOutcome {
            families: STITCHED_FAMILIES
                .into_iter()
                .zip(verdicts.iter().cloned())
                .collect(),
        })
    }

    #[test]
    fn one_vulnerable_family_makes_the_server_vulnerable() {
        let result = outcome(&[
            FamilyVerdict::NotVulnerable(20),
            FamilyVerdict::Inconclusive("silent".to_string()),
            FamilyVerdict::Vulnerable,
        ]);
        assert!(result.vulnerable && !result.inconclusive && result.cbc_supported);
        assert!(
            result.details.starts_with("VULNERABLE"),
            "{}",
            result.details
        );
        assert!(
            result
                .details
                .contains("TLS 1.1 AES-CBC/SHA-1 record_overflow")
        );
    }

    #[test]
    fn an_inconclusive_family_without_a_vulnerable_one_is_inconclusive() {
        let result = outcome(&[
            FamilyVerdict::NotVulnerable(20),
            FamilyVerdict::Inconclusive("silent".to_string()),
        ]);
        assert!(!result.vulnerable && result.inconclusive);
        assert!(
            result
                .details
                .contains("TLS 1.2 AES-CBC/SHA-256 inconclusive: silent"),
            "{}",
            result.details
        );
    }

    #[test]
    fn bad_record_mac_on_every_family_is_not_vulnerable() {
        let result = outcome(&[
            FamilyVerdict::NotVulnerable(20),
            FamilyVerdict::NotVulnerable(21),
        ]);
        assert!(!result.vulnerable && !result.inconclusive);
        assert!(
            result.details.starts_with("Not vulnerable"),
            "{}",
            result.details
        );
        assert!(
            result
                .details
                .contains("TLS 1.2 AES-CBC/SHA-1 bad_record_mac")
        );
        assert!(
            result
                .details
                .contains("TLS 1.2 AES-CBC/SHA-256 decryption_failed")
        );
    }

    #[test]
    fn no_testable_family_is_inconclusive() {
        let result = outcome(&[]);
        assert!(!result.vulnerable && result.inconclusive && result.cbc_supported);
        assert!(
            result.details.contains("stitched AES-NI"),
            "{}",
            result.details
        );
    }
}
