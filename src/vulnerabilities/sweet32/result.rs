/// Sweet32 test result.
#[derive(Debug, Clone)]
pub struct Sweet32TestResult {
    pub vulnerable: bool,
    pub inconclusive: bool,
    /// Supported 64-bit block cipher suites (3DES, IDEA, DES, RC2).
    pub des3_ciphers: Vec<String>,
    pub details: String,
}

impl Sweet32TestResult {
    pub(super) fn from_des3_probe(des3_ciphers: Vec<String>, des3_inconclusive: bool) -> Self {
        let vulnerable = !des3_ciphers.is_empty();
        let inconclusive = !vulnerable && des3_inconclusive;
        let details = details_for_des3_probe(&des3_ciphers, vulnerable, inconclusive);

        Self {
            vulnerable,
            inconclusive,
            des3_ciphers,
            details,
        }
    }
}

fn details_for_des3_probe(des3_ciphers: &[String], vulnerable: bool, inconclusive: bool) -> String {
    if vulnerable {
        format!(
            "Vulnerable to Sweet32 (CVE-2016-2183): {} 64-bit block cipher(s) supported: {}",
            des3_ciphers.len(),
            des3_ciphers.join(", ")
        )
    } else if inconclusive {
        "SWEET32 test inconclusive - unable to determine 64-bit block cipher support".to_string()
    } else {
        "Not vulnerable - No 64-bit block (3DES, IDEA, DES, RC2) ciphers supported".to_string()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des3_cipher_marks_result_vulnerable() {
        let result = Sweet32TestResult::from_des3_probe(
            vec!["TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_string()],
            false,
        );

        assert!(result.vulnerable);
        assert!(!result.inconclusive);
        assert!(result.details.contains("1 64-bit block cipher"));
    }

    #[test]
    fn inconclusive_clean_probe_marks_result_inconclusive() {
        let result = Sweet32TestResult::from_des3_probe(Vec::new(), true);

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
    }
}
