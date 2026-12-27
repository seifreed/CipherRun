use super::MIN_SECURE_DH_BITS;

/// Outcome of probing a single cipher for connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LogjamProbeStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

/// Outcome of measuring the server's ephemeral DH parameter size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WeakDhStatus {
    /// DH parameters below the secure minimum; carries the measured key size
    /// (0 when the TLS library refused the group as too small) and whether
    /// the prime is a known common prime of 1024 bits or less.
    Weak {
        bits: u32,
        common_prime: bool,
    },
    Strong,
    Inconclusive,
}

impl WeakDhStatus {
    pub(super) fn is_weak(self) -> bool {
        matches!(self, Self::Weak { .. })
    }

    fn is_inconclusive(self) -> bool {
        matches!(self, Self::Inconclusive)
    }
}

/// DH groups below this size are insecure, the size the Logjam attack
/// breaks: SSL Labs reports `logjam` for "DH parameters weaker than 1024
/// bits" (API v3) and grades them F (rating guide 2009i).
const MIN_LOGJAM_SAFE_DH_BITS: u32 = 1024;

/// LOGJAM test result.
///
/// LOGJAM (CVE-2015-4000, weakdh.org "Imperfect Forward Secrecy", 2015) is a
/// downgrade to export-grade DHE, which a precomputation for the server's
/// group then breaks. The server is vulnerable when it accepts export DHE
/// suites (testssl.sh `run_logjam`), sends a group below 1024 bits (the
/// group sizes the attack breaks; SSL Labs' `logjam` field), or sends a known
/// common prime of 1024 bits or less (the paper's state-level precomputation
/// against one shared prime; testssl.sh `LOGJAM-common_primes` "VULNERABLE").
/// Any other group below 2048 bits is weak DH, not LOGJAM: it is reported as
/// such and the rating caps it at B (SSL Labs 2009j).
#[derive(Debug, Clone)]
pub struct LogjamTestResult {
    pub vulnerable: bool,
    pub inconclusive: bool,
    pub export_dh_supported: bool,
    /// The DH group is below 2048 bits.
    pub weak_dh_params: bool,
    /// Measured size of the weak DH parameters (0 when the TLS library
    /// rejected them before reporting a size).
    pub weak_dh_bits: Option<u32>,
    /// The weak DH group is a known common prime of 1024 bits or less.
    pub common_prime: bool,
    pub dhe_ciphers: Vec<String>,
    pub details: String,
}

impl LogjamTestResult {
    pub(super) fn from_probe_results(
        export_dh: bool,
        export_inconclusive: bool,
        weak_dh: WeakDhStatus,
        dhe_ciphers: Vec<String>,
        dhe_inconclusive: bool,
    ) -> Self {
        let (weak_dh_bits, common_prime) = match weak_dh {
            WeakDhStatus::Weak { bits, common_prime } => (Some(bits), common_prime),
            _ => (None, false),
        };
        let insecure_group = weak_dh_bits.is_some_and(|bits| bits < MIN_LOGJAM_SAFE_DH_BITS);
        let vulnerable = export_dh || insecure_group || common_prime;
        let inconclusive =
            !vulnerable && (export_inconclusive || weak_dh.is_inconclusive() || dhe_inconclusive);

        let details = details_for_result(
            vulnerable,
            inconclusive,
            export_dh,
            weak_dh_bits,
            common_prime,
            &dhe_ciphers,
        );

        Self {
            vulnerable,
            inconclusive,
            export_dh_supported: export_dh,
            weak_dh_params: weak_dh.is_weak(),
            weak_dh_bits,
            common_prime,
            dhe_ciphers,
            details,
        }
    }

    /// Severity of the result: Critical when the group is insecure
    /// (export-grade, or below 1024 bits; SSL Labs grades F), High for a
    /// 1024-bit common prime (testssl.sh rates it HIGH; the rating caps a
    /// group below 2048 bits at B). A group the TLS library refused as too
    /// small (size 0) is below 1024 bits: the probe negotiates and measures
    /// 1024-bit groups (dh1024.badssl.com) and only smaller ones are refused
    /// (dh512.badssl.com). A server that is not vulnerable is Info.
    pub fn severity(&self) -> crate::vulnerabilities::Severity {
        use crate::vulnerabilities::Severity;
        let insecure_bits = self
            .weak_dh_bits
            .is_some_and(|bits| bits < MIN_LOGJAM_SAFE_DH_BITS);
        match (self.vulnerable, self.export_dh_supported || insecure_bits) {
            (false, _) => Severity::Info,
            (true, true) => Severity::Critical,
            (true, false) => Severity::High,
        }
    }
}

fn details_for_result(
    vulnerable: bool,
    inconclusive: bool,
    export_dh: bool,
    weak_dh_bits: Option<u32>,
    common_prime: bool,
    dhe_ciphers: &[String],
) -> String {
    let weak_group = match weak_dh_bits {
        Some(0) => "DH group rejected by the TLS library as too small".to_string(),
        Some(bits) if common_prime => {
            format!("{bits}-bit common DH prime, shared by many servers")
        }
        Some(bits) => format!("{bits}-bit DH group"),
        None => String::new(),
    };
    if vulnerable {
        let mut parts: Vec<String> = Vec::new();
        if export_dh {
            parts.push("Export-grade DH supported".to_string());
        }
        if weak_dh_bits.is_some_and(|bits| bits < MIN_LOGJAM_SAFE_DH_BITS) {
            parts.push(format!(
                "insecure {weak_group} (below {MIN_LOGJAM_SAFE_DH_BITS} bits)"
            ));
        } else if common_prime {
            parts.push(format!(
                "{weak_group} (a precomputation for this prime breaks every server using it)"
            ));
        }
        format!("Vulnerable to LOGJAM (CVE-2015-4000): {}", parts.join(", "))
    } else if inconclusive {
        "LOGJAM test inconclusive - unable to determine DH cipher/parameter support".to_string()
    } else if weak_dh_bits.is_some() {
        format!(
            "Not vulnerable - no export DHE suites and the {weak_group} is not a known common prime; DH parameters below {MIN_SECURE_DH_BITS} bits are weak (reported as weak DH parameters, grade capped at B)"
        )
    } else if !dhe_ciphers.is_empty() {
        "Not vulnerable - DHE supported with strong parameters".to_string()
    } else {
        "Not vulnerable - DHE not supported".to_string()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn weak(bits: u32, common_prime: bool) -> WeakDhStatus {
        WeakDhStatus::Weak { bits, common_prime }
    }

    #[test]
    fn a_1024_bit_group_of_its_own_is_weak_dh_not_logjam() {
        // testssl.sh: "not vulnerable (OK): no DH EXPORT ciphers ... But:
        // Unknown DH group (1024 bits)"; SSL Labs: `logjam` false, grade
        // capped at B for weak DH.
        let result = LogjamTestResult::from_probe_results(
            false,
            false,
            weak(1024, false),
            vec!["DHE-RSA-AES128-SHA".to_string()],
            false,
        );

        assert!(!result.vulnerable && !result.inconclusive);
        assert!(result.weak_dh_params);
        assert_eq!(result.weak_dh_bits, Some(1024));
        assert_eq!(result.severity(), crate::vulnerabilities::Severity::Info);
        assert_eq!(
            result.details,
            "Not vulnerable - no export DHE suites and the 1024-bit DH group is not a known common prime; DH parameters below 2048 bits are weak (reported as weak DH parameters, grade capped at B)"
        );
    }

    #[test]
    fn a_1024_bit_common_prime_is_logjam() {
        let result =
            LogjamTestResult::from_probe_results(false, false, weak(1024, true), Vec::new(), false);
        assert!(result.vulnerable && result.common_prime);
        assert_eq!(result.severity(), crate::vulnerabilities::Severity::High);
        assert_eq!(
            result.details,
            "Vulnerable to LOGJAM (CVE-2015-4000): 1024-bit common DH prime, shared by many servers (a precomputation for this prime breaks every server using it)"
        );
    }

    #[test]
    fn severity_is_critical_for_insecure_dh_groups() {
        use crate::vulnerabilities::Severity;
        let result = |export, status| {
            LogjamTestResult::from_probe_results(export, false, status, Vec::new(), false)
        };
        let insecure = result(false, weak(512, false));
        assert!(insecure.vulnerable);
        assert_eq!(insecure.severity(), Severity::Critical);
        assert_eq!(
            insecure.details,
            "Vulnerable to LOGJAM (CVE-2015-4000): insecure 512-bit DH group (below 1024 bits)"
        );
        assert_eq!(
            result(false, weak(512, true)).severity(),
            Severity::Critical
        );
        assert_eq!(
            result(true, WeakDhStatus::Strong).severity(),
            Severity::Critical
        );
        // Refused as too small before a size was reported: below 1024 bits.
        assert_eq!(result(false, weak(0, false)).severity(), Severity::Critical);
        assert!(!result(false, weak(1536, false)).vulnerable);
        assert_eq!(
            result(false, WeakDhStatus::Strong).severity(),
            Severity::Info
        );
    }

    #[test]
    fn inconclusive_probe_marks_clean_result_inconclusive() {
        let result = LogjamTestResult::from_probe_results(
            false,
            true,
            WeakDhStatus::Strong,
            Vec::new(),
            false,
        );

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
    }

    #[test]
    fn remaining_probe_outcomes_have_specific_results_and_details() {
        let export = LogjamTestResult::from_probe_results(
            true,
            true,
            WeakDhStatus::Strong,
            Vec::new(),
            true,
        );
        assert!(export.vulnerable);
        assert!(!export.inconclusive);
        assert!(export.details.contains("Export-grade DH supported"));

        let rejected_weak_dh =
            LogjamTestResult::from_probe_results(false, false, weak(0, false), Vec::new(), false);
        assert_eq!(
            rejected_weak_dh.details,
            "Vulnerable to LOGJAM (CVE-2015-4000): insecure DH group rejected by the TLS library as too small (below 1024 bits)"
        );

        let strong_dhe = LogjamTestResult::from_probe_results(
            false,
            false,
            WeakDhStatus::Strong,
            vec!["DHE-RSA-AES128-SHA".to_string()],
            false,
        );
        assert!(!strong_dhe.vulnerable);
        assert!(
            strong_dhe
                .details
                .contains("DHE supported with strong parameters")
        );

        let no_dhe = LogjamTestResult::from_probe_results(
            false,
            false,
            WeakDhStatus::Strong,
            Vec::new(),
            false,
        );
        assert!(no_dhe.details.contains("DHE not supported"));

        let weak_dh_inconclusive = LogjamTestResult::from_probe_results(
            false,
            false,
            WeakDhStatus::Inconclusive,
            Vec::new(),
            false,
        );
        assert!(weak_dh_inconclusive.inconclusive);
    }
}
