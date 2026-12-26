use crate::ciphers::tester::ProtocolCipherSummary;
use crate::protocols::Protocol;
use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};

pub(crate) fn summary_has_cipher_evidence(summary: &ProtocolCipherSummary) -> bool {
    summary.counts.total > 0
        || !summary.supported_ciphers.is_empty()
        || summary.preferred_cipher.is_some()
        || !summary.server_preference.is_empty()
}

fn no_cipher_evidence_result(
    vuln_type: VulnerabilityType,
    test_name: &str,
    cve: Option<&str>,
    cwe: Option<&str>,
) -> VulnerabilityResult {
    VulnerabilityResult {
        vuln_type,
        vulnerable: false,
        not_executed: false,
        inconclusive: true,
        details: format!(
            "{} test inconclusive - no successful cipher enumeration results",
            test_name
        ),
        cve: cve.map(str::to_string),
        cwe: cwe.map(str::to_string),
        severity: Severity::Info,
    }
}

fn severity_if_vulnerable(vulnerable: bool, severity: Severity) -> Severity {
    if vulnerable { severity } else { Severity::Info }
}

fn cipher_uses_cbc(cipher: &crate::ciphers::CipherSuite) -> bool {
    [&cipher.encryption, &cipher.openssl_name, &cipher.iana_name]
        .iter()
        .any(|name| name.to_ascii_uppercase().contains("CBC"))
}

/// Protocol versions probed for RC4 support. RC4 suites are offered from SSL
/// 3.0 through TLS 1.2 (TLS 1.3 dropped them entirely). SSL 3.0 is probed on
/// its own: an SSL 3.0-only server answers a TLS hello with an SSL 3.0
/// ServerHello, which settles nothing about the TLS version probed.
pub(crate) const WEAK_CIPHER_PROBE_PROTOCOLS: &[Protocol] = &[
    Protocol::TLS12,
    Protocol::TLS11,
    Protocol::TLS10,
    Protocol::SSLv3,
];

/// RC4 cipher suites (wire IDs) paired with display names: every IANA RC4
/// suite (export, anonymous, Kerberos and PSK ones included), as testssl.sh's
/// RC4 check offers. Probed directly by wire ID because the vendored OpenSSL
/// build omits RC4 and the default cipher enumeration deliberately excludes it,
/// so summary-based detection never sees these suites — a structural false
/// negative for an RC4-only server.
pub(crate) const RC4_CIPHER_SUITES: &[(u16, &str)] = &[
    (0x0005, "RC4-SHA"),
    (0x0004, "RC4-MD5"),
    (0xC011, "ECDHE-RSA-RC4-SHA"),
    (0xC007, "ECDHE-ECDSA-RC4-SHA"),
    (0xC00C, "ECDH-RSA-RC4-SHA"),
    (0xC002, "ECDH-ECDSA-RC4-SHA"),
    (0x0066, "DHE-DSS-RC4-SHA"),
    (0xC016, "AECDH-RC4-SHA"),
    (0x0018, "ADH-RC4-MD5"),
    (0x008A, "PSK-RC4-SHA"),
    (0x008E, "DHE-PSK-RC4-SHA"),
    (0x0092, "RSA-PSK-RC4-SHA"),
    (0xC033, "ECDHE-PSK-RC4-SHA"),
    (0x0020, "KRB5-RC4-SHA"),
    (0x0024, "KRB5-RC4-MD5"),
    (0x0064, "EXP1024-RC4-SHA"),
    (0x0060, "EXP1024-RC4-MD5"),
    (0x0065, "EXP1024-DHE-DSS-RC4-SHA"),
    (0x0003, "EXP-RC4-MD5"),
    (0x0017, "EXP-ADH-RC4-MD5"),
    (0x0028, "EXP-KRB5-RC4-SHA"),
    (0x002B, "EXP-KRB5-RC4-MD5"),
];

/// NULL-encryption cipher suites (wire IDs) paired with display names: every
/// suite testssl.sh's NULL check offers, PSK, GOST and the RFC 9150 TLS 1.3
/// integrity-only suites included. Probed directly for the same reason as
/// [`RC4_CIPHER_SUITES`].
pub(crate) const NULL_CIPHER_SUITES: &[(u16, &str)] = &[
    (0x0001, "NULL-MD5"),
    (0x0002, "NULL-SHA"),
    (0x003B, "NULL-SHA256"),
    (0xC006, "ECDHE-ECDSA-NULL-SHA"),
    (0xC010, "ECDHE-RSA-NULL-SHA"),
    (0xC001, "ECDH-ECDSA-NULL-SHA"),
    (0xC00B, "ECDH-RSA-NULL-SHA"),
    (0xC015, "AECDH-NULL-SHA"),
    (0x002C, "PSK-NULL-SHA"),
    (0x002D, "DHE-PSK-NULL-SHA"),
    (0x002E, "RSA-PSK-NULL-SHA"),
    (0x00B0, "PSK-NULL-SHA256"),
    (0x00B1, "PSK-NULL-SHA384"),
    (0x00B4, "DHE-PSK-NULL-SHA256"),
    (0x00B5, "DHE-PSK-NULL-SHA384"),
    (0x00B8, "RSA-PSK-NULL-SHA256"),
    (0x00B9, "RSA-PSK-NULL-SHA384"),
    (0xC039, "ECDHE-PSK-NULL-SHA"),
    (0xC03A, "ECDHE-PSK-NULL-SHA256"),
    (0xC03B, "ECDHE-PSK-NULL-SHA384"),
    (0x0082, "GOST94-NULL-GOST94"),
    (0x0083, "GOST2001-NULL-GOST94"),
    (0xC0B4, "TLS_SHA256_SHA256"),
    (0xC0B5, "TLS_SHA384_SHA384"),
];

/// Protocol versions probed for NULL-encryption support: the legacy versions
/// (SSL 3.0 included, see [`WEAK_CIPHER_PROBE_PROTOCOLS`]), plus TLS 1.3 for
/// the RFC 9150 integrity-only suites, which only a TLS 1.3 ClientHello can
/// negotiate.
pub(crate) const NULL_CIPHER_PROBE_PROTOCOLS: &[Protocol] = &[
    Protocol::TLS12,
    Protocol::TLS11,
    Protocol::TLS10,
    Protocol::SSLv3,
    Protocol::TLS13,
];

/// Build the RC4 verdict from a direct cipher-suite probe.
///
/// `supported` lists the RC4 suites a ServerHello confirmed; `probe_inconclusive`
/// is set when some suites could not be classified. Vulnerable when any RC4
/// suite is supported; inconclusive only when nothing was supported but a probe
/// was inconclusive (mirrors the SWEET32/FREAK probe semantics).
pub(crate) fn rc4_probe_verdict(
    supported: &[String],
    probe_inconclusive: bool,
) -> VulnerabilityResult {
    let vulnerable = !supported.is_empty();
    VulnerabilityResult {
        vuln_type: VulnerabilityType::RC4,
        vulnerable,
        not_executed: false,
        inconclusive: !vulnerable && probe_inconclusive,
        details: if vulnerable {
            format!("Server supports RC4 ciphers: {}", supported.join(", "))
        } else if probe_inconclusive {
            "RC4 test inconclusive - could not classify one or more RC4 cipher probes".to_string()
        } else {
            "Server does not support RC4 ciphers".to_string()
        },
        cve: Some("CVE-2013-2566, CVE-2015-2808".to_string()),
        cwe: Some("CWE-326".to_string()),
        severity: severity_if_vulnerable(vulnerable, Severity::Medium),
    }
}

/// Build the NULL-cipher verdict from a direct cipher-suite probe. See
/// [`rc4_probe_verdict`] for the verdict semantics.
pub(crate) fn null_probe_verdict(
    supported: &[String],
    probe_inconclusive: bool,
) -> VulnerabilityResult {
    let vulnerable = !supported.is_empty();
    VulnerabilityResult {
        vuln_type: VulnerabilityType::NullCipher,
        vulnerable,
        not_executed: false,
        inconclusive: !vulnerable && probe_inconclusive,
        details: if vulnerable {
            format!(
                "Server supports NULL encryption ciphers: {}",
                supported.join(", ")
            )
        } else if probe_inconclusive {
            "NULL cipher test inconclusive - could not classify one or more NULL cipher probes"
                .to_string()
        } else {
            "Server does not support NULL ciphers".to_string()
        },
        cve: None,
        cwe: Some("CWE-327".to_string()),
        severity: severity_if_vulnerable(vulnerable, Severity::Critical),
    }
}

pub(crate) fn evaluate_export<'a>(
    summaries: impl IntoIterator<Item = (Protocol, &'a ProtocolCipherSummary)>,
) -> VulnerabilityResult {
    let mut vulnerable = false;
    let mut has_cipher_evidence = false;
    let mut details = Vec::new();

    for (protocol, summary) in summaries {
        has_cipher_evidence |= summary_has_cipher_evidence(summary);
        if summary.counts.export_ciphers > 0 {
            vulnerable = true;
            details.push(format!(
                "{}: {} EXPORT cipher(s)",
                protocol, summary.counts.export_ciphers
            ));
        }
    }

    if !vulnerable && !has_cipher_evidence {
        return no_cipher_evidence_result(
            VulnerabilityType::FREAK,
            "EXPORT cipher",
            Some("CVE-2015-0204"),
            Some("CWE-327"),
        );
    }

    VulnerabilityResult {
        vuln_type: VulnerabilityType::FREAK,
        vulnerable,
        not_executed: false,
        inconclusive: false,
        details: if vulnerable {
            format!(
                "Server supports EXPORT ciphers (FREAK CVE-2015-0204 / LOGJAM CVE-2015-4000): {}",
                details.join(", ")
            )
        } else {
            "Server does not support EXPORT ciphers".to_string()
        },
        cve: Some("CVE-2015-0204".to_string()),
        cwe: Some("CWE-327".to_string()),
        severity: severity_if_vulnerable(vulnerable, Severity::High),
    }
}

/// Evaluate BEAST vulnerability (CVE-2011-3389)
///
/// BEAST affects both TLS 1.0 and SSL 3.0 with CBC ciphers.
/// This function evaluates both protocols for vulnerability.
///
/// `higher_protocols` lists the TLS 1.1/1.2 versions the server was found
/// to support. As testssl.sh 3.2 `run_beast` does, a server that also
/// offers one of them is LOW ("likely mitigated": a client that can use the
/// higher version negotiates it); one that offers neither stays MEDIUM.
pub(crate) fn evaluate_beast(
    tls10_summary: Option<&ProtocolCipherSummary>,
    ssl3_summary: Option<&ProtocolCipherSummary>,
    higher_protocols: &[Protocol],
) -> VulnerabilityResult {
    let mut vulnerable_protocols = Vec::new();

    // Check TLS 1.0
    if let Some(summary) = tls10_summary {
        let cbc_count = summary
            .supported_ciphers
            .iter()
            .filter(|c| cipher_uses_cbc(c))
            .count();
        if cbc_count > 0 {
            vulnerable_protocols.push(format!("TLS 1.0 ({} CBC ciphers)", cbc_count));
        }
    }

    // Check SSL 3.0
    if let Some(summary) = ssl3_summary {
        let cbc_count = summary
            .supported_ciphers
            .iter()
            .filter(|c| cipher_uses_cbc(c))
            .count();
        if cbc_count > 0 {
            vulnerable_protocols.push(format!("SSL 3.0 ({} CBC ciphers)", cbc_count));
        }
    }

    let vulnerable = !vulnerable_protocols.is_empty();
    let higher: Vec<&str> = higher_protocols.iter().map(Protocol::name).collect();
    let (mitigation, confirmed_severity) = if higher.is_empty() {
        (
            " - and no higher protocols as mitigation supported".to_string(),
            Severity::Medium,
        )
    } else {
        (
            format!(
                " - but also supports higher protocols {} (likely mitigated)",
                higher.join(", ")
            ),
            Severity::Low,
        )
    };

    VulnerabilityResult {
        vuln_type: VulnerabilityType::BEAST,
        vulnerable,
        not_executed: false,
        inconclusive: false,
        details: if vulnerable {
            format!(
                "Vulnerable to BEAST: {}{}",
                vulnerable_protocols.join(", "),
                mitigation
            )
        } else {
            "Server does not support TLS 1.0 or SSL 3.0 with CBC ciphers".to_string()
        },
        cve: Some("CVE-2011-3389".to_string()),
        cwe: Some("CWE-326".to_string()),
        severity: severity_if_vulnerable(vulnerable, confirmed_severity),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{cipher_uses_cbc, evaluate_export, summary_has_cipher_evidence};
    use crate::ciphers::{
        CipherSuite,
        tester::{CipherCounts, ProtocolCipherSummary},
    };
    use crate::protocols::Protocol;
    use crate::vulnerabilities::VulnerabilityType;

    /// RC4 and NULL suites of an SSL 3.0-only server: its TLS ServerHellos
    /// carry SSL 3.0 and settle nothing, and the protocol scan found TLS
    /// 1.0-1.2 refused, so both were reported absent.
    #[tokio::test]
    async fn rc4_and_null_suites_of_an_ssl3_only_server_are_found() {
        use crate::vulnerabilities::cipher_probe::{CipherProbeOptions, probe_supported_suites};
        let addr =
            crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0x0005, 0x0002]).await;
        let target = crate::vulnerabilities::test_support::localhost_target(addr.port());
        let options = CipherProbeOptions {
            starttls: None,
            sni_override: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            refused_protocols: &[Protocol::TLS12, Protocol::TLS11, Protocol::TLS10],
        };
        let rc4 = probe_supported_suites(
            &target,
            super::RC4_CIPHER_SUITES,
            super::WEAK_CIPHER_PROBE_PROTOCOLS,
            options,
        )
        .await;
        assert_eq!(rc4, (vec!["RC4-SHA".to_string()], false));
        let null = probe_supported_suites(
            &target,
            super::NULL_CIPHER_SUITES,
            super::NULL_CIPHER_PROBE_PROTOCOLS,
            options,
        )
        .await;
        assert_eq!(null.0, ["NULL-SHA"]);
    }

    fn summary() -> ProtocolCipherSummary {
        ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: Vec::new(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        }
    }

    fn cipher(encryption: &str, openssl_name: &str, iana_name: &str) -> CipherSuite {
        CipherSuite {
            hexcode: "0x002f".to_string(),
            openssl_name: openssl_name.to_string(),
            iana_name: iana_name.to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "RSA".to_string(),
            authentication: "RSA".to_string(),
            encryption: encryption.to_string(),
            mac: "SHA256".to_string(),
            bits: 128,
            export: false,
        }
    }

    #[test]
    fn cipher_summary_evidence_recognizes_each_source() {
        let mut item = summary();
        assert!(!summary_has_cipher_evidence(&item));

        item.counts.total = 1;
        assert!(summary_has_cipher_evidence(&item));

        item.counts.total = 0;
        item.supported_ciphers.push(cipher("AES", "", ""));
        assert!(summary_has_cipher_evidence(&item));

        item.supported_ciphers.clear();
        item.preferred_cipher = Some(cipher("AES", "", ""));
        assert!(summary_has_cipher_evidence(&item));

        item.preferred_cipher = None;
        item.server_preference
            .push("TLS_RSA_WITH_AES_128_CBC_SHA".to_string());
        assert!(summary_has_cipher_evidence(&item));
    }

    #[test]
    fn cbc_cipher_detection_checks_all_display_names_case_insensitively() {
        assert!(cipher_uses_cbc(&cipher("aes_128_cbc", "", "")));
        assert!(cipher_uses_cbc(&cipher("AES", "AES128-CBC", "")));
        assert!(cipher_uses_cbc(&cipher("AES", "", "TLS_AES_128_CBC_SHA")));
        assert!(!cipher_uses_cbc(&cipher(
            "AES-GCM",
            "",
            "TLS_AES_128_GCM_SHA256"
        )));
    }

    #[test]
    fn export_verdict_without_any_cipher_evidence_is_inconclusive() {
        // A protocol summary that carries no cipher evidence at all must not be
        // reported as a clean "no EXPORT ciphers" result.
        let item = summary();
        let result = evaluate_export(std::iter::once((Protocol::TLS12, &item)));

        assert_eq!(result.vuln_type, VulnerabilityType::FREAK);
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert_eq!(result.cve.as_deref(), Some("CVE-2015-0204"));
    }
}
