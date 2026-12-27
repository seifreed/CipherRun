//! Configuration findings of a scan: certificate issues, deprecated
//! protocols and weak cipher suites the server offers.
//!
//! The vulnerability phase reports attacks (`ScanResults::vulnerabilities`);
//! these findings cover the rest of what makes a server fail a TLS check, so
//! SARIF, JUnit and `--fail-on` do not pass an expired, self-signed or
//! SSLv3-offering server. Certificate findings keep the severity the
//! validator gave them (the one shown in the terminal and JSON); a revoked
//! certificate and a Debian weak leaf key (CVE-2008-0166, whose private key
//! anyone can regenerate; SSL Labs grades it F) are CRITICAL. Protocol
//! and cipher severities are testssl.sh's (`run_protocols`,
//! `run_cipherlists`): SSLv2 offered CRITICAL, SSLv3 HIGH, TLS 1.0/1.1 LOW;
//! NULL, anonymous and export suites CRITICAL, other LOW-class suites (DES,
//! RC2, RC4) HIGH, 3DES/IDEA MEDIUM. A finite-field DH group below 2048
//! bits is a key exchange finding, CRITICAL below 1024 bits (SSL Labs grades
//! F, 2009i) and MEDIUM otherwise (capped at B, 2009j; testssl.sh rates a
//! 1024-bit group MEDIUM). A `--mx` scan adds the mail transport
//! failures that make senders refuse to deliver: a DANE TLSA mismatch or
//! DNSSEC-bogus answer (RFC 7672 section 2.2) and an MX an MTA-STS
//! `enforce` policy rejects (RFC 8461 section 5.1), both HIGH.

use crate::certificates::revocation::RevocationStatus;
use crate::certificates::validator::{IssueSeverity, IssueType};
use crate::ciphers::{CipherStrength, CipherSuite};
use crate::protocols::Protocol;
use crate::scanner::{CertificateAnalysisResult, KeyTypeCertificateChain, ScanResults};
use crate::vulnerabilities::Severity;

/// One configuration finding with a stable rule ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFinding {
    /// `certificate`, `protocol`, `cipher` or `mail`
    pub category: &'static str,
    pub rule_id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub message: String,
}

/// All configuration findings of `results`, certificate first, then
/// protocols, then ciphers.
pub fn configuration_findings(results: &ScanResults) -> Vec<ConfigFinding> {
    let mut findings = certificate_findings(results);
    findings.extend(protocol_findings(results));
    findings.extend(cipher_findings(results));
    findings.extend(dh_group_findings(results));
    findings.extend(mail_findings(results));
    findings
}

/// DANE verdicts under which a DANE-validating sender defers delivery to
/// the MX host (RFC 7672 section 2.2: no usable record matches, or the
/// TLSA, MX or address RRset is DNSSEC-bogus).
fn dane_blocks_delivery(status: crate::mail_security::DaneStatus) -> bool {
    use crate::mail_security::DaneStatus as D;
    matches!(
        status,
        D::Mismatch | D::AnchorNotPresented | D::Bogus | D::MxBogus | D::AddressBogus
    )
}

fn mail_findings(results: &ScanResults) -> Vec<ConfigFinding> {
    let Some(report) = results.mail_security.as_ref() else {
        return Vec::new();
    };
    let mut findings: Vec<ConfigFinding> = report
        .dane
        .iter()
        .filter(|mx| dane_blocks_delivery(mx.status))
        .map(|mx| ConfigFinding {
            category: "mail",
            rule_id: "CR-MAIL-DANE-FAILURE-001",
            name: "MailDaneFailure",
            severity: Severity::High,
            message: format!(
                "{} ({}): DANE {}; DANE senders defer delivery (RFC 7672 section 2.2)",
                mx.hostname,
                mx.tlsa_name,
                mx.status.label()
            ),
        })
        .collect();
    // Errors, not warnings: `assess_mta_sts` records these only in enforce
    // mode, where senders must not deliver to the MX.
    findings.extend(
        report
            .mta_sts
            .errors
            .iter()
            .filter(|error| {
                error.starts_with("mx_not_in_policy:") || error.starts_with("mx_certificate_invalid:")
            })
            .map(|error| ConfigFinding {
                category: "mail",
                rule_id: "CR-MAIL-MTA-STS-ENFORCE-001",
                name: "MailMtaStsEnforceFailure",
                severity: Severity::High,
                message: format!(
                    "MTA-STS enforce policy of {}: {error}; senders do not deliver to this MX (RFC 8461 section 5.1)",
                    report.domain
                ),
            }),
    );
    findings
}

/// Findings of the displayed certificate chain, then of every other chain
/// the server serves for another key type (prefixed "RSA certificate: "), a
/// backend of a multi-IP target (prefixed "Backend <ip>: ") or another
/// endpoint of an aggregate (an MX host, prefixed "MX <host>: ") served, as
/// a client can be served any of them; a finding the displayed chain already
/// has is not repeated.
fn certificate_findings(results: &ScanResults) -> Vec<ConfigFinding> {
    let Some(analysis) = results.certificate_chain.as_ref() else {
        return Vec::new();
    };
    let mut findings = chain_findings(analysis);
    let mut seen: Vec<ConfigFinding> = findings.clone();
    for (label, backend) in other_backend_chains(results, analysis) {
        for finding in chain_findings(backend) {
            if seen.contains(&finding) {
                continue;
            }
            seen.push(finding.clone());
            findings.push(ConfigFinding {
                message: format!("{label}: {}", finding.message),
                ..finding
            });
        }
    }
    findings
}

/// Each distinct chain (by certificates and validity) beyond `displayed`:
/// first those of the multi-IP addresses, then the aggregate's other
/// endpoints, each with the label its findings carry.
fn other_backend_chains<'a>(
    results: &'a ScanResults,
    displayed: &CertificateAnalysisResult,
) -> Vec<(String, &'a CertificateAnalysisResult)> {
    let identity = |analysis: &CertificateAnalysisResult| {
        (
            crate::scanner::aggregation::certificate_chain_signature(&analysis.chain),
            analysis.validation.valid,
        )
    };
    let key_types = results
        .additional_certificate_chains
        .iter()
        .map(|chain| (chain.label(), &chain.analysis));
    let addresses = backend_address_chains(results)
        .into_iter()
        .map(|(ip, analysis)| (format!("Backend {ip}"), analysis));
    let endpoints = mx_endpoint_certificate_chains(results, KeyTypeCertificateChain::label)
        .into_iter()
        .map(|(label, analysis)| (format!("MX {label}"), analysis));
    let mut seen = vec![identity(displayed)];
    let mut chains = Vec::new();
    for (label, analysis) in key_types.chain(addresses).chain(endpoints) {
        if !seen.contains(&identity(analysis)) {
            seen.push(identity(analysis));
            chains.push((label, analysis));
        }
    }
    chains
}

/// The certificate chain of every MX host of a `--mx` aggregate (`<host>`),
/// in MX preference order, then those it serves for other key types
/// (`<host> <key type>`, or `<host> (<address>) <key type>` for each address
/// of a multi-IP host), then those of its addresses when it has several
/// (`<host> (<address>)`): a sender can land on any of them, and the
/// aggregate keeps only one representative chain. `key_type` names an other
/// key type's chain: its key type as the database stores it (`RSA`), or its
/// label in findings (`RSA certificate`).
pub(crate) fn mx_endpoint_certificate_chains(
    results: &ScanResults,
    key_type: fn(&KeyTypeCertificateChain) -> String,
) -> Vec<(String, &CertificateAnalysisResult)> {
    let mut chains = Vec::new();
    for (host, scan) in &results.scan_metadata.mx_hosts {
        if let Some(analysis) = scan.certificate_chain.as_ref() {
            chains.push((host.clone(), analysis));
        }
        // A multi-IP host's own chains are the union of its addresses', so
        // each address's chains are named by it instead.
        match backend_key_type_chains(scan) {
            Some(addresses) => chains.extend(addresses.into_iter().map(|(ip, chain)| {
                (
                    format!("{host} ({ip}) {}", key_type(chain)),
                    &chain.analysis,
                )
            })),
            None => chains.extend(
                scan.additional_certificate_chains
                    .iter()
                    .map(|chain| (format!("{host} {}", key_type(chain)), &chain.analysis)),
            ),
        }
        chains.extend(
            backend_address_chains(scan)
                .into_iter()
                .map(|(ip, analysis)| (format!("{host} ({ip})"), analysis)),
        );
    }
    chains
}

/// Each successfully scanned address of a multi-IP target with its results,
/// lowest address first; `None` for a single-address scan.
fn backend_addresses(results: &ScanResults) -> Option<Vec<(std::net::IpAddr, &ScanResults)>> {
    let report = results.scan_metadata.multi_ip_report.as_ref()?;
    let mut backends: Vec<_> = report
        .per_ip_results
        .values()
        .filter(|result| result.is_successful())
        .map(|result| (result.ip, &result.scan_result))
        .collect();
    backends.sort_by_key(|(ip, _)| *ip);
    Some(backends)
}

/// The chain of each successfully scanned address of a multi-IP target,
/// lowest address first; empty for a single-address scan.
pub(crate) fn backend_address_chains(
    results: &ScanResults,
) -> Vec<(std::net::IpAddr, &CertificateAnalysisResult)> {
    backend_addresses(results)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(ip, scan)| Some((ip, scan.certificate_chain.as_ref()?)))
        .collect()
}

/// The chains each successfully scanned address of a multi-IP target serves
/// for its other key types, lowest address first, by address; `None` for a
/// single-address scan. The target's own `additional_certificate_chains` is
/// their union (each distinct chain once), which cannot tell which address
/// serves which chain.
pub(crate) fn backend_key_type_chains(
    results: &ScanResults,
) -> Option<Vec<(std::net::IpAddr, &KeyTypeCertificateChain)>> {
    Some(
        backend_addresses(results)?
            .into_iter()
            .flat_map(|(ip, scan)| {
                scan.additional_certificate_chains
                    .iter()
                    .map(move |chain| (ip, chain))
            })
            .collect(),
    )
}

/// The key types each successfully scanned address of a multi-IP target
/// could not ask for (the probe failed), lowest address first; `None` for a
/// single-address scan.
pub(crate) fn backend_unprobed_key_types(
    results: &ScanResults,
) -> Option<Vec<(std::net::IpAddr, &str)>> {
    Some(
        backend_addresses(results)?
            .into_iter()
            .flat_map(|(ip, scan)| {
                scan.unprobed_certificate_key_types
                    .iter()
                    .map(move |key_type| (ip, key_type.as_str()))
            })
            .collect(),
    )
}

fn chain_findings(analysis: &CertificateAnalysisResult) -> Vec<ConfigFinding> {
    let mut findings: Vec<ConfigFinding> = analysis
        .validation
        .issues
        .iter()
        .map(|issue| {
            let (rule_id, name) = certificate_rule(issue.issue_type);
            ConfigFinding {
                category: "certificate",
                rule_id,
                name,
                severity: issue_severity(issue.severity),
                message: issue.description.clone(),
            }
        })
        .collect();
    if let Some(revocation) = analysis
        .revocation
        .as_ref()
        .filter(|revocation| revocation.status == RevocationStatus::Revoked)
    {
        findings.push(ConfigFinding {
            category: "certificate",
            rule_id: "CR-CERT-REVOKED-001",
            name: "CertificateRevoked",
            severity: Severity::Critical,
            message: format!("Certificate is revoked: {}", revocation.details),
        });
    }
    if analysis
        .chain
        .leaf()
        .is_some_and(|leaf| leaf.debian_weak_key == Some(true))
    {
        findings.push(ConfigFinding {
            category: "certificate",
            rule_id: "CR-CERT-DEBIAN-WEAK-KEY-001",
            name: "CertificateDebianWeakKey",
            severity: Severity::Critical,
            message: "Certificate key is a Debian OpenSSL weak key (CVE-2008-0166)".to_string(),
        });
    }
    findings
}

fn certificate_rule(issue_type: IssueType) -> (&'static str, &'static str) {
    match issue_type {
        IssueType::Expired => ("CR-CERT-EXPIRED-001", "CertificateExpired"),
        IssueType::NotYetValid => ("CR-CERT-NOT-YET-VALID-001", "CertificateNotYetValid"),
        IssueType::HostnameMismatch => (
            "CR-CERT-HOSTNAME-MISMATCH-001",
            "CertificateHostnameMismatch",
        ),
        IssueType::SelfSigned => ("CR-CERT-SELF-SIGNED-001", "CertificateSelfSigned"),
        IssueType::UntrustedCA => ("CR-CERT-UNTRUSTED-CA-001", "CertificateUntrustedCa"),
        IssueType::ChainIncomplete => {
            ("CR-CERT-CHAIN-INCOMPLETE-001", "CertificateChainIncomplete")
        }
        IssueType::WeakSignature => ("CR-CERT-WEAK-SIGNATURE-001", "CertificateWeakSignature"),
        IssueType::ShortKeyLength => ("CR-CERT-SHORT-KEY-001", "CertificateShortKey"),
        IssueType::InsecureRsaExponent => (
            "CR-CERT-INSECURE-RSA-EXPONENT-001",
            "CertificateInsecureRsaExponent",
        ),
        IssueType::ExpiringSoon => ("CR-CERT-EXPIRING-SOON-001", "CertificateExpiringSoon"),
        IssueType::MissingExtension => (
            "CR-CERT-MISSING-EXTENSION-001",
            "CertificateMissingExtension",
        ),
        IssueType::InvalidDate => ("CR-CERT-INVALID-DATE-001", "CertificateInvalidDate"),
        IssueType::ChainOrder => ("CR-CERT-CHAIN-ORDER-001", "CertificateChainOrder"),
        IssueType::ValidityTooLong => (
            "CR-CERT-VALIDITY-TOO-LONG-001",
            "CertificateValidityTooLong",
        ),
        IssueType::MustStapleNotStapled => (
            "CR-CERT-MUST-STAPLE-NOT-STAPLED-001",
            "CertificateMustStapleNotStapled",
        ),
        IssueType::UnsupportedKeyAlgorithm => (
            "CR-CERT-UNSUPPORTED-KEY-ALGORITHM-001",
            "CertificateUnsupportedKeyAlgorithm",
        ),
    }
}

fn issue_severity(severity: IssueSeverity) -> Severity {
    match severity {
        IssueSeverity::Critical => Severity::Critical,
        IssueSeverity::High => Severity::High,
        IssueSeverity::Medium => Severity::Medium,
        IssueSeverity::Low => Severity::Low,
        IssueSeverity::Info => Severity::Info,
    }
}

fn protocol_findings(results: &ScanResults) -> Vec<ConfigFinding> {
    results
        .protocols
        .iter()
        .filter(|result| result.supported)
        .filter_map(|result| {
            let (rule_id, name, severity) = match result.protocol {
                Protocol::SSLv2 => (
                    "CR-TLS-PROTOCOL-SSLV2-001",
                    "ProtocolSslv2Offered",
                    Severity::Critical,
                ),
                Protocol::SSLv3 => (
                    "CR-TLS-PROTOCOL-SSLV3-001",
                    "ProtocolSslv3Offered",
                    Severity::High,
                ),
                Protocol::TLS10 => (
                    "CR-TLS-PROTOCOL-TLS10-001",
                    "ProtocolTls10Offered",
                    Severity::Low,
                ),
                Protocol::TLS11 => (
                    "CR-TLS-PROTOCOL-TLS11-001",
                    "ProtocolTls11Offered",
                    Severity::Low,
                ),
                _ => return None,
            };
            Some(ConfigFinding {
                category: "protocol",
                rule_id,
                name,
                severity,
                message: format!("{} is offered (deprecated)", result.protocol),
            })
        })
        .collect()
}

/// Weak cipher classes, in the order testssl.sh lists them.
const CIPHER_CLASSES: [(&str, &str, Severity, &str); 5] = [
    (
        "CR-TLS-CIPHER-NULL-001",
        "CipherNullOffered",
        Severity::Critical,
        "NULL cipher suites (no encryption) offered",
    ),
    (
        "CR-TLS-CIPHER-ANONYMOUS-001",
        "CipherAnonymousOffered",
        Severity::Critical,
        "Anonymous cipher suites (no authentication) offered",
    ),
    (
        "CR-TLS-CIPHER-EXPORT-001",
        "CipherExportOffered",
        Severity::Critical,
        "Export cipher suites offered",
    ),
    (
        "CR-TLS-CIPHER-LOW-001",
        "CipherLowOffered",
        Severity::High,
        "LOW strength cipher suites (DES, RC2, RC4, under 128 bits) offered",
    ),
    (
        "CR-TLS-CIPHER-3DES-IDEA-001",
        "Cipher3desIdeaOffered",
        Severity::Medium,
        "Triple DES / IDEA cipher suites offered",
    ),
];

/// Index into [`CIPHER_CLASSES`] of the weakest class `cipher` belongs to.
fn cipher_class(cipher: &CipherSuite) -> Option<usize> {
    let encryption = cipher.encryption.to_ascii_uppercase();
    match cipher.strength() {
        CipherStrength::NULL => Some(0),
        _ if cipher.authentication.eq_ignore_ascii_case("None") => Some(1),
        CipherStrength::Export => Some(2),
        CipherStrength::Low if encryption.starts_with("3DES") || encryption.starts_with("IDEA") => {
            Some(4)
        }
        CipherStrength::Low => Some(3),
        CipherStrength::Medium | CipherStrength::High => None,
    }
}

/// The finding severity of a weak cipher suite (testssl.sh's cipher-list
/// classes), `None` for a strong one.
pub(crate) fn weak_cipher_severity(cipher: &CipherSuite) -> Option<Severity> {
    cipher_class(cipher).map(|class| CIPHER_CLASSES[class].2)
}

fn cipher_findings(results: &ScanResults) -> Vec<ConfigFinding> {
    let mut protocols: Vec<&Protocol> = results.ciphers.keys().collect();
    protocols.sort();
    let mut classes: [Vec<String>; 5] = Default::default();
    for protocol in protocols {
        for cipher in &results.ciphers[protocol].supported_ciphers {
            if let Some(class) = cipher_class(cipher) {
                let entry = format!("{} ({protocol})", cipher.openssl_name);
                if !classes[class].contains(&entry) {
                    classes[class].push(entry);
                }
            }
        }
    }
    CIPHER_CLASSES
        .iter()
        .zip(classes)
        .filter(|(_, suites)| !suites.is_empty())
        .map(|((rule_id, name, severity, label), suites)| ConfigFinding {
            category: "cipher",
            rule_id,
            name,
            severity: *severity,
            message: format!("{label}: {}", suites.join(", ")),
        })
        .collect()
}

/// The DH group the server sends with its DHE suites, when below 2048
/// bits (weakest address or MX host of an aggregate). A group of 1024 to
/// 2047 bits that is not a common prime is not Logjam, so this is where it
/// is reported.
fn dh_group_findings(results: &ScanResults) -> Vec<ConfigFinding> {
    use crate::protocols::intolerance::{DhGroupSize, MIN_STRONG_DH_BITS};
    match results.dh_group {
        Some(DhGroupSize::Measured { bits }) if bits < MIN_STRONG_DH_BITS => {
            vec![ConfigFinding {
                category: "key_exchange",
                rule_id: "CR-TLS-WEAK-DH-001",
                name: "WeakDhParameters",
                severity: if bits < 1024 {
                    Severity::Critical
                } else {
                    Severity::Medium
                },
                message: format!(
                    "DHE suites use a {bits}-bit DH group (below {MIN_STRONG_DH_BITS} bits)"
                ),
            }]
        }
        _ => Vec::new(),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::CertificateChain;
    use crate::certificates::revocation::{RevocationMethod, RevocationResult};
    use crate::certificates::validator::ValidationIssue;
    use crate::certificates::validator::ValidationResult;
    use crate::ciphers::tester::{CipherCounts, CipherOrder, ProtocolCipherSummary};
    use crate::protocols::ProtocolTestResult;

    fn certificate_analysis() -> CertificateAnalysisResult {
        CertificateAnalysisResult {
            chain: CertificateChain {
                certificates: Vec::new(),
                chain_length: 0,
                chain_size_bytes: 0,
            },
            validation: ValidationResult {
                verified_path: None,
                valid: true,
                issues: Vec::new(),
                trust_chain_valid: true,
                hostname_match: true,
                not_expired: true,
                signature_valid: true,
                trusted_ca: None,
                platform_trust: None,
            },
            revocation: None,
            sct_delivery: None,
        }
    }

    fn cipher_summary(
        protocol: Protocol,
        supported_ciphers: Vec<CipherSuite>,
    ) -> ProtocolCipherSummary {
        ProtocolCipherSummary {
            protocol,
            supported_ciphers,
            server_ordered: false,
            cipher_order: CipherOrder::default(),
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        }
    }

    fn suite(name: &str, auth: &str, encryption: &str, bits: u16) -> CipherSuite {
        CipherSuite {
            hexcode: "0x00".to_string(),
            openssl_name: name.to_string(),
            iana_name: name.to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "RSA".to_string(),
            authentication: auth.to_string(),
            encryption: encryption.to_string(),
            mac: "SHA1".to_string(),
            bits,
            export: name.starts_with("EXP"),
        }
    }

    fn protocol(protocol: Protocol, supported: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    #[test]
    fn deprecated_offered_protocols_carry_testssl_severities() {
        let results = ScanResults {
            protocols: vec![
                protocol(Protocol::SSLv2, true),
                protocol(Protocol::SSLv3, true),
                protocol(Protocol::TLS10, true),
                protocol(Protocol::TLS11, true),
                protocol(Protocol::TLS12, true),
                protocol(Protocol::TLS13, false),
            ],
            ..Default::default()
        };
        let findings = configuration_findings(&results);
        let summary: Vec<_> = findings.iter().map(|f| (f.rule_id, f.severity)).collect();
        assert_eq!(
            summary,
            [
                ("CR-TLS-PROTOCOL-SSLV2-001", Severity::Critical),
                ("CR-TLS-PROTOCOL-SSLV3-001", Severity::High),
                ("CR-TLS-PROTOCOL-TLS10-001", Severity::Low),
                ("CR-TLS-PROTOCOL-TLS11-001", Severity::Low),
            ]
        );
        assert_eq!(findings[1].message, "SSLv3 is offered (deprecated)");
    }

    #[test]
    fn dh_groups_below_2048_bits_are_key_exchange_findings() {
        use crate::protocols::intolerance::DhGroupSize;
        let findings = |dh_group| {
            configuration_findings(&ScanResults {
                dh_group,
                ..Default::default()
            })
        };
        let finding = |bits, severity| ConfigFinding {
            category: "key_exchange",
            rule_id: "CR-TLS-WEAK-DH-001",
            name: "WeakDhParameters",
            severity,
            message: format!("DHE suites use a {bits}-bit DH group (below 2048 bits)"),
        };
        assert_eq!(
            findings(Some(DhGroupSize::Measured { bits: 512 })),
            [finding(512, Severity::Critical)]
        );
        assert_eq!(
            findings(Some(DhGroupSize::Measured { bits: 1024 })),
            [finding(1024, Severity::Medium)]
        );
        assert!(findings(Some(DhGroupSize::Measured { bits: 2048 })).is_empty());
        assert!(
            findings(Some(DhGroupSize::Undetermined {
                reason: "timeout".to_string()
            }))
            .is_empty()
        );
        assert!(findings(None).is_empty());
    }

    #[test]
    fn weak_cipher_classes_group_suites_across_protocols() {
        let mut ciphers = std::collections::HashMap::new();
        ciphers.insert(
            Protocol::TLS12,
            cipher_summary(
                Protocol::TLS12,
                vec![
                    suite("NULL-SHA", "RSA", "None", 0),
                    suite("ADH-AES256-SHA", "None", "AES(256)", 256),
                    suite("EXP-RC4-MD5", "RSA", "RC4(40)", 40),
                    suite("RC4-SHA", "RSA", "RC4(128)", 128),
                    suite("DES-CBC3-SHA", "RSA", "3DES(168)", 168),
                    suite("IDEA-CBC-SHA", "RSA", "IDEA(128)", 128),
                    suite("AES128-SHA", "RSA", "AES(128)", 128),
                ],
            ),
        );
        ciphers.insert(
            Protocol::TLS10,
            cipher_summary(
                Protocol::TLS10,
                vec![
                    suite("DES-CBC3-SHA", "RSA", "3DES(168)", 168),
                    suite("DES-CBC3-SHA", "RSA", "3DES(168)", 168),
                ],
            ),
        );
        let results = ScanResults {
            ciphers,
            ..Default::default()
        };

        let findings = configuration_findings(&results);
        let summary: Vec<_> = findings
            .iter()
            .map(|f| (f.rule_id, f.severity, f.message.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                (
                    "CR-TLS-CIPHER-NULL-001",
                    Severity::Critical,
                    "NULL cipher suites (no encryption) offered: NULL-SHA (TLS 1.2)"
                ),
                (
                    "CR-TLS-CIPHER-ANONYMOUS-001",
                    Severity::Critical,
                    "Anonymous cipher suites (no authentication) offered: ADH-AES256-SHA (TLS 1.2)"
                ),
                (
                    "CR-TLS-CIPHER-EXPORT-001",
                    Severity::Critical,
                    "Export cipher suites offered: EXP-RC4-MD5 (TLS 1.2)"
                ),
                (
                    "CR-TLS-CIPHER-LOW-001",
                    Severity::High,
                    "LOW strength cipher suites (DES, RC2, RC4, under 128 bits) offered: RC4-SHA (TLS 1.2)"
                ),
                (
                    "CR-TLS-CIPHER-3DES-IDEA-001",
                    Severity::Medium,
                    "Triple DES / IDEA cipher suites offered: DES-CBC3-SHA (TLS 1.0), DES-CBC3-SHA (TLS 1.2), IDEA-CBC-SHA (TLS 1.2)"
                ),
            ]
        );
    }

    #[test]
    fn certificate_issues_keep_validator_severity_and_revocation_is_critical() {
        let mut analysis = certificate_analysis();
        analysis.validation.issues = vec![
            ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::Expired,
                description: "Certificate expired".to_string(),
            },
            ValidationIssue {
                severity: IssueSeverity::Low,
                issue_type: IssueType::ChainOrder,
                description: "Chain out of order".to_string(),
            },
        ];
        analysis.revocation = Some(RevocationResult {
            status: RevocationStatus::Revoked,
            method: RevocationMethod::OCSP,
            details: "OCSP says revoked".to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        });
        analysis.chain.certificates = vec![crate::certificates::parser::CertificateInfo {
            debian_weak_key: Some(true),
            ..Default::default()
        }];
        let results = ScanResults {
            certificate_chain: Some(analysis),
            ..Default::default()
        };

        let findings = configuration_findings(&results);
        let summary: Vec<_> = findings
            .iter()
            .map(|f| (f.rule_id, f.name, f.severity, f.message.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                (
                    "CR-CERT-EXPIRED-001",
                    "CertificateExpired",
                    Severity::Critical,
                    "Certificate expired"
                ),
                (
                    "CR-CERT-CHAIN-ORDER-001",
                    "CertificateChainOrder",
                    Severity::Low,
                    "Chain out of order"
                ),
                (
                    "CR-CERT-REVOKED-001",
                    "CertificateRevoked",
                    Severity::Critical,
                    "Certificate is revoked: OCSP says revoked"
                ),
                (
                    "CR-CERT-DEBIAN-WEAK-KEY-001",
                    "CertificateDebianWeakKey",
                    Severity::Critical,
                    "Certificate key is a Debian OpenSSL weak key (CVE-2008-0166)"
                ),
            ]
        );
    }

    #[test]
    fn certificates_other_backends_serve_are_findings_of_their_own() {
        use crate::scanner::test_support::{empty_aggregated_result, successful_ip_scan};
        use std::collections::HashMap;
        use std::net::IpAddr;

        let issue = |severity, issue_type, description: &str| ValidationIssue {
            severity,
            issue_type,
            description: description.to_string(),
        };
        let chain = |fingerprint: &str, issues: Vec<ValidationIssue>| {
            let mut analysis = certificate_analysis();
            analysis.chain.certificates = vec![crate::certificates::parser::CertificateInfo {
                fingerprint_sha256: Some(fingerprint.to_string()),
                ..Default::default()
            }];
            analysis.chain.chain_length = 1;
            analysis.validation.valid = issues.is_empty();
            analysis.validation.issues = issues;
            analysis
        };
        let order = || {
            issue(
                IssueSeverity::Low,
                IssueType::ChainOrder,
                "Chain out of order",
            )
        };
        let displayed = chain("shown", vec![order()]);
        let expired = chain(
            "old",
            vec![
                issue(
                    IssueSeverity::Critical,
                    IssueType::Expired,
                    "Certificate expired",
                ),
                order(),
            ],
        );
        let backend = |ip: &str, analysis: &CertificateAnalysisResult| {
            let ip: IpAddr = ip.parse().unwrap();
            let scan_result = ScanResults {
                certificate_chain: Some(analysis.clone()),
                ..Default::default()
            };
            (ip, successful_ip_scan(ip, scan_result, 0))
        };
        let mut failed = backend("192.0.2.1", &chain("failed", vec![order()]));
        failed.1.error = Some("connection refused".to_string());
        let per_ip_results = HashMap::from([
            backend("192.0.2.9", &expired),
            backend("192.0.2.2", &displayed),
            backend("192.0.2.3", &expired),
            failed,
        ]);
        let results = ScanResults {
            certificate_chain: Some(displayed.clone()),
            scan_metadata: crate::scanner::ScanMetadata {
                multi_ip_report: Some(crate::scanner::multi_ip::MultiIpScanReport {
                    target: crate::utils::network::Target::with_ips(
                        "example.com".to_string(),
                        443,
                        vec!["192.0.2.2".parse().unwrap()],
                    )
                    .unwrap(),
                    total_ips: per_ip_results.len(),
                    per_ip_results,
                    successful_scans: 3,
                    failed_scans: 1,
                    total_duration_ms: 0,
                    inconsistencies: Vec::new(),
                    aggregated: empty_aggregated_result(),
                }),
                ..Default::default()
            },
            ..Default::default()
        };

        let findings: Vec<_> = configuration_findings(&results)
            .into_iter()
            .map(|finding| (finding.rule_id, finding.severity, finding.message))
            .collect();
        // The expired chain is reported once, for the lowest address serving
        // it; the issue it shares with the displayed chain is not repeated.
        assert_eq!(
            findings,
            [
                (
                    "CR-CERT-CHAIN-ORDER-001",
                    Severity::Low,
                    "Chain out of order".to_string()
                ),
                (
                    "CR-CERT-EXPIRED-001",
                    Severity::Critical,
                    "Backend 192.0.2.3: Certificate expired".to_string()
                ),
            ]
        );
    }

    /// The RSA chain of a server that also serves ECDSA is judged too, its
    /// findings labelled by key type.
    #[test]
    fn a_weak_chain_of_another_key_type_is_a_finding() {
        let mut weak = certificate_analysis();
        weak.chain.certificates = vec![crate::certificates::parser::CertificateInfo {
            fingerprint_sha256: Some("rsa".to_string()),
            ..Default::default()
        }];
        weak.validation.valid = false;
        weak.validation.issues = vec![ValidationIssue {
            severity: IssueSeverity::High,
            issue_type: IssueType::ShortKeyLength,
            description: "RSA key is 1024 bits".to_string(),
        }];
        let results = ScanResults {
            certificate_chain: Some(certificate_analysis()),
            additional_certificate_chains: vec![crate::scanner::KeyTypeCertificateChain {
                key_type: "RSA".to_string(),
                analysis: weak,
            }],
            ..Default::default()
        };
        let findings: Vec<_> = configuration_findings(&results)
            .into_iter()
            .map(|finding| (finding.severity, finding.message))
            .collect();
        assert_eq!(
            findings,
            [(
                Severity::High,
                "RSA certificate: RSA key is 1024 bits".to_string()
            )]
        );
    }

    #[test]
    fn every_certificate_issue_type_has_a_distinct_rule() {
        let types = [
            IssueType::Expired,
            IssueType::NotYetValid,
            IssueType::HostnameMismatch,
            IssueType::SelfSigned,
            IssueType::UntrustedCA,
            IssueType::ChainIncomplete,
            IssueType::WeakSignature,
            IssueType::ShortKeyLength,
            IssueType::InsecureRsaExponent,
            IssueType::ExpiringSoon,
            IssueType::MissingExtension,
            IssueType::InvalidDate,
            IssueType::ChainOrder,
            IssueType::ValidityTooLong,
            IssueType::MustStapleNotStapled,
            IssueType::UnsupportedKeyAlgorithm,
        ];
        let ids: std::collections::HashSet<_> =
            types.iter().map(|t| certificate_rule(*t).0).collect();
        assert_eq!(ids.len(), types.len());
        assert!(ids.iter().all(|id| id.starts_with("CR-CERT-")));
        let severities: Vec<_> = [
            IssueSeverity::Critical,
            IssueSeverity::High,
            IssueSeverity::Medium,
            IssueSeverity::Low,
            IssueSeverity::Info,
        ]
        .into_iter()
        .map(issue_severity)
        .collect();
        assert_eq!(
            severities,
            [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info
            ]
        );
    }

    fn mail_report(
        dane: &[(&str, crate::mail_security::DaneStatus)],
        mta_sts_errors: &[&str],
    ) -> crate::mail_security::MailSecurityReport {
        use crate::mail_security::{
            DaneMxReport, MailSecurityReport, MtaStsReport, MtaStsStatus, TlsRptReport,
        };
        MailSecurityReport {
            domain: "example.test".into(),
            port: 25,
            mta_sts: MtaStsReport {
                status: MtaStsStatus::Invalid,
                txt_record: None,
                id: None,
                policy_url: String::new(),
                policy: None,
                mx_coverage: Vec::new(),
                errors: mta_sts_errors.iter().map(|e| e.to_string()).collect(),
                warnings: vec!["mx_not_in_policy: testing.example.test".into()],
            },
            tls_rpt: TlsRptReport {
                published: false,
                record: None,
                rua: Vec::new(),
                errors: Vec::new(),
            },
            mx_dnssec: "secure".into(),
            dane: dane
                .iter()
                .map(|(hostname, status)| DaneMxReport {
                    hostname: hostname.to_string(),
                    tlsa_name: format!("_25._tcp.{hostname}"),
                    status: *status,
                    tlsa_dnssec: None,
                    address_dnssec: None,
                    records: Vec::new(),
                    error_code: None,
                })
                .collect(),
        }
    }

    /// RFC 7672 section 2.2 and RFC 8461 section 5.1: senders refuse to
    /// deliver to these MX hosts, so a `--mx` gate must fail.
    #[test]
    fn mail_transport_failures_that_block_delivery_are_high_findings() {
        use crate::mail_security::DaneStatus as D;
        let blocking = [
            D::Mismatch,
            D::AnchorNotPresented,
            D::Bogus,
            D::MxBogus,
            D::AddressBogus,
        ];
        let harmless = [
            D::NotPublished,
            D::Valid,
            D::NoUsableRecords,
            D::Insecure,
            D::Indeterminate,
            D::CertificateUnavailable,
            D::DnsError,
            D::MxInsecure,
            D::MxIndeterminate,
            D::AddressInsecure,
            D::AddressIndeterminate,
        ];
        let mut dane: Vec<(&str, D)> = blocking.iter().map(|s| ("bad.example.test", *s)).collect();
        dane.extend(harmless.iter().map(|s| ("ok.example.test", *s)));
        let results = ScanResults {
            mail_security: Some(mail_report(
                &dane,
                &[
                    "mx_not_in_policy: mx2.example.test",
                    "mx_certificate_invalid: mx1.example.test",
                    "missing_max_age",
                ],
            )),
            ..Default::default()
        };
        let findings = configuration_findings(&results);
        assert_eq!(findings.len(), blocking.len() + 2, "{findings:#?}");
        assert!(
            findings
                .iter()
                .all(|f| f.category == "mail" && f.severity == Severity::High)
        );
        let dane_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "CR-MAIL-DANE-FAILURE-001")
            .collect();
        assert_eq!(dane_findings.len(), blocking.len());
        assert_eq!(
            dane_findings[0].message,
            "bad.example.test (_25._tcp.bad.example.test): DANE MISMATCH (no TLSA record matches the certificate); DANE senders defer delivery (RFC 7672 section 2.2)"
        );
        let sts: Vec<&str> = findings
            .iter()
            .filter(|f| f.rule_id == "CR-MAIL-MTA-STS-ENFORCE-001")
            .map(|f| f.message.as_str())
            .collect();
        assert_eq!(
            sts,
            [
                "MTA-STS enforce policy of example.test: mx_not_in_policy: mx2.example.test; senders do not deliver to this MX (RFC 8461 section 5.1)",
                "MTA-STS enforce policy of example.test: mx_certificate_invalid: mx1.example.test; senders do not deliver to this MX (RFC 8461 section 5.1)",
            ]
        );
        // Testing-mode problems are warnings and policy syntax errors make
        // senders ignore the policy: neither blocks delivery.
        let quiet = ScanResults {
            mail_security: Some(mail_report(&[], &["missing_max_age"])),
            ..Default::default()
        };
        assert!(configuration_findings(&quiet).is_empty());
    }

    #[test]
    fn a_good_revocation_status_and_no_certificate_add_nothing() {
        assert!(configuration_findings(&ScanResults::default()).is_empty());
        let mut analysis = certificate_analysis();
        analysis.revocation = Some(RevocationResult {
            status: RevocationStatus::Good,
            method: RevocationMethod::OCSP,
            details: String::new(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        });
        let results = ScanResults {
            certificate_chain: Some(analysis),
            ..Default::default()
        };
        assert!(configuration_findings(&results).is_empty());
    }
}
