use crate::application::ScanResults;
use crate::certificates::revocation::RevocationResult;
use crate::certificates::validator::parse_cert_date;
use crate::utils::network::{normalize_dns_hostname, split_target_host_port};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};

fn parse_persisted_cert_date(raw: &str, field: &str) -> crate::Result<DateTime<Utc>> {
    parse_cert_date(raw).ok_or_else(|| crate::TlsError::ParseError {
        message: format!(
            "Invalid certificate {} date for persistence: {}",
            field, raw
        ),
    })
}

fn usize_to_i32(value: usize, field: &str) -> crate::Result<i32> {
    i32::try_from(value).map_err(|_| crate::TlsError::ParseError {
        message: format!("{field} value exceeds persistence range: {value}"),
    })
}

#[derive(Debug, Clone)]
pub struct PersistedScan {
    pub target_hostname: String,
    pub target_port: u16,
    pub principal_id: Option<String>,
    pub tenant_id: Option<String>,
    pub created_by_key_id: Option<String>,
    pub overall_grade: Option<String>,
    pub overall_score: Option<u8>,
    pub scan_duration_ms: u64,
    pub revocation: Option<RevocationResult>,
    pub protocols: Vec<PersistedProtocol>,
    pub ciphers: Vec<PersistedCipher>,
    pub vulnerabilities: Vec<PersistedVulnerability>,
    /// Vulnerability types the scan settled: a check that confirmed the
    /// vulnerability, or ended not vulnerable / not applicable. Empty when
    /// the scan ran no vulnerability check.
    pub conclusive_vulnerability_checks: BTreeSet<String>,
    pub ratings: Vec<PersistedRating>,
    pub certificates: Vec<PersistedCertificate>,
}

#[derive(Debug, Clone)]
pub struct PersistedProtocol {
    pub protocol_name: String,
    pub enabled: bool,
    pub preferred: bool,
    /// The protocol test ended inconclusive (support not established).
    pub inconclusive: bool,
    /// Failed probes may have left the protocol's cipher list incomplete.
    pub cipher_list_incomplete: bool,
}

#[derive(Debug, Clone)]
pub struct PersistedCipher {
    pub protocol_name: String,
    pub cipher_name: String,
    pub key_exchange: Option<String>,
    pub authentication: Option<String>,
    pub encryption: Option<String>,
    pub mac: Option<String>,
    pub bits: Option<i32>,
    pub forward_secrecy: bool,
    pub strength: String,
}

#[derive(Debug, Clone)]
pub struct PersistedVulnerability {
    pub vulnerability_type: String,
    pub severity: String,
    pub description: Option<String>,
    pub cve_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersistedRating {
    pub category: String,
    pub score: i32,
    pub grade: Option<String>,
    pub rationale: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PersistedCertificate {
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub serial_number: Option<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub signature_algorithm: Option<String>,
    pub public_key_algorithm: Option<String>,
    pub public_key_size: Option<i32>,
    pub san_domains: Vec<String>,
    pub is_ca: bool,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub der_bytes: Option<Vec<u8>>,
    pub chain_position: i32,
}

impl PersistedScan {
    pub fn from_scan_results(results: &ScanResults) -> crate::Result<Self> {
        Self::try_from_scan_results(results)
    }

    pub fn with_owner(
        mut self,
        principal_id: impl Into<String>,
        tenant_id: Option<String>,
        created_by_key_id: impl Into<String>,
    ) -> Self {
        self.principal_id = Some(principal_id.into());
        self.tenant_id = tenant_id;
        self.created_by_key_id = Some(created_by_key_id.into());
        self
    }

    pub fn try_from_scan_results(results: &ScanResults) -> crate::Result<Self> {
        let (target_hostname, target_port) = match split_target_host_port(&results.target) {
            Ok((hostname, Some(port))) => (hostname, port),
            Ok((hostname, None)) => (hostname, 443),
            Err(error) => {
                return Err(crate::TlsError::ParseError {
                    message: format!(
                        "Invalid scan target for persistence '{}': {}",
                        results.target, error
                    ),
                });
            }
        };
        let target_hostname = normalize_dns_hostname(target_hostname);

        let overall_grade = results.ssl_rating().map(|rating| rating.grade.to_string());
        let overall_score = results.ssl_rating().map(|rating| rating.score);
        let revocation = results
            .certificate_chain
            .as_ref()
            .and_then(|cert| cert.revocation.clone());

        let protocols = results
            .protocols
            .iter()
            .map(|protocol| PersistedProtocol {
                protocol_name: protocol.protocol.name().to_string(),
                enabled: protocol.supported,
                preferred: protocol.preferred,
                inconclusive: protocol.inconclusive,
                cipher_list_incomplete: results
                    .ciphers
                    .get(&protocol.protocol)
                    .is_some_and(|summary| summary.failed_probes > 0),
            })
            .collect();

        let ciphers = results
            .ciphers
            .iter()
            .flat_map(|(protocol, summary)| {
                summary
                    .supported_ciphers
                    .iter()
                    .map(move |cipher| PersistedCipher {
                        protocol_name: protocol.name().to_string(),
                        cipher_name: cipher.iana_name.clone(),
                        key_exchange: Some(cipher.key_exchange.clone()),
                        authentication: Some(cipher.authentication.clone()),
                        encryption: Some(cipher.encryption.clone()),
                        mac: Some(cipher.mac.clone()),
                        bits: Some(cipher.bits as i32),
                        forward_secrecy: cipher.has_forward_secrecy(),
                        strength: match cipher.strength() {
                            crate::ciphers::CipherStrength::NULL => "null".to_string(),
                            crate::ciphers::CipherStrength::Export => "export".to_string(),
                            crate::ciphers::CipherStrength::Low => "low".to_string(),
                            crate::ciphers::CipherStrength::Medium => "medium".to_string(),
                            crate::ciphers::CipherStrength::High => "high".to_string(),
                        },
                    })
            })
            .collect();

        let vulnerabilities = results
            .vulnerabilities
            .iter()
            .filter(|v| v.status() == crate::vulnerabilities::FindingStatus::ConfirmedVulnerable)
            .map(|v| PersistedVulnerability {
                vulnerability_type: format!("{:?}", v.vuln_type),
                severity: match v.severity {
                    crate::vulnerabilities::Severity::Critical => "critical".to_string(),
                    crate::vulnerabilities::Severity::High => "high".to_string(),
                    crate::vulnerabilities::Severity::Medium => "medium".to_string(),
                    crate::vulnerabilities::Severity::Low => "low".to_string(),
                    crate::vulnerabilities::Severity::Info => "info".to_string(),
                },
                description: Some(v.details.clone()),
                cve_id: v.cve.clone(),
            })
            .collect();

        // A type with any confirmed result is settled as vulnerable; otherwise
        // every result must have ended not vulnerable (or not applicable).
        let mut settled: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        for finding in &results.vulnerabilities {
            use crate::vulnerabilities::FindingStatus;
            let status = finding.status();
            let (confirmed, all_clean) = settled
                .entry(format!("{:?}", finding.vuln_type))
                .or_insert((false, true));
            *confirmed |= status == FindingStatus::ConfirmedVulnerable;
            *all_clean &= matches!(
                status,
                FindingStatus::NotVulnerable | FindingStatus::NotApplicable
            );
        }
        let conclusive_vulnerability_checks = settled
            .into_iter()
            .filter_map(|(vuln_type, (confirmed, all_clean))| {
                (confirmed || all_clean).then_some(vuln_type)
            })
            .collect();

        let ratings = results
            .ssl_rating()
            .map(|rating| {
                vec![
                    PersistedRating {
                        category: "certificate".to_string(),
                        score: i32::from(rating.certificate_score),
                        grade: None,
                        rationale: None,
                    },
                    PersistedRating {
                        category: "protocol".to_string(),
                        score: i32::from(rating.protocol_score),
                        grade: None,
                        rationale: None,
                    },
                    PersistedRating {
                        category: "key_exchange".to_string(),
                        score: i32::from(rating.key_exchange_score),
                        grade: None,
                        rationale: None,
                    },
                    PersistedRating {
                        category: "cipher".to_string(),
                        score: i32::from(rating.cipher_strength_score),
                        grade: None,
                        rationale: None,
                    },
                ]
            })
            .unwrap_or_default();

        let certificates = results
            .certificate_chain
            .as_ref()
            .map(|cert_data| {
                cert_data
                    .chain
                    .certificates
                    .iter()
                    .enumerate()
                    .map(|(position, cert)| {
                        Ok::<_, crate::TlsError>(PersistedCertificate {
                            fingerprint_sha256: cert.fingerprint_sha256.clone().ok_or_else(
                                || crate::TlsError::ParseError {
                                    message: format!(
                                        "Missing certificate fingerprint for chain position {}",
                                        position
                                    ),
                                },
                            )?,
                            subject: cert.subject.clone(),
                            issuer: cert.issuer.clone(),
                            serial_number: Some(cert.serial_number.clone()),
                            not_before: parse_persisted_cert_date(&cert.not_before, "not_before")?,
                            not_after: parse_persisted_cert_date(&cert.not_after, "not_after")?,
                            signature_algorithm: Some(cert.signature_algorithm.clone()),
                            public_key_algorithm: Some(cert.public_key_algorithm.clone()),
                            public_key_size: cert
                                .public_key_size
                                .map(|s| usize_to_i32(s, "certificate public_key_size"))
                                .transpose()?,
                            san_domains: cert.san.clone(),
                            is_ca: cert.is_ca,
                            key_usage: cert.key_usage.clone(),
                            extended_key_usage: cert.extended_key_usage.clone(),
                            der_bytes: Some(cert.der_bytes.clone()),
                            chain_position: usize_to_i32(position, "certificate chain_position")?,
                        })
                    })
                    .collect()
            })
            .transpose()?
            .unwrap_or_default();

        Ok(Self {
            target_hostname,
            target_port,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade,
            overall_score,
            scan_duration_ms: results.scan_time_ms,
            revocation,
            protocols,
            ciphers,
            vulnerabilities,
            conclusive_vulnerability_checks,
            ratings,
            certificates,
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::revocation::RevocationResult;
    use crate::certificates::validator::{ValidationResult, parse_cert_date};
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::scanner::CertificateAnalysisResult;
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
    use std::collections::HashMap;

    #[test]
    fn persistence_helpers_reject_invalid_values() {
        assert!(parse_persisted_cert_date("not-a-date", "not_before").is_err());
        assert!(usize_to_i32(usize::MAX, "position").is_err());
    }

    fn valid_validation() -> ValidationResult {
        ValidationResult {
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        }
    }

    fn certificate_analysis(
        cert: CertificateInfo,
        revocation: Option<RevocationResult>,
    ) -> CertificateAnalysisResult {
        CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![cert],
                chain_length: 1,
                chain_size_bytes: 1000,
            },
            validation: valid_validation(),
            revocation,
        }
    }

    fn cert(not_before: &str, fingerprint_sha256: Option<&str>) -> CertificateInfo {
        CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            serial_number: "123456".to_string(),
            fingerprint_sha256: fingerprint_sha256.map(str::to_string),
            not_before: not_before.to_string(),
            not_after: "Jan 01 00:00:00 2030 GMT".to_string(),
            ..Default::default()
        }
    }

    fn scan_with_cert(cert: CertificateInfo) -> ScanResults {
        ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(certificate_analysis(cert, None)),
            ..Default::default()
        }
    }

    #[test]
    fn maps_minimal_scan_results() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 123,
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");
        assert_eq!(persisted.target_hostname, "example.com");
        assert_eq!(persisted.target_port, 443);
        assert_eq!(persisted.scan_duration_ms, 123);
        assert!(persisted.revocation.is_none());
    }

    #[test]
    fn maps_protocol_ciphers_and_confirmed_vulnerability_severities() {
        let protocol = Protocol::TLS13;
        let strengths = [
            ("NULL", 256, false, "null"),
            ("AES", 256, true, "export"),
            ("AES", 112, false, "low"),
            ("AES", 128, false, "medium"),
            ("AES", 256, false, "high"),
        ];
        let supported_ciphers = strengths
            .iter()
            .enumerate()
            .map(|(index, (encryption, bits, export, _))| CipherSuite {
                hexcode: format!("0x{index:04x}"),
                openssl_name: format!("cipher-{index}"),
                iana_name: format!("TLS_CIPHER_{index}"),
                protocol: "TLSv1.3".to_string(),
                key_exchange: "ECDHE".to_string(),
                authentication: "RSA".to_string(),
                encryption: (*encryption).to_string(),
                mac: "AEAD".to_string(),
                bits: *bits,
                export: *export,
            })
            .collect();
        let severities = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ];
        let results = ScanResults {
            target: "example.com".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol,
                supported: true,
                inconclusive: false,
                preferred: true,
                ciphers_count: strengths.len(),
                handshake_time_ms: Some(12),
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ciphers: HashMap::from([(
                protocol,
                ProtocolCipherSummary {
                    protocol,
                    supported_ciphers,
                    server_ordered: false,
                    cipher_order: crate::ciphers::tester::CipherOrder::Client,
                    server_preference: Vec::new(),
                    preferred_cipher: None,
                    counts: CipherCounts::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 0,
                },
            )]),
            vulnerabilities: severities
                .iter()
                .map(|severity| VulnerabilityResult {
                    vuln_type: VulnerabilityType::BREACH,
                    vulnerable: true,
                    inconclusive: false,
                    details: "confirmed finding".to_string(),
                    cve: None,
                    cwe: None,
                    severity: *severity,
                })
                .collect(),
            ..Default::default()
        };

        let persisted = PersistedScan::try_from_scan_results(&results).unwrap();

        assert_eq!(persisted.target_port, 443);
        assert_eq!(persisted.protocols.len(), 1);
        assert_eq!(persisted.protocols[0].protocol_name, "TLS 1.3");
        assert!(persisted.protocols[0].enabled && persisted.protocols[0].preferred);
        assert_eq!(persisted.ciphers.len(), strengths.len());
        assert_eq!(
            persisted
                .ciphers
                .iter()
                .map(|cipher| cipher.strength.as_str())
                .collect::<Vec<_>>(),
            strengths.map(|(_, _, _, strength)| strength)
        );
        assert!(
            persisted
                .ciphers
                .iter()
                .all(|cipher| cipher.forward_secrecy)
        );
        assert_eq!(
            persisted
                .vulnerabilities
                .iter()
                .map(|finding| finding.severity.as_str())
                .collect::<Vec<_>>(),
            ["critical", "high", "medium", "low", "info"]
        );
    }

    #[test]
    fn records_inconclusive_protocols_and_cipher_lists_with_failed_probes() {
        let protocol = |protocol, supported, inconclusive| ProtocolTestResult {
            protocol,
            supported,
            inconclusive,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        };
        let summary = |protocol, failed_probes| ProtocolCipherSummary {
            protocol,
            supported_ciphers: Vec::new(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes,
        };
        let results = ScanResults {
            target: "example.com".to_string(),
            protocols: vec![
                protocol(Protocol::TLS13, false, true),
                protocol(Protocol::TLS12, true, false),
                protocol(Protocol::TLS11, true, false),
                protocol(Protocol::TLS10, false, false),
            ],
            ciphers: HashMap::from([
                (Protocol::TLS12, summary(Protocol::TLS12, 2)),
                (Protocol::TLS11, summary(Protocol::TLS11, 0)),
            ]),
            ..Default::default()
        };

        let persisted = PersistedScan::from_scan_results(&results).unwrap();
        let flags: Vec<_> = persisted
            .protocols
            .iter()
            .map(|p| {
                (
                    p.protocol_name.as_str(),
                    p.inconclusive,
                    p.cipher_list_incomplete,
                )
            })
            .collect();
        assert_eq!(
            flags,
            [
                ("TLS 1.3", true, false),
                ("TLS 1.2", false, true),
                ("TLS 1.1", false, false),
                ("TLS 1.0", false, false),
            ]
        );
    }

    #[test]
    fn records_the_vulnerability_checks_the_scan_settled() {
        let finding = |vuln_type, vulnerable, inconclusive| VulnerabilityResult {
            vuln_type,
            vulnerable,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: Severity::High,
        };
        let results = ScanResults {
            target: "example.com".to_string(),
            vulnerabilities: vec![
                finding(VulnerabilityType::Heartbleed, false, true),
                finding(VulnerabilityType::Heartbleed, true, false),
                finding(VulnerabilityType::ROBOT, false, true),
                finding(VulnerabilityType::BEAST, false, false),
                finding(VulnerabilityType::BREACH, true, true),
                finding(VulnerabilityType::GREASE, false, false),
            ],
            ..Default::default()
        };

        let persisted = PersistedScan::from_scan_results(&results).unwrap();
        assert_eq!(
            persisted
                .conclusive_vulnerability_checks
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["BEAST", "GREASE", "Heartbleed"]
        );
        let unscanned = ScanResults {
            target: "example.com".to_string(),
            ..Default::default()
        };
        assert!(
            PersistedScan::from_scan_results(&unscanned)
                .unwrap()
                .conclusive_vulnerability_checks
                .is_empty()
        );
    }

    #[test]
    fn legacy_persistence_does_not_promote_potential_exposure() {
        let results = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                vuln_type: crate::vulnerabilities::VulnerabilityType::BREACH,
                vulnerable: true,
                inconclusive: true,
                details: "BREACH prerequisites observed".to_string(),
                cve: Some("CVE-2013-3587".to_string()),
                cwe: Some("CWE-200".to_string()),
                severity: crate::vulnerabilities::Severity::Medium,
            }],
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");
        assert!(persisted.vulnerabilities.is_empty());
    }

    #[test]
    fn normalizes_rooted_scan_target_hostname() {
        let results = ScanResults {
            target: "example.com.:8443".to_string(),
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");
        assert_eq!(persisted.target_hostname, "example.com");
        assert_eq!(persisted.target_port, 8443);
    }

    #[test]
    fn rejects_invalid_scan_target() {
        let results = ScanResults {
            target: "example.com:443:extra".to_string(),
            ..Default::default()
        };

        let err = PersistedScan::try_from_scan_results(&results)
            .expect_err("invalid target should fail persistence conversion");

        assert!(
            err.to_string()
                .contains("Invalid scan target for persistence")
        );
    }

    #[test]
    fn maps_certificate_dates_without_replacing_non_rfc3339_formats_with_now() {
        let cert = CertificateInfo {
            signature_algorithm: "SHA256-RSA".to_string(),
            public_key_algorithm: "RSA".to_string(),
            public_key_size: Some(2048),
            san: vec!["example.com".to_string()],
            ..cert("2024-01-01 00:00:00 UTC", Some("abc123"))
        };
        let expected_not_before = parse_cert_date(&cert.not_before).expect("date should parse");
        let expected_not_after = parse_cert_date(&cert.not_after).expect("date should parse");

        let results = ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(certificate_analysis(
                cert,
                Some(crate::certificates::revocation::RevocationResult {
                    status: crate::certificates::revocation::RevocationStatus::Good,
                    method: crate::certificates::revocation::RevocationMethod::OCSP,
                    details: "OCSP".to_string(),
                    ocsp_stapling: true,
                    ocsp_stapling_details: None,
                    must_staple: false,
                }),
            )),
            ..Default::default()
        };

        let persisted =
            PersistedScan::from_scan_results(&results).expect("persistence conversion succeeds");

        assert_eq!(persisted.certificates.len(), 1);
        assert_eq!(persisted.certificates[0].not_before, expected_not_before);
        assert_eq!(persisted.certificates[0].not_after, expected_not_after);
        assert!(persisted.revocation.is_some());
    }

    #[test]
    fn maps_certificates_without_a_public_key_size() {
        let results = scan_with_cert(cert("2024-01-01 00:00:00 UTC", Some("abc123")));

        let persisted = PersistedScan::try_from_scan_results(&results).unwrap();

        assert_eq!(persisted.certificates.len(), 1);
        assert_eq!(persisted.certificates[0].public_key_size, None);
    }

    #[test]
    fn rejects_certificate_public_key_sizes_outside_persistence_range() {
        let mut certificate = cert("2024-01-01 00:00:00 UTC", Some("abc123"));
        certificate.public_key_size = Some(usize::MAX);
        let results = scan_with_cert(certificate);

        let error = PersistedScan::try_from_scan_results(&results)
            .expect_err("oversized public key sizes cannot be persisted");

        assert!(error.to_string().contains("certificate public_key_size"));
    }

    #[test]
    fn rejects_unparseable_certificate_dates() {
        let results = scan_with_cert(cert("not-a-date", Some("abc123")));

        let err = PersistedScan::try_from_scan_results(&results)
            .expect_err("invalid certificate dates should fail persistence conversion");
        assert!(
            err.to_string()
                .contains("Invalid certificate not_before date for persistence")
        );
    }

    #[test]
    fn rejects_missing_certificate_fingerprint() {
        let results = scan_with_cert(cert("2024-01-01 00:00:00 UTC", None));

        let err = PersistedScan::try_from_scan_results(&results)
            .expect_err("missing certificate fingerprint should fail persistence conversion");
        assert!(
            err.to_string()
                .contains("Missing certificate fingerprint for chain position 0")
        );
    }
}
