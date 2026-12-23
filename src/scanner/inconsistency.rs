// CipherRun - Inconsistency Detection for Multi-IP Scans
// Copyright (C) 2024 Marc Rivero López
// Licensed under GPL-3.0

//! Inconsistency detection module for identifying configuration differences
//! across multiple backend servers (load balancer scenarios).
//!
//! This module implements detection logic for identifying discrepancies in:
//! - Protocol support (TLS 1.3, TLS 1.2, etc.)
//! - Cipher suite availability
//! - Certificate configurations
//! - Security grades
//! - Session resumption capabilities
//! - ALPN protocol support

use crate::protocols::Protocol;
use crate::rating::grader::Grade;
use crate::vulnerabilities::Severity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Types of inconsistencies that can be detected
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InconsistencyType {
    /// Different protocol support across backends
    ProtocolSupport,
    /// Different cipher suites available
    CipherSuites,
    /// Different TLS versions supported
    TlsVersions,
    /// Different certificates served
    Certificates,
    /// Different security grades
    SecurityGrade,
    /// Different session resumption support
    SessionResumption,
    /// Different ALPN protocol support
    Alpn,
    /// A simulated client connects to some backends but not others
    ClientSimulation,
    /// Different TLS intolerance results
    Intolerance,
    /// Different heartbeat or secure renegotiation support for a protocol
    ProtocolFeature,
    /// A signature scheme accepted by some backends only
    SignatureAlgorithms,
    /// Different client certificate requests
    ClientCas,
    /// Different JA3S or JARM server fingerprints
    Fingerprints,
    /// Different HTTP security headers grade, Observatory results or redirects
    HttpHeaders,
}

impl std::fmt::Display for InconsistencyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InconsistencyType::ProtocolSupport => write!(f, "Protocol Support"),
            InconsistencyType::CipherSuites => write!(f, "Cipher Suites"),
            InconsistencyType::TlsVersions => write!(f, "TLS Versions"),
            InconsistencyType::Certificates => write!(f, "Certificates"),
            InconsistencyType::SecurityGrade => write!(f, "Security Grade"),
            InconsistencyType::SessionResumption => write!(f, "Session Resumption"),
            InconsistencyType::Alpn => write!(f, "ALPN Support"),
            InconsistencyType::ClientSimulation => write!(f, "Client Simulation"),
            InconsistencyType::Intolerance => write!(f, "Intolerance"),
            InconsistencyType::ProtocolFeature => write!(f, "Protocol Feature"),
            InconsistencyType::SignatureAlgorithms => write!(f, "Signature Algorithms"),
            InconsistencyType::ClientCas => write!(f, "Client CAs"),
            InconsistencyType::Fingerprints => write!(f, "Fingerprints"),
            InconsistencyType::HttpHeaders => write!(f, "HTTP Headers"),
        }
    }
}

/// Details about specific inconsistencies
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InconsistencyDetails {
    /// Protocol support differences
    Protocols {
        protocol: Protocol,
        ips_with_support: Vec<IpAddr>,
        ips_without_support: Vec<IpAddr>,
    },
    /// Certificate chain differences: each backend's chain as the SHA-256
    /// fingerprints of its certificates, leaf first, joined by " > ".
    Certificates {
        #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
        fingerprints: HashMap<IpAddr, String>,
    },
    /// Grade differences
    Grades {
        #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
        grades: HashMap<IpAddr, (String, u8)>,
    },
    /// Cipher suite differences
    CipherSuites {
        #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
        differences: HashMap<IpAddr, Vec<String>>,
    },
    /// Session resumption differences
    SessionResumption {
        ips_with_caching: Vec<IpAddr>,
        ips_with_tickets: Vec<IpAddr>,
        ips_without: Vec<IpAddr>,
    },
    /// ALPN protocol differences
    Alpn {
        #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
        protocols_by_ip: HashMap<IpAddr, Vec<String>>,
    },
    /// The result each backend gave for one check
    Values {
        subject: String,
        #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
        values_by_ip: HashMap<IpAddr, String>,
    },
}

/// Represents a detected inconsistency
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inconsistency {
    pub inconsistency_type: InconsistencyType,
    pub severity: Severity,
    pub description: String,
    pub ips_affected: Vec<IpAddr>,
    pub details: InconsistencyDetails,
}

/// Result from a single IP scan
///
/// Contains the scan results and metadata for a single IP address.
/// The scan_result field always contains data (may be default/empty if scan failed).
/// Check the error field to determine if the scan was successful.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleIpScanResult {
    pub ip: IpAddr,
    pub scan_result: crate::scanner::ScanResults,
    pub scan_duration_ms: u64,
    pub error: Option<String>,
}

impl SingleIpScanResult {
    /// Check if this scan was successful
    pub fn is_successful(&self) -> bool {
        self.error.is_none()
    }
}

/// A chain as its certificates' SHA-256 fingerprints, leaf first. The chain
/// signature the backends are compared by is an internal key (a "fp:"
/// prefix, unit-separator control characters, and the DER or JSON of a
/// certificate without a fingerprint), which the JSON, CSV, HTML and
/// terminal reports printed verbatim.
fn chain_fingerprints(chain: &crate::certificates::parser::CertificateChain) -> String {
    if chain.certificates.is_empty() {
        return "no certificate".to_string();
    }
    chain
        .certificates
        .iter()
        .map(|certificate| {
            certificate
                .fingerprint_sha256
                .as_deref()
                .unwrap_or("no fingerprint")
        })
        .collect::<Vec<_>>()
        .join(" > ")
}

fn sort_ips(mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
    ips.sort();
    ips
}

fn sort_strings(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

/// How serious it is that only some backends offer `protocol`, by the SSL
/// Labs grade cap the backends that offer a deprecated protocol (or lack a
/// modern one) carry: SSL 2.0 fails them (F), SSL 3.0 caps them at C, TLS 1.0
/// and 1.1 at B, and a missing TLS 1.3 only at A-. A backend without TLS 1.2
/// is capped only when it has no TLS 1.3 either, which the grade inconsistency
/// reports. A client can land on any backend, so the weak one sets the risk.
fn protocol_inconsistency_severity(protocol: Protocol) -> Severity {
    match protocol {
        Protocol::SSLv2 => Severity::Critical,
        Protocol::SSLv3 => Severity::High,
        Protocol::TLS10 | Protocol::TLS11 => Severity::Medium,
        _ => Severity::Low,
    }
}

/// How serious a grade difference is, by the worst grade a client can land
/// on: a failing or untrusted backend (F, T, M) is Critical, C to E High, B
/// Medium, and differences among A grades (A+/A/A-, or scores) Low. A backend
/// whose certificate could not be retrieved (Unverified) is Medium: its trust
/// is unknown, not failed.
fn grade_inconsistency_severity(worst: Grade) -> Severity {
    match worst {
        Grade::F | Grade::T | Grade::M => Severity::Critical,
        Grade::C | Grade::D | Grade::E => Severity::High,
        Grade::B | Grade::Unverified => Severity::Medium,
        Grade::APlus | Grade::A | Grade::AMinus => Severity::Low,
    }
}

/// Detector for identifying inconsistencies across multiple IP scan results
pub struct InconsistencyDetector {
    results: HashMap<IpAddr, SingleIpScanResult>,
}

impl InconsistencyDetector {
    /// Create a new inconsistency detector
    pub fn new(results: HashMap<IpAddr, SingleIpScanResult>) -> Self {
        Self { results }
    }

    /// Detect all inconsistencies across scan results
    pub fn detect_all(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();
        let successful_scan_count = self.successful_scan_count();

        // Only detect inconsistencies if we have multiple successful scans
        if successful_scan_count < 2 {
            return inconsistencies;
        }

        // Detect protocol inconsistencies
        inconsistencies.extend(self.detect_protocol_inconsistencies());

        // Detect certificate inconsistencies
        inconsistencies.extend(self.detect_certificate_inconsistencies());

        // Detect cipher suite inconsistencies
        inconsistencies.extend(self.detect_cipher_inconsistencies());

        // Detect grade inconsistencies
        inconsistencies.extend(self.detect_grade_inconsistencies());

        // Detect session resumption inconsistencies
        inconsistencies.extend(self.detect_session_resumption_inconsistencies());

        // Detect ALPN inconsistencies
        inconsistencies.extend(self.detect_alpn_inconsistencies());

        inconsistencies.extend(self.detect_client_simulation_inconsistencies());
        inconsistencies.extend(self.detect_intolerance_inconsistencies());
        inconsistencies.extend(self.detect_protocol_feature_inconsistencies());
        inconsistencies.extend(self.detect_signature_algorithm_inconsistencies());
        inconsistencies.extend(self.detect_client_ca_inconsistencies());
        inconsistencies.extend(self.detect_fingerprint_inconsistencies());
        inconsistencies.extend(self.detect_http_header_inconsistencies());

        inconsistencies
    }

    fn successful_scan_count(&self) -> usize {
        self.results
            .values()
            .filter(|result| result.error.is_none())
            .count()
    }

    /// Detect protocol support inconsistencies
    fn detect_protocol_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();

        // Check each protocol
        for protocol in Protocol::all() {
            let mut ips_with = Vec::new();
            let mut ips_without = Vec::new();

            for (ip, result) in &self.results {
                // Skip failed scans
                if result.error.is_some() {
                    continue;
                }

                // Check if this IP supports the protocol
                let supports = result
                    .scan_result
                    .protocols
                    .iter()
                    .any(|p| p.protocol == protocol && p.supported);

                if supports {
                    ips_with.push(*ip);
                } else {
                    ips_without.push(*ip);
                }
            }

            // If there's a discrepancy, it's an inconsistency
            if !ips_with.is_empty() && !ips_without.is_empty() {
                let ips_with = sort_ips(ips_with);
                let ips_without = sort_ips(ips_without);
                let severity = protocol_inconsistency_severity(protocol);

                inconsistencies.push(Inconsistency {
                    inconsistency_type: InconsistencyType::ProtocolSupport,
                    severity,
                    description: format!(
                        "{} support is inconsistent across backends ({}/{} IPs support it)",
                        protocol.name(),
                        ips_with.len(),
                        self.successful_scan_count()
                    ),
                    ips_affected: sort_ips(
                        ips_with.iter().chain(ips_without.iter()).copied().collect(),
                    ),
                    details: InconsistencyDetails::Protocols {
                        protocol,
                        ips_with_support: ips_with,
                        ips_without_support: ips_without,
                    },
                });
            }
        }

        inconsistencies
    }

    /// Detect certificate inconsistencies
    fn detect_certificate_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();
        let mut fingerprints: HashMap<IpAddr, String> = HashMap::new();
        let mut signatures: HashMap<IpAddr, String> = HashMap::new();
        let mut ips_without_cert: Vec<IpAddr> = Vec::new();

        // Collect certificate chain signatures so that intermediate differences
        // and chain length differences are not collapsed into leaf-only matches.
        for (ip, result) in &self.results {
            if result.error.is_some() {
                continue;
            }

            if let Some(ref cert_chain) = result.scan_result.certificate_chain {
                signatures.insert(
                    *ip,
                    super::aggregation::certificate_chain_signature(&cert_chain.chain),
                );
                fingerprints.insert(*ip, chain_fingerprints(&cert_chain.chain));
            } else {
                ips_without_cert.push(*ip);
            }
        }

        // Report inconsistency if some IPs have certs and others don't,
        // or if the certificate chains differ across IPs.
        // Both conditions are checked independently because a scenario like
        // "IP1 has cert A, IP2 has cert B, IP3 has no cert" should report
        // BOTH the "missing on some IPs" and "different chains" inconsistencies.
        if !ips_without_cert.is_empty() && !fingerprints.is_empty() {
            // Some IPs have certificates and others don't
            let mut all_ips: Vec<IpAddr> = fingerprints
                .keys()
                .copied()
                .chain(ips_without_cert.iter().copied())
                .collect();
            all_ips.sort();
            all_ips.dedup();
            inconsistencies.push(Inconsistency {
                inconsistency_type: InconsistencyType::Certificates,
                severity: Severity::High,
                description: format!(
                    "Certificate chain present on {} backends but missing on {} backends",
                    fingerprints.len(),
                    ips_without_cert.len()
                ),
                ips_affected: all_ips,
                details: InconsistencyDetails::Certificates {
                    fingerprints: fingerprints.clone(),
                },
            });
        }

        if fingerprints.len() > 1 {
            let unique_signatures: std::collections::HashSet<_> = signatures.values().collect();

            if unique_signatures.len() > 1 {
                inconsistencies.push(Inconsistency {
                    inconsistency_type: InconsistencyType::Certificates,
                    severity: Severity::High,
                    description: format!(
                        "Different certificate chains detected across {} backends ({} unique chains)",
                        fingerprints.len(),
                        unique_signatures.len()
                    ),
                    ips_affected: sort_ips(fingerprints.keys().copied().collect()),
                    details: InconsistencyDetails::Certificates { fingerprints },
                });
            }
        }

        inconsistencies
    }

    /// Detect cipher suite inconsistencies
    fn detect_cipher_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();
        let mut cipher_sets: HashMap<IpAddr, Vec<String>> = HashMap::new();
        let mut ips_without_ciphers = Vec::new();
        let mut weak_ciphers: HashMap<String, Severity> = HashMap::new();

        // Collect cipher suites for each IP
        for (ip, result) in &self.results {
            if result.error.is_some() {
                continue;
            }

            let mut all_ciphers = Vec::new();
            for summary in result.scan_result.ciphers.values() {
                for cipher in &summary.supported_ciphers {
                    all_ciphers.push(cipher.openssl_name.clone());
                    if let Some(severity) = super::findings::weak_cipher_severity(cipher) {
                        weak_ciphers.insert(cipher.openssl_name.clone(), severity);
                    }
                }
            }

            if all_ciphers.is_empty() {
                ips_without_ciphers.push(*ip);
            } else {
                all_ciphers = sort_strings(all_ciphers);
                cipher_sets.insert(*ip, all_ciphers);
            }
        }

        // Report inconsistency if some IPs have cipher suites and others don't
        if !ips_without_ciphers.is_empty() && !cipher_sets.is_empty() {
            let mut all_ips: Vec<IpAddr> = cipher_sets
                .keys()
                .copied()
                .chain(ips_without_ciphers.iter().copied())
                .collect();
            all_ips.sort();
            all_ips.dedup();
            inconsistencies.push(Inconsistency {
                inconsistency_type: InconsistencyType::CipherSuites,
                severity: Severity::Medium,
                description: format!(
                    "Cipher suites present on {} backends but missing on {} backends",
                    cipher_sets.len(),
                    ips_without_ciphers.len()
                ),
                ips_affected: all_ips,
                details: InconsistencyDetails::CipherSuites {
                    differences: cipher_sets.clone(),
                },
            });
        }

        // Compare cipher sets
        if cipher_sets.len() > 1 {
            // Check if all sets are identical
            let first_ciphers = cipher_sets
                .values()
                .next()
                .expect("multiple cipher sets guarantee a first set");
            let first_set: std::collections::HashSet<_> = first_ciphers.iter().collect();

            let all_identical = cipher_sets.values().all(|set| {
                let current_set: std::collections::HashSet<_> = set.iter().collect();
                current_set == first_set
            });

            if !all_identical {
                // A client can land on the backend that offers a weak suite
                // the others refuse, so the weakest such suite sets the
                // severity; strong suites only some backends offer are Low.
                let severity = weak_ciphers
                    .iter()
                    .filter(|(name, _)| !cipher_sets.values().all(|set| set.contains(name)))
                    .map(|(_, severity)| *severity)
                    .max()
                    .unwrap_or(Severity::Low);
                inconsistencies.push(Inconsistency {
                    inconsistency_type: InconsistencyType::CipherSuites,
                    severity,
                    description: format!(
                        "Different cipher suites available across {} backends",
                        cipher_sets.len()
                    ),
                    ips_affected: sort_ips(cipher_sets.keys().copied().collect()),
                    details: InconsistencyDetails::CipherSuites {
                        differences: cipher_sets,
                    },
                });
            }
        }

        inconsistencies
    }

    /// Detect security grade inconsistencies
    fn detect_grade_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();
        let mut grades: HashMap<IpAddr, (String, u8)> = HashMap::new();
        let mut worst_grade: Option<Grade> = None;

        // Collect grades
        for (ip, result) in &self.results {
            if result.error.is_some() {
                continue;
            }

            if let Some(rating) = result.scan_result.ssl_rating() {
                grades.insert(*ip, (format!("{}", rating.grade), rating.score));
                if worst_grade.is_none_or(|worst| rating.grade.rank() < worst.rank()) {
                    worst_grade = Some(rating.grade);
                }
            }
        }

        // Check if all grades are the same
        if grades.len() > 1 {
            let unique_grades: std::collections::HashSet<_> = grades.values().collect();

            if unique_grades.len() > 1 {
                inconsistencies.push(Inconsistency {
                    inconsistency_type: InconsistencyType::SecurityGrade,
                    severity: grade_inconsistency_severity(
                        worst_grade.expect("graded backends have a worst grade"),
                    ),
                    description: format!(
                        "Different security grades across {} backends",
                        grades.len()
                    ),
                    ips_affected: sort_ips(grades.keys().copied().collect()),
                    details: InconsistencyDetails::Grades { grades },
                });
            }
        }

        inconsistencies
    }

    /// Detect session resumption inconsistencies
    fn detect_session_resumption_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();
        let mut ips_with_caching = Vec::new();
        let mut ips_with_tickets = Vec::new();
        let mut ips_without = Vec::new();

        for (ip, result) in &self.results {
            if result.error.is_some() {
                continue;
            }

            let mut has_caching = false;
            let mut has_tickets = false;
            let mut has_supported_protocol = false;

            for protocol_result in &result.scan_result.protocols {
                if protocol_result.supported {
                    has_supported_protocol = true;
                    if protocol_result.session_resumption_caching == Some(true) {
                        has_caching = true;
                    }
                    if protocol_result.session_resumption_tickets == Some(true) {
                        has_tickets = true;
                    }
                }
            }

            if has_caching {
                ips_with_caching.push(*ip);
            }
            if has_tickets {
                ips_with_tickets.push(*ip);
            }
            // Only treat an IP as "without resumption" if it was actually evaluated
            // (had at least one supported TLS protocol). An IP that supports no
            // protocols was never checked for resumption and must not trigger a
            // spurious inconsistency against IPs that do support it.
            if has_supported_protocol && !has_caching && !has_tickets {
                ips_without.push(*ip);
            }
        }

        // Detect inconsistencies in session resumption support:
        // 1. Some IPs have no resumption while others have some (original check)
        // 2. Some IPs with caching don't have tickets (tickets is a subset of caching)
        // 3. Some IPs have tickets but not caching (caching is a subset of all successful IPs)
        // Only count IPs that were actually evaluated for resumption
        // (those with at least one supported TLS protocol)
        let ips_evaluated = self
            .results
            .values()
            .filter(|r| r.error.is_none() && r.scan_result.protocols.iter().any(|p| p.supported))
            .count();

        let has_ips_without = !ips_without.is_empty()
            && (!ips_with_caching.is_empty() || !ips_with_tickets.is_empty());

        // Compare against ips_evaluated (not total_successful) because IPs
        // without any supported protocol were never checked for resumption.
        let tickets_inconsistent =
            !ips_with_tickets.is_empty() && ips_with_tickets.len() < ips_evaluated;

        let caching_inconsistent =
            !ips_with_caching.is_empty() && ips_with_caching.len() < ips_evaluated;

        if has_ips_without || tickets_inconsistent || caching_inconsistent {
            let ips_with_caching = sort_ips(ips_with_caching);
            let ips_with_tickets = sort_ips(ips_with_tickets);
            let ips_without = sort_ips(ips_without);

            let description = if has_ips_without {
                "Session resumption support inconsistent across backends"
            } else if tickets_inconsistent {
                "Session resumption ticket support inconsistent across backends"
            } else {
                "Session resumption caching support inconsistent across backends"
            };

            inconsistencies.push(Inconsistency {
                inconsistency_type: InconsistencyType::SessionResumption,
                severity: Severity::Medium,
                description: description.to_string(),
                ips_affected: {
                    let mut affected: Vec<IpAddr> = ips_with_caching
                        .iter()
                        .chain(ips_with_tickets.iter())
                        .chain(ips_without.iter())
                        .copied()
                        .collect();
                    affected.sort();
                    affected.dedup();
                    affected
                },
                details: InconsistencyDetails::SessionResumption {
                    ips_with_caching,
                    ips_with_tickets,
                    ips_without,
                },
            });
        }

        inconsistencies
    }

    /// Detect ALPN protocol inconsistencies
    fn detect_alpn_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut inconsistencies = Vec::new();
        let mut protocols_by_ip: HashMap<IpAddr, Vec<String>> = HashMap::new();

        // Collect ALPN protocols for each IP
        for (ip, result) in &self.results {
            if result.error.is_some() {
                continue;
            }

            if let Some(alpn_report) = result.scan_result.alpn_result()
                && alpn_report.alpn_enabled
                && !alpn_report.alpn_result.supported_protocols.is_empty()
            {
                protocols_by_ip.insert(
                    *ip,
                    sort_strings(alpn_report.alpn_result.supported_protocols.clone()),
                );
            }
        }

        // Check if all IPs have ALPN enabled
        let ips_with_alpn: Vec<IpAddr> = sort_ips(protocols_by_ip.keys().copied().collect());
        let total_successful_ips = self.results.values().filter(|r| r.error.is_none()).count();

        // Detect inconsistency if some IPs have ALPN and others don't
        if !ips_with_alpn.is_empty() && ips_with_alpn.len() < total_successful_ips {
            let ips_without_alpn: Vec<IpAddr> = self
                .results
                .iter()
                .filter(|(ip, r)| r.error.is_none() && !protocols_by_ip.contains_key(ip))
                .map(|(ip, _)| *ip)
                .collect();
            let ips_without_alpn = sort_ips(ips_without_alpn);

            inconsistencies.push(Inconsistency {
                inconsistency_type: InconsistencyType::Alpn,
                severity: Severity::Medium,
                description: format!(
                    "ALPN support is inconsistent across backends ({}/{} IPs have ALPN enabled)",
                    ips_with_alpn.len(),
                    total_successful_ips
                ),
                ips_affected: sort_ips(
                    ips_with_alpn
                        .iter()
                        .chain(ips_without_alpn.iter())
                        .copied()
                        .collect(),
                ),
                details: InconsistencyDetails::Alpn {
                    protocols_by_ip: protocols_by_ip.clone(),
                },
            });
        }

        // If we have at least 2 IPs with ALPN, check for protocol differences
        if protocols_by_ip.len() > 1 {
            // Check if all protocol lists are identical
            let first_protocols_vec = protocols_by_ip
                .values()
                .next()
                .expect("multiple protocol lists guarantee a first list");
            let first_protocols: std::collections::HashSet<_> =
                first_protocols_vec.iter().collect();

            let all_identical = protocols_by_ip.values().all(|protocols| {
                let current_set: std::collections::HashSet<_> = protocols.iter().collect();
                current_set == first_protocols
            });

            if !all_identical {
                inconsistencies.push(Inconsistency {
                    inconsistency_type: InconsistencyType::Alpn,
                    severity: Severity::Medium,
                    description: format!(
                        "Different ALPN protocols available across {} backends",
                        protocols_by_ip.len()
                    ),
                    ips_affected: sort_ips(protocols_by_ip.keys().copied().collect()),
                    details: InconsistencyDetails::Alpn { protocols_by_ip },
                });
            }
        }

        inconsistencies
    }
}

/// An inconsistency for `subject` when backends gave different values.
fn values_inconsistency(
    inconsistency_type: InconsistencyType,
    severity: Severity,
    subject: String,
    values_by_ip: HashMap<IpAddr, String>,
) -> Option<Inconsistency> {
    let distinct = values_by_ip
        .values()
        .collect::<std::collections::HashSet<_>>()
        .len();
    (distinct > 1).then(|| Inconsistency {
        inconsistency_type,
        severity,
        description: format!("{subject} differs across backends ({distinct} distinct results)"),
        ips_affected: sort_ips(values_by_ip.keys().copied().collect()),
        details: InconsistencyDetails::Values {
            subject,
            values_by_ip,
        },
    })
}

impl InconsistencyDetector {
    fn successful(&self) -> impl Iterator<Item = &SingleIpScanResult> {
        self.results
            .values()
            .filter(|result| result.error.is_none())
    }

    /// A simulated client whose outcome (connects, fails, inconclusive, or
    /// the protocol it negotiates) differs across backends.
    fn detect_client_simulation_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut by_client: std::collections::BTreeMap<String, HashMap<IpAddr, String>> =
            std::collections::BTreeMap::new();
        for result in self.successful() {
            for sim in result
                .scan_result
                .client_simulations()
                .into_iter()
                .flatten()
            {
                let outcome = match (sim.success, sim.inconclusive, sim.protocol) {
                    (true, _, Some(protocol)) => format!("connects ({})", protocol.name()),
                    (true, _, None) => "connects".to_string(),
                    (false, true, _) => "inconclusive".to_string(),
                    (false, false, _) => "fails".to_string(),
                };
                by_client
                    .entry(sim.client_name.clone())
                    .or_default()
                    .insert(result.ip, outcome);
            }
        }
        by_client
            .into_iter()
            .filter_map(|(client, values)| {
                values_inconsistency(
                    InconsistencyType::ClientSimulation,
                    Severity::Medium,
                    format!("Client simulation {client}"),
                    values,
                )
            })
            .collect()
    }

    /// Heartbeat or secure renegotiation measured differently on the
    /// backends that accept a protocol.
    fn detect_protocol_feature_inconsistencies(&self) -> Vec<Inconsistency> {
        type Feature = fn(&crate::protocols::ProtocolTestResult) -> Option<bool>;
        let features: [(&str, Severity, Feature); 2] = [
            ("heartbeat extension", Severity::Low, |p| {
                p.heartbeat_enabled
            }),
            ("secure renegotiation", Severity::Medium, |p| {
                p.secure_renegotiation
            }),
        ];
        let mut found = Vec::new();
        for protocol in Protocol::all() {
            for (name, severity, feature) in &features {
                let values = self
                    .successful()
                    .filter_map(|result| {
                        let row = result
                            .scan_result
                            .protocols
                            .iter()
                            .find(|p| p.protocol == protocol && p.supported)?;
                        let value = if feature(row)? { "yes" } else { "no" };
                        Some((result.ip, value.to_string()))
                    })
                    .collect();
                found.extend(values_inconsistency(
                    InconsistencyType::ProtocolFeature,
                    *severity,
                    format!("{} {name}", protocol.name()),
                    values,
                ));
            }
        }
        found
    }

    /// A signature scheme accepted by some backends but not others.
    fn detect_signature_algorithm_inconsistencies(&self) -> Vec<Inconsistency> {
        let mut by_scheme: std::collections::BTreeMap<String, HashMap<IpAddr, String>> =
            std::collections::BTreeMap::new();
        for result in self.successful() {
            for algorithm in result
                .scan_result
                .signature_algorithms()
                .into_iter()
                .flat_map(|r| r.algorithms.iter())
            {
                let value = if algorithm.supported {
                    "accepted"
                } else {
                    "not accepted"
                };
                by_scheme
                    .entry(algorithm.name.clone())
                    .or_default()
                    .insert(result.ip, value.to_string());
            }
        }
        by_scheme
            .into_iter()
            .filter_map(|(scheme, values)| {
                values_inconsistency(
                    InconsistencyType::SignatureAlgorithms,
                    Severity::Medium,
                    format!("Signature scheme {scheme}"),
                    values,
                )
            })
            .collect()
    }

    /// JA3S or JARM fingerprints that differ across backends; the aggregate
    /// keeps no single value then, so each backend's value is listed here.
    fn detect_fingerprint_inconsistencies(&self) -> Vec<Inconsistency> {
        type Hash = fn(&crate::scanner::ScanResults) -> Option<String>;
        let kinds: [(&str, Hash); 2] = [
            ("JA3S fingerprint", |r| {
                r.ja3s_fingerprint().map(|f| f.ja3s_hash.clone())
            }),
            ("JARM fingerprint", |r| {
                r.jarm_fingerprint().map(|f| f.hash.clone())
            }),
        ];
        kinds
            .into_iter()
            .filter_map(|(name, hash)| {
                let values = self
                    .successful()
                    .filter_map(|result| Some((result.ip, hash(&result.scan_result)?)))
                    .collect();
                values_inconsistency(
                    InconsistencyType::Fingerprints,
                    Severity::Info,
                    name.to_string(),
                    values,
                )
            })
            .collect()
    }

    /// HTTP security headers graded differently across backends: the grade,
    /// each Observatory test result and the redirect chain, per backend. The
    /// aggregate shows the worst backend's headers only.
    fn detect_http_header_inconsistencies(&self) -> Vec<Inconsistency> {
        let found: Vec<_> = self
            .successful()
            .filter_map(|result| Some((result.ip, result.scan_result.http_headers()?)))
            .collect();
        let values = |describe: &dyn Fn(&crate::http::tester::HeaderAnalysisResult) -> String| -> HashMap<IpAddr, String> {
            found.iter().map(|(ip, h)| (*ip, describe(h))).collect()
        };
        let mut tests: Vec<&str> = found
            .iter()
            .flat_map(|(_, h)| h.observatory_tests.iter().map(|t| t.test.as_str()))
            .collect();
        tests.sort_unstable();
        tests.dedup();
        let grade = values(&|h| format!("{} (score {})", h.grade, h.score));
        let mut found_inconsistencies: Vec<Inconsistency> = values_inconsistency(
            InconsistencyType::HttpHeaders,
            Severity::Medium,
            "HTTP security headers grade".to_string(),
            grade,
        )
        .into_iter()
        .collect();
        for test in tests {
            let result = values(&|h| {
                let outcome = h.observatory_tests.iter().find(|t| t.test == test);
                outcome.map_or("not evaluated".to_string(), |t| t.result.clone())
            });
            found_inconsistencies.extend(values_inconsistency(
                InconsistencyType::HttpHeaders,
                Severity::Low,
                format!("Observatory test {test}"),
                result,
            ));
        }
        let redirects = values(&|h| {
            let hops: Vec<String> = h
                .redirect_chain
                .iter()
                .map(|hop| format!("{} {}", hop.status, hop.location))
                .collect();
            if hops.is_empty() {
                "no redirect".to_string()
            } else {
                hops.join(" -> ")
            }
        });
        found_inconsistencies.extend(values_inconsistency(
            InconsistencyType::HttpHeaders,
            Severity::Low,
            "HTTP redirect chain".to_string(),
            redirects,
        ));
        found_inconsistencies
    }

    /// Backends requesting client certificates differently.
    fn detect_client_ca_inconsistencies(&self) -> Vec<Inconsistency> {
        let values = self
            .successful()
            .filter_map(|result| {
                let client_cas = result.scan_result.client_cas()?;
                let mut names: Vec<_> = client_cas
                    .cas
                    .iter()
                    .map(|ca| ca.distinguished_name.clone())
                    .collect();
                names.sort();
                let auth = if client_cas.requires_client_auth {
                    "client certificate requested"
                } else {
                    "no client certificate request"
                };
                let value = if names.is_empty() {
                    auth.to_string()
                } else {
                    format!("{auth}: {}", names.join("; "))
                };
                Some((result.ip, value))
            })
            .collect();
        values_inconsistency(
            InconsistencyType::ClientCas,
            Severity::Low,
            "Client certificate CAs".to_string(),
            values,
        )
        .into_iter()
        .collect()
    }

    /// An intolerance check that fails on some backends only.
    fn detect_intolerance_inconsistencies(&self) -> Vec<Inconsistency> {
        type Check = fn(&crate::protocols::intolerance::IntoleranceTestResult) -> bool;
        let checks: [(&str, Check); 5] = [
            ("Extension intolerance", |r| r.extension_intolerance),
            ("Version intolerance", |r| r.version_intolerance),
            ("Long handshake intolerance", |r| {
                r.long_handshake_intolerance
            }),
            ("Incorrect SNI alerts", |r| r.incorrect_sni_alerts),
            ("Common DH primes", |r| r.uses_common_dh_primes),
        ];
        checks
            .into_iter()
            .filter_map(|(name, check)| {
                let values = self
                    .successful()
                    .filter_map(|result| {
                        let intolerance = result.scan_result.intolerance()?;
                        let value = if check(intolerance) { "yes" } else { "no" };
                        Some((result.ip, value.to_string()))
                    })
                    .collect();
                values_inconsistency(
                    InconsistencyType::Intolerance,
                    Severity::Low,
                    name.to_string(),
                    values,
                )
            })
            .collect()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "inconsistency_tests.rs"]
mod tests;
