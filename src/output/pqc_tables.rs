// Key-exchange group and PQC readiness tables shared by the HTML and CSV reports.
//
// Both reports render the same tables, so the formatting of the measured
// values lives here and each report only decides how a table is written.
// Sections that were not measured produce no table.

use crate::pqc::PqcReadinessAssessment;
use crate::pqc::chain_size::MlDsaChainProjection;
use crate::pqc::dnssec::DnssecAssessment;
use crate::pqc::group_negotiation::GroupNegotiationResult;
use crate::pqc::host_discovery::{HostDiscoveryReport, SourceOutcome};
use crate::protocols::groups::{GroupEnumerationResult, GroupType};
use crate::protocols::pq_client_hello::PqClientHelloToleranceResult;
use crate::scanner::ScanResults;

const FIELD_VALUE: [&str; 2] = ["Field", "Value"];

/// One table of a report section.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReportTable {
    pub title: &'static str,
    /// A sub-table of the section before it (rendered as `<h3>` in HTML).
    pub subsection: bool,
    /// Two-column field/value table rather than a table with a header row.
    pub key_value: bool,
    pub headers: Vec<&'static str>,
    pub rows: Vec<Vec<String>>,
}

impl ReportTable {
    fn grid(title: &'static str, headers: &[&'static str], rows: Vec<Vec<String>>) -> Self {
        Self {
            title,
            subsection: true,
            key_value: false,
            headers: headers.to_vec(),
            rows,
        }
    }

    fn fields(title: &'static str, rows: Vec<(&str, String)>) -> Self {
        Self {
            title,
            subsection: true,
            key_value: true,
            headers: FIELD_VALUE.to_vec(),
            rows: rows
                .into_iter()
                .map(|(field, value)| vec![field.to_string(), value])
                .collect(),
        }
    }

    fn top_level(mut self) -> Self {
        self.subsection = false;
        self
    }
}

fn yes_no(value: bool) -> String {
    if value { "Yes" } else { "No" }.to_string()
}

fn or_na(value: Option<&str>) -> String {
    value.unwrap_or("N/A").to_string()
}

fn joined_or(values: &[String], empty: &str) -> String {
    if values.is_empty() {
        empty.to_string()
    } else {
        values.join("; ")
    }
}

fn group_type_label(group_type: GroupType) -> &'static str {
    match group_type {
        GroupType::EllipticCurve => "Elliptic curve",
        GroupType::FiniteField => "Finite field",
        GroupType::PostQuantum => "Post-quantum",
    }
}

/// Every table about key exchange groups, PQC readiness and sibling hosts, in
/// report order. Empty when none of them was measured.
pub(crate) fn pqc_tables(results: &ScanResults) -> Vec<ReportTable> {
    let mut tables = Vec::new();
    if let Some(groups) = results.key_exchange_groups() {
        tables.extend(groups_table(groups));
    }
    if let Some(readiness) = results.pqc_readiness() {
        tables.extend(readiness_tables(readiness));
    }
    if let Some(discovery) = &results.host_discovery {
        tables.extend(host_discovery_tables(discovery));
    }
    tables
}

fn groups_table(groups: &GroupEnumerationResult) -> Option<ReportTable> {
    if groups.groups.is_empty() {
        return None;
    }
    let rows = groups
        .groups
        .iter()
        .map(|group| {
            vec![
                group.name.clone(),
                group_type_label(group.group_type).to_string(),
                yes_no(!group.quantum_vulnerable),
                if groups.measured {
                    yes_no(group.supported)
                } else {
                    "Unknown".to_string()
                },
            ]
        })
        .collect();
    Some(
        ReportTable::grid(
            "Key Exchange Groups",
            &["Group", "Type", "Post-Quantum", "Supported"],
            rows,
        )
        .top_level(),
    )
}

fn readiness_tables(readiness: &PqcReadinessAssessment) -> Vec<ReportTable> {
    // Measured groups either list a PQ-safe group or are quantum-vulnerable
    // only; neither means the key exchange groups were not measured
    // (`--no-groups`, every probe failed), so the group verdicts are unknown.
    let groups_measured = !readiness.pq_safe_groups.is_empty() || readiness.quantum_vulnerable_only;
    let group_verdict = |value: bool| {
        if groups_measured {
            yes_no(value)
        } else {
            "Unknown (key exchange groups not measured)".to_string()
        }
    };
    let mut summary = vec![
        ("Score", format!("{}/100", readiness.score)),
        ("Level", readiness.level.label().to_string()),
        ("HNDL Risk", group_verdict(readiness.hndl_risk)),
        (
            "Quantum-Vulnerable Only",
            group_verdict(readiness.quantum_vulnerable_only),
        ),
        (
            "PQ-Safe Groups",
            if groups_measured {
                joined_or(&readiness.pq_safe_groups, "None")
            } else {
                "Unknown (key exchange groups not measured)".to_string()
            },
        ),
    ];
    if let Some(negotiation) = &readiness.negotiated_group {
        summary.push(("Negotiated Group", negotiation_summary(negotiation)));
    }
    if let Some(preference) = &readiness.server_group_preference {
        summary.push((
            "Server Group Preference",
            format!("{} ({})", preference.verdict.label(), preference.detail),
        ));
    }
    if let Some(tolerance) = &readiness.client_hello_tolerance {
        summary.push((
            "ClientHello Tolerance",
            format!("{} ({})", tolerance.verdict.label(), tolerance.details),
        ));
        if !tolerance.addresses.is_empty() {
            let per_address: Vec<String> = tolerance
                .addresses
                .iter()
                .map(|entry| format!("{} {}", entry.address_label(), entry.verdict.label()))
                .collect();
            summary.push(("ClientHello per Address", per_address.join("; ")));
        }
    }
    let mut tables = vec![ReportTable::fields("Post-Quantum Readiness", summary).top_level()];

    if !readiness.recommendations.is_empty() {
        tables.push(ReportTable::grid(
            "PQC Recommendations",
            &["Recommendation"],
            readiness
                .recommendations
                .iter()
                .map(|recommendation| vec![recommendation.clone()])
                .collect(),
        ));
    }
    if let Some(roadmap) = &readiness.migration_roadmap {
        tables.push(ReportTable::grid(
            "PQC Migration Roadmap",
            &["Phase", "Priority", "Step", "Timeline", "Action"],
            roadmap
                .steps
                .iter()
                .map(|step| {
                    vec![
                        step.phase.to_string(),
                        step.severity.label().to_string(),
                        step.title.clone(),
                        step.timeline.clone(),
                        step.action.clone(),
                    ]
                })
                .collect(),
        ));
    }
    if let Some(tolerance) = &readiness.client_hello_tolerance {
        tables.extend(client_hello_table(tolerance));
    }
    if let Some(projection) = &readiness.chain_size_projection {
        tables.extend(chain_projection_tables(projection));
    }
    if let Some(dnssec) = &readiness.dnssec {
        tables.push(dnssec_table(dnssec));
    }
    tables
}

/// `X25519MLKEM768 (post-quantum: Yes, HelloRetryRequest: No; ServerHello
/// to openssl-3.5-default)`, plus the probe detail when there is one.
fn negotiation_summary(negotiation: &GroupNegotiationResult) -> String {
    let post_quantum = match negotiation.post_quantum {
        Some(value) => yes_no(value),
        None => "Unknown".to_string(),
    };
    let detail = negotiation
        .detail
        .as_deref()
        .map(|detail| format!(": {detail}"))
        .unwrap_or_default();
    format!(
        "{} (post-quantum: {post_quantum}, HelloRetryRequest: {}; {} to {}{detail})",
        negotiation.negotiated_group.as_deref().unwrap_or("none"),
        yes_no(negotiation.hello_retry),
        negotiation.outcome.label(),
        negotiation.client_profile
    )
}

fn client_hello_table(tolerance: &PqClientHelloToleranceResult) -> Option<ReportTable> {
    // A merged multi-address result keeps its probes in `addresses`.
    let entries = if tolerance.addresses.is_empty() {
        std::slice::from_ref(tolerance)
    } else {
        tolerance.addresses.as_slice()
    };
    let rows: Vec<Vec<String>> = entries
        .iter()
        .flat_map(|entry| entry.probes.iter().map(move |probe| (entry, probe)))
        .map(|(entry, probe)| {
            vec![
                entry.address_label().to_string(),
                probe.kind.label().to_string(),
                probe.outcome.label().to_string(),
                probe.client_hello_bytes.to_string(),
                probe.records.to_string(),
                or_na(probe.alert.as_deref()),
                or_na(probe.selected_group.as_deref()),
                or_na(probe.detail.as_deref()),
            ]
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    Some(ReportTable::grid(
        "ClientHello Tolerance Probes",
        &[
            "Address",
            "Probe",
            "Outcome",
            "ClientHello Bytes",
            "Records",
            "Alert",
            "Selected Group",
            "Detail",
        ],
        rows,
    ))
}

fn chain_projection_tables(projection: &MlDsaChainProjection) -> Vec<ReportTable> {
    let certificate_verify = format!(
        "{} B -> {} B",
        projection
            .current_certificate_verify_signature_bytes
            .map(|bytes| bytes.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        projection.projected_certificate_verify_signature_bytes
    );
    let summary = vec![
        (
            "Certificate Chain",
            format!(
                "{} B -> {} B (+{:.1}%)",
                projection.current_chain_bytes,
                projection.projected_chain_bytes,
                projection.chain_increase_percent
            ),
        ),
        ("CertificateVerify Signature", certificate_verify),
        (
            "TLS 1.3 Authentication Data",
            format!(
                "{} B -> {} B (+{:.1}%)",
                projection.current_auth_bytes,
                projection.projected_auth_bytes,
                projection.auth_increase_percent
            ),
        ),
        ("Leaf Already PQC", yes_no(projection.leaf_already_pqc)),
    ];
    let mut tables = vec![ReportTable::fields("ML-DSA Chain Projection", summary)];

    if !projection.certificates.is_empty() {
        tables.push(ReportTable::grid(
            "ML-DSA Projection per Certificate",
            &[
                "Subject",
                "Current Key",
                "Projected Key",
                "Projected Signature",
                "Current Bytes",
                "Projected Bytes",
            ],
            projection
                .certificates
                .iter()
                .map(|cert| {
                    vec![
                        cert.subject.clone(),
                        cert.current_key.clone(),
                        cert.projected_key.name().to_string(),
                        // The issuer's ML-DSA level signs this certificate,
                        // and that signature dominates its projected size.
                        cert.projected_signature.name().to_string(),
                        cert.current_der_bytes.to_string(),
                        cert.projected_der_bytes.to_string(),
                    ]
                })
                .collect(),
        ));
    }
    if !projection.thresholds.is_empty() {
        tables.push(ReportTable::grid(
            "ML-DSA Size Thresholds",
            &[
                "Threshold",
                "Limit (bytes)",
                "Current Exceeds",
                "Projected Exceeds",
                "Reference",
            ],
            projection
                .thresholds
                .iter()
                .map(|threshold| {
                    vec![
                        threshold.name.clone(),
                        threshold.limit_bytes.to_string(),
                        yes_no(threshold.current_exceeds),
                        yes_no(threshold.projected_exceeds),
                        threshold.reference.clone(),
                    ]
                })
                .collect(),
        ));
    }
    tables
}

fn dnssec_table(dnssec: &DnssecAssessment) -> ReportTable {
    let algorithms: Vec<String> = dnssec
        .algorithms
        .iter()
        .map(|algorithm| format!("{} ({})", algorithm.name, algorithm.number))
        .collect();
    let mut rows = vec![
        ("Zone", or_na(dnssec.zone.as_deref())),
        ("Status", dnssec.status.label().to_string()),
        ("Validation", dnssec.validation.label().to_string()),
        ("Algorithms", joined_or(&algorithms, "None")),
        (
            "Quantum-Vulnerable Signatures",
            match dnssec.quantum_vulnerable {
                Some(value) => yes_no(value),
                None => "N/A".to_string(),
            },
        ),
        ("Legacy SHA-1", yes_no(dnssec.legacy_sha1)),
        ("Findings", joined_or(&dnssec.findings, "None")),
    ];
    if let Some(error) = &dnssec.error {
        rows.push(("Error", error.clone()));
    }
    ReportTable::fields("DNSSEC", rows)
}

/// `ct: 2 names (ok)` / `mx: 0 names (unavailable: dns_lookup_failed)`, free
/// of commas so the CSV report keeps one cell per value.
fn source_status(
    label: &str,
    names_found: usize,
    outcome: SourceOutcome,
    error_code: Option<&str>,
) -> String {
    let outcome = match outcome {
        SourceOutcome::Ok => "ok",
        SourceOutcome::Unavailable => "unavailable",
    };
    let error = error_code
        .map(|code| format!(": {code}"))
        .unwrap_or_default();
    format!("{label}: {names_found} names ({outcome}{error})")
}

fn host_discovery_tables(discovery: &HostDiscoveryReport) -> Vec<ReportTable> {
    let sources: Vec<String> = discovery
        .sources
        .iter()
        .map(|source| {
            source_status(
                source.source.label(),
                source.names_found,
                source.outcome,
                source.error_code.as_deref(),
            )
        })
        .collect();
    let ct_services: Vec<String> = discovery
        .ct_providers
        .iter()
        .map(|provider| {
            source_status(
                provider.provider.label(),
                provider.names_found,
                provider.outcome,
                provider.error_code.as_deref(),
            )
        })
        .collect();
    let summary = vec![
        ("Domain", discovery.domain.clone()),
        ("Port", discovery.port.to_string()),
        ("Candidates", discovery.candidates.to_string()),
        ("Hosts Checked", discovery.hosts.len().to_string()),
        ("Limit", discovery.limit.to_string()),
        ("Truncated", yes_no(discovery.truncated)),
        ("Unresolved", discovery.unresolved.to_string()),
        ("Blocked Private", discovery.blocked_private.to_string()),
        ("Sources", joined_or(&sources, "None")),
        ("CT Services", joined_or(&ct_services, "None")),
    ];
    let mut tables = vec![ReportTable::fields("Sibling Hosts", summary).top_level()];
    if !discovery.hosts.is_empty() {
        tables.push(ReportTable::grid(
            "Sibling Host PQC Check",
            &["Host", "IP", "PQ Hybrid", "Negotiated Group", "Sources"],
            discovery
                .hosts
                .iter()
                .map(|host| {
                    let sources: Vec<String> = host
                        .sources
                        .iter()
                        .map(|source| source.label().to_string())
                        .collect();
                    vec![
                        host.hostname.clone(),
                        host.ip.to_string(),
                        host.pqc.label().to_string(),
                        or_na(host.negotiated_group.as_deref()),
                        joined_or(&sources, "N/A"),
                    ]
                })
                .collect(),
        ));
    }
    tables
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::pqc::chain_size::{MlDsaCertificateProjection, MlDsaLevel, SizeThreshold};
    use crate::pqc::dnssec::{ClassicalStrength, DnssecAlgorithm, DnssecStatus, DnssecValidation};
    use crate::pqc::host_discovery::{
        CtProvider, CtProviderReport, DiscoverySource, DiscoverySourceReport, SiblingHost,
        SiblingPqcStatus,
    };
    use crate::pqc::{PqcLevel, PqcReadinessAssessment};
    use crate::protocols::groups::KeyExchangeGroup;
    use crate::protocols::pq_client_hello::{
        ClientHelloToleranceVerdict, HelloProbeKind, HelloProbeOutcome, HelloProbeResult,
    };
    use crate::scanner::AdvancedResults;

    /// Hostile server-controlled text used to check escaping in both reports.
    pub(crate) const HOSTILE: &str = "=cmd|' /C calc'!A0,<script>alert(1)</script>\n";

    fn group(
        name: &str,
        group_type: GroupType,
        vulnerable: bool,
        supported: bool,
    ) -> KeyExchangeGroup {
        KeyExchangeGroup {
            name: name.to_string(),
            iana_value: 0,
            group_type,
            bits: 0,
            supported,
            quantum_vulnerable: vulnerable,
        }
    }

    fn projection() -> MlDsaChainProjection {
        MlDsaChainProjection {
            certificates: vec![MlDsaCertificateProjection {
                subject: HOSTILE.to_string(),
                current_key: "ECDSA P-256".to_string(),
                projected_key: MlDsaLevel::MlDsa44,
                projected_signature: MlDsaLevel::MlDsa65,
                level_assumed: false,
                already_pqc: false,
                current_der_bytes: 1200,
                projected_der_bytes: 5600,
            }],
            current_chain_bytes: 2400,
            projected_chain_bytes: 11000,
            chain_increase_percent: 358.33,
            current_certificate_verify_signature_bytes: Some(72),
            projected_certificate_verify_signature_bytes: 2420,
            current_auth_bytes: 2500,
            projected_auth_bytes: 13500,
            auth_increase_percent: 440.0,
            leaf_already_pqc: false,
            thresholds: vec![SizeThreshold {
                name: "TCP initial congestion window".to_string(),
                limit_bytes: 14600,
                reference: "RFC 6928".to_string(),
                current_exceeds: false,
                projected_exceeds: true,
            }],
        }
    }

    fn dnssec() -> DnssecAssessment {
        DnssecAssessment {
            hostname: "example.com".to_string(),
            zone: Some("example.com".to_string()),
            status: DnssecStatus::Signed,
            validation: DnssecValidation::Secure,
            ds_records: Vec::new(),
            dnskeys: Vec::new(),
            algorithms: vec![DnssecAlgorithm {
                number: 13,
                name: "ECDSAP256SHA256".to_string(),
                classical_strength: ClassicalStrength::Recommended,
                quantum_vulnerable: Some(true),
            }],
            quantum_vulnerable: Some(true),
            legacy_sha1: false,
            findings: vec!["Signed with quantum-vulnerable ECDSA".to_string()],
            error: None,
        }
    }

    fn discovery() -> HostDiscoveryReport {
        HostDiscoveryReport {
            domain: "example.com".to_string(),
            limit: 20,
            port: 443,
            candidates: 3,
            unresolved: 1,
            blocked_private: 0,
            truncated: false,
            sources: vec![
                DiscoverySourceReport {
                    source: DiscoverySource::CertificateTransparency,
                    outcome: SourceOutcome::Ok,
                    names_found: 2,
                    error_code: None,
                },
                DiscoverySourceReport {
                    source: DiscoverySource::Mx,
                    outcome: SourceOutcome::Unavailable,
                    names_found: 0,
                    error_code: Some("dns_lookup_failed".to_string()),
                },
            ],
            ct_providers: vec![
                CtProviderReport {
                    provider: CtProvider::CrtSh,
                    outcome: SourceOutcome::Unavailable,
                    names_found: 0,
                    error_code: Some("http_error".to_string()),
                },
                CtProviderReport {
                    provider: CtProvider::CertSpotter,
                    outcome: SourceOutcome::Ok,
                    names_found: 2,
                    error_code: None,
                },
            ],
            hosts: vec![
                SiblingHost {
                    hostname: "www.example.com".to_string(),
                    ip: "192.0.2.1".parse().unwrap(),
                    sources: vec![
                        DiscoverySource::CertificateTransparency,
                        DiscoverySource::CertificateSan,
                    ],
                    pqc: SiblingPqcStatus::Hybrid,
                    negotiated_group: Some("X25519MLKEM768".to_string()),
                    error: None,
                },
                SiblingHost {
                    hostname: "mail.example.com".to_string(),
                    ip: "192.0.2.2".parse().unwrap(),
                    sources: Vec::new(),
                    pqc: SiblingPqcStatus::Unreachable,
                    negotiated_group: None,
                    error: None,
                },
            ],
        }
    }

    /// Scan results with every PQC table populated, including hostile text.
    pub(crate) fn full_pqc_results() -> ScanResults {
        ScanResults {
            target: "example.com:443".to_string(),
            advanced: Some(AdvancedResults {
                key_exchange_groups: Some(GroupEnumerationResult {
                    groups: vec![
                        group("X25519MLKEM768", GroupType::PostQuantum, false, true),
                        group("x25519", GroupType::EllipticCurve, true, true),
                        group(HOSTILE, GroupType::FiniteField, true, false),
                    ],
                    measured: true,
                    details: "3 groups probed".to_string(),
                }),
                pqc_readiness: Some(PqcReadinessAssessment {
                    score: 70,
                    level: PqcLevel::Hybrid,
                    pq_safe_groups: vec!["X25519MLKEM768".to_string()],
                    quantum_vulnerable_only: false,
                    hndl_risk: true,
                    recommendations: vec![HOSTILE.to_string(), "Disable x25519".to_string()],
                    chain_size_projection: Some(projection()),
                    dnssec: Some(dnssec()),
                    negotiated_group: Some(GroupNegotiationResult {
                        client_profile: "openssl-3.5-default".to_string(),
                        client_profile_description: "OpenSSL 3.5 defaults".to_string(),
                        outcome: HelloProbeOutcome::ServerHello,
                        negotiated_group: Some("X25519MLKEM768".to_string()),
                        post_quantum: Some(true),
                        hello_retry: false,
                        detail: None,
                        ..Default::default()
                    }),
                    server_group_preference: Some(
                        crate::pqc::server_group_preference::ServerGroupPreference::classify(
                            GroupNegotiationResult {
                                outcome: HelloProbeOutcome::ServerHello,
                                negotiated_group: Some("x25519".to_string()),
                                post_quantum: Some(false),
                                ..Default::default()
                            },
                            Some(true),
                        ),
                    ),
                    client_hello_tolerance: Some(PqClientHelloToleranceResult {
                        verdict: ClientHelloToleranceVerdict::Tolerant,
                        probes: vec![
                            HelloProbeResult {
                                kind: HelloProbeKind::Baseline,
                                outcome: HelloProbeOutcome::ServerHello,
                                client_hello_bytes: 517,
                                records: 1,
                                alert: None,
                                selected_group: Some("x25519".to_string()),
                                detail: None,
                            },
                            HelloProbeResult {
                                kind: HelloProbeKind::LargeFragmented,
                                outcome: HelloProbeOutcome::Alert,
                                client_hello_bytes: 1800,
                                records: 2,
                                alert: Some("decode_error".to_string()),
                                selected_group: None,
                                detail: Some(HOSTILE.to_string()),
                            },
                        ],
                        details: "accepted".to_string(),
                        address: Some("192.0.2.1:443".to_string()),
                        addresses: Vec::new(),
                    }),
                    migration_roadmap: Some(crate::pqc::MigrationRoadmap {
                        target: "example.com:443".to_string(),
                        steps: vec![crate::pqc::MigrationStep {
                            severity: crate::pqc::RoadmapSeverity::High,
                            phase: 2,
                            title: "Deploy X25519MLKEM768 hybrid key exchange".to_string(),
                            action: "Configure X25519MLKEM768 as preferred key share".to_string(),
                            timeline: "0-6 months".to_string(),
                        }],
                    }),
                }),
                ..Default::default()
            }),
            host_discovery: Some(discovery()),
            ..Default::default()
        }
    }

    fn titles(tables: &[ReportTable]) -> Vec<&'static str> {
        tables.iter().map(|table| table.title).collect()
    }

    fn field<'a>(table: &'a ReportTable, name: &str) -> Option<&'a str> {
        table
            .rows
            .iter()
            .find(|row| row[0] == name)
            .map(|row| row[1].as_str())
    }

    #[test]
    fn no_tables_when_nothing_was_measured() {
        assert!(pqc_tables(&ScanResults::default()).is_empty());
    }

    #[test]
    fn full_results_produce_every_table_in_report_order() {
        let tables = pqc_tables(&full_pqc_results());
        assert_eq!(
            titles(&tables),
            vec![
                "Key Exchange Groups",
                "Post-Quantum Readiness",
                "PQC Recommendations",
                "PQC Migration Roadmap",
                "ClientHello Tolerance Probes",
                "ML-DSA Chain Projection",
                "ML-DSA Projection per Certificate",
                "ML-DSA Size Thresholds",
                "DNSSEC",
                "Sibling Hosts",
                "Sibling Host PQC Check",
            ]
        );
        let top_level: Vec<_> = tables
            .iter()
            .filter(|t| !t.subsection)
            .map(|t| t.title)
            .collect();
        assert_eq!(
            top_level,
            vec![
                "Key Exchange Groups",
                "Post-Quantum Readiness",
                "Sibling Hosts"
            ]
        );
        // Deterministic: a second rendering is identical.
        assert_eq!(tables, pqc_tables(&full_pqc_results()));
    }

    #[test]
    fn group_rows_keep_enumeration_order_and_flag_pq() {
        let tables = pqc_tables(&full_pqc_results());
        let groups = &tables[0];
        assert_eq!(
            groups.headers,
            vec!["Group", "Type", "Post-Quantum", "Supported"]
        );
        assert_eq!(
            groups.rows[0],
            vec!["X25519MLKEM768", "Post-quantum", "Yes", "Yes"]
        );
        assert_eq!(
            groups.rows[1],
            vec!["x25519", "Elliptic curve", "No", "Yes"]
        );
        assert_eq!(groups.rows[2][1..], ["Finite field", "No", "No"]);
    }

    #[test]
    fn unmeasured_groups_show_unknown_support_and_empty_groups_are_absent() {
        let groups = GroupEnumerationResult {
            groups: vec![group("x25519", GroupType::EllipticCurve, true, false)],
            measured: false,
            details: String::new(),
        };
        assert_eq!(groups_table(&groups).unwrap().rows[0][3], "Unknown");
        let empty = GroupEnumerationResult {
            groups: Vec::new(),
            measured: true,
            details: String::new(),
        };
        assert!(groups_table(&empty).is_none());
    }

    /// Without measured groups the HNDL and group verdicts are unknown, not
    /// "No" (a server that accepts X25519MLKEM768 scanned with --no-groups).
    #[test]
    fn readiness_summary_marks_group_verdicts_unknown_without_measured_groups() {
        let mut results = full_pqc_results();
        let advanced = results.advanced.as_mut().unwrap();
        advanced.key_exchange_groups = None;
        let readiness = advanced.pqc_readiness.as_mut().unwrap();
        readiness.pq_safe_groups.clear();
        readiness.quantum_vulnerable_only = false;
        readiness.hndl_risk = false;
        let tables = pqc_tables(&results);
        let summary = tables
            .iter()
            .find(|table| field(table, "HNDL Risk").is_some())
            .unwrap();
        let unknown = Some("Unknown (key exchange groups not measured)");
        assert_eq!(field(summary, "HNDL Risk"), unknown);
        assert_eq!(field(summary, "Quantum-Vulnerable Only"), unknown);
        assert_eq!(field(summary, "PQ-Safe Groups"), unknown);

        // Measured quantum-vulnerable-only groups keep their verdicts.
        let readiness = results
            .advanced
            .as_mut()
            .unwrap()
            .pqc_readiness
            .as_mut()
            .unwrap();
        readiness.quantum_vulnerable_only = true;
        readiness.hndl_risk = true;
        let tables = pqc_tables(&results);
        let summary = tables
            .iter()
            .find(|table| field(table, "HNDL Risk").is_some())
            .unwrap();
        assert_eq!(field(summary, "HNDL Risk"), Some("Yes"));
        assert_eq!(field(summary, "PQ-Safe Groups"), Some("None"));
    }

    #[test]
    fn readiness_summary_and_projection_fields() {
        let tables = pqc_tables(&full_pqc_results());
        let summary = &tables[1];
        assert!(summary.key_value);
        assert_eq!(field(summary, "Score"), Some("70/100"));
        assert_eq!(field(summary, "Level"), Some("Hybrid"));
        assert_eq!(field(summary, "HNDL Risk"), Some("Yes"));
        assert_eq!(field(summary, "Quantum-Vulnerable Only"), Some("No"));
        assert_eq!(field(summary, "PQ-Safe Groups"), Some("X25519MLKEM768"));
        assert_eq!(
            field(summary, "ClientHello Tolerance"),
            Some("tolerant (accepted)")
        );

        assert_eq!(field(summary, "ClientHello per Address"), None);
        assert_eq!(
            field(summary, "Negotiated Group"),
            Some(
                "X25519MLKEM768 (post-quantum: Yes, HelloRetryRequest: No; ServerHello to openssl-3.5-default)"
            )
        );
        assert_eq!(
            field(summary, "Server Group Preference"),
            Some(
                "Follows the client (the server accepts X25519MLKEM768 but negotiated x25519 for a client listing x25519 first)"
            )
        );

        let roadmap = &tables[3];
        assert_eq!(
            roadmap.headers,
            vec!["Phase", "Priority", "Step", "Timeline", "Action"]
        );
        assert_eq!(
            roadmap.rows[0],
            vec![
                "2",
                "HIGH",
                "Deploy X25519MLKEM768 hybrid key exchange",
                "0-6 months",
                "Configure X25519MLKEM768 as preferred key share",
            ]
        );

        let probes = &tables[4];
        assert_eq!(probes.headers[0], "Address");
        assert_eq!(probes.rows[0][0], "192.0.2.1:443");
        assert_eq!(probes.rows[0][5], "N/A");
        assert_eq!(probes.rows[1][5], "decode_error");
        assert_eq!(probes.rows[1][6], "N/A");

        let chain = &tables[5];
        assert_eq!(
            field(chain, "Certificate Chain"),
            Some("2400 B -> 11000 B (+358.3%)")
        );
        assert_eq!(
            field(chain, "CertificateVerify Signature"),
            Some("72 B -> 2420 B")
        );
        assert_eq!(
            field(chain, "TLS 1.3 Authentication Data"),
            Some("2500 B -> 13500 B (+440.0%)")
        );
        assert_eq!(field(chain, "Leaf Already PQC"), Some("No"));
        assert_eq!(
            tables[6].rows[0][1..],
            ["ECDSA P-256", "ML-DSA-44", "ML-DSA-65", "1200", "5600"]
        );
        assert_eq!(
            tables[7].rows[0],
            vec![
                "TCP initial congestion window",
                "14600",
                "No",
                "Yes",
                "RFC 6928"
            ]
        );

        let dnssec = &tables[8];
        assert_eq!(field(dnssec, "Status"), Some("signed"));
        assert_eq!(field(dnssec, "Validation"), Some("secure"));
        assert_eq!(field(dnssec, "Algorithms"), Some("ECDSAP256SHA256 (13)"));
        assert_eq!(field(dnssec, "Quantum-Vulnerable Signatures"), Some("Yes"));
        assert_eq!(field(dnssec, "Error"), None);
    }

    #[test]
    fn sparse_readiness_omits_unmeasured_subsections() {
        let mut results = full_pqc_results();
        results.host_discovery = None;
        let advanced = results.advanced.as_mut().unwrap();
        advanced.key_exchange_groups = None;
        let readiness = advanced.pqc_readiness.as_mut().unwrap();
        readiness.pq_safe_groups.clear();
        readiness.recommendations.clear();
        readiness.chain_size_projection = None;
        readiness.client_hello_tolerance = None;
        readiness.dnssec = None;
        readiness.negotiated_group = None;
        readiness.server_group_preference = None;
        readiness.migration_roadmap = None;
        let tables = pqc_tables(&results);
        assert_eq!(titles(&tables), vec!["Post-Quantum Readiness"]);
        assert_eq!(
            field(&tables[0], "PQ-Safe Groups"),
            Some("Unknown (key exchange groups not measured)")
        );
        assert_eq!(field(&tables[0], "ClientHello Tolerance"), None);
    }

    #[test]
    fn empty_probe_certificate_and_threshold_lists_are_absent() {
        let tolerance = PqClientHelloToleranceResult {
            verdict: ClientHelloToleranceVerdict::Inconclusive,
            probes: Vec::new(),
            details: String::new(),
            address: None,
            addresses: Vec::new(),
        };
        assert!(client_hello_table(&tolerance).is_none());

        let mut projection = projection();
        projection.certificates.clear();
        projection.thresholds.clear();
        projection.current_certificate_verify_signature_bytes = None;
        let tables = chain_projection_tables(&projection);
        assert_eq!(tables.len(), 1);
        assert_eq!(
            field(&tables[0], "CertificateVerify Signature"),
            Some("unknown B -> 2420 B")
        );
    }

    #[test]
    fn inconclusive_dnssec_reports_error_and_unknowns() {
        let assessment = DnssecAssessment {
            zone: None,
            status: DnssecStatus::Inconclusive,
            validation: DnssecValidation::NotPerformed,
            algorithms: Vec::new(),
            quantum_vulnerable: None,
            legacy_sha1: true,
            findings: Vec::new(),
            error: Some("dns_lookup_failed".to_string()),
            ..dnssec()
        };
        let table = dnssec_table(&assessment);
        assert_eq!(field(&table, "Zone"), Some("N/A"));
        assert_eq!(field(&table, "Algorithms"), Some("None"));
        assert_eq!(field(&table, "Quantum-Vulnerable Signatures"), Some("N/A"));
        assert_eq!(field(&table, "Legacy SHA-1"), Some("Yes"));
        assert_eq!(field(&table, "Findings"), Some("None"));
        assert_eq!(field(&table, "Error"), Some("dns_lookup_failed"));
    }

    #[test]
    fn host_discovery_summary_sources_and_hosts() {
        let tables = host_discovery_tables(&discovery());
        let summary = &tables[0];
        assert_eq!(field(summary, "Hosts Checked"), Some("2"));
        assert_eq!(field(summary, "Truncated"), Some("No"));
        assert_eq!(
            field(summary, "Sources"),
            Some("ct: 2 names (ok); mx: 0 names (unavailable: dns_lookup_failed)")
        );
        assert_eq!(
            field(summary, "CT Services"),
            Some("ct_crtsh: 0 names (unavailable: http_error); ct_certspotter: 2 names (ok)")
        );
        let hosts = &tables[1];
        assert_eq!(
            hosts.rows[0],
            vec![
                "www.example.com",
                "192.0.2.1",
                "yes",
                "X25519MLKEM768",
                "ct; san"
            ]
        );
        assert_eq!(
            hosts.rows[1],
            vec!["mail.example.com", "192.0.2.2", "unreachable", "N/A", "N/A"]
        );

        let mut empty = discovery();
        empty.hosts.clear();
        empty.sources.clear();
        empty.ct_providers.clear();
        let tables = host_discovery_tables(&empty);
        assert_eq!(tables.len(), 1);
        assert_eq!(field(&tables[0], "Sources"), Some("None"));
        assert_eq!(field(&tables[0], "CT Services"), Some("None"));
    }
    #[test]
    fn merged_client_hello_result_lists_every_address() {
        let mut results = full_pqc_results();
        let readiness = results
            .advanced
            .as_mut()
            .unwrap()
            .pqc_readiness
            .as_mut()
            .unwrap();
        let single = readiness.client_hello_tolerance.take().unwrap();
        let mut second = single.clone();
        second.address = None;
        second.verdict = ClientHelloToleranceVerdict::Intolerant;
        second.probes.truncate(1);
        readiness.client_hello_tolerance = Some(PqClientHelloToleranceResult {
            verdict: ClientHelloToleranceVerdict::Intolerant,
            probes: Vec::new(),
            details: "1 of 2 addresses refused".to_string(),
            address: None,
            addresses: vec![single, second],
        });
        let tables = pqc_tables(&results);
        assert_eq!(
            field(&tables[1], "ClientHello per Address"),
            Some("192.0.2.1:443 tolerant; unresolved address intolerant")
        );
        let probes = &tables[4];
        let addresses: Vec<&str> = probes.rows.iter().map(|row| row[0].as_str()).collect();
        assert_eq!(
            addresses,
            vec!["192.0.2.1:443", "192.0.2.1:443", "unresolved address"]
        );
    }
    #[test]
    fn failed_negotiation_reports_none_unknown_and_detail() {
        let negotiation = GroupNegotiationResult {
            client_profile: "openssl-3.5-default".to_string(),
            client_profile_description: String::new(),
            outcome: HelloProbeOutcome::Timeout,
            negotiated_group: None,
            post_quantum: None,
            hello_retry: true,
            detail: Some("read timed out".to_string()),
            ..Default::default()
        };
        assert_eq!(
            negotiation_summary(&negotiation),
            "none (post-quantum: Unknown, HelloRetryRequest: Yes; no response (timeout) to openssl-3.5-default: read timed out)"
        );
    }
}
