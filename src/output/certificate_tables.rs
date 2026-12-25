// Certificate validation tables shared by the HTML and CSV reports.
//
// The terminal and JSON reports list every certificate validation issue
// (self-signed, expiring, weak key, ...) and the per-platform trust result;
// these tables give the file reports the same facts, so a certificate that
// grades T does not read as merely "Valid: false" there.

use super::pqc_tables::ReportTable;
use crate::certificates::trust_stores::TrustStore;
use crate::scanner::ScanResults;

/// The certificate issue and platform trust tables, when the certificate
/// phase produced them.
pub(crate) fn certificate_validation_tables(results: &ScanResults) -> Vec<ReportTable> {
    let Some(certificate) = &results.certificate_chain else {
        return Vec::new();
    };
    let validation = &certificate.validation;
    let mut tables = Vec::new();
    if !validation.issues.is_empty() {
        tables.push(ReportTable {
            title: "Certificate Issues",
            subsection: false,
            key_value: false,
            headers: vec!["Severity", "Issue", "Description"],
            rows: validation
                .issues
                .iter()
                .map(|issue| {
                    vec![
                        format!("{:?}", issue.severity),
                        format!("{:?}", issue.issue_type),
                        issue.description.clone(),
                    ]
                })
                .collect(),
        });
    }
    if let Some(trust) = &validation.platform_trust {
        tables.push(ReportTable {
            title: "Platform Trust",
            subsection: false,
            key_value: false,
            headers: vec!["Platform", "Trusted", "Details"],
            rows: TrustStore::all()
                .iter()
                .filter_map(|store| trust.platform_status.get(store))
                .map(|status| {
                    let details = match (&status.trusted_root, status.trusted) {
                        (Some(root), true) => root.clone(),
                        _ => status.message.clone(),
                    };
                    vec![
                        status.platform.name().to_string(),
                        if status.trusted { "Yes" } else { "No" }.to_string(),
                        details,
                    ]
                })
                .collect(),
        });
    }
    if !results.additional_certificate_chains.is_empty() {
        tables.push(ReportTable {
            title: "Additional Certificates",
            subsection: false,
            key_value: false,
            headers: vec![
                "Key Type",
                "Subject",
                "Issuer",
                "Valid To",
                "Key",
                "Signature Algorithm",
                "Fingerprint SHA256",
                "Valid",
                "Issues",
            ],
            rows: results
                .additional_certificate_chains
                .iter()
                .map(additional_certificate_row)
                .collect(),
        });
    }
    tables
}

/// One chain served for another key type: its leaf and validation verdict.
fn additional_certificate_row(chain: &crate::scanner::KeyTypeCertificateChain) -> Vec<String> {
    let leaf = chain.analysis.chain.leaf().cloned().unwrap_or_default();
    let validation = &chain.analysis.validation;
    let key = match leaf.public_key_size {
        Some(bits) => format!("{} {bits} bits", leaf.public_key_algorithm),
        None => leaf.public_key_algorithm.clone(),
    };
    vec![
        chain.key_type.clone(),
        leaf.subject,
        leaf.issuer,
        leaf.not_after,
        key,
        leaf.signature_algorithm,
        leaf.fingerprint_sha256.unwrap_or_else(|| "N/A".to_string()),
        if validation.valid { "Yes" } else { "No" }.to_string(),
        validation
            .issues
            .iter()
            .map(|issue| issue.description.as_str())
            .collect::<Vec<_>>()
            .join("; "),
    ]
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::trust_stores::{
        PlatformTrustStatus, TrustValidationResult, ValidationDetails,
    };
    use crate::certificates::validator::{
        IssueSeverity, IssueType, ValidationIssue, ValidationResult,
    };
    use crate::scanner::CertificateAnalysisResult;
    use std::collections::BTreeMap;

    fn platform(store: TrustStore, trusted: bool) -> PlatformTrustStatus {
        PlatformTrustStatus {
            platform: store,
            trusted,
            trusted_root: trusted.then(|| "CN=Root CA".to_string()),
            message: format!("not trusted by {}", store.name()),
            details: ValidationDetails {
                chain_verified: trusted,
                root_in_store: trusted,
                signatures_valid: trusted,
                trust_anchor: None,
            },
        }
    }

    /// A self-signed leaf: two issues, trusted by Apple only.
    pub(crate) fn untrusted_certificate_results() -> ScanResults {
        let mut platform_status = BTreeMap::new();
        platform_status.insert(TrustStore::Windows, platform(TrustStore::Windows, false));
        platform_status.insert(TrustStore::Apple, platform(TrustStore::Apple, true));
        ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(CertificateAnalysisResult {
                chain: CertificateChain {
                    certificates: vec![CertificateInfo::default()],
                    chain_length: 1,
                    chain_size_bytes: 0,
                },
                validation: ValidationResult {
                    verified_path: None,
                    valid: false,
                    issues: vec![
                        ValidationIssue {
                            severity: IssueSeverity::Critical,
                            issue_type: IssueType::SelfSigned,
                            description: "Certificate is self-signed".to_string(),
                        },
                        ValidationIssue {
                            severity: IssueSeverity::Medium,
                            issue_type: IssueType::ExpiringSoon,
                            description: "Certificate expires soon (29 days remaining)".to_string(),
                        },
                    ],
                    trust_chain_valid: false,
                    hostname_match: true,
                    not_expired: true,
                    signature_valid: true,
                    trusted_ca: None,
                    platform_trust: Some(TrustValidationResult {
                        platform_status,
                        overall_trusted: true,
                        trusted_count: 1,
                        total_platforms: 2,
                        per_certificate: Vec::new(),
                    }),
                },
                revocation: None,
                sct_delivery: None,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn tables_list_every_issue_and_platform_in_trust_store_order() {
        let tables = certificate_validation_tables(&untrusted_certificate_results());
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].title, "Certificate Issues");
        assert_eq!(
            tables[0].rows,
            [
                ["Critical", "SelfSigned", "Certificate is self-signed"],
                [
                    "Medium",
                    "ExpiringSoon",
                    "Certificate expires soon (29 days remaining)"
                ],
            ]
        );
        assert_eq!(tables[1].title, "Platform Trust");
        assert_eq!(
            tables[1].rows,
            [
                ["Apple", "Yes", "CN=Root CA"],
                [
                    "Microsoft Windows",
                    "No",
                    "not trusted by Microsoft Windows"
                ],
            ]
        );
    }

    #[test]
    fn no_tables_without_issues_platform_trust_or_certificate() {
        assert!(certificate_validation_tables(&ScanResults::default()).is_empty());
        let mut results = untrusted_certificate_results();
        let validation = &mut results
            .certificate_chain
            .as_mut()
            .expect("certificate")
            .validation;
        validation.issues.clear();
        validation.platform_trust = None;
        assert!(certificate_validation_tables(&results).is_empty());
    }

    #[test]
    fn chains_of_other_key_types_get_a_row_each() {
        let mut results = untrusted_certificate_results();
        let mut rsa = results.certificate_chain.clone().expect("certificate");
        rsa.chain.certificates[0] = CertificateInfo {
            subject: "CN=rsa.example".to_string(),
            issuer: "CN=CA".to_string(),
            not_after: "2030-01-01".to_string(),
            public_key_algorithm: "rsaEncryption".to_string(),
            public_key_size: Some(1024),
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            fingerprint_sha256: Some("AA:BB".to_string()),
            ..Default::default()
        };
        let mut eddsa = rsa.clone();
        eddsa.chain.certificates[0].public_key_algorithm = "ed25519".to_string();
        eddsa.chain.certificates[0].public_key_size = None;
        eddsa.chain.certificates[0].fingerprint_sha256 = None;
        eddsa.validation.valid = true;
        eddsa.validation.issues.clear();
        results.additional_certificate_chains = vec![
            crate::scanner::KeyTypeCertificateChain {
                key_type: "RSA".to_string(),
                analysis: rsa,
            },
            crate::scanner::KeyTypeCertificateChain {
                key_type: "EdDSA".to_string(),
                analysis: eddsa,
            },
        ];
        let tables = certificate_validation_tables(&results);
        let table = tables
            .iter()
            .find(|table| table.title == "Additional Certificates")
            .expect("additional certificates table");
        assert_eq!(
            table.rows[0],
            [
                "RSA",
                "CN=rsa.example",
                "CN=CA",
                "2030-01-01",
                "rsaEncryption 1024 bits",
                "sha256WithRSAEncryption",
                "AA:BB",
                "No",
                "Certificate is self-signed; Certificate expires soon (29 days remaining)"
            ]
        );
        assert_eq!(table.rows[1][4], "ed25519");
        assert_eq!(table.rows[1][6], "N/A");
        assert_eq!(table.rows[1][7], "Yes");
    }
}
