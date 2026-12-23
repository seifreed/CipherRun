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
    tables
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
}
