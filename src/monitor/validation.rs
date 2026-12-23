// Certificate validation of the chain each monitored address serves.

use crate::Result;
use crate::certificates::aia::{IssuerFetcher, complete_and_revalidate};
use crate::certificates::parser::{CertificateChain, CertificateInfo};
use crate::certificates::validator::{
    CertificateValidator, IssueSeverity, IssueType, ValidationResult,
};
use std::path::PathBuf;

/// The leaf one address served and the reasons clients reject its chain.
#[derive(Debug, Clone)]
pub(crate) struct ServedCertificate {
    pub(crate) leaf: CertificateInfo,
    /// Empty when clients accept the chain.
    pub(crate) validation_problems: Vec<String>,
}

#[cfg(test)]
impl ServedCertificate {
    /// A leaf whose chain clients accept.
    pub(crate) fn accepted(leaf: CertificateInfo) -> Self {
        Self {
            leaf,
            validation_problems: Vec::new(),
        }
    }
}

/// Trust settings of the monitor's certificate validation.
#[derive(Debug, Clone, Default)]
pub struct MonitorValidation {
    /// `--add-ca`: extra trust anchors (a PEM/DER file or a directory), for
    /// hosts issued by a private CA.
    pub additional_ca: Option<PathBuf>,
}

impl MonitorValidation {
    /// The scanner's validator for `hostname`, with the platform trust
    /// stores and the `--add-ca` anchors.
    pub(crate) fn validator(&self, hostname: &str) -> Result<CertificateValidator> {
        match &self.additional_ca {
            Some(path) => CertificateValidator::with_platform_trust_and_additional_ca(
                hostname.to_string(),
                path,
            )
            .map_err(|error| crate::TlsError::InvalidInput {
                message: format!("Invalid additional CA path '{}': {error}", path.display()),
            }),
            None => CertificateValidator::with_platform_trust(hostname.to_string()),
        }
    }
}

/// Validate a served chain as a scan does (trust, hostname, signatures, key
/// sizes, EKU, name constraints, validity), completing an untrusted chain
/// through AIA first as browsers and SSL Labs do.
pub(crate) async fn validate_served_chain(
    validator: &CertificateValidator,
    chain: CertificateChain,
    fetcher: &dyn IssuerFetcher,
) -> Result<ServedCertificate> {
    let leaf = crate::certificates::parser::leaf_certificate_from_chain(chain.clone())?;
    let mut validation = validator.validate_chain(&chain)?;
    if !validation.trust_chain_valid {
        complete_and_revalidate(validator, &chain, &mut validation, fetcher).await?;
    }
    let validation_problems = rejection_reasons(validator, &leaf, &validation);
    Ok(ServedCertificate {
        leaf,
        validation_problems,
    })
}

/// The High and Critical issues of a validation: the ones that make clients
/// reject the certificate. The leaf's own expiry is left to the expiry
/// alert, which has its own bands and severity.
fn rejection_reasons(
    validator: &CertificateValidator,
    leaf: &CertificateInfo,
    validation: &ValidationResult,
) -> Vec<String> {
    let mut leaf_expiry = Vec::new();
    validator.check_expiration(leaf, &mut leaf_expiry);
    validation
        .issues
        .iter()
        .filter(|issue| {
            matches!(
                issue.severity,
                IssueSeverity::Critical | IssueSeverity::High
            )
        })
        .filter(|issue| {
            !(issue.issue_type == IssueType::Expired
                && leaf_expiry
                    .iter()
                    .any(|own| own.description == issue.description))
        })
        .map(|issue| issue.description.clone())
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::aia::tests::hierarchy;
    use crate::certificates::parser::CertificateParser;
    use rcgen::{CertificateParams, KeyPair};

    struct NoIssuers;

    #[async_trait::async_trait]
    impl IssuerFetcher for NoIssuers {
        async fn fetch(&self, _url: &str) -> Result<Vec<CertificateInfo>> {
            Err(crate::TlsError::Other("no AIA in tests".to_string()))
        }
    }

    /// Serves the issuer of an AIA-pointing chain.
    struct Issuers(Vec<CertificateInfo>);

    #[async_trait::async_trait]
    impl IssuerFetcher for Issuers {
        async fn fetch(&self, _url: &str) -> Result<Vec<CertificateInfo>> {
            Ok(self.0.clone())
        }
    }

    fn chain(certificates: Vec<CertificateInfo>) -> CertificateChain {
        CertificateChain {
            chain_length: certificates.len(),
            chain_size_bytes: certificates.iter().map(|c| c.der_bytes.len()).sum(),
            certificates,
        }
    }

    fn self_signed(name: &str, expired: bool) -> CertificateInfo {
        let mut params = CertificateParams::new(vec![name.to_string()]).expect("params");
        if expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let key = KeyPair::generate().expect("key");
        let der = params
            .self_signed(&key)
            .expect("certificate")
            .der()
            .to_vec();
        CertificateParser::parse_certificate(&der).expect("parse")
    }

    fn root_file(root: &CertificateInfo) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(file.path(), &root.der_bytes).expect("write root");
        file
    }

    #[tokio::test]
    async fn a_self_signed_certificate_is_rejected() {
        let validator = MonitorValidation::default()
            .validator("example.com")
            .expect("validator");
        let served = validate_served_chain(
            &validator,
            chain(vec![self_signed("example.com", false)]),
            &NoIssuers,
        )
        .await
        .expect("validated");
        assert!(!served.validation_problems.is_empty());
        assert_eq!(served.leaf.subject, served.leaf.issuer);
    }

    #[tokio::test]
    async fn a_chain_to_an_added_ca_is_accepted_and_a_wrong_name_is_not() {
        let certs = hierarchy(0);
        let root = root_file(&certs[0]);
        let settings = MonitorValidation {
            additional_ca: Some(root.path().to_path_buf()),
        };
        let presented = chain(vec![certs[1].clone(), certs[0].clone()]);

        let accepted = validate_served_chain(
            &settings.validator("example.com").expect("validator"),
            presented.clone(),
            &NoIssuers,
        )
        .await
        .expect("validated");
        assert!(
            accepted.validation_problems.is_empty(),
            "{:?}",
            accepted.validation_problems
        );

        let mismatch = validate_served_chain(
            &settings.validator("other.example").expect("validator"),
            presented,
            &NoIssuers,
        )
        .await
        .expect("validated");
        assert!(
            mismatch
                .validation_problems
                .iter()
                .any(|problem| problem.to_lowercase().contains("hostname")),
            "{:?}",
            mismatch.validation_problems
        );
    }

    #[tokio::test]
    async fn an_incomplete_chain_is_completed_through_aia() {
        let certs = hierarchy(1);
        let root = root_file(&certs[0]);
        let validator = MonitorValidation {
            additional_ca: Some(root.path().to_path_buf()),
        }
        .validator("example.com")
        .expect("validator");
        // The server sends only the leaf; its intermediate comes from AIA.
        let served = validate_served_chain(
            &validator,
            chain(vec![certs[2].clone()]),
            &Issuers(vec![certs[1].clone()]),
        )
        .await
        .expect("validated");
        assert!(
            served.validation_problems.is_empty(),
            "{:?}",
            served.validation_problems
        );
    }

    #[test]
    fn the_leaf_expiry_is_left_to_the_expiry_alert() {
        let certs = hierarchy(0);
        let root = root_file(&certs[0]);
        let validator = MonitorValidation {
            additional_ca: Some(root.path().to_path_buf()),
        }
        .validator("example.com")
        .expect("validator");
        let expired = self_signed("example.com", true);
        let mut validation = validator
            .validate_chain(&chain(vec![expired.clone()]))
            .expect("validation");
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::Expired)
        );
        // An expired intermediate is still a reason.
        validation
            .issues
            .push(crate::certificates::validator::ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::Expired,
                description: "Intermediate CA certificate 'X' has expired".to_string(),
            });
        let reasons = rejection_reasons(&validator, &expired, &validation);
        assert!(
            !reasons
                .iter()
                .any(|reason| reason.starts_with("Certificate expired"))
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason.starts_with("Intermediate"))
        );
    }

    #[test]
    fn an_unreadable_added_ca_is_an_input_error() {
        let Err(error) = (MonitorValidation {
            additional_ca: Some(PathBuf::from("/nonexistent/cipherrun-monitor-ca.pem")),
        })
        .validator("example.com") else {
            panic!("a missing CA file must be rejected");
        };
        assert!(
            matches!(&error, crate::TlsError::InvalidInput { message } if message.contains("Invalid additional CA path")),
            "{error}"
        );
    }
}
