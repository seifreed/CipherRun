//! Critical extensions a client does not process (RFC 5280 §4.2).
//!
//! "A certificate-using system MUST reject the certificate if it encounters a
//! critical extension it does not recognize or a critical extension that
//! contains information that it cannot process." Chrome (BoringSSL
//! `VerifyNoUnconsumedCriticalExtensions`, `kUnconsumedCriticalExtension`)
//! rejects the leaf and every intermediate carrying a critical extension
//! outside the set it processes, and so do Firefox, Apple and OpenSSL
//! ("unhandled critical extension").

use super::*;
use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};

/// Extensions BoringSSL processes when they are critical: basicConstraints,
/// keyUsage, extendedKeyUsage, nameConstraints, subjectAltName,
/// policyMappings, policyConstraints, inhibitAnyPolicy (certificatePolicies
/// and Microsoft application policies are handled separately).
const HANDLED: &[&str] = &[
    "2.5.29.19",
    "2.5.29.15",
    "2.5.29.37",
    "2.5.29.30",
    "2.5.29.17",
    "2.5.29.33",
    "2.5.29.36",
    "2.5.29.54",
];

/// certificatePolicies: handled when it parses.
const CERTIFICATE_POLICIES: &str = "2.5.29.32";

/// Microsoft application policies: ignored when the certificate has an
/// extendedKeyUsage, which carries the same information.
const MS_APPLICATION_POLICIES: &str = "1.3.6.1.4.1.311.21.10";

/// The OIDs of the critical extensions of `der` a client does not process,
/// or the parse error when the certificate cannot be read (empty DER has
/// no extensions to judge).
fn unhandled_critical_extensions(der: &[u8]) -> std::result::Result<Vec<String>, String> {
    if der.is_empty() {
        return Ok(Vec::new());
    }
    let (_, certificate) = X509Certificate::from_der(der).map_err(|error| error.to_string())?;
    let extensions = certificate.extensions();
    let has_eku = extensions
        .iter()
        .any(|extension| extension.oid.to_id_string() == "2.5.29.37");
    Ok(extensions
        .iter()
        .filter(|extension| extension.critical)
        .map(|extension| (extension.oid.to_id_string(), extension))
        .filter(|(oid, extension)| {
            !(HANDLED.contains(&oid.as_str())
                || (oid == CERTIFICATE_POLICIES
                    && matches!(
                        extension.parsed_extension(),
                        ParsedExtension::CertificatePolicies(_)
                    ))
                || (oid == MS_APPLICATION_POLICIES && has_eku))
        })
        .map(|(oid, _)| oid)
        .collect())
}

impl CertificateValidator {
    /// Reject the leaf and every intermediate on the path that carries a
    /// critical extension clients do not process (self-issued roots are not
    /// checked, as for EKU chaining). Returns `false`, with a Critical
    /// `UntrustedCA` issue per certificate, when one does.
    pub(crate) fn check_critical_extensions(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let mut valid = true;
        let path = chain
            .leaf()
            .into_iter()
            .chain(self.path_certificates_above_leaf(chain));
        for cert in path {
            let problem = match unhandled_critical_extensions(&cert.der_bytes) {
                Ok(oids) if oids.is_empty() => continue,
                Ok(oids) => format!("unrecognized critical extension {}", oids.join(", ")),
                Err(error) => format!("its extensions are unreadable ({error})"),
            };
            issues.push(ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::UntrustedCA,
                description: format!(
                    "Chain invalid: '{}' has an {problem}, which clients must reject (RFC 5280 §4.2)",
                    cert.subject
                ),
            });
            valid = false;
        }
        valid
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::CertificateParser;
    use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair};

    /// A CA and the leaf it issues for `localhost`, each with `extensions`
    /// added to it as selected, anchored as an additional CA, and the
    /// validator's verdict on that path.
    fn verdict(
        ca_extensions: Vec<CustomExtension>,
        leaf_extensions: Vec<CustomExtension>,
    ) -> (bool, Vec<ValidationIssue>) {
        let mut root_params = CertificateParams::new(Vec::<String>::new()).expect("root params");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Lab Root");
        let root_key = KeyPair::generate().expect("root key");
        let root = root_params.self_signed(&root_key).expect("root");
        let root_issuer = rcgen::Issuer::new(root_params, root_key);

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Lab Intermediate");
        ca_params.custom_extensions = ca_extensions;
        let ca_key = KeyPair::generate().expect("CA key");
        let ca = ca_params.signed_by(&ca_key, &root_issuer).expect("CA");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut leaf_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
        leaf_params.custom_extensions = leaf_extensions;
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf");
        let chain = CertificateChain {
            certificates: vec![
                CertificateParser::parse_certificate(leaf.der()).expect("leaf parses"),
                CertificateParser::parse_certificate(ca.der()).expect("CA parses"),
            ],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut validator = CertificateValidator::new("localhost".to_string());
        validator.additional_ca_entries.push(AdditionalCaEntry {
            source: "lab".to_string(),
            subject: "CN=Lab Root".to_string(),
            der: root.der().to_vec(),
        });
        let result = validator.validate_chain(&chain).expect("validation runs");
        (result.trust_chain_valid && result.valid, result.issues)
    }

    fn critical(oid: &[u64]) -> CustomExtension {
        let mut extension = CustomExtension::from_oid_content(oid, vec![0x05, 0x00]);
        extension.set_criticality(true);
        extension
    }

    #[test]
    fn a_chain_without_unknown_critical_extensions_is_trusted() {
        let (valid, issues) = verdict(
            Vec::new(),
            vec![CustomExtension::from_oid_content(
                &[1, 2, 3, 4, 5],
                vec![0x05, 0x00],
            )],
        );
        assert!(valid, "{issues:?}");
    }

    #[test]
    fn an_unknown_critical_extension_on_the_leaf_breaks_the_chain() {
        let (valid, issues) = verdict(Vec::new(), vec![critical(&[1, 2, 3, 4, 5])]);
        assert!(!valid);
        let issue = issues
            .iter()
            .find(|issue| issue.description.contains("1.2.3.4.5"))
            .expect("critical extension issue");
        assert_eq!(issue.issue_type, IssueType::UntrustedCA);
        assert_eq!(issue.severity, IssueSeverity::Critical);
        // The path reaches its anchor, so no issuer is missing.
        assert!(
            !issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::ChainIncomplete),
            "{issues:?}"
        );
    }

    #[test]
    fn an_unknown_critical_extension_on_an_intermediate_breaks_the_chain() {
        let (valid, issues) = verdict(vec![critical(&[1, 2, 3, 4, 6])], Vec::new());
        assert!(!valid);
        assert!(
            issues
                .iter()
                .any(|issue| issue.description.contains("'CN=Lab Intermediate'")
                    && issue.description.contains("1.2.3.4.6"))
        );
    }

    #[test]
    fn microsoft_application_policies_are_ignored_only_beside_an_eku() {
        let ms_policies = || critical(&[1, 3, 6, 1, 4, 1, 311, 21, 10]);
        // The rcgen leaf has no EKU, so the policies extension is unhandled.
        let (valid, _) = verdict(Vec::new(), vec![ms_policies()]);
        assert!(!valid);
        let der = {
            let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            params.custom_extensions = vec![ms_policies()];
            params
                .self_signed(&KeyPair::generate().expect("key"))
                .expect("cert")
                .der()
                .to_vec()
        };
        assert_eq!(unhandled_critical_extensions(&der), Ok(Vec::new()));
    }

    #[test]
    fn critical_certificate_policies_count_as_handled_only_when_they_parse() {
        let policies = |content: Vec<u8>| {
            let mut extension = CustomExtension::from_oid_content(&[2, 5, 29, 32], content);
            extension.set_criticality(true);
            let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
            params.custom_extensions = vec![extension];
            params
                .self_signed(&KeyPair::generate().expect("key"))
                .expect("cert")
                .der()
                .to_vec()
        };
        // SEQUENCE { SEQUENCE { OID 2.23.140.1.2.1 } } (CA/B domain validated)
        let valid = vec![
            0x30, 0x0a, 0x30, 0x08, 0x06, 0x06, 0x67, 0x81, 0x0c, 0x01, 0x02, 0x01,
        ];
        assert_eq!(
            unhandled_critical_extensions(&policies(valid)),
            Ok(Vec::new())
        );
        assert_eq!(
            unhandled_critical_extensions(&policies(vec![0x05, 0x00])),
            Ok(vec!["2.5.29.32".to_string()])
        );
    }

    #[test]
    fn unreadable_certificates_fail_closed_and_empty_der_is_skipped() {
        assert_eq!(unhandled_critical_extensions(&[]), Ok(Vec::new()));
        assert!(unhandled_critical_extensions(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
        let mut leaf = test_support::base_cert(String::new(), String::new());
        leaf.der_bytes = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        let chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();
        let validator = CertificateValidator::new("example.com".to_string());
        assert!(!validator.check_critical_extensions(&chain, &mut issues));
        assert!(issues[0].description.contains("unreadable"));
    }
}
