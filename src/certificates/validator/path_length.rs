//! basicConstraints pathLenConstraint (RFC 5280 §4.2.1.9, §6.1.4 (l)/(m)).
//!
//! A CA's pathLenConstraint is "the maximum number of non-self-issued
//! intermediate certificates that may follow this certificate in a valid
//! certification path"; the leaf does not count. Chrome (BoringSSL
//! `kMaxPathLengthViolated`), Firefox, Apple and OpenSSL ("path length
//! constraint exceeded") reject a path that breaks it.

use super::*;
use x509_parser::prelude::{FromDer, X509Certificate};

/// The pathLenConstraint of the CA certificate `der`, `None` without one
/// (or without DER), or the parse error.
fn path_len_constraint(der: &[u8]) -> std::result::Result<Option<u32>, String> {
    if der.is_empty() {
        return Ok(None);
    }
    let (_, certificate) = X509Certificate::from_der(der).map_err(|error| error.to_string())?;
    let constraints = certificate
        .basic_constraints()
        .map_err(|error| error.to_string())?;
    Ok(constraints.and_then(|extension| extension.value.path_len_constraint))
}

impl CertificateValidator {
    /// Check every CA above the leaf on the issuance path against its
    /// pathLenConstraint: the non-self-issued intermediates between it and
    /// the leaf may not outnumber it. Returns `false`, with a Critical
    /// `UntrustedCA` issue, for each CA whose constraint is exceeded or
    /// unreadable.
    pub(crate) fn check_path_length(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let mut valid = true;
        // Non-self-issued intermediates seen so far between the leaf and
        // the CA being checked.
        let mut below = 0u32;
        for ca in chain.certificates.iter().skip(1) {
            let problem = match path_len_constraint(&ca.der_bytes) {
                Ok(Some(limit)) if below > limit => Some(format!(
                    "its pathLenConstraint of {limit} allows {limit} intermediate CA certificate(s) below it, but the path has {below}"
                )),
                Ok(_) => None,
                Err(error) => Some(format!("its basicConstraints are unreadable ({error})")),
            };
            if let Some(problem) = problem {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Chain invalid: '{}' forbids this path: {problem} (RFC 5280 §4.2.1.9)",
                        ca.subject
                    ),
                });
                valid = false;
            }
            if ca.subject != ca.issuer {
                below += 1;
            }
        }
        valid
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::CertificateParser;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    fn ca_params(name: &str, constraints: BasicConstraints) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = IsCa::Ca(constraints);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params
    }

    /// Root -> one CA per entry of `intermediates` (top first) -> leaf for
    /// `localhost`, anchored at the root as an additional CA; the
    /// validator's verdict on the path the server sends (leaf first).
    fn verdict(intermediates: &[(&str, BasicConstraints)]) -> (bool, Vec<ValidationIssue>) {
        let root_key = KeyPair::generate().expect("root key");
        let root_params = ca_params("Lab Root", BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).expect("root");
        let mut issuer = rcgen::Issuer::new(root_params, root_key);
        let mut sent = Vec::new();
        for (name, constraints) in intermediates {
            let key = KeyPair::generate().expect("CA key");
            let params = ca_params(name, *constraints);
            let ca = params.signed_by(&key, &issuer).expect("CA");
            sent.push(ca.der().to_vec());
            issuer = rcgen::Issuer::new(params, key);
        }
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &issuer)
            .expect("leaf");
        sent.push(leaf.der().to_vec());
        sent.reverse();
        let certificates: Vec<_> = sent
            .iter()
            .map(|der| CertificateParser::parse_certificate(der).expect("parses"))
            .collect();
        let chain = CertificateChain {
            chain_length: certificates.len(),
            certificates,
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

    #[test]
    fn paths_within_every_path_length_constraint_are_trusted() {
        for intermediates in [
            vec![("Int", BasicConstraints::Constrained(0))],
            vec![
                ("Int", BasicConstraints::Constrained(1)),
                ("Sub", BasicConstraints::Constrained(0)),
            ],
            vec![
                ("Int", BasicConstraints::Unconstrained),
                ("Sub", BasicConstraints::Unconstrained),
            ],
        ] {
            let (valid, issues) = verdict(&intermediates);
            assert!(valid, "{intermediates:?}: {issues:?}");
        }
    }

    #[test]
    fn an_intermediate_below_a_path_length_zero_ca_breaks_the_chain() {
        let (valid, issues) = verdict(&[
            ("Int PL0", BasicConstraints::Constrained(0)),
            ("Sub", BasicConstraints::Unconstrained),
        ]);
        assert!(!valid);
        let issue = issues
            .iter()
            .find(|issue| issue.description.contains("pathLenConstraint"))
            .expect("path length issue");
        assert!(issue.description.contains("'CN=Int PL0'"), "{issue:?}");
        assert_eq!(issue.issue_type, IssueType::UntrustedCA);
        assert_eq!(issue.severity, IssueSeverity::Critical);
    }

    #[test]
    fn self_issued_certificates_do_not_count_and_unreadable_ones_fail_closed() {
        // A re-keyed CA (same subject and issuer name) below a pathlen-0 CA
        // is self-issued and does not count toward the limit.
        let mut leaf = test_support::base_cert(String::new(), String::new());
        leaf.issuer = "CN=Rekeyed".to_string();
        let mut rekeyed = test_support::base_cert(String::new(), String::new());
        rekeyed.subject = "CN=Rekeyed".to_string();
        rekeyed.issuer = "CN=Rekeyed".to_string();
        let mut top = test_support::base_cert(String::new(), String::new());
        top.subject = "CN=Top".to_string();
        let key = KeyPair::generate().expect("key");
        top.der_bytes = ca_params("Top", BasicConstraints::Constrained(0))
            .self_signed(&key)
            .expect("CA")
            .der()
            .to_vec();
        let validator = CertificateValidator::new("example.com".to_string());
        let chain = |certificates: Vec<CertificateInfo>| CertificateChain {
            chain_length: certificates.len(),
            certificates,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();
        assert!(validator.check_path_length(
            &chain(vec![leaf.clone(), rekeyed.clone(), top.clone()]),
            &mut issues
        ));
        assert!(issues.is_empty());

        let mut unreadable = top;
        unreadable.der_bytes = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        assert!(!validator.check_path_length(&chain(vec![leaf, rekeyed, unreadable]), &mut issues));
        assert!(issues[0].description.contains("unreadable"));
    }

    #[test]
    fn a_ca_whose_der_is_not_a_certificate_fails_closed() {
        let leaf = test_support::base_cert(String::new(), String::new());
        let mut garbage = test_support::base_cert(String::new(), String::new());
        garbage.subject = "CN=Garbage".to_string();
        garbage.der_bytes = b"not a certificate".to_vec();
        let chain = CertificateChain {
            chain_length: 2,
            certificates: vec![leaf, garbage],
            chain_size_bytes: 0,
        };
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();
        assert!(!validator.check_path_length(&chain, &mut issues));
        let [issue] = issues.as_slice() else {
            panic!("one issue expected: {issues:?}");
        };
        assert_eq!(issue.severity, IssueSeverity::Critical);
        assert_eq!(issue.issue_type, IssueType::UntrustedCA);
        assert!(
            issue
                .description
                .contains("'CN=Garbage' forbids this path: its basicConstraints are unreadable ("),
            "{issue:?}"
        );
    }

    #[test]
    fn a_ca_with_duplicate_basic_constraints_fails_closed() {
        // RFC 5280 §4.2: a certificate must not include more than one
        // instance of an extension. It still parses, but its
        // basicConstraints cannot be read.
        let mut params = ca_params("Duplicate", BasicConstraints::Constrained(5));
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 19],
                vec![0x30, 0x03, 0x01, 0x01, 0xFF],
            ));
        let der = params
            .self_signed(&KeyPair::generate().expect("key"))
            .expect("CA")
            .der()
            .to_vec();
        assert!(X509Certificate::from_der(&der).is_ok());
        let error = path_len_constraint(&der).expect_err("duplicate basicConstraints");
        assert!(error.to_lowercase().contains("duplicate"), "{error}");
    }
}
