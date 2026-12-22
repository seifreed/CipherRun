use super::*;

impl CertificateValidator {
    /// Every stored CA (additional CAs first, then platform stores) with the
    /// given subject. Stores may hold several certificates with one subject
    /// (re-issued or cross-signed roots), so anchor checks try all of them.
    fn store_candidates_for_subject(&self, subject: &str) -> Vec<(String, Vec<u8>)> {
        let additional = self
            .additional_ca_entries
            .iter()
            .filter(|custom_ca| custom_ca.subject == subject)
            .map(|custom_ca| {
                (
                    format!("{ADDITIONAL_CA_ANCHOR_PREFIX}{})", custom_ca.source),
                    custom_ca.der.clone(),
                )
            });
        let stored = CA_STORES
            .as_ref()
            .all_stores()
            .into_iter()
            .flat_map(|store| {
                store
                    .certificates
                    .iter()
                    .filter(|ca_cert| ca_cert.subject == subject)
                    .map(|ca_cert| (store.name.clone(), ca_cert.der.clone()))
            });
        additional.chain(stored).collect()
    }

    /// The store holding the root that the last presented certificate is a
    /// copy of, when that certificate is not self-issued but a stored root
    /// carries its name and either is byte-identical to it or verifies the
    /// certificate below it (a cross-signed root such as ISRG Root X1 issued by
    /// DST Root CA X3). Clients then anchor the path at the stored root and
    /// never use the presented copy, so its own validity period and signature
    /// algorithm do not matter. A single certificate has nothing below it that
    /// the stored root could vouch for.
    pub(crate) fn stored_root_copy_anchor(&self, chain: &CertificateChain) -> Option<String> {
        use crate::certificates::signature_verify::verify_cert_signature;

        let certs = &chain.certificates;
        let last_cert = certs.last()?;
        let child = certs.len().checked_sub(2).and_then(|idx| certs.get(idx))?;
        if last_cert.subject == last_cert.issuer || last_cert.der_bytes.is_empty() {
            return None;
        }
        self.store_candidates_for_subject(&last_cert.subject)
            .into_iter()
            .find(|(_, ca_der)| {
                *ca_der == last_cert.der_bytes
                    || matches!(verify_cert_signature(&child.der_bytes, ca_der), Ok(true))
            })
            .map(|(store_name, _)| store_name)
    }

    /// Validate trust chain against CA stores
    ///
    /// Security: This function validates the certificate chain by:
    /// 1. Finding the root CA in trusted stores by subject
    /// 2. Verifying the cryptographic signature chain
    /// 3. Checking that each certificate in the chain is signed by its issuer
    pub(crate) fn validate_trust_chain(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> (bool, Option<String>) {
        let ca_stores = CA_STORES.as_ref();

        // Cryptographic signature verification shared with trust-store validation.
        use crate::certificates::signature_verify::verify_cert_signature as verify_signature;

        let find_store_for_subject = |subject: &str| -> Option<(String, Vec<u8>)> {
            for custom_ca in &self.additional_ca_entries {
                if custom_ca.subject == subject {
                    return Some((
                        format!("{ADDITIONAL_CA_ANCHOR_PREFIX}{})", custom_ca.source),
                        custom_ca.der.clone(),
                    ));
                }
            }

            for store in ca_stores.all_stores() {
                for ca_cert in &store.certificates {
                    if ca_cert.subject == subject {
                        return Some((store.name.clone(), ca_cert.der.clone()));
                    }
                }
            }
            None
        };

        // Get root/issuer from chain
        let Some(last_cert) = chain.certificates.last() else {
            issues.push(ValidationIssue {
                severity: IssueSeverity::High,
                issue_type: IssueType::UntrustedCA,
                description: "No issuer certificate in chain".to_string(),
            });
            return (false, None);
        };

        // Check if self-signed first (single-cert chain)
        if chain.certificates.len() == 1 && last_cert.subject == last_cert.issuer {
            // Check if this self-signed cert is a known root CA
            if let Some((store_name, ca_der)) = find_store_for_subject(&last_cert.subject) {
                // DER equality is a sufficient identity check: if every byte matches the
                // trust store entry, the certificate IS the stored CA — no separate
                // signature verification needed for this path.
                if !last_cert.der_bytes.is_empty() && last_cert.der_bytes == ca_der {
                    return (true, Some(store_name));
                }
                // DER bytes unavailable for a known CA subject - add warning but try to verify
                if last_cert.der_bytes.is_empty() {
                    let strict_mode = !std::env::var("CIPHERUN_ALLOW_WEAK_CERT_VALIDATION")
                        .map(|v| v == "true" || v == "1")
                        .unwrap_or(false);
                    issues.push(ValidationIssue {
                        severity: if strict_mode {
                            IssueSeverity::Critical
                        } else {
                            IssueSeverity::Medium
                        },
                        issue_type: IssueType::UntrustedCA,
                        description: format!(
                            "Self-signed certificate subject matches known CA '{}' but DER bytes unavailable for cryptographic verification. \
                             Manual verification recommended.",
                            last_cert.subject
                        ),
                    });
                    if strict_mode {
                        return (false, None);
                    } else {
                        return (true, Some(store_name));
                    }
                }
                // Subject matches but DER is different - potential spoofing attempt
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Self-signed certificate subject matches known CA but certificate content differs: {}",
                        last_cert.subject
                    ),
                });
                return (false, None);
            }

            issues.push(ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::SelfSigned,
                description: "Certificate is self-signed and not a known root CA".to_string(),
            });
            return (false, None);
        }

        // For chains with multiple certificates, verify the entire chain:
        // 1. Each cert[i] must be signed by cert[i+1]
        // 2. The last cert must be signed by a trusted CA
        let certs = &chain.certificates;

        // Verify intermediate chain signatures (cert[i] signed by cert[i+1])
        for pair in certs.windows(2) {
            let cert = &pair[0];
            let issuer_cert = &pair[1];

            // Check issuer/subject match
            if cert.issuer != issuer_cert.subject {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::High,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Chain broken: cert '{}' issuer '{}' does not match next cert subject '{}'",
                        cert.subject, cert.issuer, issuer_cert.subject
                    ),
                });
                return (false, None);
            }

            // The issuer must be a CA certificate (basic constraints CA:TRUE).
            // Without this, a non-CA end-entity certificate legitimately issued by
            // a trusted CA could be used to sign a forged certificate and the chain
            // would still verify cryptographically — the classic basic-constraints
            // bypass (Marlinspike, 2009). Browsers reject such chains; so must we.
            if !issuer_cert.is_ca {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Chain invalid: issuer '{}' is not a CA certificate (basic constraints CA:FALSE)",
                        issuer_cert.subject
                    ),
                });
                return (false, None);
            }

            // The issuer's keyUsage, when present, must permit certificate signing
            // (RFC 5280 §4.2.1.3). A CA whose keyUsage extension omits keyCertSign
            // MUST NOT be used to verify a child certificate's signature; browsers
            // reject such chains, so a "trusted" verdict here would be a false
            // negative in the same family as the basic-constraints bypass above.
            if issuer_cert.key_usage_forbids_cert_signing() {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Chain invalid: issuer '{}' has a keyUsage extension without keyCertSign (RFC 5280 §4.2.1.3)",
                        issuer_cert.subject
                    ),
                });
                return (false, None);
            }

            // Verify cryptographic signature if DER bytes available
            if !cert.der_bytes.is_empty() && !issuer_cert.der_bytes.is_empty() {
                match verify_signature(&cert.der_bytes, &issuer_cert.der_bytes) {
                    Ok(true) => {}
                    Ok(false) => {
                        issues.push(ValidationIssue {
                            severity: IssueSeverity::Critical,
                            issue_type: IssueType::UntrustedCA,
                            description: format!(
                                "Intermediate signature verification failed: '{}' not signed by '{}'",
                                cert.subject, issuer_cert.subject
                            ),
                        });
                        return (false, None);
                    }
                    Err(error) => {
                        issues.push(ValidationIssue {
                            severity: IssueSeverity::Critical,
                            issue_type: IssueType::UntrustedCA,
                            description: format!(
                                "Intermediate signature verification error for '{}' -> '{}': {}",
                                cert.subject, issuer_cert.subject, error
                            ),
                        });
                        return (false, None);
                    }
                }
            } else {
                // DER bytes unavailable - this is a security concern
                // SECURITY: Default to strict mode for certificate validation
                // Use CIPHERUN_ALLOW_WEAK_CERT_VALIDATION=true to allow non-strict validation
                // (not recommended for production use)
                let strict_mode = !std::env::var("CIPHERUN_ALLOW_WEAK_CERT_VALIDATION")
                    .map(|v| v == "true" || v == "1")
                    .unwrap_or(false);

                if strict_mode {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::Critical,
                        issue_type: IssueType::UntrustedCA,
                        description: format!(
                            "Cannot verify signature without DER bytes (strict mode): '{}' -> '{}'",
                            cert.subject, issuer_cert.subject
                        ),
                    });
                    return (false, None);
                } else {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "certificate.validation.weak_mode", error_type = "signature_verification_skipped", "Weak certificate validation is enabled; remove CIPHERUN_ALLOW_WEAK_CERT_VALIDATION to restore strict validation");
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::Medium,
                        issue_type: IssueType::UntrustedCA,
                        description: format!(
                            "Cannot verify intermediate signature - DER bytes unavailable: '{}' -> '{}'",
                            cert.subject, issuer_cert.subject
                        ),
                    });
                }
            }
        }

        // A chain may end with a cross-signed copy of a trusted root (for example
        // GTS Root R4 issued by GlobalSign, or ISRG Root X1 issued by the expired
        // DST Root CA X3). Clients build the path to the stored self-signed root
        // with the same name and key, so the chain is trusted when the stored
        // root is byte-identical to the last certificate or verifies the
        // certificate below it. This is checked only after every issuer anchor
        // failed, and never for a single certificate, which has nothing below it
        // that the stored root could vouch for.
        let identity_anchor = || -> Option<String> { self.stored_root_copy_anchor(chain) };

        // Verify the last cert against trusted CA stores
        if let Some((store_name, ca_der)) = find_store_for_subject(&last_cert.issuer) {
            // Verify signature if we have DER bytes
            if !last_cert.der_bytes.is_empty() && !ca_der.is_empty() {
                let issuer_result = verify_signature(&last_cert.der_bytes, &ca_der);
                if matches!(issuer_result, Ok(false)) {
                    // The first same-named CA may be a different key; try the rest.
                    if let Some((other_store, _)) = self
                        .store_candidates_for_subject(&last_cert.issuer)
                        .into_iter()
                        .skip(1)
                        .find(|(_, other_der)| {
                            matches!(verify_signature(&last_cert.der_bytes, other_der), Ok(true))
                        })
                    {
                        return (true, Some(other_store));
                    }
                    if let Some(anchor_store) = identity_anchor() {
                        return (true, Some(anchor_store));
                    }
                }
                match issuer_result {
                    Ok(true) => return (true, Some(store_name)),
                    Ok(false) => {
                        issues.push(ValidationIssue {
                            severity: IssueSeverity::Critical,
                            issue_type: IssueType::UntrustedCA,
                            description: format!(
                                "Certificate signature verification failed for issuer: {}",
                                last_cert.issuer
                            ),
                        });
                        return (false, None);
                    }
                    Err(error) => {
                        issues.push(ValidationIssue {
                            severity: IssueSeverity::Critical,
                            issue_type: IssueType::UntrustedCA,
                            description: format!(
                                "Certificate signature verification error for issuer {}: {}",
                                last_cert.issuer, error
                            ),
                        });
                        return (false, None);
                    }
                }
            }
            // DER bytes unavailable - cannot verify signature cryptographically
            // SECURITY: In strict mode (default), this is a failure
            // Use CIPHERUN_ALLOW_WEAK_CERT_VALIDATION=true to allow non-strict validation
            let strict_mode = !std::env::var("CIPHERUN_ALLOW_WEAK_CERT_VALIDATION")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);

            if strict_mode {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Cannot verify certificate signature without DER bytes (strict mode) for issuer: {}",
                        last_cert.issuer
                    ),
                });
                return (false, None);
            } else {
                #[rustfmt::skip]
                tracing::warn!(event_name = "certificate.validation.weak_mode", certificate_role = "root_ca", error_type = "signature_verification_skipped", "Weak certificate validation is enabled; remove CIPHERUN_ALLOW_WEAK_CERT_VALIDATION to restore strict validation");
                issues.push(ValidationIssue {
                    severity: IssueSeverity::High,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Cannot verify certificate signature - DER bytes unavailable for issuer: {}",
                        last_cert.issuer
                    ),
                });
                return (true, Some(store_name));
            }
        }

        // The issuer is not stored at all: the last cert may still be a
        // cross-signed copy of a stored root (see `identity_anchor`). A chain whose
        // last cert merely reuses a trusted CA's name, without that CA's key
        // having signed the certificate below it, stays untrusted.
        if let Some(anchor_store) = identity_anchor() {
            return (true, Some(anchor_store));
        }

        // If the last cert in a multi-cert chain is self-signed but not trusted,
        // emit SelfSigned rather than UntrustedCA so callers see the true root cause.
        if last_cert.subject == last_cert.issuer {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::SelfSigned,
                description: "Chain root is self-signed and not a known trusted CA".to_string(),
            });
        } else {
            issues.push(ValidationIssue {
                severity: IssueSeverity::High,
                issue_type: IssueType::UntrustedCA,
                description: format!(
                    "Issuer not found in trusted CA stores: {}",
                    last_cert.issuer
                ),
            });
        }

        (false, None)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::test_support::base_cert;
    use super::*;

    fn generated_ca_chain() -> (CertificateInfo, CertificateInfo) {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };

        let mut ca_params = CertificateParams::new(vec!["test-root.example".to_string()])
            .expect("CA parameters should be valid");
        let mut ca_name = DistinguishedName::new();
        ca_name.push(DnType::CommonName, "Test Root CA");
        ca_params.distinguished_name = ca_name;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().expect("CA key should be generated");
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .expect("CA certificate should be signed");
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let mut leaf_params = CertificateParams::new(vec!["example.com".to_string()])
            .expect("leaf parameters should be valid");
        let mut leaf_name = DistinguishedName::new();
        leaf_name.push(DnType::CommonName, "example.com");
        leaf_params.distinguished_name = leaf_name;
        let leaf_key = KeyPair::generate().expect("leaf key should be generated");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_issuer)
            .expect("leaf certificate should be signed by the CA");

        let leaf = crate::certificates::parser::CertificateParser::parse_certificate(
            leaf_cert.der().as_ref(),
        )
        .expect("leaf certificate should parse");
        let ca = crate::certificates::parser::CertificateParser::parse_certificate(
            ca_cert.der().as_ref(),
        )
        .expect("CA certificate should parse");
        (leaf, ca)
    }

    #[test]
    fn test_validate_trust_chain_empty() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        let chain = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);
        assert!(!valid);
        assert!(ca.is_none());
        assert!(
            issues
                .iter()
                .any(|i| matches!(i.issue_type, IssueType::UntrustedCA))
        );
    }

    #[test]
    fn test_validate_trust_chain_self_signed_unknown() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        let mut cert = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        cert.subject = "CN=Unknown Root".to_string();
        cert.issuer = "CN=Unknown Root".to_string();
        cert.is_ca = true;

        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);
        assert!(!valid);
        assert!(ca.is_none());
        assert!(
            issues
                .iter()
                .any(|i| matches!(i.issue_type, IssueType::SelfSigned))
        );
    }

    #[test]
    fn test_validate_trust_chain_rejects_known_root_subject_with_different_der() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("at least one trusted CA should be available");
        let cert = CertificateInfo {
            subject: known_ca.subject.clone(),
            issuer: known_ca.subject.clone(),
            is_ca: true,
            der_bytes: vec![0xde, 0xad, 0xbe, 0xef],
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            )
        };
        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical
                && issue.description.contains("content differs")
        }));
    }

    #[test]
    fn accepts_exact_self_signed_certificate_from_trusted_store() {
        let validator = CertificateValidator::new("example.com".to_string());
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("at least one trusted CA should be available");
        let cert = crate::certificates::parser::CertificateParser::parse_certificate(&known_ca.der)
            .expect("embedded trusted certificate should parse");
        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: known_ca.der.len(),
        };
        let mut issues = Vec::new();

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(valid);
        assert!(ca.is_some());
        assert!(issues.is_empty());
    }

    #[test]
    fn rejects_intermediate_signature_mismatch() {
        let validator = CertificateValidator::new("example.com".to_string());
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("at least one trusted CA should be available");
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should be generated");
        let mut leaf = crate::certificates::parser::CertificateParser::parse_certificate(
            generated.cert.der().as_ref(),
        )
        .expect("generated certificate should parse");
        leaf.issuer = known_ca.subject.clone();
        let issuer = CertificateInfo {
            subject: known_ca.subject.clone(),
            issuer: known_ca.issuer.clone(),
            is_ca: true,
            der_bytes: known_ca.der.clone(),
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            )
        };
        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical
                && issue
                    .description
                    .contains("Intermediate signature verification failed")
        }));
    }

    #[test]
    fn reports_intermediate_signature_parse_errors() {
        let validator = CertificateValidator::new("example.com".to_string());
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("at least one trusted CA should be available");
        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = known_ca.subject.clone();
        leaf.der_bytes = vec![0x00];
        let issuer = CertificateInfo {
            subject: known_ca.subject.clone(),
            issuer: known_ca.issuer.clone(),
            is_ca: true,
            der_bytes: known_ca.der.clone(),
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            )
        };
        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical
                && issue
                    .description
                    .contains("Intermediate signature verification error")
        }));
    }

    #[test]
    fn validates_a_signed_chain_to_an_additional_ca() {
        let (leaf, ca) = generated_ca_chain();
        let ca_der = ca.der_bytes.clone();
        let mut validator = CertificateValidator::new("example.com".to_string());
        validator.additional_ca_entries.push(AdditionalCaEntry {
            source: "test fixture".to_string(),
            subject: ca.subject.clone(),
            der: ca_der,
        });
        let chain = CertificateChain {
            certificates: vec![leaf, ca],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, trusted_ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(valid);
        assert_eq!(trusted_ca.as_deref(), Some("Additional CA (test fixture)"));
        assert!(issues.is_empty());
    }

    fn named_ca(common_name: &str) -> (rcgen::CertificateParams, rcgen::KeyPair) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        (params, rcgen::KeyPair::generate().expect("CA key"))
    }

    fn parsed(der: &[u8]) -> CertificateInfo {
        crate::certificates::parser::CertificateParser::parse_certificate(der)
            .expect("generated certificate should parse")
    }

    fn fixture_ca(source: &str, der: &[u8]) -> AdditionalCaEntry {
        AdditionalCaEntry {
            source: source.to_string(),
            subject: parsed(der).subject,
            der: der.to_vec(),
        }
    }

    #[test]
    fn trusts_a_chain_ending_in_a_cross_signed_copy_of_a_stored_root() {
        use rcgen::Issuer;

        // Root CA as stored, and a legacy CA that cross-signs the same name+key
        // (like ISRG Root X1 issued by the removed DST Root CA X3).
        let (root_params, root_key) = named_ca("Cross Root");
        let root = root_params.self_signed(&root_key).expect("root");
        let (legacy_params, legacy_key) = named_ca("Legacy Signer");
        let legacy = legacy_params.self_signed(&legacy_key).expect("legacy");
        let cross = named_ca("Cross Root")
            .0
            .signed_by(&root_key, &Issuer::from_params(&legacy_params, &legacy_key))
            .expect("cross-signed root");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &Issuer::from_params(&root_params, &root_key))
            .expect("leaf");
        let impostor_root = {
            let (params, key) = named_ca("Cross Root");
            params.self_signed(&key).expect("impostor root")
        };
        let impostor_legacy = {
            let (params, key) = named_ca("Legacy Signer");
            params.self_signed(&key).expect("impostor legacy")
        };
        let chain = CertificateChain {
            certificates: vec![parsed(leaf.der().as_ref()), parsed(cross.der().as_ref())],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let run = |entries: Vec<AdditionalCaEntry>, chain: &CertificateChain| {
            let mut validator = CertificateValidator::new("example.com".to_string());
            validator.additional_ca_entries = entries;
            let mut issues = Vec::new();
            let (valid, trusted_ca) = validator.validate_trust_chain(chain, &mut issues);
            (valid, trusted_ca, issues)
        };

        // Issuer absent from every store; a same-named impostor is listed before
        // the real root, so all candidates must be tried.
        let (valid, trusted_ca, issues) = run(
            vec![
                fixture_ca("impostor", impostor_root.der().as_ref()),
                fixture_ca("root", root.der().as_ref()),
            ],
            &chain,
        );
        assert!(valid, "{issues:?}");
        assert_eq!(trusted_ca.as_deref(), Some("Additional CA (root)"));
        assert!(issues.is_empty());

        // The cross-signed certificate itself is stored: exact identity.
        let (valid, trusted_ca, _) = run(vec![fixture_ca("cross", cross.der().as_ref())], &chain);
        assert!(valid);
        assert_eq!(trusted_ca.as_deref(), Some("Additional CA (cross)"));

        // The issuer name is stored but with another key: the stored root
        // still anchors the chain.
        let (valid, trusted_ca, issues) = run(
            vec![
                fixture_ca("impostor legacy", impostor_legacy.der().as_ref()),
                fixture_ca("root", root.der().as_ref()),
            ],
            &chain,
        );
        assert!(valid, "{issues:?}");
        assert_eq!(trusted_ca.as_deref(), Some("Additional CA (root)"));

        // Two stored issuers share a name; the second one signed the chain.
        let (valid, trusted_ca, _) = run(
            vec![
                fixture_ca("impostor legacy", impostor_legacy.der().as_ref()),
                fixture_ca("legacy", legacy.der().as_ref()),
            ],
            &chain,
        );
        assert!(valid);
        assert_eq!(trusted_ca.as_deref(), Some("Additional CA (legacy)"));

        // Only an impostor with the root's name: untrusted either way.
        let (valid, _, issues) = run(
            vec![fixture_ca("impostor", impostor_root.der().as_ref())],
            &chain,
        );
        assert!(!valid);
        assert!(
            issues
                .iter()
                .any(|issue| issue.description.contains("Issuer not found"))
        );
        let (valid, _, issues) = run(
            vec![
                fixture_ca("impostor legacy", impostor_legacy.der().as_ref()),
                fixture_ca("impostor", impostor_root.der().as_ref()),
            ],
            &chain,
        );
        assert!(!valid);
        assert!(
            issues
                .iter()
                .any(|issue| issue.description.contains("signature verification failed"))
        );

        // A lone cross-signed certificate has nothing below it to vouch for.
        let lone = CertificateChain {
            certificates: vec![parsed(cross.der().as_ref())],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let (valid, _, _) = run(vec![fixture_ca("root", root.der().as_ref())], &lone);
        assert!(!valid);
    }

    /// An expired cross-signed copy of a stored root (ISRG Root X1 issued by
    /// DST Root CA X3 after September 2024) is not part of the path clients
    /// build, so it must not make the chain read as expired. Without the
    /// stored root the cross-sign is the path, and its expiry counts.
    #[test]
    fn expired_cross_signed_copy_of_a_stored_root_does_not_expire_the_chain() {
        use rcgen::Issuer;

        let (root_params, root_key) = named_ca("Cross Root");
        let root = root_params.self_signed(&root_key).expect("root");
        let (legacy_params, legacy_key) = named_ca("Legacy Signer");
        let legacy = legacy_params.self_signed(&legacy_key).expect("legacy");
        let (mut cross_params, _) = named_ca("Cross Root");
        cross_params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        cross_params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let cross = cross_params
            .signed_by(&root_key, &Issuer::from_params(&legacy_params, &legacy_key))
            .expect("cross-signed root");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &Issuer::from_params(&root_params, &root_key))
            .expect("leaf");
        let chain = CertificateChain {
            certificates: vec![parsed(leaf.der().as_ref()), parsed(cross.der().as_ref())],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let validate = |entry: AdditionalCaEntry| {
            let mut validator = CertificateValidator::new("example.com".to_string());
            validator.additional_ca_entries = vec![entry];
            validator.validate_chain(&chain).expect("validation result")
        };

        let anchored = validate(fixture_ca("root", root.der().as_ref()));
        assert!(anchored.not_expired, "{:?}", anchored.issues);
        assert!(anchored.trust_chain_valid);
        assert!(
            !anchored
                .issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::Expired)
        );

        let through_cross_sign = validate(fixture_ca("legacy", legacy.der().as_ref()));
        assert!(through_cross_sign.trust_chain_valid);
        assert!(!through_cross_sign.not_expired);
        assert!(through_cross_sign.issues.iter().any(|issue| {
            issue.issue_type == IssueType::Expired && issue.description.contains("Cross Root")
        }));
    }

    /// Clients build the path from whatever the server sends: an intermediate
    /// placed after the root, a duplicate, or an unrelated certificate must not
    /// make a trusted chain read as broken (SSL Labs: "Incorrect order").
    #[test]
    fn out_of_order_and_extra_certificates_do_not_break_a_trusted_chain() {
        use rcgen::Issuer;

        let (root_params, root_key) = named_ca("Order Root");
        let root = root_params.self_signed(&root_key).expect("root");
        let (int_params, int_key) = named_ca("Order Intermediate");
        let intermediate = int_params
            .clone()
            .signed_by(&int_key, &Issuer::from_params(&root_params, &root_key))
            .expect("intermediate");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["example.com".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &Issuer::from_params(&int_params, &int_key))
            .expect("leaf");
        let (unrelated_params, unrelated_key) = named_ca("Unrelated CA");
        let unrelated = unrelated_params
            .self_signed(&unrelated_key)
            .expect("unrelated");

        let mut validator = CertificateValidator::new("example.com".to_string());
        validator.additional_ca_entries = vec![fixture_ca("root", root.der().as_ref())];
        let validate = |certificates: Vec<CertificateInfo>| {
            let chain = CertificateChain {
                chain_length: certificates.len(),
                certificates,
                chain_size_bytes: 0,
            };
            validator.validate_chain(&chain).expect("validation result")
        };

        let in_order = validate(vec![
            parsed(leaf.der().as_ref()),
            parsed(intermediate.der().as_ref()),
            parsed(root.der().as_ref()),
        ]);
        assert!(in_order.valid, "{:?}", in_order.issues);
        assert!(
            !in_order
                .issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::ChainOrder)
        );

        for presented in [
            vec![
                parsed(leaf.der().as_ref()),
                parsed(root.der().as_ref()),
                parsed(intermediate.der().as_ref()),
            ],
            vec![
                parsed(leaf.der().as_ref()),
                parsed(unrelated.der().as_ref()),
                parsed(intermediate.der().as_ref()),
                parsed(intermediate.der().as_ref()),
            ],
        ] {
            let result = validate(presented);
            assert!(result.trust_chain_valid, "{:?}", result.issues);
            assert!(result.valid, "{:?}", result.issues);
            assert_eq!(result.trusted_ca.as_deref(), Some("Additional CA (root)"));
            assert!(result.issues.iter().any(|issue| {
                issue.issue_type == IssueType::ChainOrder && issue.severity == IssueSeverity::Low
            }));
        }
    }

    #[test]
    fn rejects_a_validly_signed_chain_with_an_untrusted_self_signed_root() {
        let (leaf, ca) = generated_ca_chain();
        let mut validator = CertificateValidator::new("example.com".to_string());
        validator.additional_ca_entries.clear();
        let chain = CertificateChain {
            certificates: vec![leaf, ca],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, trusted_ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(trusted_ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical && issue.issue_type == IssueType::SelfSigned
        }));
    }

    #[test]
    fn test_validate_trust_chain_self_signed_with_missing_der_fails_strict_mode() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        let stores = CA_STORES.as_ref();
        let all_stores = stores.all_stores();
        let Some(first_store) = all_stores.first() else {
            panic!("Expected at least one CA store to be available");
        };

        let Some(known_ca) = first_store.certificates.first() else {
            panic!("Expected CA store to contain at least one certificate");
        };

        let cert = CertificateInfo {
            subject: known_ca.subject.clone(),
            issuer: known_ca.subject.clone(),
            is_ca: true,
            ..base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            )
        };

        let chain = CertificateChain {
            certificates: vec![cert],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(
            issues.iter().any(|i| {
                i.issue_type == IssueType::UntrustedCA
                    && i.description.contains("DER bytes unavailable")
            }),
            "Expected strict-mode DER unavailable issue"
        );
    }

    #[test]
    fn test_validate_trust_chain_intermediate_missing_der_fails() {
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        let stores = CA_STORES.as_ref();
        let all_stores = stores.all_stores();
        let Some(first_store) = all_stores.first() else {
            panic!("Expected at least one CA store to be available");
        };

        let Some(intermediate_ca) = first_store.certificates.first() else {
            panic!("Expected CA store to contain at least one certificate");
        };

        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = intermediate_ca.subject.clone();
        leaf.der_bytes = Vec::new();

        let mut issuer = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        issuer.subject = intermediate_ca.subject.clone();
        issuer.issuer = intermediate_ca.subject.clone();
        issuer.der_bytes = intermediate_ca.der.clone();
        issuer.is_ca = true;

        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(
            issues.iter().any(|i| {
                i.issue_type == IssueType::UntrustedCA
                    && i.description
                        .contains("Cannot verify signature without DER bytes")
            }),
            "Expected missing-DER signature validation issue"
        );
    }

    #[test]
    fn rejects_last_certificate_signed_by_the_wrong_trusted_ca() {
        let validator = CertificateValidator::new("example.com".to_string());
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("a trusted CA should be available");
        let (leaf, mut chain_ca) = generated_ca_chain();
        chain_ca.issuer = known_ca.subject.clone();
        let chain = CertificateChain {
            certificates: vec![leaf, chain_ca],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, trusted_ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(trusted_ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical
                && issue
                    .description
                    .contains("Certificate signature verification failed")
        }));
    }

    #[test]
    fn reports_malformed_last_certificate_signature_der() {
        let validator = CertificateValidator::new("example.com".to_string());
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("a trusted CA should be available");
        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = known_ca.subject.clone();
        leaf.der_bytes = vec![0x00];
        let chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, trusted_ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(trusted_ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical
                && issue
                    .description
                    .contains("Certificate signature verification error")
        }));
    }

    #[test]
    fn rejects_last_certificate_without_der_in_strict_mode() {
        let validator = CertificateValidator::new("example.com".to_string());
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("a trusted CA should be available");
        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = known_ca.subject.clone();
        let chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let mut issues = Vec::new();

        let (valid, trusted_ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(trusted_ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Critical
                && issue
                    .description
                    .contains("Cannot verify certificate signature without DER bytes")
        }));
    }

    #[test]
    fn weak_validation_explicitly_allows_chains_without_der() {
        const CHILD_MODE: &str = "CIPHERUN_WEAK_CHAIN_TEST_CHILD";
        if std::env::var_os(CHILD_MODE).is_some() {
            let root_subject = "CN=Additional Test Root";
            let mut validator = CertificateValidator::new("example.com".to_string());
            validator.additional_ca_entries.push(AdditionalCaEntry {
                source: "weak validation fixture".to_string(),
                subject: root_subject.to_string(),
                der: vec![1],
            });

            let known_self_signed = CertificateInfo {
                subject: root_subject.to_string(),
                issuer: root_subject.to_string(),
                is_ca: true,
                ..base_cert(
                    "2024-01-01 00:00:00 +0000".to_string(),
                    "2025-01-01 00:00:00 +0000".to_string(),
                )
            };
            let mut issues = Vec::new();
            let (valid, trusted_ca) = validator.validate_trust_chain(
                &CertificateChain {
                    certificates: vec![known_self_signed],
                    chain_length: 1,
                    chain_size_bytes: 0,
                },
                &mut issues,
            );
            assert!(valid);
            assert_eq!(
                trusted_ca.as_deref(),
                Some("Additional CA (weak validation fixture)")
            );
            assert_eq!(issues[0].severity, IssueSeverity::Medium);
            assert!(issues[0].description.contains("DER bytes unavailable"));

            let mut leaf = base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            );
            leaf.subject = "CN=Weak-mode leaf".to_string();
            leaf.issuer = "CN=Intermediate".to_string();
            leaf.der_bytes.clear();
            let mut intermediate = base_cert(
                "2024-01-01 00:00:00 +0000".to_string(),
                "2025-01-01 00:00:00 +0000".to_string(),
            );
            intermediate.subject = leaf.issuer.clone();
            intermediate.issuer = root_subject.to_string();
            intermediate.is_ca = true;
            intermediate.der_bytes.clear();
            let mut issues = Vec::new();
            let (valid, trusted_ca) = validator.validate_trust_chain(
                &CertificateChain {
                    certificates: vec![leaf, intermediate],
                    chain_length: 2,
                    chain_size_bytes: 0,
                },
                &mut issues,
            );
            assert!(valid);
            assert_eq!(
                trusted_ca.as_deref(),
                Some("Additional CA (weak validation fixture)")
            );
            assert_eq!(issues.len(), 2);
            assert!(issues[0].description.contains("intermediate signature"));
            assert_eq!(issues[0].severity, IssueSeverity::Medium);
            assert!(issues[1].description.contains("DER bytes unavailable"));
            assert_eq!(issues[1].severity, IssueSeverity::High);
            return;
        }

        let status = std::process::Command::new(
            std::env::current_exe().expect("test executable path should be available"),
        )
        .args([
            "--exact",
            "certificates::validator::trust_chain::tests::weak_validation_explicitly_allows_chains_without_der",
        ])
        .env(CHILD_MODE, "1")
        .env("CIPHERUN_ALLOW_WEAK_CERT_VALIDATION", "true")
        .status()
        .expect("isolated weak-validation test process should start");
        assert!(
            status.success(),
            "weak-validation child process should pass"
        );
    }

    #[test]
    fn test_validate_trust_chain_rejects_non_ca_issuer() {
        // Basic-constraints bypass: an end-entity (CA:FALSE) certificate is
        // presented as the issuer of the leaf. The chain must be rejected before
        // any signature check, since a non-CA certificate may not sign others.
        let validator = CertificateValidator::new("leaf.example.com".to_string());
        let mut issues = Vec::new();

        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = "CN=not-a-ca.example.com".to_string();

        let mut issuer = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        issuer.subject = "CN=not-a-ca.example.com".to_string();
        issuer.issuer = "CN=Some Root CA".to_string();
        issuer.is_ca = false; // end-entity cert masquerading as an issuer

        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(
            issues.iter().any(|i| {
                i.issue_type == IssueType::UntrustedCA
                    && i.description.contains("not a CA certificate")
            }),
            "Expected basic-constraints (non-CA issuer) rejection"
        );
    }

    #[test]
    fn test_validate_trust_chain_rejects_broken_issuer_subject_link() {
        let validator = CertificateValidator::new("leaf.example.com".to_string());
        let mut issues = Vec::new();
        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = "CN=wrong-issuer.example.com".to_string();
        let mut issuer = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        issuer.subject = "CN=actual-issuer.example.com".to_string();
        issuer.is_ca = true;
        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(issues.iter().any(|issue| {
            issue.issue_type == IssueType::UntrustedCA && issue.description.contains("Chain broken")
        }));
    }

    #[test]
    fn test_validate_trust_chain_rejects_issuer_keyusage_without_keycertsign() {
        // RFC 5280 §4.2.1.3: an issuer with CA:TRUE but a keyUsage extension that
        // omits keyCertSign may not sign the leaf. The chain must be rejected
        // before any signature check.
        let validator = CertificateValidator::new("leaf.example.com".to_string());
        let mut issues = Vec::new();

        let mut leaf = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        leaf.subject = "CN=leaf.example.com".to_string();
        leaf.issuer = "CN=constrained-ca.example.com".to_string();

        let mut issuer = base_cert(
            "2024-01-01 00:00:00 +0000".to_string(),
            "2025-01-01 00:00:00 +0000".to_string(),
        );
        issuer.subject = "CN=constrained-ca.example.com".to_string();
        issuer.issuer = "CN=Some Root CA".to_string();
        issuer.is_ca = true;
        // keyUsage present (Digital Signature) but no keyCertSign bit.
        issuer.key_usage = vec!["Digital Signature".to_string()];

        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        let (valid, ca) = validator.validate_trust_chain(&chain, &mut issues);

        assert!(!valid);
        assert!(ca.is_none());
        assert!(
            issues.iter().any(|i| {
                i.issue_type == IssueType::UntrustedCA && i.description.contains("keyCertSign")
            }),
            "Expected keyUsage-without-keyCertSign rejection"
        );
    }
}
