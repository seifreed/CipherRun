// Trust Store Validation - Multi-platform certificate chain validation
//
// Copyright (C) 2025 Marc Rivero López
// Licensed under the GNU General Public License v3.0

use super::parser::{CertificateChain, CertificateInfo};
use crate::Result;
use crate::data::CA_STORES;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use x509_parser::prelude::*;

/// Supported trust store platforms
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustStore {
    /// Mozilla NSS (Firefox, Thunderbird)
    Mozilla,
    /// Apple (macOS, iOS)
    Apple,
    /// Android
    Android,
    /// Java JDK cacerts
    Java,
    /// Microsoft Windows
    Windows,
}

impl TrustStore {
    /// Get all supported trust stores
    pub fn all() -> Vec<TrustStore> {
        vec![
            TrustStore::Mozilla,
            TrustStore::Apple,
            TrustStore::Android,
            TrustStore::Java,
            TrustStore::Windows,
        ]
    }

    /// Get human-readable name
    pub fn name(&self) -> &'static str {
        match self {
            TrustStore::Mozilla => "Mozilla NSS",
            TrustStore::Apple => "Apple",
            TrustStore::Android => "Android",
            TrustStore::Java => "Java",
            TrustStore::Windows => "Microsoft Windows",
        }
    }
}

impl std::fmt::Display for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            TrustStore::Mozilla => "Mozilla",
            TrustStore::Apple => "Apple",
            TrustStore::Android => "Android",
            TrustStore::Java => "Java",
            TrustStore::Windows => "Windows",
        };
        write!(f, "{}", name)
    }
}

/// Per-platform trust validation status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformTrustStatus {
    /// Platform trust store
    pub platform: TrustStore,
    /// Whether certificate chain is trusted on this platform
    pub trusted: bool,
    /// Root CA that validated the chain (if trusted)
    pub trusted_root: Option<String>,
    /// Validation message or error
    pub message: String,
    /// Additional details about validation
    pub details: ValidationDetails,
}

/// Detailed validation information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationDetails {
    /// Chain verification successful
    pub chain_verified: bool,
    /// Root CA found in trust store
    pub root_in_store: bool,
    /// All signatures valid
    pub signatures_valid: bool,
    /// Trust anchor subject (root or intermediate)
    pub trust_anchor: Option<String>,
}

/// Complete trust validation result across all platforms
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustValidationResult {
    /// Per-platform trust status.
    ///
    /// A `BTreeMap` (not `HashMap`) so serialized output (JSON/etc.) orders
    /// platforms deterministically by `TrustStore` instead of by random hash
    /// iteration order, which otherwise varied across runs.
    pub platform_status: BTreeMap<TrustStore, PlatformTrustStatus>,
    /// Overall trust status (trusted by at least one major platform)
    pub overall_trusted: bool,
    /// Number of platforms that trust this certificate
    pub trusted_count: usize,
    /// Total platforms checked
    pub total_platforms: usize,
    /// Per-certificate trust breakdown (role in chain + recognizing platforms)
    #[serde(default)]
    pub per_certificate: Vec<CertificateValidation>,
}

impl TrustValidationResult {
    /// Check if trusted by specific platform
    pub fn is_trusted_by(&self, platform: TrustStore) -> bool {
        self.platform_status
            .get(&platform)
            .map(|s| s.trusted)
            .unwrap_or(false)
    }

    /// Get platforms that trust this certificate, in stable `TrustStore` order.
    pub fn trusted_platforms(&self) -> Vec<TrustStore> {
        let mut platforms: Vec<TrustStore> = self
            .platform_status
            .iter()
            .filter(|(_, status)| status.trusted)
            .map(|(platform, _)| *platform)
            .collect();
        platforms.sort_unstable();
        platforms
    }

    /// Get platforms that don't trust this certificate, in stable order.
    pub fn untrusted_platforms(&self) -> Vec<TrustStore> {
        let mut platforms: Vec<TrustStore> = self
            .platform_status
            .iter()
            .filter(|(_, status)| !status.trusted)
            .map(|(platform, _)| *platform)
            .collect();
        platforms.sort_unstable();
        platforms
    }

    /// Get summary text
    pub fn summary(&self) -> String {
        if self.overall_trusted {
            format!(
                "Trusted by {}/{} platforms: {}",
                self.trusted_count,
                self.total_platforms,
                self.trusted_platforms()
                    .iter()
                    .map(|p| p.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            "Not trusted by any major platform".to_string()
        }
    }
}

/// Trust store validator - validates certificate chains against multiple platform trust stores
pub struct TrustStoreValidator {
    /// Subject Key Identifier index for fast lookups
    skid_index: HashMap<String, Vec<usize>>,
    /// Subject DN index for fallback lookups
    subject_index: HashMap<String, Vec<usize>>,
}

impl TrustStoreValidator {
    /// Create new trust store validator with optimized indexes
    pub fn new() -> Result<Self> {
        let mut validator = Self {
            skid_index: HashMap::new(),
            subject_index: HashMap::new(),
        };

        // Build indexes for fast lookups
        validator.build_indexes()?;

        Ok(validator)
    }

    /// Build SKID and Subject indexes for all CA certificates
    fn build_indexes(&mut self) -> Result<()> {
        let stores = CA_STORES.as_ref();

        for (store_idx, store) in stores.all_stores().iter().enumerate() {
            for (cert_idx, ca_cert) in store.certificates.iter().enumerate() {
                let global_idx = (store_idx << 16) | cert_idx;

                // Index by subject DN
                self.subject_index
                    .entry(ca_cert.subject.clone())
                    .or_default()
                    .push(global_idx);

                // Try to extract Subject Key Identifier for more accurate matching
                if let Ok((_, cert)) = X509Certificate::from_der(&ca_cert.der)
                    && let Ok(Some(ext)) = cert
                        .get_extension_unique(&oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
                    && let ParsedExtension::SubjectKeyIdentifier(skid) = ext.parsed_extension()
                {
                    let skid_hex = hex::encode(skid.0);
                    self.skid_index
                        .entry(skid_hex)
                        .or_default()
                        .push(global_idx);
                }
            }
        }

        Ok(())
    }

    /// Validate certificate chain against all platform trust stores
    pub fn validate_chain(&self, chain: &CertificateChain) -> Result<TrustValidationResult> {
        let mut platform_status = BTreeMap::new();
        // Trust follows the issuance path clients build, whatever the order
        // the server sent the certificates in.
        let (path, _) = chain.issuance_path();

        for platform in TrustStore::all() {
            let status = self.validate_against_platform(&path, platform)?;
            platform_status.insert(platform, status);
        }

        let trusted_count = platform_status.values().filter(|s| s.trusted).count();
        let total_platforms = platform_status.len();
        let overall_trusted = trusted_count > 0;
        let per_certificate = self.validate_each_certificate(chain);

        Ok(TrustValidationResult {
            platform_status,
            overall_trusted,
            trusted_count,
            total_platforms,
            per_certificate,
        })
    }

    /// Classify each certificate in the chain by role and record which platform
    /// trust stores recognize it.
    ///
    /// Only a self-issued certificate is a root. Servers normally omit the root
    /// (RFC 8446 §4.4.2), so the last certificate they send is usually an
    /// intermediate and must not be labelled as the root.
    fn validate_each_certificate(&self, chain: &CertificateChain) -> Vec<CertificateValidation> {
        chain
            .certificates
            .iter()
            .enumerate()
            .map(|(idx, cert)| {
                let role = if idx == 0 {
                    CertificateRole::Leaf
                } else if cert.subject == cert.issuer {
                    CertificateRole::Root
                } else {
                    CertificateRole::Intermediate
                };
                self.validate_certificate(cert, role)
            })
            .collect()
    }

    /// Validate certificate chain against a specific platform trust store
    fn validate_against_platform(
        &self,
        chain: &CertificateChain,
        platform: TrustStore,
    ) -> Result<PlatformTrustStatus> {
        // Get the appropriate CA store for this platform
        let stores = CA_STORES.as_ref();
        let ca_store = match platform {
            TrustStore::Mozilla => &stores.mozilla,
            TrustStore::Apple => &stores.apple,
            TrustStore::Android => &stores.android,
            TrustStore::Java => &stores.java,
            TrustStore::Windows => &stores.microsoft,
        };

        Self::validate_against_store(chain, platform, ca_store)
    }

    /// Validate a certificate chain against one CA store.
    ///
    /// Every store entry whose name links to the end of the presented chain is a
    /// candidate trust anchor, and the chain is trusted when any candidate
    /// verifies cryptographically. Stopping at the first name match would
    /// wrongly reject common real-world chains: a server that sends a
    /// cross-signed root (for example GTS Root R4 issued by GlobalSign) must be
    /// trusted by a store that contains the self-signed GTS Root R4 even when it
    /// lacks GlobalSign, and stores can hold several certificates with the same
    /// subject (re-issued roots).
    fn validate_against_store(
        chain: &CertificateChain,
        platform: TrustStore,
        ca_store: &crate::data::CAStore,
    ) -> Result<PlatformTrustStatus> {
        // Check if chain is empty
        if chain.certificates.is_empty() {
            return Ok(PlatformTrustStatus {
                platform,
                trusted: false,
                trusted_root: None,
                message: "Empty certificate chain".to_string(),
                details: ValidationDetails {
                    chain_verified: false,
                    root_in_store: false,
                    signatures_valid: false,
                    trust_anchor: None,
                },
            });
        }

        // Get the last certificate in the chain (should be root or closest to root)
        let last_cert = chain
            .certificates
            .last()
            .expect("empty chains return before examining the last certificate");

        // Check if the last cert is a self-signed root
        let is_self_signed_root = last_cert.subject == last_cert.issuer && last_cert.is_ca;

        // Candidate trust anchors in store order, each with whether the match is
        // by identity (the last chain cert *is* the stored CA) or by issuance
        // (the last chain cert is *signed by* the stored CA).
        let candidates: Vec<(&crate::data::CACertificate, bool)> = if is_self_signed_root {
            ca_store
                .certificates
                .iter()
                .filter(|ca_cert| ca_cert.subject == last_cert.subject)
                .map(|ca_cert| (ca_cert, true))
                .collect()
        } else {
            ca_store
                .certificates
                .iter()
                .filter_map(|ca_cert| {
                    if ca_cert.subject == last_cert.issuer {
                        Some((ca_cert, false))
                    } else if ca_cert.subject == last_cert.subject {
                        Some((ca_cert, true))
                    } else {
                        None
                    }
                })
                .collect()
        };

        let Some(&(first_ca, first_is_identity)) = candidates.first() else {
            let message = if is_self_signed_root {
                format!(
                    "Self-signed root CA not found in {} trust store",
                    platform.name()
                )
            } else {
                format!(
                    "Issuing CA '{}' not found in {} trust store",
                    last_cert.issuer,
                    platform.name()
                )
            };
            return Ok(PlatformTrustStatus {
                platform,
                trusted: false,
                trusted_root: None,
                message,
                details: ValidationDetails {
                    chain_verified: false,
                    root_in_store: false,
                    signatures_valid: false,
                    trust_anchor: None,
                },
            });
        };

        // Cryptographic signature verification. A subject/issuer name match only
        // proves a CA with that name exists; it does NOT prove the chain was signed
        // by that CA's private key. Verify every signature before trusting, and
        // accept the first candidate anchor that verifies.
        let mut selected = (first_ca, first_is_identity);
        let mut signatures_valid = false;
        for &(ca_cert, anchor_is_identity) in &candidates {
            if Self::verify_chain_signatures(chain, Some(&ca_cert.der), anchor_is_identity)? {
                selected = (ca_cert, anchor_is_identity);
                signatures_valid = true;
                break;
            }
        }

        let (anchor_ca, anchor_is_identity) = selected;
        let trusted_root = Some(anchor_ca.subject.clone());
        let (trust_anchor, mut message) = if anchor_is_identity && !is_self_signed_root {
            (
                Some(last_cert.subject.clone()),
                format!("Chain trusted via intermediate CA: {}", anchor_ca.subject),
            )
        } else {
            (
                Some(anchor_ca.subject.clone()),
                format!("Chain trusted via root CA: {}", anchor_ca.subject),
            )
        };

        if !signatures_valid {
            message = format!(
                "{} (signature verification failed: chain is not cryptographically signed by the trust anchor)",
                message
            );
        }

        Ok(PlatformTrustStatus {
            platform,
            trusted: signatures_valid,
            trusted_root,
            message,
            details: ValidationDetails {
                chain_verified: true,
                root_in_store: true,
                signatures_valid,
                trust_anchor,
            },
        })
    }

    /// Cryptographically verify every signature in the chain plus the trust anchor.
    ///
    /// - Each `cert[i]` must be signed by `cert[i + 1]`.
    /// - The final chain certificate must be vouched for by the matched CA store
    ///   entry: by issuance (its signature verifies against the CA public key) when
    ///   `anchor_is_identity` is false, or by identity (it IS the stored CA, byte for
    ///   byte) when true.
    ///
    /// Returns `false` if any required DER blob is missing, since a signature that
    /// cannot be checked must not be assumed valid.
    #[cfg_attr(coverage_nightly, inline(never))]
    fn verify_chain_signatures(
        chain: &CertificateChain,
        anchor_ca_der: Option<&[u8]>,
        anchor_is_identity: bool,
    ) -> crate::Result<bool> {
        use crate::certificates::signature_verify::verify_cert_signature;

        let certs = &chain.certificates;

        let Some(last_cert) = certs.last() else {
            return Ok(false);
        };

        // Internal links: cert[i] must be signed by cert[i + 1].
        for pair in certs.windows(2) {
            let cert = &pair[0];
            let issuer_cert = &pair[1];
            if cert.der_bytes.is_empty() || issuer_cert.der_bytes.is_empty() {
                return Ok(false);
            }
            // The issuer must be a CA (basic constraints CA:TRUE). Without this,
            // a non-CA end-entity certificate from a trusted CA could sign a
            // forged leaf and every signature would still verify — the classic
            // basic-constraints bypass. (Mirrors the chain validator.)
            if !issuer_cert.is_ca {
                return Ok(false);
            }
            // keyUsage, when present, must permit certificate signing
            // (RFC 5280 §4.2.1.3). Mirrors the chain validator.
            if issuer_cert.key_usage_forbids_cert_signing() {
                return Ok(false);
            }
            if !verify_cert_signature(&cert.der_bytes, &issuer_cert.der_bytes)? {
                return Ok(false);
            }
        }

        // Trust anchor: the last chain cert must connect to the stored CA.
        let Some(ca_der) = anchor_ca_der else {
            return Ok(false);
        };
        if ca_der.is_empty() || last_cert.der_bytes.is_empty() {
            return Ok(false);
        }

        let valid = if anchor_is_identity {
            // The last cert IS the trusted CA: require an exact DER match so a
            // forged certificate that merely reuses the CA's name is rejected.
            // A different encoding of the same CA (a cross-signed or re-issued
            // copy with the same name and key) is accepted only when the
            // certificate below it verifies against the stored CA's own key, so
            // the stored anchor itself vouches for the rest of the chain.
            last_cert.der_bytes == ca_der
                || match certs.len().checked_sub(2).and_then(|idx| certs.get(idx)) {
                    Some(child) => verify_cert_signature(&child.der_bytes, ca_der)?,
                    None => false,
                }
        } else {
            // The last cert is issued by the trusted CA: verify its signature.
            verify_cert_signature(&last_cert.der_bytes, ca_der)?
        };
        Ok(valid)
    }

    /// Classify a single certificate: which platform trust stores contain it.
    fn validate_certificate(
        &self,
        cert: &CertificateInfo,
        role: CertificateRole,
    ) -> CertificateValidation {
        let mut platforms_recognizing = Vec::new();
        let stores = CA_STORES.as_ref();

        for platform in TrustStore::all() {
            let ca_store = match platform {
                TrustStore::Mozilla => &stores.mozilla,
                TrustStore::Apple => &stores.apple,
                TrustStore::Android => &stores.android,
                TrustStore::Java => &stores.java,
                TrustStore::Windows => &stores.microsoft,
            };

            if ca_store
                .certificates
                .iter()
                .any(|ca_cert| ca_cert.subject == cert.subject)
            {
                platforms_recognizing.push(platform);
            }
        }

        CertificateValidation {
            subject: cert.subject.clone(),
            issuer: cert.issuer.clone(),
            role,
            in_trust_stores: !platforms_recognizing.is_empty(),
            platforms: platforms_recognizing,
        }
    }
}

/// Certificate role in the chain
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificateRole {
    /// End-entity (leaf) certificate
    Leaf,
    /// Intermediate CA certificate
    Intermediate,
    /// Root CA certificate
    Root,
}

/// Individual certificate validation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateValidation {
    /// Certificate subject
    pub subject: String,
    /// Certificate issuer
    pub issuer: String,
    /// Role in certificate chain
    pub role: CertificateRole,
    /// Whether certificate is in any trust store
    pub in_trust_stores: bool,
    /// Platforms that recognize this certificate
    pub platforms: Vec<TrustStore>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trust_store_enum() {
        let stores = TrustStore::all();
        assert_eq!(stores.len(), 5);
        assert!(stores.contains(&TrustStore::Mozilla));
        assert!(stores.contains(&TrustStore::Apple));
        assert!(stores.contains(&TrustStore::Android));
        assert!(stores.contains(&TrustStore::Java));
        assert!(stores.contains(&TrustStore::Windows));
    }

    #[test]
    fn test_trust_store_names() {
        assert_eq!(TrustStore::Mozilla.name(), "Mozilla NSS");
        assert_eq!(TrustStore::Apple.name(), "Apple");
        assert_eq!(TrustStore::Android.name(), "Android");
        assert_eq!(TrustStore::Java.name(), "Java");
        assert_eq!(TrustStore::Windows.name(), "Microsoft Windows");
    }

    #[test]
    fn test_trust_store_display() {
        assert_eq!(format!("{}", TrustStore::Mozilla), "Mozilla");
        assert_eq!(format!("{}", TrustStore::Android), "Android");
        assert_eq!(format!("{}", TrustStore::Java), "Java");
        assert_eq!(format!("{}", TrustStore::Windows), "Windows");
    }

    #[test]
    fn test_validator_creation() {
        let validator = TrustStoreValidator::new();
        assert!(validator.is_ok());

        let validator = validator.expect("test assertion should succeed");
        // Indexes should be populated
        assert!(!validator.subject_index.is_empty());
    }

    #[test]
    fn test_empty_chain_validation() {
        let validator = TrustStoreValidator::new().expect("test assertion should succeed");

        let empty_chain = CertificateChain {
            certificates: vec![],
            chain_length: 0,
            chain_size_bytes: 0,
        };

        let result = validator.validate_chain(&empty_chain);
        assert!(result.is_ok());

        let result = result.expect("test assertion should succeed");
        assert!(!result.overall_trusted);
        assert_eq!(result.trusted_count, 0);
        assert_eq!(result.summary(), "Not trusted by any major platform");
    }

    #[test]
    fn summary_lists_trusted_platforms_in_stable_order() {
        let status = |platform: TrustStore, trusted: bool| PlatformTrustStatus {
            platform,
            trusted,
            trusted_root: trusted.then(|| "CN=Root".to_string()),
            message: String::new(),
            details: ValidationDetails {
                chain_verified: trusted,
                root_in_store: trusted,
                signatures_valid: trusted,
                trust_anchor: None,
            },
        };
        let result = TrustValidationResult {
            platform_status: BTreeMap::from([
                (TrustStore::Java, status(TrustStore::Java, true)),
                (TrustStore::Mozilla, status(TrustStore::Mozilla, true)),
                (TrustStore::Apple, status(TrustStore::Apple, false)),
            ]),
            overall_trusted: true,
            trusted_count: 2,
            total_platforms: 3,
            per_certificate: Vec::new(),
        };

        assert_eq!(
            result.summary(),
            "Trusted by 2/3 platforms: Mozilla NSS, Java"
        );
    }

    fn cert_with_subject(subject: &str) -> CertificateInfo {
        CertificateInfo {
            subject: subject.to_string(),
            issuer: "CN=issuer".to_string(),
            serial_number: "1".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2030-01-01".to_string(),
            expiry_countdown: None,
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            public_key_algorithm: "rsaEncryption".to_string(),
            public_key_size: Some(2048),
            rsa_exponent: None,
            san: vec![],
            is_ca: false,
            key_usage: vec![],
            extended_key_usage: vec![],
            extended_validation: false,
            ev_oids: vec![],
            pin_sha256: None,
            fingerprint_sha256: None,
            debian_weak_key: None,
            aia_url: None,
            certificate_transparency: None,
            der_bytes: vec![],
        }
    }

    #[test]
    fn test_verify_chain_signatures_rejects_non_ca_issuer() {
        // Basic-constraints bypass: a non-CA issuer must be rejected before any
        // signature check. Non-empty (garbage) DER passes the empty-DER guard so
        // the is_ca gate is what fails the chain.
        let mut leaf = cert_with_subject("CN=leaf.example.com");
        leaf.issuer = "CN=not-a-ca".to_string();
        leaf.der_bytes = vec![1, 2, 3];

        let mut issuer = cert_with_subject("CN=not-a-ca");
        issuer.der_bytes = vec![4, 5, 6];
        issuer.is_ca = false;

        let chain = CertificateChain {
            certificates: vec![leaf, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        assert!(
            !TrustStoreValidator::verify_chain_signatures(&chain, Some(&[7, 8, 9]), false)
                .expect("signature verification should not error for non-CA issuer"),
            "a non-CA issuer must fail chain signature verification"
        );
    }

    #[test]
    fn test_verify_chain_signatures_rejects_an_empty_chain() {
        let chain = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };

        assert!(
            !TrustStoreValidator::verify_chain_signatures(&chain, None, false)
                .expect("an empty chain cannot produce a signature-verification error")
        );
    }

    #[test]
    fn test_verify_chain_signatures_requires_der_and_certificate_sign_usage() {
        let leaf = cert_with_subject("CN=leaf.example");
        let mut issuer = cert_with_subject("CN=issuer.example");
        issuer.is_ca = true;
        let missing_der_chain = CertificateChain {
            certificates: vec![leaf.clone(), issuer.clone()],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        assert!(
            !TrustStoreValidator::verify_chain_signatures(
                &missing_der_chain,
                Some(&[1, 2, 3]),
                false,
            )
            .expect("missing DER should fail closed without an OpenSSL error")
        );

        let mut leaf_with_der = leaf;
        leaf_with_der.der_bytes = vec![1, 2, 3];
        issuer.der_bytes = vec![4, 5, 6];
        issuer.key_usage = vec!["Digital Signature".to_string()];
        let invalid_key_usage_chain = CertificateChain {
            certificates: vec![leaf_with_der, issuer],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        assert!(
            !TrustStoreValidator::verify_chain_signatures(
                &invalid_key_usage_chain,
                Some(&[7, 8, 9]),
                false,
            )
            .expect("issuer key usage should be rejected before cryptographic verification")
        );
    }

    #[test]
    fn test_verify_chain_signatures_checks_real_signatures_and_anchor_identity() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

        let mut ca_params =
            CertificateParams::new(vec!["test-root.example".to_string()]).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().expect("CA key");
        let ca = ca_params.self_signed(&ca_key).expect("CA certificate");
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);
        let mut wrong_ca_params = CertificateParams::new(vec!["wrong-root.example".to_string()])
            .expect("second CA params");
        wrong_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let wrong_ca_key = KeyPair::generate().expect("second CA key");
        let wrong_ca = wrong_ca_params
            .self_signed(&wrong_ca_key)
            .expect("second CA certificate");
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf = CertificateParams::new(vec!["leaf.example".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &ca_issuer)
            .expect("leaf should be signed by the CA");
        let leaf =
            crate::certificates::parser::CertificateParser::parse_certificate(leaf.der().as_ref())
                .expect("leaf should parse");
        let ca_info =
            crate::certificates::parser::CertificateParser::parse_certificate(ca.der().as_ref())
                .expect("CA should parse");
        let chain = CertificateChain {
            certificates: vec![leaf.clone(), ca_info.clone()],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        assert!(
            TrustStoreValidator::verify_chain_signatures(&chain, Some(ca.der().as_ref()), true,)
                .expect("valid chain should verify")
        );

        let leaf_only = CertificateChain {
            certificates: vec![leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        assert!(
            TrustStoreValidator::verify_chain_signatures(
                &leaf_only,
                Some(ca.der().as_ref()),
                false,
            )
            .expect("valid leaf signature should verify against its issuer")
        );
        let wrong_ca_info = crate::certificates::parser::CertificateParser::parse_certificate(
            wrong_ca.der().as_ref(),
        )
        .expect("unrelated CA should parse");
        let wrong_internal_link = CertificateChain {
            certificates: vec![leaf.clone(), wrong_ca_info],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        assert!(
            !TrustStoreValidator::verify_chain_signatures(
                &wrong_internal_link,
                Some(wrong_ca.der().as_ref()),
                true,
            )
            .expect("a valid but unrelated issuer key should fail the internal signature")
        );

        let mut malformed_leaf = leaf;
        malformed_leaf.der_bytes = vec![0];
        let malformed_chain = CertificateChain {
            certificates: vec![malformed_leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        assert!(
            TrustStoreValidator::verify_chain_signatures(
                &malformed_chain,
                Some(ca.der().as_ref()),
                false,
            )
            .is_err()
        );

        let mut missing_der_leaf = ca_info.clone();
        missing_der_leaf.der_bytes.clear();
        let missing_der_chain = CertificateChain {
            certificates: vec![missing_der_leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        assert!(
            !TrustStoreValidator::verify_chain_signatures(
                &missing_der_chain,
                Some(ca.der().as_ref()),
                true,
            )
            .expect("missing DER should fail closed")
        );
        assert!(
            !TrustStoreValidator::verify_chain_signatures(&leaf_only, None, false,)
                .expect("missing trust anchor should fail closed")
        );
    }

    #[test]
    fn test_platform_validation_accepts_an_exact_trusted_root() {
        let validator = TrustStoreValidator::new().expect("validator should initialize");
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("at least one trusted CA should be available");
        let certificate =
            crate::certificates::parser::CertificateParser::parse_certificate(&known_ca.der)
                .expect("trusted CA should parse");
        let chain = CertificateChain {
            certificates: vec![certificate],
            chain_length: 1,
            chain_size_bytes: known_ca.der.len(),
        };

        let result = validator
            .validate_chain(&chain)
            .expect("platform validation should return results");

        assert!(result.overall_trusted);
        assert!(result.trusted_count > 0);
        assert_eq!(result.total_platforms, TrustStore::all().len());
    }

    #[test]
    fn platform_validation_reports_unknown_self_signed_roots() {
        let validator = TrustStoreValidator::new().expect("validator should initialize");
        let subject = "CN=untrusted-root.example";
        let mut root = cert_with_subject(subject);
        root.issuer = subject.to_string();
        root.is_ca = true;
        let chain = CertificateChain {
            certificates: vec![root],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let status = validator
            .validate_against_platform(&chain, TrustStore::Mozilla)
            .expect("unknown roots should return an untrusted status");

        assert!(!status.trusted);
        assert!(
            status
                .message
                .contains("Self-signed root CA not found in Mozilla NSS trust store")
        );
    }

    #[test]
    fn platform_validation_can_use_a_stored_intermediate_as_trust_anchor() {
        let validator = TrustStoreValidator::new().expect("validator should initialize");
        let known_ca = CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("at least one trusted CA should be available");
        let mut intermediate = cert_with_subject(&known_ca.subject);
        intermediate.issuer = "CN=unlisted-issuer.example".to_string();
        intermediate.is_ca = true;
        let chain = CertificateChain {
            certificates: vec![intermediate],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let status = validator
            .validate_against_platform(&chain, TrustStore::Mozilla)
            .expect("stored intermediate should return a trust status");

        assert!(status.details.root_in_store);
        assert!(status.message.contains("Chain trusted via intermediate CA"));
        assert!(!status.trusted, "missing DER must fail closed");
    }

    #[test]
    fn test_validate_chain_classifies_certificate_roles_by_position() {
        let validator = TrustStoreValidator::new().expect("validator should initialize");
        let mut root = cert_with_subject("CN=Root CA");
        root.issuer = root.subject.clone();
        let roles_of = |certificates: Vec<CertificateInfo>| -> Vec<CertificateRole> {
            let chain = CertificateChain {
                chain_length: certificates.len(),
                certificates,
                chain_size_bytes: 0,
            };
            validator
                .validate_chain(&chain)
                .expect("validation should succeed")
                .per_certificate
                .iter()
                .map(|c| c.role)
                .collect()
        };

        assert_eq!(
            roles_of(vec![
                cert_with_subject("CN=leaf.example.com"),
                cert_with_subject("CN=Intermediate CA"),
                root,
            ]),
            vec![
                CertificateRole::Leaf,
                CertificateRole::Intermediate,
                CertificateRole::Root
            ]
        );
        // The usual server chain omits the root: its last certificate is an
        // intermediate, not a root.
        assert_eq!(
            roles_of(vec![
                cert_with_subject("CN=leaf.example.com"),
                cert_with_subject("CN=Intermediate CA"),
            ]),
            vec![CertificateRole::Leaf, CertificateRole::Intermediate]
        );
    }

    #[test]
    fn validate_certificate_checks_all_platform_stores() {
        let validator = TrustStoreValidator::new().expect("validator should initialize");
        let stores = CA_STORES.as_ref();
        let subject = stores
            .mozilla
            .certificates
            .first()
            .expect("Mozilla trust store should contain a certificate")
            .subject
            .clone();
        let certificate = cert_with_subject(&subject);
        let result = validator.validate_certificate(&certificate, CertificateRole::Leaf);

        let expected_platforms: Vec<_> = [
            (TrustStore::Mozilla, &stores.mozilla),
            (TrustStore::Apple, &stores.apple),
            (TrustStore::Android, &stores.android),
            (TrustStore::Java, &stores.java),
            (TrustStore::Windows, &stores.microsoft),
        ]
        .into_iter()
        .filter_map(|(platform, store)| {
            store
                .certificates
                .iter()
                .any(|ca| ca.subject == subject)
                .then_some(platform)
        })
        .collect();

        assert_eq!(result.platforms, expected_platforms);
        assert_eq!(result.in_trust_stores, !expected_platforms.is_empty());
        assert_eq!(result.role, CertificateRole::Leaf);
    }

    #[test]
    fn test_trust_validation_result_methods() {
        let mut platform_status = BTreeMap::new();

        platform_status.insert(
            TrustStore::Mozilla,
            PlatformTrustStatus {
                platform: TrustStore::Mozilla,
                trusted: true,
                trusted_root: Some("Root CA".to_string()),
                message: "Trusted".to_string(),
                details: ValidationDetails {
                    chain_verified: true,
                    root_in_store: true,
                    signatures_valid: true,
                    trust_anchor: Some("Root CA".to_string()),
                },
            },
        );

        platform_status.insert(
            TrustStore::Apple,
            PlatformTrustStatus {
                platform: TrustStore::Apple,
                trusted: false,
                trusted_root: None,
                message: "Not trusted".to_string(),
                details: ValidationDetails {
                    chain_verified: false,
                    root_in_store: false,
                    signatures_valid: false,
                    trust_anchor: None,
                },
            },
        );

        let result = TrustValidationResult {
            platform_status,
            overall_trusted: true,
            trusted_count: 1,
            total_platforms: 2,
            per_certificate: Vec::new(),
        };

        assert!(result.is_trusted_by(TrustStore::Mozilla));
        assert!(!result.is_trusted_by(TrustStore::Apple));

        let trusted = result.trusted_platforms();
        assert_eq!(trusted.len(), 1);
        assert!(trusted.contains(&TrustStore::Mozilla));

        let untrusted = result.untrusted_platforms();
        assert_eq!(untrusted.len(), 1);
        assert!(untrusted.contains(&TrustStore::Apple));
    }

    fn ca_params(common_name: &str) -> rcgen::CertificateParams {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
    }

    fn parse_info(der: &[u8]) -> CertificateInfo {
        crate::certificates::parser::CertificateParser::parse_certificate(der)
            .expect("generated certificate should parse")
    }

    fn store_entry(der: &[u8]) -> crate::data::CACertificate {
        let info = parse_info(der);
        crate::data::CACertificate {
            subject: info.subject,
            issuer: info.issuer,
            serial: "1".to_string(),
            not_before: String::new(),
            not_after: String::new(),
            der: der.to_vec(),
        }
    }

    #[test]
    fn platform_validation_trusts_a_cross_signed_copy_of_a_stored_root() {
        use rcgen::{Issuer, KeyPair};

        // Stored self-signed root.
        let root_params = ca_params("Cross Test Root");
        let root_key = KeyPair::generate().expect("root key");
        let root = root_params.self_signed(&root_key).expect("root");
        // A legacy CA absent from the store cross-signs the same root name+key,
        // like GTS Root R4 issued by GlobalSign Root CA.
        let legacy_params = ca_params("Legacy Cross Signer");
        let legacy_key = KeyPair::generate().expect("legacy key");
        let cross = ca_params("Cross Test Root")
            .signed_by(&root_key, &Issuer::from_params(&legacy_params, &legacy_key))
            .expect("cross-signed root");
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["leaf.example".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &Issuer::from_params(&root_params, &root_key))
            .expect("leaf");
        let chain = CertificateChain {
            certificates: vec![
                parse_info(leaf.der().as_ref()),
                parse_info(cross.der().as_ref()),
            ],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        // A same-named root with a different key is listed first: every
        // candidate must be tried, not only the first name match.
        let impostor = ca_params("Cross Test Root")
            .self_signed(&KeyPair::generate().expect("impostor key"))
            .expect("impostor root");
        let store = crate::data::CAStore {
            name: "Test".to_string(),
            certificates: vec![
                store_entry(impostor.der().as_ref()),
                store_entry(root.der().as_ref()),
            ],
        };
        let status =
            TrustStoreValidator::validate_against_store(&chain, TrustStore::Mozilla, &store)
                .expect("validation should run");
        assert!(status.trusted, "{}", status.message);
        assert!(status.details.signatures_valid);

        // A chain that omits the root is anchored by issuance.
        let leaf_only = CertificateChain {
            certificates: vec![parse_info(leaf.der().as_ref())],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let status =
            TrustStoreValidator::validate_against_store(&leaf_only, TrustStore::Mozilla, &store)
                .expect("validation should run");
        assert!(status.trusted, "{}", status.message);
        assert!(status.message.contains("Chain trusted via root CA"));

        // Only a same-named root with a different key: must stay untrusted.
        let impostor_only = crate::data::CAStore {
            name: "Test".to_string(),
            certificates: vec![store_entry(impostor.der().as_ref())],
        };
        let status = TrustStoreValidator::validate_against_store(
            &chain,
            TrustStore::Mozilla,
            &impostor_only,
        )
        .expect("validation should run");
        assert!(!status.trusted);
        assert!(status.details.root_in_store);
        assert!(status.message.contains("signature verification failed"));

        // A lone certificate reusing the stored root's name and key is not the
        // stored root and has nothing below it to vouch for: fail closed.
        let lone = CertificateChain {
            certificates: vec![parse_info(cross.der().as_ref())],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let status =
            TrustStoreValidator::validate_against_store(&lone, TrustStore::Mozilla, &store)
                .expect("validation should run");
        assert!(!status.trusted);

        // No candidate at all keeps the issuer-not-found diagnostic.
        let unrelated = crate::data::CAStore {
            name: "Test".to_string(),
            certificates: vec![store_entry(
                ca_params("Unrelated Root")
                    .self_signed(&KeyPair::generate().expect("unrelated key"))
                    .expect("unrelated root")
                    .der()
                    .as_ref(),
            )],
        };
        let status =
            TrustStoreValidator::validate_against_store(&chain, TrustStore::Mozilla, &unrelated)
                .expect("validation should run");
        assert!(!status.trusted);
        assert!(!status.details.root_in_store);
        assert!(
            status
                .message
                .contains("not found in Mozilla NSS trust store")
        );
    }

    #[test]
    fn test_forged_self_signed_root_matching_ca_name_is_not_trusted() {
        let validator = TrustStoreValidator::new().expect("test assertion should succeed");

        let stores = CA_STORES.as_ref();
        let known_subject = stores
            .mozilla
            .certificates
            .first()
            .map(|c| c.subject.clone())
            .expect("Mozilla store should contain at least one CA");

        // A self-signed certificate that merely reuses a trusted CA's name but is
        // not the stored CA (different/garbage DER) must never be trusted.
        let forged_root = CertificateInfo {
            subject: known_subject.clone(),
            issuer: known_subject,
            is_ca: true,
            der_bytes: vec![0x30, 0x82, 0x00, 0x01],
            ..Default::default()
        };

        let chain = CertificateChain {
            certificates: vec![forged_root],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let status = validator
            .validate_against_platform(&chain, TrustStore::Mozilla)
            .expect("validation should not error");

        assert!(
            !status.trusted,
            "forged root reusing a CA name must not be trusted"
        );
        assert!(
            !status.details.signatures_valid,
            "signature verification must fail for a forged root"
        );
    }

    #[tokio::test]
    #[ignore] // Requires network access
    async fn test_real_certificate_validation() {
        use crate::certificates::parser::CertificateParser;
        use crate::utils::network::Target;

        // Test with a well-known public certificate
        let target = Target::parse("www.google.com:443")
            .await
            .expect("test assertion should succeed");
        let parser = CertificateParser::new(target);
        let chain = parser
            .get_certificate_chain()
            .await
            .expect("test assertion should succeed");

        let validator = TrustStoreValidator::new().expect("test assertion should succeed");
        let result = validator
            .validate_chain(&chain)
            .expect("test assertion should succeed");

        // Google's certificate should be trusted by major platforms
        assert!(result.overall_trusted);
        assert!(result.trusted_count > 0);

        // Should be trusted by at least Mozilla and Google uses public CAs
    }
}
