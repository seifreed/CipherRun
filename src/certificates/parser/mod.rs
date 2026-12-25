// Certificate Parser - Extract and parse certificate chains from TLS connections

pub mod checks;
pub mod extraction;
pub mod fingerprints;
pub mod parsing;
pub mod public_key;

pub use parsing::CertificateParser;
pub use public_key::PublicKeyFamily;

use serde::{Deserialize, Serialize};

/// Certificate information
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub not_before: String,
    pub not_after: String,
    pub expiry_countdown: Option<String>, // Human-readable countdown to expiry (e.g., "expires in 2 months and 28 days")
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_size: Option<usize>,
    pub rsa_exponent: Option<String>, // RSA public key exponent (e.g., "e 65537"), None for non-RSA keys
    pub san: Vec<String>,             // Subject Alternative Names
    pub is_ca: bool,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub extended_validation: bool,
    pub ev_oids: Vec<String>,
    pub pin_sha256: Option<String>, // Base64-encoded SHA256 hash of public key (HPKP per RFC 7469)
    pub fingerprint_sha256: Option<String>, // SHA256 hash of entire DER-encoded certificate (colon-separated hex)
    pub debian_weak_key: Option<bool>,      // CVE-2008-0166: Debian OpenSSL weak key (legacy check)
    pub aia_url: Option<String>, // Authority Information Access URL (CA Issuers URL for intermediate cert chain)
    pub certificate_transparency: Option<String>, // Certificate Transparency status: "Yes (certificate)", "Yes (TLS extension)", "Yes (OCSP)", "No"
    pub der_bytes: Vec<u8>,
}

impl CertificateInfo {
    /// Whether this certificate is barred from signing child certificates by its
    /// keyUsage extension.
    ///
    /// RFC 5280 §4.2.1.3: when the keyUsage extension is present, the subject
    /// public key MUST NOT be used to verify signatures on certificates unless
    /// the keyCertSign bit is set. An absent keyUsage extension (an empty list
    /// here) imposes no such restriction, so it does not forbid signing.
    pub fn key_usage_forbids_cert_signing(&self) -> bool {
        !self.key_usage.is_empty()
            && !self
                .key_usage
                .iter()
                .any(|usage| usage == "Certificate Sign")
    }

    /// Whether this certificate's extendedKeyUsage bars it from TLS server
    /// authentication.
    ///
    /// RFC 5280 §4.2.1.12: when the EKU extension is present, the certificate
    /// may be used only for the listed purposes. A TLS server leaf must
    /// therefore carry id-kp-serverAuth (or anyExtendedKeyUsage). An absent EKU
    /// extension (an empty list here) imposes no restriction. Returns true when
    /// this certificate may not be used for TLS server authentication.
    pub fn eku_forbids_tls_server_auth(&self) -> bool {
        !self.extended_key_usage.is_empty()
            && !self
                .extended_key_usage
                .iter()
                .any(|usage| usage == "Server Authentication" || usage == "Any")
    }
}

/// Most issuance paths [`CertificateChain::issuance_paths`] returns: a
/// bound on the work a server sending many same-named intermediates can
/// cause.
pub const MAX_ISSUANCE_PATHS: usize = 16;

/// Certificate chain
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateChain {
    pub certificates: Vec<CertificateInfo>,
    pub chain_length: usize,
    /// Total size of certificate chain in bytes (sum of all DER-encoded certificates)
    pub chain_size_bytes: usize,
}

impl CertificateChain {
    /// Get the leaf (server) certificate
    pub fn leaf(&self) -> Option<&CertificateInfo> {
        self.certificates.first()
    }

    /// Get intermediate certificates (excludes leaf at index 0 and self-signed root at the end)
    pub fn intermediates(&self) -> &[CertificateInfo] {
        if self.certificates.len() <= 1 {
            return &[];
        }
        // If the last certificate is a self-signed root CA, exclude it
        let end = if self.is_complete() {
            self.certificates.len() - 1
        } else {
            self.certificates.len()
        };
        if end <= 1 {
            return &[];
        }
        self.certificates.get(1..end).unwrap_or(&[])
    }

    /// The issuance path a client builds first from the presented
    /// certificates: the first of [`Self::issuance_paths`].
    pub fn issuance_path(&self) -> (CertificateChain, bool) {
        self.issuance_paths()
            .into_iter()
            .next()
            .unwrap_or_else(|| (self.path_of(&[]), false))
    }

    /// Every issuance path the presented certificates allow (at most
    /// [`MAX_ISSUANCE_PATHS`]), in the order a client tries them.
    ///
    /// Starting at the leaf, each step takes a not-yet-used presented
    /// certificate whose subject names the current certificate's issuer,
    /// until a self-issued certificate or no further issuer is found. Among
    /// several certificates with that name, each one whose key verifies the
    /// current certificate's signature starts its own path, in presented
    /// order (a cross-signed intermediate beside its other issuance, or an
    /// expired copy beside a renewed one, as Chrome's path builder tries every
    /// candidate issuer and backtracks from a path that fails); when none
    /// verifies, the first one carrying the name is used (whose signature the
    /// validator then reports). Servers sometimes send intermediates out of
    /// order, or add duplicates and unrelated certificates; browsers and
    /// OpenSSL build the path regardless, so a strictly positional check would
    /// wrongly report such a chain as broken. A chain sent in issuance order
    /// yields itself first. The flag is true when the presented list differs
    /// from the path (reordered or extra certificates). Empty without a leaf.
    pub fn issuance_paths(&self) -> Vec<(CertificateChain, bool)> {
        let issuers: Vec<Vec<usize>> = (0..self.certificates.len())
            .map(|index| self.issuer_candidates(index))
            .collect();
        let mut paths = Vec::new();
        let mut pending: Vec<Vec<usize>> = if self.certificates.is_empty() {
            Vec::new()
        } else {
            vec![vec![0]]
        };
        while paths.len() < MAX_ISSUANCE_PATHS
            && let Some(path) = pending.pop()
        {
            let current = path[path.len() - 1];
            let next: Vec<usize> = issuers[current]
                .iter()
                .copied()
                .filter(|candidate| !path.contains(candidate))
                .collect();
            let signed: Vec<usize> = next
                .iter()
                .copied()
                .filter(|&candidate| self.signed_by(current, candidate))
                .collect();
            let steps = if signed.is_empty() {
                next.into_iter().take(1).collect()
            } else {
                signed
            };
            if steps.is_empty() {
                let differs = !path.iter().copied().eq(0..self.certificates.len());
                paths.push((self.path_of(&path), differs));
                continue;
            }
            for step in steps.into_iter().rev() {
                let mut longer = path.clone();
                longer.push(step);
                pending.push(longer);
            }
        }
        paths
    }

    /// The presented certificates that carry the name of the issuer of the
    /// certificate at `index`, none for a self-issued one.
    fn issuer_candidates(&self, index: usize) -> Vec<usize> {
        let certificate = &self.certificates[index];
        if certificate.subject == certificate.issuer {
            return Vec::new();
        }
        (1..self.certificates.len())
            .filter(|&candidate| self.certificates[candidate].subject == certificate.issuer)
            .collect()
    }

    /// Whether the key of the certificate at `issuer` verifies the signature
    /// of the one at `child`.
    fn signed_by(&self, child: usize, issuer: usize) -> bool {
        let (child, issuer) = (&self.certificates[child], &self.certificates[issuer]);
        !child.der_bytes.is_empty()
            && !issuer.der_bytes.is_empty()
            && matches!(
                crate::certificates::signature_verify::verify_cert_signature(
                    &child.der_bytes,
                    &issuer.der_bytes
                ),
                Ok(true)
            )
    }

    /// The chain made of the presented certificates at `indices`.
    fn path_of(&self, indices: &[usize]) -> CertificateChain {
        let certificates: Vec<CertificateInfo> = indices
            .iter()
            .map(|&index| self.certificates[index].clone())
            .collect();
        CertificateChain {
            chain_length: certificates.len(),
            chain_size_bytes: certificates.iter().map(|cert| cert.der_bytes.len()).sum(),
            certificates,
        }
    }

    /// Check if chain is complete (has self-signed root CA)
    pub fn is_complete(&self) -> bool {
        self.certificates
            .last()
            .is_some_and(|c| c.is_ca && c.subject == c.issuer)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuance_path_follows_issuers_and_drops_unused_certificates() {
        let cert = |subject: &str, issuer: &str, der: u8| CertificateInfo {
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            der_bytes: vec![der; 3],
            ..Default::default()
        };
        let subjects = |chain: &CertificateChain| -> Vec<String> {
            chain
                .certificates
                .iter()
                .map(|cert| cert.subject.clone())
                .collect()
        };
        let leaf = cert("CN=leaf", "CN=int", 1);
        let intermediate = cert("CN=int", "CN=root", 2);
        let root = cert("CN=root", "CN=root", 3);
        let other = cert("CN=other", "CN=other", 4);
        let chain_of = |certificates: Vec<CertificateInfo>| CertificateChain {
            chain_length: certificates.len(),
            certificates,
            chain_size_bytes: 0,
        };

        let (path, differs) =
            chain_of(vec![leaf.clone(), intermediate.clone(), root.clone()]).issuance_path();
        assert_eq!(subjects(&path), ["CN=leaf", "CN=int", "CN=root"]);
        assert!(!differs);
        assert_eq!((path.chain_length, path.chain_size_bytes), (3, 9));

        let (path, differs) = chain_of(vec![
            leaf.clone(),
            other,
            root.clone(),
            intermediate.clone(),
            root,
        ])
        .issuance_path();
        assert_eq!(subjects(&path), ["CN=leaf", "CN=int", "CN=root"]);
        assert!(differs);

        // A leaf whose issuer was not sent: the path is the leaf alone.
        let (path, differs) = chain_of(vec![leaf]).issuance_path();
        assert_eq!(subjects(&path), ["CN=leaf"]);
        assert!(!differs);

        let (path, differs) = chain_of(Vec::new()).issuance_path();
        assert!(path.certificates.is_empty());
        assert!(!differs);
    }

    #[test]
    fn issuance_path_picks_the_same_named_issuer_whose_key_signed() {
        // A CA re-keyed under the same name: the server sends the old
        // certificate first, but only the new key signed the leaf.
        let ca = |key: &rcgen::KeyPair| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Rekeyed CA");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let certificate = params.self_signed(key).expect("CA");
            (params, certificate)
        };
        let (old_key, new_key) = (
            rcgen::KeyPair::generate().expect("key"),
            rcgen::KeyPair::generate().expect("key"),
        );
        let (_, old_ca) = ca(&old_key);
        let (new_params, new_ca) = ca(&new_key);
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["www.example.com".to_string()])
            .expect("leaf")
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_params(&new_params, &new_key),
            )
            .expect("leaf");
        let parse = |der: &[u8]| CertificateParser::parse_certificate(der).expect("parses");
        let chain = CertificateChain {
            certificates: vec![parse(leaf.der()), parse(old_ca.der()), parse(new_ca.der())],
            chain_length: 3,
            chain_size_bytes: 0,
        };

        let (path, differs) = chain.issuance_path();
        assert_eq!(path.certificates.len(), 2);
        assert_eq!(path.certificates[1].der_bytes, new_ca.der().to_vec());
        assert!(differs);

        let anchor = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(anchor.path(), new_ca.pem()).expect("anchor written");
        let validator =
            crate::certificates::validator::CertificateValidator::with_platform_trust_and_additional_ca(
                "www.example.com".into(),
                anchor.path(),
            )
            .expect("validator");
        let result = validator.validate_chain(&chain).expect("validation");
        assert!(result.trust_chain_valid, "{:?}", result.issues);
    }

    #[test]
    fn issuance_paths_try_every_signing_copy_up_to_a_bound() {
        let key = rcgen::KeyPair::generate().expect("key");
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Copied CA");
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let copies: Vec<_> = (0..MAX_ISSUANCE_PATHS + 4)
            .map(|_| ca.self_signed(&key).expect("copy"))
            .collect();
        let leaf = rcgen::CertificateParams::new(vec!["www.example.com".to_string()])
            .expect("leaf")
            .signed_by(
                &rcgen::KeyPair::generate().expect("leaf key"),
                &rcgen::Issuer::from_params(&ca, &key),
            )
            .expect("leaf");
        let parse = |der: &[u8]| CertificateParser::parse_certificate(der).expect("parses");
        let mut certificates = vec![parse(leaf.der())];
        certificates.extend(copies.iter().map(|copy| parse(copy.der())));
        let chain = CertificateChain {
            chain_length: certificates.len(),
            certificates,
            chain_size_bytes: 0,
        };

        let paths = chain.issuance_paths();
        assert_eq!(paths.len(), MAX_ISSUANCE_PATHS);
        // In presented order, each copy (self-issued) ends its own path.
        for (index, (path, differs)) in paths.iter().enumerate() {
            assert_eq!(path.certificates.len(), 2);
            assert_eq!(path.certificates[1].der_bytes, copies[index].der().to_vec());
            assert!(*differs);
        }
        assert!(
            chain.issuance_paths()[0].0.certificates[1].der_bytes
                == chain.issuance_path().0.certificates[1].der_bytes
        );
    }

    #[test]
    fn test_certificate_chain_helpers() {
        let leaf = CertificateInfo {
            subject: "CN=leaf".to_string(),
            is_ca: false,
            ..Default::default()
        };
        let root = CertificateInfo {
            subject: "CN=root".to_string(),
            issuer: "CN=root".to_string(),
            is_ca: true,
            ..Default::default()
        };

        let chain = CertificateChain {
            certificates: vec![leaf.clone(), root.clone()],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        assert_eq!(chain.leaf().unwrap().subject, "CN=leaf");
        // [leaf, root] chain: 0 intermediates (root is excluded)
        assert_eq!(chain.intermediates().len(), 0);
        assert!(chain.is_complete());

        let leaf_only_chain = CertificateChain {
            certificates: vec![leaf.clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        assert!(leaf_only_chain.intermediates().is_empty());
        assert!(!leaf_only_chain.is_complete());

        // Chain ending with intermediate (not self-signed) should be incomplete
        let intermediate = CertificateInfo {
            subject: "CN=intermediate".to_string(),
            issuer: "CN=root".to_string(),
            is_ca: true,
            ..Default::default()
        };
        let incomplete_chain = CertificateChain {
            certificates: vec![leaf.clone(), intermediate.clone()],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        assert!(!incomplete_chain.is_complete());
        // Incomplete chain [leaf, intermediate]: 1 intermediate (no root to exclude)
        assert_eq!(incomplete_chain.intermediates().len(), 1);

        // Full chain [leaf, intermediate, root]: 1 intermediate
        let full_chain = CertificateChain {
            certificates: vec![leaf.clone(), intermediate, root.clone()],
            chain_length: 3,
            chain_size_bytes: 0,
        };
        assert!(full_chain.is_complete());
        assert_eq!(full_chain.intermediates().len(), 1);
        assert_eq!(full_chain.intermediates()[0].subject, "CN=intermediate");
    }

    #[test]
    fn test_key_usage_absent_does_not_forbid_cert_signing() {
        let cert = CertificateInfo {
            key_usage: vec![],
            ..Default::default()
        };
        assert!(!cert.key_usage_forbids_cert_signing());
    }

    #[test]
    fn test_key_usage_with_cert_sign_does_not_forbid_cert_signing() {
        let cert = CertificateInfo {
            key_usage: vec![
                "Digital Signature".to_string(),
                "Certificate Sign".to_string(),
            ],
            ..Default::default()
        };
        assert!(!cert.key_usage_forbids_cert_signing());
    }

    #[test]
    fn test_key_usage_present_without_cert_sign_forbids_cert_signing() {
        let cert = CertificateInfo {
            key_usage: vec!["Digital Signature".to_string()],
            ..Default::default()
        };
        assert!(cert.key_usage_forbids_cert_signing());
    }

    #[test]
    fn test_eku_absent_does_not_forbid_tls_server_auth() {
        let cert = CertificateInfo {
            extended_key_usage: vec![],
            ..Default::default()
        };
        assert!(!cert.eku_forbids_tls_server_auth());
    }

    #[test]
    fn test_eku_with_server_auth_does_not_forbid_tls_server_auth() {
        let cert = CertificateInfo {
            extended_key_usage: vec![
                "Server Authentication".to_string(),
                "Client Authentication".to_string(),
            ],
            ..Default::default()
        };
        assert!(!cert.eku_forbids_tls_server_auth());
    }

    #[test]
    fn test_eku_any_does_not_forbid_tls_server_auth() {
        let cert = CertificateInfo {
            extended_key_usage: vec!["Any".to_string()],
            ..Default::default()
        };
        assert!(!cert.eku_forbids_tls_server_auth());
    }

    #[test]
    fn test_eku_present_without_server_auth_forbids_tls_server_auth() {
        let cert = CertificateInfo {
            extended_key_usage: vec!["Client Authentication".to_string()],
            ..Default::default()
        };
        assert!(cert.eku_forbids_tls_server_auth());
    }
}
