// Client certificate limits - the server-key and signature constraints a
// client profile enforces after the handshake parameters are agreed.

use crate::certificates::parser::{
    CertificateChain, CertificateInfo, CertificateParser, PublicKeyFamily,
};
use crate::certificates::signature_algorithm::normalize_signature_algorithm_name;
use crate::certificates::validator::CertificateValidator;
use crate::data::client_data::ClientProfile;

/// A profile limit in bits; the client data marks "no limit" with -1.
pub(super) fn limit(bits: Option<i32>) -> Option<usize> {
    bits.and_then(|bits| usize::try_from(bits).ok())
        .filter(|bits| *bits > 0)
}

fn has_certificate_limits(profile: &ClientProfile) -> bool {
    profile.requires_sha2
        || [
            profile.min_rsa_bits,
            profile.max_rsa_bits,
            profile.min_ecdsa_bits,
        ]
        .into_iter()
        .any(|bits| limit(bits).is_some())
}

/// A chain the certificate phase validated: the certificates the server
/// presented and the path its validator judged (trust store and `--add-ca`
/// roots included), so a simulation served the same chain judges that path.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedChain {
    presented: Vec<Vec<u8>>,
    verified_path: Vec<CertificateInfo>,
}

impl ValidatedChain {
    pub(crate) fn from_analysis(analysis: &crate::scanner::CertificateAnalysisResult) -> Self {
        Self {
            presented: analysis
                .chain
                .certificates
                .iter()
                .map(|cert| cert.der_bytes.clone())
                .collect(),
            verified_path: analysis.verified_path(),
        }
    }

    /// Every chain the certificate phase of `results` validated: the main
    /// chain, then each other key type's.
    pub(crate) fn of_scan(results: &crate::scanner::ScanResults) -> Vec<Self> {
        let mut chains: Vec<Self> = results
            .certificate_chain
            .iter()
            .map(Self::from_analysis)
            .collect();
        for other in &results.additional_certificate_chains {
            chains.push(Self::from_analysis(&other.analysis));
        }
        chains
    }
}

/// The path a client verifies when the server presents `certificates`: the
/// validator's path when the certificate phase validated the same chain,
/// otherwise the path built from the certificates alone.
fn verified_path(
    certificates: &[rustls_pki_types::CertificateDer<'_>],
    validated: &[ValidatedChain],
) -> crate::Result<Vec<CertificateInfo>> {
    let presented = || certificates.iter().map(|der| der.as_ref());
    if let Some(chain) = validated
        .iter()
        .find(|chain| chain.presented.iter().map(Vec::as_slice).eq(presented()))
    {
        return Ok(chain.verified_path.clone());
    }
    let parsed = presented()
        .map(CertificateParser::parse_certificate)
        .collect::<crate::Result<Vec<_>>>()?;
    Ok(CertificateValidator::verified_path_certificates(
        &CertificateChain {
            chain_length: parsed.len(),
            chain_size_bytes: parsed.iter().map(|cert| cert.der_bytes.len()).sum(),
            certificates: parsed,
        },
    ))
}

/// Why `profile` would abort a handshake that presented `certificates`
/// (leaf first), or `None` when the client accepts them.
///
/// The rustls simulator completes the handshake without these checks, but
/// the real clients reject a server RSA key outside their size range, an
/// ECDSA key below their minimum, or a SHA-1/MD5 signature on the path they
/// verify when they require SHA-2 (SSL Labs handshake simulation reports
/// such clients as failing). The minimum and maximum DH sizes are applied
/// where finite-field DH is negotiated (captured-ClientHello replay).
pub(crate) fn certificate_rejection(
    profile: &ClientProfile,
    certificates: &[rustls_pki_types::CertificateDer<'_>],
    validated: &[ValidatedChain],
) -> crate::Result<Option<String>> {
    if !has_certificate_limits(profile) {
        return Ok(None);
    }
    let path = verified_path(certificates, validated)?;
    Ok(path
        .first()
        .and_then(|leaf| leaf_key_rejection(profile, leaf))
        .or_else(|| sha2_rejection(profile, &path)))
}

fn leaf_key_rejection(profile: &ClientProfile, leaf: &CertificateInfo) -> Option<String> {
    let bits = leaf.public_key_size?;
    match PublicKeyFamily::of(&leaf.public_key_algorithm) {
        PublicKeyFamily::Rsa => {
            if let Some(min) = limit(profile.min_rsa_bits).filter(|min| bits < *min) {
                return Some(format!(
                    "Client rejects the server certificate: RSA key of {bits} bits is below its {min}-bit minimum"
                ));
            }
            limit(profile.max_rsa_bits)
                .filter(|max| bits > *max)
                .map(|max| format!(
                    "Client rejects the server certificate: RSA key of {bits} bits exceeds its {max}-bit maximum"
                ))
        }
        _ if leaf.public_key_algorithm == "id-ecPublicKey" => limit(profile.min_ecdsa_bits)
            .filter(|min| bits < *min)
            .map(|min| format!(
                "Client rejects the server certificate: ECDSA key of {bits} bits is below its {min}-bit minimum"
            )),
        _ => None,
    }
}

/// SHA-1 and older digests (MD5, MD2, MD4) a SHA-2-only client refuses.
fn is_pre_sha2_signature(algorithm: &str) -> bool {
    let name = normalize_signature_algorithm_name(algorithm);
    ["SHA1", "MD5", "MD2", "MD4"]
        .iter()
        .any(|digest| name.contains(digest))
}

fn sha2_rejection(profile: &ClientProfile, path: &[CertificateInfo]) -> Option<String> {
    if !profile.requires_sha2 {
        return None;
    }
    path.iter()
        .find(|cert| is_pre_sha2_signature(&cert.signature_algorithm))
        .map(|cert| {
            format!(
                "Client rejects the server certificate chain: {} is signed with {}, but this client requires SHA-2 signatures",
                cert.subject, cert.signature_algorithm
            )
        })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::hash::MessageDigest;
    use openssl::pkey::{PKey, Private};
    use openssl::x509::{X509, X509NameBuilder};
    use rustls_pki_types::CertificateDer;

    fn profile() -> ClientProfile {
        ClientProfile {
            name: "Limits".to_string(),
            short_id: "limits".to_string(),
            cipher_string: None,
            tls13_ciphers: None,
            uses_sni: true,
            warning: None,
            handshake_bytes: None,
            protocol_flags: Vec::new(),
            tls_version: None,
            lowest_protocol: None,
            highest_protocol: None,
            services: Vec::new(),
            min_dh_bits: Some(-1),
            max_dh_bits: Some(-1),
            min_rsa_bits: Some(-1),
            max_rsa_bits: Some(-1),
            min_ecdsa_bits: Some(-1),
            curves: Vec::new(),
            requires_sha2: false,
            current: true,
        }
    }

    fn rsa_key(bits: u32) -> PKey<Private> {
        PKey::from_rsa(openssl::rsa::Rsa::generate(bits).expect("RSA key")).expect("RSA pkey")
    }

    fn ec_key(curve: openssl::nid::Nid) -> PKey<Private> {
        let group = openssl::ec::EcGroup::from_curve_name(curve).expect("EC group");
        PKey::from_ec_key(openssl::ec::EcKey::generate(&group).expect("EC key")).expect("EC pkey")
    }

    /// `subject`'s certificate for `key`, issued by `issuer` (self-signed
    /// when `None`) with `digest`.
    fn certificate(
        subject: &str,
        key: &PKey<Private>,
        issuer: Option<(&str, &PKey<Private>)>,
        digest: MessageDigest,
    ) -> CertificateDer<'static> {
        let name = |cn: &str| {
            let mut builder = X509NameBuilder::new().expect("name builder");
            builder.append_entry_by_text("CN", cn).expect("CN");
            builder.build()
        };
        let (issuer_name, signing_key) = issuer.unwrap_or((subject, key));
        let mut cert = X509::builder().expect("certificate builder");
        cert.set_version(2).expect("version");
        cert.set_subject_name(&name(subject)).expect("subject");
        cert.set_issuer_name(&name(issuer_name)).expect("issuer");
        cert.set_pubkey(key).expect("public key");
        cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).expect("start"))
            .expect("not before");
        cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).expect("end"))
            .expect("not after");
        cert.sign(signing_key, digest).expect("sign");
        CertificateDer::from(cert.build().to_der().expect("DER"))
    }

    fn reason(profile: &ClientProfile, certs: &[CertificateDer<'_>]) -> Option<String> {
        certificate_rejection(profile, certs, &[]).expect("certificates parse")
    }

    #[test]
    fn profiles_without_limits_accept_anything_without_parsing() {
        assert_eq!(
            reason(&profile(), &[CertificateDer::from(vec![0u8; 4])]),
            None
        );
        let unset = ClientProfile {
            min_rsa_bits: None,
            ..profile()
        };
        assert_eq!(reason(&unset, &[CertificateDer::from(vec![0u8; 4])]), None);
    }

    #[test]
    fn unparseable_certificates_are_errors_when_limits_apply() {
        let strict = ClientProfile {
            requires_sha2: true,
            ..profile()
        };
        assert!(
            certificate_rejection(&strict, &[CertificateDer::from(vec![0u8; 4])], &[]).is_err()
        );
    }

    #[test]
    fn rsa_key_size_outside_the_client_range_is_rejected() {
        let small = rsa_key(1024);
        let leaf = certificate("small.test", &small, None, MessageDigest::sha256());
        let strict = ClientProfile {
            min_rsa_bits: Some(2048),
            ..profile()
        };
        assert_eq!(
            reason(&strict, std::slice::from_ref(&leaf)).as_deref(),
            Some(
                "Client rejects the server certificate: RSA key of 1024 bits is below its 2048-bit minimum"
            )
        );
        let capped = ClientProfile {
            max_rsa_bits: Some(512),
            ..profile()
        };
        assert_eq!(
            reason(&capped, std::slice::from_ref(&leaf)).as_deref(),
            Some(
                "Client rejects the server certificate: RSA key of 1024 bits exceeds its 512-bit maximum"
            )
        );
        let within = ClientProfile {
            min_rsa_bits: Some(1024),
            max_rsa_bits: Some(4096),
            ..profile()
        };
        assert_eq!(reason(&within, &[leaf]), None);
    }

    #[test]
    fn ecdsa_key_below_the_client_minimum_is_rejected() {
        let key = ec_key(openssl::nid::Nid::X9_62_PRIME256V1);
        let leaf = certificate("ec.test", &key, None, MessageDigest::sha256());
        let strict = ClientProfile {
            min_ecdsa_bits: Some(384),
            ..profile()
        };
        assert_eq!(
            reason(&strict, std::slice::from_ref(&leaf)).as_deref(),
            Some(
                "Client rejects the server certificate: ECDSA key of 256 bits is below its 384-bit minimum"
            )
        );
        // RSA limits do not apply to an ECDSA key, nor ECDSA limits to RSA.
        let rsa_only = ClientProfile {
            min_rsa_bits: Some(4096),
            min_ecdsa_bits: Some(224),
            ..profile()
        };
        assert_eq!(reason(&rsa_only, &[leaf]), None);
        let rsa_leaf = certificate("rsa.test", &rsa_key(2048), None, MessageDigest::sha256());
        let ecdsa_only = ClientProfile {
            min_ecdsa_bits: Some(521),
            ..profile()
        };
        assert_eq!(reason(&ecdsa_only, &[rsa_leaf]), None);
    }

    /// An RSASSA-PSS key is an RSA key: the RSA limits apply to it.
    #[test]
    fn rsassa_pss_keys_are_held_to_the_rsa_limits() {
        let leaf = CertificateParser::parse_certificate(include_bytes!(
            "../../fixtures/certificates/public-key/rsa-pss-2048.der"
        ))
        .expect("RSA-PSS fixture");
        let strict = ClientProfile {
            min_rsa_bits: Some(4096),
            ..profile()
        };
        assert_eq!(
            leaf_key_rejection(&strict, &leaf).as_deref(),
            Some(
                "Client rejects the server certificate: RSA key of 2048 bits is below its 4096-bit minimum"
            )
        );
    }

    /// EdDSA keys are neither RSA nor ECDSA keys: neither limit applies.
    #[test]
    fn eddsa_keys_are_not_held_to_rsa_or_ecdsa_limits() {
        let key = PKey::generate_ed25519().expect("Ed25519 key");
        let leaf = certificate("ed.test", &key, None, MessageDigest::null());
        let strict = ClientProfile {
            min_rsa_bits: Some(2048),
            min_ecdsa_bits: Some(256),
            ..profile()
        };
        assert_eq!(reason(&strict, &[leaf]), None);
    }

    /// The client data has RSA and ECDSA limits only: a sized key of
    /// another type (DSA here) is not held to either.
    #[test]
    fn sized_keys_of_other_types_are_not_judged() {
        let dsa_leaf = CertificateInfo {
            public_key_algorithm: "dsaEncryption".to_string(),
            public_key_size: Some(1024),
            ..CertificateInfo::default()
        };
        let strict = ClientProfile {
            min_rsa_bits: Some(2048),
            max_rsa_bits: Some(512),
            min_ecdsa_bits: Some(4096),
            ..profile()
        };
        assert_eq!(leaf_key_rejection(&strict, &dsa_leaf), None);
    }

    #[test]
    fn sha1_signature_on_the_verified_path_fails_sha2_clients() {
        let root_key = rsa_key(2048);
        let ca_key = rsa_key(2048);
        let leaf_key = ec_key(openssl::nid::Nid::X9_62_PRIME256V1);
        // A self-signed SHA-1 root is never verified, so it does not count.
        let root = certificate("Root", &root_key, None, MessageDigest::sha1());
        let sha1_ca = certificate(
            "SHA1 CA",
            &ca_key,
            Some(("Root", &root_key)),
            MessageDigest::sha1(),
        );
        let leaf = certificate(
            "leaf.test",
            &leaf_key,
            Some(("SHA1 CA", &ca_key)),
            MessageDigest::sha256(),
        );
        let strict = ClientProfile {
            requires_sha2: true,
            ..profile()
        };
        assert_eq!(
            reason(&strict, &[leaf.clone(), sha1_ca, root.clone()]).as_deref(),
            Some(
                "Client rejects the server certificate chain: CN=SHA1 CA is signed with sha1WithRSAEncryption, but this client requires SHA-2 signatures"
            )
        );
        let sha2_ca = certificate(
            "SHA1 CA",
            &ca_key,
            Some(("Root", &root_key)),
            MessageDigest::sha256(),
        );
        assert_eq!(
            reason(&strict, &[leaf.clone(), sha2_ca.clone(), root]),
            None
        );
        assert_eq!(reason(&profile(), &[leaf, sha2_ca]), None);
        assert!(is_pre_sha2_signature("md5WithRSAEncryption"));
        assert!(!is_pre_sha2_signature("ecdsa-with-SHA384"));
    }

    /// A simulation served a chain the certificate phase validated judges
    /// the path its validator chose (with the scan's trust store and
    /// `--add-ca` roots); another chain is judged on its own.
    #[test]
    fn a_validated_chain_is_judged_on_the_validator_path() {
        let root_key = rsa_key(2048);
        let ca_key = rsa_key(2048);
        let leaf_key = ec_key(openssl::nid::Nid::X9_62_PRIME256V1);
        let sha1_ca = certificate(
            "Private CA",
            &ca_key,
            Some(("Root", &root_key)),
            MessageDigest::sha1(),
        );
        let leaf = certificate(
            "leaf.test",
            &leaf_key,
            Some(("Private CA", &ca_key)),
            MessageDigest::sha256(),
        );
        let parse = |der: &CertificateDer<'_>| {
            CertificateParser::parse_certificate(der.as_ref()).expect("parses")
        };
        let chain = CertificateChain {
            certificates: vec![parse(&leaf)],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let mut analysis = crate::scanner::CertificateAnalysisResult {
            validation: CertificateValidator::new("leaf.test".to_string())
                .validate_chain(&chain)
                .expect("validation"),
            chain,
            revocation: None,
            sct_delivery: None,
        };
        analysis.validation.verified_path = Some(vec![parse(&leaf), parse(&sha1_ca)]);
        // Served as the RSA chain beside an unrelated main chain.
        let mut main = analysis.clone();
        main.chain.certificates[0].der_bytes = vec![0];
        let results = crate::scanner::ScanResults {
            certificate_chain: Some(main),
            additional_certificate_chains: vec![crate::scanner::results::KeyTypeCertificateChain {
                key_type: "RSA".to_string(),
                analysis,
            }],
            ..Default::default()
        };
        let validated = ValidatedChain::of_scan(&results);
        assert_eq!(validated.len(), 2);
        let strict = ClientProfile {
            requires_sha2: true,
            ..profile()
        };
        let served = std::slice::from_ref(&leaf);
        assert!(
            certificate_rejection(&strict, served, &validated)
                .expect("judged")
                .is_some_and(|reason| reason.contains("CN=Private CA"))
        );
        assert_eq!(reason(&strict, served), None);
    }

    #[test]
    fn empty_certificate_list_is_not_rejected() {
        let strict = ClientProfile {
            requires_sha2: true,
            min_rsa_bits: Some(2048),
            ..profile()
        };
        assert_eq!(reason(&strict, &[]), None);
    }
}
