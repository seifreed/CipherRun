//! Subject public key naming, sizing and classification.
//!
//! x509-parser decodes only rsaEncryption, id-ecPublicKey and DSA keys, and
//! sizes only the first two. Every key-size consumer (key strength and the
//! SSL Labs key caps, compliance, policy, client simulation) needs a size for
//! the other key types a certificate can carry too, or an RSASSA-PSS key
//! escapes the RSA limits and fails closed as "size unknown".

use x509_parser::der_parser::asn1_rs::{self, Integer, Tag};
use x509_parser::prelude::*;

/// Algorithm OID for Ed25519 signing/public keys (RFC 8410).
const ED25519_OID: &str = "1.3.101.112";
/// Algorithm OID for Ed448 signing/public keys (RFC 8410).
const ED448_OID: &str = "1.3.101.113";
/// Algorithm OID for X25519 key-agreement keys (RFC 8410).
const X25519_OID: &str = "1.3.101.110";
/// Algorithm OID for X448 key-agreement keys (RFC 8410).
const X448_OID: &str = "1.3.101.111";
/// id-RSASSA-PSS (RFC 4055): an RSA key restricted to PSS signatures.
const RSASSA_PSS_OID: &str = "1.2.840.113549.1.1.10";

/// Key algorithms neither x509-parser nor the post-quantum table names, with
/// the names OpenSSL prints: GOST R 34.10-2001 and GOST R 34.10-2012 keys
/// (RFC 4491, RFC 9215).
const OTHER_KEY_ALGORITHM_NAMES: &[(&str, &str)] = &[
    ("1.2.643.2.2.19", "gost2001"),
    ("1.2.643.7.1.1.1.1", "gost2012_256"),
    ("1.2.643.7.1.1.1.2", "gost2012_512"),
];

/// id-ecPublicKey (RFC 5480 §2.1.1): an elliptic-curve key on a named curve.
const EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
/// Named curves (RFC 5480 §2.1.1.1) with the names OpenSSL prints.
const NAMED_CURVES: &[(&str, &str)] = &[
    ("1.2.840.10045.3.1.7", "prime256v1"),
    ("1.3.132.0.34", "secp384r1"),
    ("1.3.132.0.35", "secp521r1"),
];

/// Named curve of a certificate's id-ecPublicKey key, by OpenSSL's name
/// (`prime256v1`, `secp384r1`, `secp521r1`) or by OID for other curves.
/// `None` for another key type, a certificate that does not parse, or
/// explicit curve parameters (RFC 5480 requires a named curve).
pub fn ec_named_curve(der: &[u8]) -> Option<String> {
    let cert = match X509Certificate::from_der(der) {
        Ok((_, cert)) => cert,
        Err(error) => {
            log_ec_curve_unknown(&error);
            return None;
        }
    };
    let algorithm = &cert.public_key().algorithm;
    if algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY_OID {
        return None;
    }
    let Some(oid) = algorithm
        .parameters
        .as_ref()
        .filter(|parameters| parameters.tag() == Tag::Oid)
        .and_then(|parameters| parameters.as_oid().ok())
    else {
        log_ec_curve_unknown(&"EC parameters are not a named curve");
        return None;
    };
    let oid = oid.to_id_string();
    Some(
        NAMED_CURVES
            .iter()
            .find(|(known, _)| *known == oid)
            .map_or(oid, |(_, name)| (*name).to_string()),
    )
}

fn log_ec_curve_unknown(error: &dyn std::fmt::Display) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.public_key.curve_unknown", error_type = "x509_parse", outcome = "curve_unknown", error = %error, "Certificate elliptic-curve parameters could not be read; curve unknown");
}

/// Key families that share size thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyFamily {
    /// RSA, including RSASSA-PSS keys: modulus size.
    Rsa,
    /// Finite-field DSA: size of the prime p, judged like RSA (SP 800-57).
    Dsa,
    /// ECDSA, EdDSA and X25519/X448 keys: curve-sized keys.
    EllipticCurve,
    /// NIST post-quantum signature keys: ML-DSA (FIPS 204), SLH-DSA
    /// (FIPS 205) and composite ML-DSA (RFC 10073). Approved algorithms
    /// with fixed parameter sets, so they have no size thresholds.
    PostQuantum,
    /// GOST and unrecognised keys: no size thresholds, strength unknown.
    Other,
}

impl PublicKeyFamily {
    /// Classify a public-key algorithm name as `CertificateParser` emits it
    /// (`rsaEncryption`, `rsassaPss`, `dsaEncryption`, `id-ecPublicKey`,
    /// `ed25519`, `x25519`, `ML-DSA-65`, ...), also accepting looser names
    /// such as `RSA` and the numeric post-quantum OIDs stored results keep.
    /// Post-quantum names come first: composite names such as
    /// `MLDSA65-ECDSA-P256-SHA512` also name their classical component.
    pub fn of(algorithm: &str) -> Self {
        if crate::pqc::chain_size::is_pqc_signature_oid(algorithm) {
            return PublicKeyFamily::PostQuantum;
        }
        let algorithm = algorithm.to_ascii_lowercase();
        if ["ml-dsa", "mldsa", "slh-dsa"]
            .iter()
            .any(|name| algorithm.contains(name))
        {
            PublicKeyFamily::PostQuantum
        } else if ["ed25519", "ed448", "x25519", "x448"]
            .iter()
            .any(|name| algorithm.contains(name))
            || algorithm.starts_with("ec")
            || algorithm.contains("ecpublickey")
            || algorithm.contains("ecdsa")
        {
            PublicKeyFamily::EllipticCurve
        } else if algorithm.contains("rsa") {
            PublicKeyFamily::Rsa
        } else if algorithm == "dsaencryption" || algorithm == "dsa" {
            PublicKeyFamily::Dsa
        } else {
            PublicKeyFamily::Other
        }
    }

    /// Security strength of a `bits`-bit key of this family as the RSA
    /// modulus of the same strength (NIST SP 800-57 Part 1 Table 2), so keys
    /// of different families compare; `None` for keys without a size
    /// threshold (post-quantum, unrecognised).
    pub fn rsa_equivalent_bits(self, bits: usize) -> Option<usize> {
        match self {
            PublicKeyFamily::Rsa | PublicKeyFamily::Dsa => Some(bits),
            PublicKeyFamily::EllipticCurve => Some(rsa_equivalent_of_curve(bits)),
            PublicKeyFamily::PostQuantum | PublicKeyFamily::Other => None,
        }
    }
}

/// RSA modulus of the same security strength as an elliptic-curve key of
/// `bits` (NIST SP 800-57 Part 1 Table 2: 160-223 ~ 1024, 224-255 ~ 2048,
/// 256-383 ~ 3072, 384-511 ~ 7680, 512+ ~ 15360). X25519 (253 bits) and
/// Ed25519 are 128-bit curves, grouped with P-256.
pub(crate) fn rsa_equivalent_of_curve(bits: usize) -> usize {
    match bits {
        512.. => 15360,
        384.. => 7680,
        250.. => 3072,
        224.. => 2048,
        160.. => 1024,
        _ => 512,
    }
}

/// Map a certificate's public-key algorithm to a stable, human-readable name.
///
/// x509-parser exposes the algorithm only as a numeric OID (e.g.
/// `1.2.840.10045.2.1`). Downstream key-strength and formatting logic classify
/// keys by name, so emit OpenSSL's names here at the parse boundary. Keys
/// x509-parser does not decode (EdDSA, X25519/X448, RSASSA-PSS, ML-DSA,
/// SLH-DSA, composite ML-DSA, GOST) are named by their OID before falling
/// back to the parsed key type. A key nothing recognises keeps its numeric
/// OID and is logged once, so the certificate still parses.
pub(super) fn public_key_algorithm_name(spki: &SubjectPublicKeyInfo) -> String {
    let oid = spki.algorithm.algorithm.to_string();
    match oid.as_str() {
        ED25519_OID => return "ed25519".to_string(),
        ED448_OID => return "ed448".to_string(),
        X25519_OID => return "x25519".to_string(),
        X448_OID => return "x448".to_string(),
        RSASSA_PSS_OID => return "rsassaPss".to_string(),
        _ => {}
    }
    if let Some(name) = super::parsing::pqc_algorithm_name(&oid).or_else(|| {
        OTHER_KEY_ALGORITHM_NAMES
            .iter()
            .find(|(known, _)| *known == oid)
            .map(|(_, name)| *name)
    }) {
        return name.to_string();
    }

    use x509_parser::public_key::PublicKey;
    match spki.parsed() {
        Ok(PublicKey::RSA(_)) => "rsaEncryption".to_string(),
        Ok(PublicKey::EC(_)) => "id-ecPublicKey".to_string(),
        Ok(PublicKey::DSA(_)) => "dsaEncryption".to_string(),
        _ => {
            log_public_key_unrecognized(&oid);
            oid
        }
    }
}

/// The RSAPublicKey (RFC 8017 A.1.1) of an rsaEncryption or RSASSA-PSS key;
/// `None` for every other key type and for malformed RSA keys, whose size
/// check already logs the parse failure.
pub(super) fn rsa_public_key<'a>(
    spki: &'a SubjectPublicKeyInfo,
    family: PublicKeyFamily,
) -> Option<x509_parser::public_key::RSAPublicKey<'a>> {
    if family != PublicKeyFamily::Rsa {
        return None;
    }
    match x509_parser::public_key::RSAPublicKey::from_der(&spki.subject_public_key.data) {
        Ok((_, rsa)) => Some(rsa),
        Err(error) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "certificate.public_key.rsa_exponent_unknown", error_type = "x509_parse", outcome = "exponent_unknown", error = %error, "RSA public key could not be parsed; exponent and Debian weak-key status unknown");
            None
        }
    }
}

/// Public key size in bits, as OpenSSL reports it for RSA, RSASSA-PSS (the
/// modulus) and DSA (the prime p). EdDSA and X25519/X448 keys report their
/// encoded length (RFC 8032, RFC 7748): 256 bits for the 25519 curves, 456
/// for Ed448 and 448 for X448. `None` when the key is malformed, when DSA
/// parameters are inherited from the issuer, or for other key types.
pub(super) fn public_key_size(spki: &SubjectPublicKeyInfo) -> Option<usize> {
    let key = &spki.subject_public_key.data;
    match spki.algorithm.algorithm.to_id_string().as_str() {
        ED25519_OID | X25519_OID => return Some(256),
        ED448_OID => return Some(456),
        X448_OID => return Some(448),
        RSASSA_PSS_OID => return rsa_modulus_bits(key),
        _ => {}
    }
    match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => unsigned_bit_length(rsa.modulus),
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => Some(ec.key_size()),
        Ok(x509_parser::public_key::PublicKey::DSA(_)) => dsa_prime_bits(spki),
        Ok(_) => None,
        Err(error) => {
            log_public_key_unparsed(&error);
            None
        }
    }
}

/// RSAPublicKey (RFC 8017 A.1.1) modulus size, shared by rsaEncryption and
/// RSASSA-PSS keys.
fn rsa_modulus_bits(key: &[u8]) -> Option<usize> {
    match x509_parser::public_key::RSAPublicKey::from_der(key) {
        Ok((_, rsa)) => unsigned_bit_length(rsa.modulus),
        Err(error) => {
            log_public_key_unparsed(&error);
            None
        }
    }
}

/// DSA key size: the bit length of p in Dss-Parms (RFC 3279 §2.3.2). Absent
/// parameters mean the key inherits them from its issuer, so the size is
/// unknown here.
fn dsa_prime_bits(spki: &SubjectPublicKeyInfo) -> Option<usize> {
    let parameters = spki
        .algorithm
        .parameters
        .as_ref()
        .filter(|parameters| parameters.tag() == Tag::Sequence)?;
    match <Integer as asn1_rs::FromDer<asn1_rs::Error>>::from_der(parameters.data) {
        Ok((_, prime)) => unsigned_bit_length(prime.as_ref()),
        Err(error) => {
            log_public_key_unparsed(&error);
            None
        }
    }
}

/// Bit length of a big-endian unsigned integer, ignoring DER's leading zero
/// bytes; `None` for zero.
fn unsigned_bit_length(bytes: &[u8]) -> Option<usize> {
    let start = bytes.iter().position(|byte| *byte != 0)?;
    Some((bytes.len() - start) * 8 - bytes[start].leading_zeros() as usize)
}

fn log_public_key_unrecognized(oid: &str) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.public_key.unrecognized", algorithm_oid = %oid, outcome = "size_unknown", "Certificate public key algorithm not recognised; key size unknown");
}

fn log_public_key_unparsed(error: &dyn std::fmt::Display) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.public_key.unparsed", error_type = "x509_parse", outcome = "size_unknown", error = %error, "Certificate public key could not be parsed; key size unknown");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    /// Fixtures generated by `scripts/gen_ec_public_key_fixtures.sh`
    /// (`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:<curve>
    /// -pkeyopt ec_param_enc:<named_curve|explicit>`).
    #[test]
    fn ec_named_curve_names_the_curve_of_an_ec_key() {
        for (der, curve) in [
            (
                &include_bytes!("../../../fixtures/certificates/public-key/ec-prime256v1.der")[..],
                "prime256v1",
            ),
            (
                &include_bytes!("../../../fixtures/certificates/public-key/ec-secp384r1.der")[..],
                "secp384r1",
            ),
            (
                &include_bytes!("../../../fixtures/certificates/public-key/ec-secp521r1.der")[..],
                "secp521r1",
            ),
            // Curves without an OpenSSL name here keep their OID.
            (
                &include_bytes!("../../../fixtures/certificates/public-key/ec-secp256k1.der")[..],
                "1.3.132.0.10",
            ),
        ] {
            assert_eq!(ec_named_curve(der).as_deref(), Some(curve));
        }
    }

    #[test]
    fn ec_named_curve_is_none_without_a_named_ec_curve() {
        // Not an EC key.
        assert_eq!(
            ec_named_curve(include_bytes!(
                "../../../fixtures/certificates/public-key/rsa-pss-2048.der"
            )),
            None
        );
        // Explicit curve parameters (RFC 5480 requires a named curve).
        assert_eq!(
            ec_named_curve(include_bytes!(
                "../../../fixtures/certificates/public-key/ec-explicit-prime256v1.der"
            )),
            None
        );
        // Not a certificate.
        assert_eq!(ec_named_curve(&[]), None);
    }

    #[test]
    fn classifies_key_algorithm_names() {
        for (algorithm, family) in [
            ("rsaEncryption", PublicKeyFamily::Rsa),
            ("rsassaPss", PublicKeyFamily::Rsa),
            ("RSA", PublicKeyFamily::Rsa),
            ("dsaEncryption", PublicKeyFamily::Dsa),
            ("DSA", PublicKeyFamily::Dsa),
            ("id-ecPublicKey", PublicKeyFamily::EllipticCurve),
            ("ECDSA", PublicKeyFamily::EllipticCurve),
            ("EC", PublicKeyFamily::EllipticCurve),
            ("ed25519", PublicKeyFamily::EllipticCurve),
            ("ed448", PublicKeyFamily::EllipticCurve),
            ("x25519", PublicKeyFamily::EllipticCurve),
            ("x448", PublicKeyFamily::EllipticCurve),
            ("ML-DSA-65", PublicKeyFamily::PostQuantum),
            ("HASH-ML-DSA-87-WITH-SHA512", PublicKeyFamily::PostQuantum),
            ("SLH-DSA-SHAKE-256f", PublicKeyFamily::PostQuantum),
            ("MLDSA65-RSA3072-PSS-SHA512", PublicKeyFamily::PostQuantum),
            ("MLDSA87-ECDSA-P384-SHA512", PublicKeyFamily::PostQuantum),
            ("2.16.840.1.101.3.4.3.18", PublicKeyFamily::PostQuantum),
            ("1.3.6.1.5.5.7.6.40", PublicKeyFamily::PostQuantum),
            ("gost2012_256", PublicKeyFamily::Other),
            ("1.2.3.4", PublicKeyFamily::Other),
        ] {
            assert_eq!(PublicKeyFamily::of(algorithm), family, "{algorithm}");
        }
    }

    /// DER SubjectPublicKeyInfo from an AlgorithmIdentifier body and key bytes.
    fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
        let mut algorithm_identifier = vec![0x30, u8::try_from(algorithm.len()).unwrap()];
        algorithm_identifier.extend_from_slice(algorithm);
        let mut bit_string = vec![0x03, u8::try_from(key.len() + 1).unwrap(), 0x00];
        bit_string.extend_from_slice(key);
        let body = [algorithm_identifier, bit_string].concat();
        let mut der = vec![0x30, u8::try_from(body.len()).unwrap()];
        der.extend_from_slice(&body);
        der
    }

    fn size_of(der: &[u8]) -> Option<usize> {
        let (_, info) = SubjectPublicKeyInfo::from_der(der).unwrap();
        public_key_size(&info)
    }

    const RSA_ENCRYPTION: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    const RSASSA_PSS: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
    ];
    const DSA: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
    /// RSAPublicKey { modulus 0x00c1 (8 bits), exponent 3 }.
    const RSA_KEY: &[u8] = &[0x30, 0x07, 0x02, 0x02, 0x00, 0xc1, 0x02, 0x01, 0x03];
    /// DSAPublicKey ::= INTEGER y.
    const DSA_KEY: &[u8] = &[0x02, 0x01, 0x05];

    #[test]
    fn sizes_rsa_and_pss_moduli_and_dsa_primes() {
        assert_eq!(size_of(&spki(RSA_ENCRYPTION, RSA_KEY)), Some(8));
        assert_eq!(size_of(&spki(RSASSA_PSS, RSA_KEY)), Some(8));
        // Dss-Parms { p = 0x0fff (12 bits), q, g }.
        let parameters = [
            0x30, 0x0a, 0x02, 0x02, 0x0f, 0xff, 0x02, 0x01, 0x03, 0x02, 0x01, 0x02,
        ];
        assert_eq!(
            size_of(&spki(&[DSA, &parameters[..]].concat(), DSA_KEY)),
            Some(12)
        );
        // Parameters inherited from the issuer: the size is not in this key.
        assert_eq!(size_of(&spki(DSA, DSA_KEY)), None);
    }

    #[test]
    fn malformed_keys_have_unknown_size_and_are_logged() {
        #[derive(Clone)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer(Default::default());
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            // rsaEncryption and RSASSA-PSS keys that are not RSAPublicKey.
            assert_eq!(size_of(&spki(RSA_ENCRYPTION, &[0x05, 0x00])), None);
            assert_eq!(size_of(&spki(RSASSA_PSS, &[0x05, 0x00])), None);
            // Dss-Parms whose p is a BOOLEAN.
            let parameters = [0x30, 0x03, 0x01, 0x01, 0xff];
            assert_eq!(
                size_of(&spki(&[DSA, &parameters[..]].concat(), DSA_KEY)),
                None
            );
        });
        let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "certificate.public_key.unparsed"
            })
            .collect();
        assert_eq!(events.len(), 3, "{logs}");
        for event in events {
            assert_eq!(event["level"], "WARN");
            assert_eq!(event["fields"]["outcome"], "size_unknown");
            assert_eq!(event["fields"]["error_type"], "x509_parse");
        }
    }

    #[test]
    fn malformed_rsa_key_has_no_rsa_public_key_and_is_logged() {
        #[derive(Clone)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer(Default::default());
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let malformed = spki(RSA_ENCRYPTION, &[0x05, 0x00]);
        let (_, info) = SubjectPublicKeyInfo::from_der(&malformed).unwrap();
        crate::test_tracing::with_subscriber(subscriber, || {
            assert!(rsa_public_key(&info, PublicKeyFamily::Rsa).is_none());
        });
        let well_formed = spki(RSA_ENCRYPTION, RSA_KEY);
        let (_, info) = SubjectPublicKeyInfo::from_der(&well_formed).unwrap();
        assert_eq!(
            rsa_public_key(&info, PublicKeyFamily::Rsa).map(|rsa| rsa.exponent.to_vec()),
            Some(vec![0x03])
        );

        let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| {
                event["fields"]["event_name"] == "certificate.public_key.rsa_exponent_unknown"
            })
            .unwrap_or_else(|| panic!("missing rsa_exponent_unknown event: {logs}"));
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["outcome"], "exponent_unknown");
        assert_eq!(event["fields"]["error_type"], "x509_parse");
    }

    /// An X25519 certificate whose key OID (1.3.101.110) is rewritten to the
    /// unassigned 1.3.101.127: no name and no size, so the OID is shown.
    #[test]
    fn unknown_key_algorithms_fall_back_to_the_oid_without_a_size() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;

        let key = PKey::generate_x25519().unwrap();
        let signer = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_pubkey(&key).unwrap();
        let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        builder.set_not_before(&now).unwrap();
        builder.set_not_after(&now).unwrap();
        builder.sign(&signer, MessageDigest::sha256()).unwrap();
        let mut der = builder.build().to_der().unwrap();
        let x25519_oid = [0x06, 0x03, 0x2b, 0x65, 0x6e];
        let offset = der
            .windows(x25519_oid.len())
            .position(|window| window == x25519_oid)
            .unwrap();
        der[offset + 4] = 0x7f;

        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        assert_eq!(public_key_algorithm_name(cert.public_key()), "1.3.101.127");
        assert_eq!(public_key_size(cert.public_key()), None);
    }

    fn name_of(der: &[u8]) -> String {
        let (_, info) = SubjectPublicKeyInfo::from_der(der).unwrap();
        public_key_algorithm_name(&info)
    }

    /// AlgorithmIdentifier body holding only the OID.
    fn oid_only(oid: &str) -> Vec<u8> {
        let oid: x509_parser::der_parser::oid::Oid = oid.parse().unwrap();
        let mut der = vec![0x06, u8::try_from(oid.as_bytes().len()).unwrap()];
        der.extend_from_slice(oid.as_bytes());
        der
    }

    #[test]
    fn names_post_quantum_composite_and_gost_keys_without_a_size() {
        for (oid, name, family) in [
            (
                "2.16.840.1.101.3.4.3.18",
                "ML-DSA-65",
                PublicKeyFamily::PostQuantum,
            ),
            (
                "2.16.840.1.101.3.4.3.20",
                "SLH-DSA-SHA2-128s",
                PublicKeyFamily::PostQuantum,
            ),
            (
                "1.3.6.1.5.5.7.6.45",
                "MLDSA65-ECDSA-P256-SHA512",
                PublicKeyFamily::PostQuantum,
            ),
            (
                "1.3.6.1.5.5.7.6.37",
                "MLDSA44-RSA2048-PSS-SHA256",
                PublicKeyFamily::PostQuantum,
            ),
            (
                "1.3.6.1.5.5.7.6.39",
                "MLDSA44-Ed25519-SHA512",
                PublicKeyFamily::PostQuantum,
            ),
            ("1.2.643.2.2.19", "gost2001", PublicKeyFamily::Other),
            ("1.2.643.7.1.1.1.1", "gost2012_256", PublicKeyFamily::Other),
            ("1.2.643.7.1.1.1.2", "gost2012_512", PublicKeyFamily::Other),
        ] {
            let der = spki(&oid_only(oid), &[0x04, 0x00]);
            assert_eq!(name_of(&der), name, "{oid}");
            assert_eq!(size_of(&der), None, "{oid}");
            assert_eq!(PublicKeyFamily::of(name), family, "{name}");
        }
    }

    #[test]
    fn unrecognized_key_algorithms_are_logged() {
        #[derive(Clone)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer(Default::default());
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            assert_eq!(name_of(&spki(&oid_only("1.2.3.4"), &[0x00])), "1.2.3.4");
            // Known keys are not reported.
            assert_eq!(
                name_of(&spki(&oid_only("2.16.840.1.101.3.4.3.18"), &[0x00])),
                "ML-DSA-65"
            );
        });
        let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "certificate.public_key.unrecognized"
            })
            .collect();
        assert_eq!(events.len(), 1, "{logs}");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(events[0]["fields"]["algorithm_oid"], "1.2.3.4");
        assert_eq!(events[0]["fields"]["outcome"], "size_unknown");
    }

    #[test]
    fn bit_length_ignores_leading_zero_bytes() {
        assert_eq!(unsigned_bit_length(&[0x00, 0x80, 0x00]), Some(16));
        assert_eq!(unsigned_bit_length(&[0x7f, 0xff]), Some(15));
        assert_eq!(unsigned_bit_length(&[0x00, 0x01]), Some(1));
        assert_eq!(unsigned_bit_length(&[0x00, 0x00]), None);
        assert_eq!(unsigned_bit_length(&[]), None);
    }
}
