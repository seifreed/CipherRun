// Key share generation for raw TLS 1.3 ClientHello probes.
//
// A server validates the client's key share before it answers (RFC 8446
// §4.2.8.2: NIST curve points must be on the curve; FIPS 203 §7.2: ML-KEM
// keys must be reduced modulo q) and aborts with illegal_parameter otherwise.
// Random filler would then read as "group not supported", so every share here
// is a real public key, and a group without a generator is an error.

use crate::protocols::groups::mlkem_encapsulation_key;
use crate::{Result, TlsError};
use openssl::nid::Nid;

const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;
const X25519: u16 = 0x001d;
const X448: u16 = 0x001e;
const MLKEM512: u16 = 0x0200;
const MLKEM768: u16 = 0x0201;
const MLKEM1024: u16 = 0x0202;
const SECP256R1_MLKEM768: u16 = 0x11eb;
const X25519_MLKEM768: u16 = 0x11ec;
const SECP384R1_MLKEM1024: u16 = 0x11ed;
const X25519_KYBER768_DRAFT: u16 = 0x6399;

fn map_x25519_failure<T>(
    result: std::result::Result<T, ring::error::Unspecified>,
    message: &'static str,
) -> Result<T> {
    result.map_err(|_| TlsError::Other(message.to_string()))
}

/// Generate an ephemeral X25519 public key. The private half is dropped:
/// raw probes only classify the server's reply and never finish the handshake.
fn x25519_public_key() -> Result<Vec<u8>> {
    // Use ring for X25519 key generation to avoid rand_core version conflicts
    use ring::agreement;
    use ring::rand::SystemRandom;
    let rng = SystemRandom::new();
    let private_key = map_x25519_failure(
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng),
        "X25519 key generation failed",
    )?;
    Ok(map_x25519_failure(
        private_key.compute_public_key(),
        "X25519 public key derivation failed",
    )?
    .as_ref()
    .to_vec())
}

/// Uncompressed point of a fresh key on a NIST curve (RFC 8446 §4.2.8.2).
fn ec_public_key(curve: Nid) -> Result<Vec<u8>> {
    use openssl::ec::{EcGroup, EcKey, PointConversionForm};
    let curve = EcGroup::from_curve_name(curve)?;
    let key = EcKey::generate(&curve)?;
    let mut ctx = openssl::bn::BigNumContext::new()?;
    Ok(key
        .public_key()
        .to_bytes(&curve, PointConversionForm::UNCOMPRESSED, &mut ctx)?)
}

fn x448_public_key() -> Result<Vec<u8>> {
    Ok(openssl::pkey::PKey::generate_x448()?.raw_public_key()?)
}

fn concat(first: Vec<u8>, second: Vec<u8>) -> Vec<u8> {
    let mut share = first;
    share.extend_from_slice(&second);
    share
}

/// A valid key_share `key_exchange` value for `group` (IANA code point):
/// x25519, x448, P-256/384/521, pure ML-KEM, the ML-KEM hybrids
/// (draft-ietf-tls-ecdhe-mlkem: ML-KEM key first for X25519MLKEM768, ECDH
/// point first for the NIST hybrids) and X25519Kyber768Draft00 (X25519 key,
/// then a Kyber-768 key encoded like ML-KEM-768). Any other group, e.g. the
/// ffdhe groups, is an error: a placeholder share would be rejected by the
/// server and misread as the group being unsupported.
pub fn key_share_public_key(group: u16) -> Result<Vec<u8>> {
    match group {
        SECP256R1 => ec_public_key(Nid::X9_62_PRIME256V1),
        SECP384R1 => ec_public_key(Nid::SECP384R1),
        SECP521R1 => ec_public_key(Nid::SECP521R1),
        X25519 => x25519_public_key(),
        X448 => x448_public_key(),
        MLKEM512 => Ok(mlkem_encapsulation_key(2)),
        MLKEM768 => Ok(mlkem_encapsulation_key(3)),
        MLKEM1024 => Ok(mlkem_encapsulation_key(4)),
        SECP256R1_MLKEM768 => Ok(concat(
            ec_public_key(Nid::X9_62_PRIME256V1)?,
            mlkem_encapsulation_key(3),
        )),
        X25519_MLKEM768 => Ok(concat(mlkem_encapsulation_key(3), x25519_public_key()?)),
        SECP384R1_MLKEM1024 => Ok(concat(
            ec_public_key(Nid::SECP384R1)?,
            mlkem_encapsulation_key(4),
        )),
        X25519_KYBER768_DRAFT => Ok(concat(x25519_public_key()?, mlkem_encapsulation_key(3))),
        _ => Err(TlsError::Other(format!(
            "no key share generator for group {group:#06x}"
        ))),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_group_gets_a_share_of_its_wire_length() {
        for (group, len) in [
            (SECP256R1, 65),
            (SECP384R1, 97),
            (SECP521R1, 133),
            (X25519, 32),
            (X448, 56),
            (MLKEM512, 800),
            (MLKEM768, 1184),
            (MLKEM1024, 1568),
            (SECP256R1_MLKEM768, 65 + 1184),
            (X25519_MLKEM768, 1184 + 32),
            (SECP384R1_MLKEM1024, 97 + 1568),
            (X25519_KYBER768_DRAFT, 32 + 1184),
        ] {
            let share = key_share_public_key(group).unwrap();
            assert_eq!(share.len(), len, "group {group:#06x}");
        }
    }

    #[test]
    fn nist_shares_are_points_on_their_curve() {
        use openssl::ec::{EcGroup, EcPoint};
        for (group, curve) in [
            (SECP256R1, Nid::X9_62_PRIME256V1),
            (SECP384R1, Nid::SECP384R1),
            (SECP521R1, Nid::SECP521R1),
        ] {
            let share = key_share_public_key(group).unwrap();
            assert_eq!(share[0], 0x04, "uncompressed point");
            let curve = EcGroup::from_curve_name(curve).unwrap();
            let mut ctx = openssl::bn::BigNumContext::new().unwrap();
            EcPoint::from_bytes(&curve, &share, &mut ctx).expect("point on the curve");
        }
        let hybrid = key_share_public_key(SECP256R1_MLKEM768).unwrap();
        let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let mut ctx = openssl::bn::BigNumContext::new().unwrap();
        EcPoint::from_bytes(&curve, &hybrid[..65], &mut ctx).expect("ECDH point first");
    }

    #[test]
    fn groups_without_a_generator_are_an_error_not_filler() {
        for group in [0x0100, 0x0101, 0x1234] {
            let error = key_share_public_key(group).unwrap_err().to_string();
            assert!(error.contains("no key share generator"), "{error}");
            assert!(error.contains(&format!("{group:#06x}")), "{error}");
        }
    }

    #[test]
    fn ring_failures_keep_their_message() {
        for message in [
            "X25519 key generation failed",
            "X25519 public key derivation failed",
        ] {
            let error = map_x25519_failure::<()>(Err(ring::error::Unspecified), message)
                .unwrap_err()
                .to_string();
            assert!(error.contains(message), "{error}");
        }
    }
}
