// CBC cipher suites and families the POODLE padding-oracle probes test
//
// The probes handshake themselves (raw_handshake.rs) and encrypt the records
// themselves, so every suite here can be tested whatever the linked OpenSSL
// offers: AES and 3DES-EDE through OpenSSL's EVP layer, Camellia, ARIA and
// SEED in Rust (block_ciphers.rs), as the default vendored OpenSSL build has
// no Camellia or SEED and no OpenSSL implements the ARIA-CBC TLS suites.
//
// A padding-oracle bug can be specific to one record-layer configuration (a
// hardware offload for one cipher, a TLS 1.0 implicit-IV code path), so the
// checks test each accepted family: protocol version, block cipher and MAC.

use openssl::symm::Cipher;
use std::fmt;

/// TLS versions with CBC record protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CbcProtocol {
    Tls10,
    Tls11,
    Tls12,
}

impl CbcProtocol {
    /// Probe order: newest first.
    pub(super) const ALL: [Self; 3] = [Self::Tls12, Self::Tls11, Self::Tls10];

    pub(super) fn version(self) -> [u8; 2] {
        match self {
            Self::Tls10 => [3, 1],
            Self::Tls11 => [3, 2],
            Self::Tls12 => [3, 3],
        }
    }

    pub(super) fn wire_version(self) -> u16 {
        u16::from_be_bytes(self.version())
    }

    /// The protocol version this record layer belongs to.
    pub(crate) fn protocol(self) -> crate::protocols::Protocol {
        match self {
            Self::Tls10 => crate::protocols::Protocol::TLS10,
            Self::Tls11 => crate::protocols::Protocol::TLS11,
            Self::Tls12 => crate::protocols::Protocol::TLS12,
        }
    }

    /// TLS 1.0 chains the CBC IV across records (RFC 2246 §6.2.3.2).
    pub(super) fn implicit_iv(self) -> bool {
        self == Self::Tls10
    }

    fn label(self) -> &'static str {
        match self {
            Self::Tls10 => "TLS 1.0",
            Self::Tls11 => "TLS 1.1",
            Self::Tls12 => "TLS 1.2",
        }
    }
}

/// Block ciphers of the CBC suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockCipher {
    Aes128,
    Aes256,
    TripleDes,
    Camellia128,
    Camellia256,
    Aria128,
    Aria256,
    Seed,
}

impl BlockCipher {
    /// The OpenSSL cipher, `None` for the ciphers block_ciphers.rs encrypts.
    pub(super) fn openssl(self) -> Option<Cipher> {
        match self {
            Self::Aes128 => Some(Cipher::aes_128_cbc()),
            Self::Aes256 => Some(Cipher::aes_256_cbc()),
            Self::TripleDes => Some(Cipher::des_ede3_cbc()),
            Self::Camellia128 | Self::Camellia256 | Self::Aria128 | Self::Aria256 | Self::Seed => {
                None
            }
        }
    }

    pub(super) fn key_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Camellia128 | Self::Aria128 | Self::Seed => 16,
            Self::TripleDes => 24,
            Self::Aes256 | Self::Camellia256 | Self::Aria256 => 32,
        }
    }

    pub(super) fn block_len(self) -> usize {
        match self {
            Self::TripleDes => 8,
            _ => 16,
        }
    }

    fn kind(self) -> CipherKind {
        match self {
            Self::Aes128 | Self::Aes256 => CipherKind::Aes,
            Self::TripleDes => CipherKind::TripleDes,
            Self::Camellia128 | Self::Camellia256 => CipherKind::Camellia,
            Self::Aria128 | Self::Aria256 => CipherKind::Aria,
            Self::Seed => CipherKind::Seed,
        }
    }
}

/// Block cipher algorithm of a family (key sizes share an implementation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CipherKind {
    Aes,
    TripleDes,
    Camellia,
    Aria,
    Seed,
}

/// Record MAC of a CBC suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mac {
    Sha1,
    Sha256,
    Sha384,
}

impl Mac {
    pub(super) fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    pub(super) fn digest(self) -> openssl::hash::MessageDigest {
        match self {
            Self::Sha1 => openssl::hash::MessageDigest::sha1(),
            Self::Sha256 => openssl::hash::MessageDigest::sha256(),
            Self::Sha384 => openssl::hash::MessageDigest::sha384(),
        }
    }
}

/// Key exchange of a CBC suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyExchange {
    Rsa,
    Dhe,
    Ecdhe,
}

/// One TLS 1.0-1.2 CBC cipher suite.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CbcSuite {
    pub(crate) id: u16,
    pub(crate) name: &'static str,
    pub(crate) kx: KeyExchange,
    pub(crate) cipher: BlockCipher,
    pub(crate) mac: Mac,
}

impl CbcSuite {
    /// TLS 1.2 PRF hash: SHA-384 for the SHA-384 suites (RFC 5289), else
    /// SHA-256 (RFC 5246 §5).
    pub(super) fn prf_digest(&self) -> openssl::hash::MessageDigest {
        match self.mac {
            Mac::Sha384 => Mac::Sha384.digest(),
            _ => Mac::Sha256.digest(),
        }
    }

    /// Whether the suite can be negotiated over `protocol`: the SHA-256 and
    /// SHA-384 suites are TLS 1.2 only.
    fn usable_on(&self, protocol: CbcProtocol) -> bool {
        self.mac == Mac::Sha1 || protocol == CbcProtocol::Tls12
    }
}

macro_rules! suite {
    ($id:expr, $name:expr, $kx:expr, $cipher:expr, $mac:expr) => {
        CbcSuite {
            id: $id,
            name: $name,
            kx: $kx,
            cipher: $cipher,
            mac: $mac,
        }
    };
}

use BlockCipher::{Aes128, Aes256, Aria128, Aria256, Camellia128, Camellia256, Seed, TripleDes};
use KeyExchange::{Dhe, Ecdhe, Rsa};
use Mac::{Sha1, Sha256, Sha384};

/// Every CBC suite the probes can negotiate, in offer order (forward secret
/// first, as clients order them).
#[rustfmt::skip]
pub(crate) const CBC_SUITES: &[CbcSuite] = &[
    suite!(0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", Ecdhe, Aes128, Sha256),
    suite!(0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", Ecdhe, Aes256, Sha384),
    suite!(0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", Ecdhe, Aes128, Sha256),
    suite!(0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", Ecdhe, Aes256, Sha384),
    suite!(0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", Ecdhe, Aes128, Sha1),
    suite!(0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", Ecdhe, Aes256, Sha1),
    suite!(0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Ecdhe, Aes128, Sha1),
    suite!(0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", Ecdhe, Aes256, Sha1),
    suite!(0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", Ecdhe, TripleDes, Sha1),
    suite!(0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", Ecdhe, TripleDes, Sha1),
    suite!(0xc072, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", Ecdhe, Camellia128, Sha256),
    suite!(0xc073, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", Ecdhe, Camellia256, Sha384),
    suite!(0xc076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", Ecdhe, Camellia128, Sha256),
    suite!(0xc077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", Ecdhe, Camellia256, Sha384),
    suite!(0xc048, "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256", Ecdhe, Aria128, Sha256),
    suite!(0xc049, "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384", Ecdhe, Aria256, Sha384),
    suite!(0xc04c, "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256", Ecdhe, Aria128, Sha256),
    suite!(0xc04d, "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384", Ecdhe, Aria256, Sha384),
    suite!(0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", Dhe, Aes128, Sha256),
    suite!(0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", Dhe, Aes256, Sha256),
    suite!(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", Dhe, Aes128, Sha1),
    suite!(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", Dhe, Aes256, Sha1),
    suite!(0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", Dhe, Aes128, Sha1),
    suite!(0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", Dhe, Aes256, Sha1),
    suite!(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", Dhe, TripleDes, Sha1),
    suite!(0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", Dhe, TripleDes, Sha1),
    suite!(0x00be, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", Dhe, Camellia128, Sha256),
    suite!(0x00c4, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", Dhe, Camellia256, Sha256),
    suite!(0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", Dhe, Camellia128, Sha1),
    suite!(0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", Dhe, Camellia256, Sha1),
    suite!(0x00bd, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", Dhe, Camellia128, Sha256),
    suite!(0x00c3, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", Dhe, Camellia256, Sha256),
    suite!(0x0044, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", Dhe, Camellia128, Sha1),
    suite!(0x0087, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", Dhe, Camellia256, Sha1),
    suite!(0xc044, "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256", Dhe, Aria128, Sha256),
    suite!(0xc045, "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384", Dhe, Aria256, Sha384),
    suite!(0xc042, "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256", Dhe, Aria128, Sha256),
    suite!(0xc043, "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384", Dhe, Aria256, Sha384),
    suite!(0x009a, "TLS_DHE_RSA_WITH_SEED_CBC_SHA", Dhe, Seed, Sha1),
    suite!(0x0099, "TLS_DHE_DSS_WITH_SEED_CBC_SHA", Dhe, Seed, Sha1),
    suite!(0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256", Rsa, Aes128, Sha256),
    suite!(0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256", Rsa, Aes256, Sha256),
    suite!(0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", Rsa, Aes128, Sha1),
    suite!(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", Rsa, Aes256, Sha1),
    suite!(0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Rsa, TripleDes, Sha1),
    suite!(0x00ba, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", Rsa, Camellia128, Sha256),
    suite!(0x00c0, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", Rsa, Camellia256, Sha256),
    suite!(0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", Rsa, Camellia128, Sha1),
    suite!(0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", Rsa, Camellia256, Sha1),
    suite!(0xc03c, "TLS_RSA_WITH_ARIA_128_CBC_SHA256", Rsa, Aria128, Sha256),
    suite!(0xc03d, "TLS_RSA_WITH_ARIA_256_CBC_SHA384", Rsa, Aria256, Sha384),
    suite!(0x0096, "TLS_RSA_WITH_SEED_CBC_SHA", Rsa, Seed, Sha1),
];

/// A record-layer configuration the checks test separately: protocol
/// version, block cipher algorithm and MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CbcFamily {
    pub(crate) protocol: CbcProtocol,
    pub(crate) cipher: CipherKind,
    pub(crate) mac: Mac,
}

impl CbcFamily {
    pub(super) fn of(protocol: CbcProtocol, suite: &CbcSuite) -> Self {
        Self {
            protocol,
            cipher: suite.cipher.kind(),
            mac: suite.mac,
        }
    }

    /// The suites of this family the probe can offer.
    pub(super) fn suites(self) -> Vec<&'static CbcSuite> {
        offerable(self.protocol, |suite| {
            Self::of(self.protocol, suite) == self
        })
    }
}

impl fmt::Display for CbcFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cipher = match self.cipher {
            CipherKind::Aes => "AES",
            CipherKind::TripleDes => "3DES",
            CipherKind::Camellia => "CAMELLIA",
            CipherKind::Aria => "ARIA",
            CipherKind::Seed => "SEED",
        };
        let mac = match self.mac {
            Mac::Sha1 => "SHA-1",
            Mac::Sha256 => "SHA-256",
            Mac::Sha384 => "SHA-384",
        };
        write!(f, "{} {cipher}-CBC/{mac}", self.protocol.label())
    }
}

/// The suites usable on `protocol` that `keep` selects.
pub(super) fn offerable(
    protocol: CbcProtocol,
    keep: impl Fn(&CbcSuite) -> bool,
) -> Vec<&'static CbcSuite> {
    CBC_SUITES
        .iter()
        .filter(|suite| suite.usable_on(protocol) && keep(suite))
        .collect()
}

/// The offerable suites on `protocol` outside the `excluded` families.
pub(super) fn suites_excluding(
    protocol: CbcProtocol,
    excluded: &[CbcFamily],
) -> Vec<&'static CbcSuite> {
    offerable(protocol, |suite| {
        !excluded.contains(&CbcFamily::of(protocol, suite))
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_table_is_consistent() {
        for suite in CBC_SUITES {
            let cipher = match suite.cipher {
                Aes128 => "_AES_128_CBC_",
                Aes256 => "_AES_256_CBC_",
                TripleDes => "_3DES_EDE_CBC_",
                Camellia128 => "_CAMELLIA_128_CBC_",
                Camellia256 => "_CAMELLIA_256_CBC_",
                Aria128 => "_ARIA_128_CBC_",
                Aria256 => "_ARIA_256_CBC_",
                Seed => "_SEED_CBC_",
            };
            assert!(suite.name.contains(cipher), "{}", suite.name);
            let mac = match suite.mac {
                Sha1 => "_SHA",
                Sha256 => "_SHA256",
                Sha384 => "_SHA384",
            };
            assert!(suite.name.ends_with(mac), "{}", suite.name);
            let kx = match suite.kx {
                Rsa => "TLS_RSA_",
                Dhe => "TLS_DHE_",
                Ecdhe => "TLS_ECDHE_",
            };
            assert!(suite.name.starts_with(kx), "{}", suite.name);
            assert_eq!(
                CBC_SUITES
                    .iter()
                    .filter(|other| other.id == suite.id)
                    .count(),
                1,
                "{}",
                suite.name
            );
            // The wire ID is the one the cipher database names.
            let db = crate::data::cipher_mapping::cipher_db().unwrap();
            let entry = db
                .get_by_hexcode_ref(&format!("{:04x}", suite.id))
                .unwrap_or_else(|| panic!("{}", suite.name));
            assert_eq!(entry.iana_name, suite.name);
        }
    }

    #[test]
    fn families_display_protocol_cipher_and_mac() {
        let labels: Vec<String> = [
            (CbcProtocol::Tls10, CipherKind::Seed, Mac::Sha1),
            (CbcProtocol::Tls11, CipherKind::TripleDes, Mac::Sha1),
            (CbcProtocol::Tls12, CipherKind::Camellia, Mac::Sha256),
            (CbcProtocol::Tls12, CipherKind::Aes, Mac::Sha384),
            (CbcProtocol::Tls12, CipherKind::Aria, Mac::Sha384),
        ]
        .into_iter()
        .map(|(protocol, cipher, mac)| {
            CbcFamily {
                protocol,
                cipher,
                mac,
            }
            .to_string()
        })
        .collect();
        assert_eq!(
            labels,
            [
                "TLS 1.0 SEED-CBC/SHA-1",
                "TLS 1.1 3DES-CBC/SHA-1",
                "TLS 1.2 CAMELLIA-CBC/SHA-256",
                "TLS 1.2 AES-CBC/SHA-384",
                "TLS 1.2 ARIA-CBC/SHA-384"
            ]
        );
    }

    /// SHA-256/SHA-384 suites are TLS 1.2 only; Camellia, ARIA and SEED are
    /// offered whatever the linked OpenSSL provides.
    #[test]
    fn offerable_suites_respect_protocol_and_library() {
        let tls10 = offerable(CbcProtocol::Tls10, |_| true);
        assert!(tls10.iter().all(|suite| suite.mac == Sha1));
        assert!(tls10.iter().any(|suite| suite.cipher == TripleDes));
        assert!(
            offerable(CbcProtocol::Tls12, |_| true)
                .iter()
                .any(|suite| suite.mac == Sha384)
        );
        let tls12 = offerable(CbcProtocol::Tls12, |_| true);
        for cipher in [Camellia128, Camellia256, Aria128, Aria256, Seed] {
            assert!(
                tls12.iter().any(|suite| suite.cipher == cipher),
                "{cipher:?}"
            );
        }
        assert!(
            !tls10
                .iter()
                .any(|suite| matches!(suite.cipher, Aria128 | Aria256))
        );
        let aes = CbcFamily {
            protocol: CbcProtocol::Tls11,
            cipher: CipherKind::Aes,
            mac: Sha1,
        };
        assert!(
            aes.suites()
                .iter()
                .all(|suite| matches!(suite.cipher, Aes128 | Aes256))
        );
        assert!(
            suites_excluding(CbcProtocol::Tls11, &[aes])
                .iter()
                .all(|suite| !matches!(suite.cipher, Aes128 | Aes256))
        );
    }
}
