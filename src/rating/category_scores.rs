// SSL Labs SSL Server Rating Guide category scores
// (github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide, tables 3-5).
//
// Copyright (C) 2025 Marc Rivero López (@seifreed)
// Licensed under GPL-3.0

use crate::certificates::parser::{CertificateInfo, PublicKeyFamily};
use crate::ciphers::CipherSuite;
use crate::ciphers::tester::ProtocolCipherSummary;
use crate::protocols::groups::{GroupEnumerationResult, GroupType};
use crate::protocols::intolerance::DhGroupSize;
use crate::protocols::{Protocol, ProtocolTestResult};
use std::collections::HashMap;

/// Key sizes the key exchange score is computed from, as RSA-equivalent
/// bits (NIST SP 800-57 Part 1 Table 2), so one table grades RSA keys, DH
/// primes and elliptic curves alike. `None` means not measured; a size that
/// was not measured cannot lower the score.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyExchangeSizes {
    /// Leaf certificate key (RSA modulus, DSA p, or the RSA equivalent of
    /// an elliptic-curve key). Post-quantum and unrecognised keys carry no
    /// size.
    pub certificate_key_bits: Option<usize>,
    /// Smallest DH prime the server sent for DHE suites.
    pub dh_bits: Option<usize>,
    /// RSA equivalent of the weakest key exchange group the server accepts
    /// (elliptic curves and RFC 7919 FFDHE groups; post-quantum and hybrid
    /// groups are at least as strong as their classical part).
    pub group_bits: Option<usize>,
    /// The leaf key is a known Debian OpenSSL weak key (CVE-2008-0166):
    /// table 4's "Weak key (Debian OpenSSL flaw)" row, 0.
    pub debian_weak_key: bool,
}

impl KeyExchangeSizes {
    /// Sizes from a scan's leaf certificate, measured DH group and
    /// enumerated key exchange groups.
    pub fn from_measurements(
        leaf: Option<&CertificateInfo>,
        dh_group: Option<&DhGroupSize>,
        groups: Option<&GroupEnumerationResult>,
    ) -> Self {
        let certificate_key_bits = leaf.and_then(|cert| {
            let bits = cert.public_key_size?;
            match PublicKeyFamily::of(&cert.public_key_algorithm) {
                PublicKeyFamily::Rsa | PublicKeyFamily::Dsa => Some(bits),
                PublicKeyFamily::EllipticCurve => Some(rsa_equivalent_of_curve(bits)),
                PublicKeyFamily::PostQuantum | PublicKeyFamily::Other => None,
            }
        });
        let dh_bits = match dh_group {
            Some(DhGroupSize::Measured { bits }) => Some(*bits),
            Some(DhGroupSize::Undetermined { .. }) | None => None,
        };
        let group_bits = groups
            .into_iter()
            .flat_map(|result| &result.groups)
            .filter(|group| group.supported)
            .filter_map(|group| match group.group_type {
                GroupType::EllipticCurve => Some(rsa_equivalent_of_curve(group.bits.into())),
                GroupType::FiniteField => Some(group.bits.into()),
                GroupType::PostQuantum => None,
            })
            .min();
        Self {
            certificate_key_bits,
            dh_bits,
            group_bits,
            debian_weak_key: leaf.is_some_and(|cert| cert.debian_weak_key == Some(true)),
        }
    }
}

/// RSA modulus of the same security strength as an elliptic-curve key of
/// `bits` (NIST SP 800-57 Part 1 Table 2: 160-223 ~ 1024, 224-255 ~ 2048,
/// 256-383 ~ 3072, 384-511 ~ 7680, 512+ ~ 15360). X25519 (253 bits) and
/// Ed25519 are 128-bit curves, grouped with P-256.
fn rsa_equivalent_of_curve(bits: usize) -> usize {
    match bits {
        512.. => 15360,
        384.. => 7680,
        250.. => 3072,
        224.. => 2048,
        160.. => 1024,
        _ => 512,
    }
}

/// Table 3: SSL 2.0 0, SSL 3.0 80, TLS 1.0 90, TLS 1.1 95, TLS 1.2 and 1.3
/// 100. QUIC is graded through its TLS 1.3 handshake.
fn protocol_table(protocol: Protocol) -> Option<u8> {
    match protocol {
        Protocol::SSLv2 => Some(0),
        Protocol::SSLv3 => Some(80),
        Protocol::TLS10 => Some(90),
        Protocol::TLS11 => Some(95),
        Protocol::TLS12 | Protocol::TLS13 => Some(100),
        Protocol::QUIC => None,
    }
}

/// Protocol support score: (best protocol + worst protocol) / 2. With no
/// supported protocol observed there is nothing the table can lower.
pub(super) fn protocol_score(protocols: &[ProtocolTestResult]) -> u8 {
    let scores = || {
        protocols
            .iter()
            .filter(|result| result.supported)
            .filter_map(|result| protocol_table(result.protocol))
    };
    best_plus_worst_halved(scores().max(), scores().min())
}

/// Table 4: key or DH parameter strength (RSA-equivalent bits).
fn key_strength_table(bits: usize) -> u8 {
    match bits {
        0..512 => 20,
        512..1024 => 40,
        1024..2048 => 80,
        2048..4096 => 90,
        _ => 100,
    }
}

/// Key exchange score: a Debian weak key or anonymous key exchange 0,
/// exportable key exchange
/// (limited to 512 bits) 40, otherwise the table score of the weakest of the
/// certificate key, the DH parameters and the key exchange groups ("the
/// strength of the key exchange will never go above" the DH parameters).
pub(super) fn key_exchange_score(
    ciphers: &HashMap<Protocol, ProtocolCipherSummary>,
    sizes: &KeyExchangeSizes,
) -> u8 {
    let suites = || {
        ciphers
            .values()
            .flat_map(|summary| &summary.supported_ciphers)
    };
    if sizes.debian_weak_key || suites().any(CipherSuite::is_anonymous) {
        return 0;
    }
    let weakest = [sizes.certificate_key_bits, sizes.dh_bits, sizes.group_bits]
        .into_iter()
        .flatten()
        .min()
        .map_or(100, key_strength_table);
    if suites().any(|suite| suite.export) {
        weakest.min(40)
    } else {
        weakest
    }
}

/// Table 5: 0 bits (no encryption) 0, under 128 bits 20, under 256 bits 80,
/// 256 bits and over 100. 3DES counts as 168 bits, the guide's own example
/// in the "< 256 bits (e.g., 128, 168)" row.
fn cipher_table(suite: &CipherSuite) -> u8 {
    if suite.is_null_encryption() {
        return 0;
    }
    match suite.bits {
        0 => 0,
        1..128 => 20,
        128..256 => 80,
        _ => 100,
    }
}

/// Cipher strength score: (strongest cipher + weakest cipher) / 2. With no
/// suite observed there is nothing the table can lower.
pub(super) fn cipher_strength_score(ciphers: &HashMap<Protocol, ProtocolCipherSummary>) -> u8 {
    let scores = || {
        ciphers
            .values()
            .flat_map(|summary| &summary.supported_ciphers)
            .map(cipher_table)
    };
    best_plus_worst_halved(scores().max(), scores().min())
}

fn best_plus_worst_halved(best: Option<u8>, worst: Option<u8>) -> u8 {
    match (best, worst) {
        (Some(best), Some(worst)) => {
            u8::try_from((u16::from(best) + u16::from(worst)) / 2).expect("average of two u8")
        }
        _ => 100,
    }
}

/// Overall score: 30% protocol support, 30% key exchange, 40% cipher
/// strength.
pub(super) fn overall_score(protocol: u8, key_exchange: u8, cipher: u8) -> u8 {
    let weighted =
        (u32::from(protocol) * 30 + u32::from(key_exchange) * 30 + u32::from(cipher) * 40) / 100;
    u8::try_from(weighted).expect("weighted average of scores up to 100")
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "category_scores_tests.rs"]
mod tests;
