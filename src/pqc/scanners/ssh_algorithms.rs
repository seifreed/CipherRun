// Shared SSH algorithm classification tables.
//
// Used by both the sshd_config file auditor (`ssh_scanner`) and the live
// SSH key-exchange probe (`ssh_kex_probe`) so the two never disagree about
// which algorithm names are post-quantum.

use serde::{Deserialize, Serialize};

/// Post-quantum status of one SSH key-exchange algorithm name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKexClass {
    /// Hybrid PQ/classical KEM (ML-KEM, Streamlined NTRU Prime, Kyber drafts).
    PqHybrid,
    /// Classical (EC)DH or RSA key exchange: breakable by a quantum computer.
    Classical,
    /// Protocol-extension marker sent in the kex list, not a real algorithm
    /// (`ext-info-s`, `kex-strict-s-v00@openssh.com`, ...).
    ExtensionMarker,
    /// Not in our tables.
    Unknown,
}

/// Classical key-exchange name prefixes (RFC 4253, RFC 4419, RFC 4432,
/// RFC 5656, RFC 8268, RFC 8731, RFC 4462 GSS-API kex).
const CLASSICAL_KEX_PREFIXES: [&str; 8] = [
    "curve25519-sha256",
    "curve448-sha512",
    "ecdh-sha2-",
    "ecmqv-sha2",
    "diffie-hellman-group",
    "rsa1024-sha1",
    "rsa2048-sha256",
    "gss-",
];

/// Extension markers that servers advertise inside the kex name-list.
/// Dropbear advertises its guess extension as `kexguess2@matt.ucc.asn.au`.
const KEX_EXTENSION_MARKER_PREFIXES: [&str; 3] = ["ext-info-", "kex-strict-", "kexguess2@"];

/// Classify one SSH key-exchange algorithm name.
pub fn classify_kex(alg: &str) -> SshKexClass {
    let lower = alg.to_ascii_lowercase();
    if is_ssh_pqc_kex(&lower) {
        SshKexClass::PqHybrid
    } else if KEX_EXTENSION_MARKER_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        SshKexClass::ExtensionMarker
    } else if CLASSICAL_KEX_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        SshKexClass::Classical
    } else {
        SshKexClass::Unknown
    }
}

/// True for PQ hybrid SSH key exchanges: `mlkem768x25519-sha256`,
/// `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`,
/// `sntrup761x25519-sha512[@openssh.com]` and Kyber drafts.
pub fn is_ssh_pqc_kex(alg: &str) -> bool {
    let lower = alg.to_lowercase();
    has_alg_prefix(&lower, "mlkem") || has_alg_prefix(&lower, "sntrup") || lower.contains("-kyber")
}

/// True for post-quantum SSH host-key / signature algorithms.
pub fn is_ssh_pqc_hostkey(alg: &str) -> bool {
    let lower = alg.to_lowercase();
    has_alg_prefix(&lower, "dilithium")
        || has_alg_prefix(&lower, "mldsa")
        || has_alg_prefix(&lower, "ssh-dilithium")
        || has_alg_prefix(&lower, "ssh-falcon")
        || has_alg_prefix(&lower, "ssh-mldsa")
}

fn has_alg_prefix(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    rest.bytes()
        .next()
        .is_none_or(|byte| !byte.is_ascii_alphabetic())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_hybrid_kex_names_are_recognised() {
        for alg in [
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "x25519-kyber768-draft00@amazon.com",
        ] {
            assert_eq!(classify_kex(alg), SshKexClass::PqHybrid, "{alg}");
        }
    }

    #[test]
    fn classical_kex_names_are_recognised() {
        for alg in [
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "curve448-sha512",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group-exchange-sha256",
            "rsa2048-sha256",
            "gss-curve25519-sha256-",
        ] {
            assert_eq!(classify_kex(alg), SshKexClass::Classical, "{alg}");
        }
    }

    #[test]
    fn extension_markers_and_unknown_names_are_separated() {
        assert_eq!(
            classify_kex("kex-strict-s-v00@openssh.com"),
            SshKexClass::ExtensionMarker
        );
        assert_eq!(classify_kex("ext-info-s"), SshKexClass::ExtensionMarker);
        assert_eq!(
            classify_kex("kexguess2@matt.ucc.asn.au"),
            SshKexClass::ExtensionMarker
        );
        assert_eq!(classify_kex("frobnicate-kex"), SshKexClass::Unknown);
        // A name that only shares a prefix with a PQ family is not PQ.
        assert_eq!(classify_kex("mlkemx"), SshKexClass::Unknown);
    }
}
