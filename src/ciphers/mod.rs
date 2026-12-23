// Ciphers module - Cipher suite definitions and testing

use serde::{Deserialize, Serialize};
use std::fmt;

/// Cipher suite information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherSuite {
    pub hexcode: String,
    pub openssl_name: String,
    pub iana_name: String,
    pub protocol: String,
    pub key_exchange: String,
    pub authentication: String,
    pub encryption: String,
    pub mac: String,
    pub bits: u16,
    pub export: bool,
}

/// Cipher strength category
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherStrength {
    NULL,
    Export,
    Low,
    Medium,
    High,
}

impl CipherSuite {
    /// Whether this suite uses no encryption (a NULL/integrity-only cipher).
    /// The cipher data renders the absence of encryption as either "NULL" or
    /// "None" (e.g. the TLS 1.3 integrity-only suites), so both forms count.
    pub fn is_null_encryption(&self) -> bool {
        let encryption = self.encryption.to_ascii_uppercase();
        encryption.contains("NULL") || encryption == "NONE"
    }

    /// Whether this suite uses the RC4 stream cipher.
    pub fn is_rc4(&self) -> bool {
        self.encryption.to_ascii_uppercase().starts_with("RC4")
    }

    /// Whether this suite uses a 64-bit block cipher (3DES, DES, IDEA, RC2),
    /// the SWEET32 class.
    pub fn uses_64_bit_block(&self) -> bool {
        let encryption = self.encryption.to_ascii_uppercase();
        ["3DES", "DES", "IDEA", "RC2"]
            .iter()
            .any(|prefix| encryption.starts_with(prefix))
    }

    pub fn strength(&self) -> CipherStrength {
        if self.is_null_encryption() {
            CipherStrength::NULL
        } else if self.export {
            CipherStrength::Export
        } else if self.bits < 128 || self.is_rc4() || self.uses_64_bit_block() {
            // RC4 is prohibited by RFC 7465 regardless of its 128-bit key, and
            // 64-bit block ciphers (3DES, IDEA, RC2) are SWEET32-exposed; 3DES
            // also gives only 112 bits of effective security despite its
            // nominal 168-bit key. None of them may share the MEDIUM tier with
            // 128-bit AES suites.
            CipherStrength::Low
        } else if self.bits < 256 {
            CipherStrength::Medium
        } else {
            CipherStrength::High
        }
    }

    pub fn has_forward_secrecy(&self) -> bool {
        let protocol = self.protocol.to_ascii_uppercase();
        let key_exchange = self.key_exchange.to_ascii_uppercase();
        let openssl_name = self.openssl_name.to_ascii_uppercase();
        let iana_name = self.iana_name.to_ascii_uppercase();

        // TLS 1.3 always provides Forward Secrecy by design (RFC 8446)
        // All TLS 1.3 cipher suites use ephemeral key exchange (ECDHE or DHE)
        if matches!(protocol.as_str(), "TLSV1.3" | "TLS13") {
            return true;
        }

        // For TLS 1.2 and earlier, check for ephemeral key exchange
        key_exchange.contains("ECDHE")
            || key_exchange.contains("DHE")
            || key_exchange.contains("EDH")
            || openssl_name.contains("ECDHE")
            || openssl_name.contains("DHE")
            || openssl_name.contains("EDH")
            || iana_name.contains("ECDHE")
            || iana_name.contains("DHE")
    }

    /// Finite-field ephemeral DH with RSA or DSS authentication (including
    /// the export variants): the server picks the DH group, whose size SSL
    /// Labs grades. ECDHE, static DH and DHE-PSK suites are not.
    pub fn is_finite_field_dhe(&self) -> bool {
        let iana_name = self.iana_name.to_ascii_uppercase();
        iana_name.starts_with("TLS_DHE_RSA_") || iana_name.starts_with("TLS_DHE_DSS_")
    }

    /// Anonymous (unauthenticated) key exchange: `TLS_DH_anon_*`,
    /// `TLS_ECDH_anon_*` and the other suites whose authentication is
    /// "None" in the cipher data. Any active attacker can impersonate the
    /// server, so SSL Labs grades them F.
    pub fn is_anonymous(&self) -> bool {
        self.authentication.eq_ignore_ascii_case("none")
            || self.iana_name.to_ascii_uppercase().contains("_ANON_")
    }

    pub fn is_aead(&self) -> bool {
        let encryption = self.encryption.to_ascii_uppercase();
        encryption.contains("GCM") || encryption.contains("CCM") || encryption.contains("CHACHA20")
    }
}

impl fmt::Display for CipherStrength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CipherStrength::NULL => write!(f, "NULL"),
            CipherStrength::Export => write!(f, "EXPORT"),
            CipherStrength::Low => write!(f, "LOW"),
            CipherStrength::Medium => write!(f, "MEDIUM"),
            CipherStrength::High => write!(f, "HIGH"),
        }
    }
}

pub mod parser;
pub mod tester;

pub use tester::{CipherTestable, CipherTester, ProtocolCipherSummary};

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn base_cipher() -> CipherSuite {
        CipherSuite {
            hexcode: "0x1301".to_string(),
            openssl_name: "TLS_AES_128_GCM_SHA256".to_string(),
            iana_name: "TLS_AES_128_GCM_SHA256".to_string(),
            protocol: "TLSv1.3".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AESGCM".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        }
    }

    #[test]
    fn test_cipher_strength_categories() {
        let mut cipher = base_cipher();
        cipher.encryption = "NULL".to_string();
        assert_eq!(cipher.strength(), CipherStrength::NULL);

        cipher.encryption = "RC4".to_string();
        cipher.export = true;
        assert_eq!(cipher.strength(), CipherStrength::Export);

        cipher.export = false;
        cipher.bits = 112;
        assert_eq!(cipher.strength(), CipherStrength::Low);

        cipher.bits = 128;
        assert_eq!(cipher.strength(), CipherStrength::Low);

        cipher.encryption = "AESGCM(128)".to_string();
        assert_eq!(cipher.strength(), CipherStrength::Medium);

        cipher.bits = 256;
        assert_eq!(cipher.strength(), CipherStrength::High);
    }

    #[test]
    fn test_cipher_strength_64_bit_block_ciphers_are_low() {
        // 3DES reports a nominal 168-bit key (Enc=3DES(168)) but offers only
        // 112 bits of effective security and a 64-bit block (SWEET32), so it
        // is LOW like sslscan/testssl report it, never MEDIUM.
        let mut cipher = base_cipher();
        cipher.protocol = "TLSv1.2".to_string();
        cipher.openssl_name = "DES-CBC3-SHA".to_string();
        cipher.iana_name = "TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_string();
        cipher.encryption = "3DES(168)".to_string();
        cipher.bits = 168;
        assert_eq!(cipher.strength(), CipherStrength::Low);

        for encryption in ["IDEA(128)", "RC2(128)"] {
            cipher.encryption = encryption.to_string();
            cipher.bits = 128;
            assert_eq!(cipher.strength(), CipherStrength::Low, "{encryption}");
        }

        cipher.encryption = "AES(128)".to_string();
        assert_eq!(cipher.strength(), CipherStrength::Medium);
    }

    #[test]
    fn test_cipher_strength_none_encryption_is_null() {
        // The cipher data file renders NULL encryption as "Enc=None" (e.g. the
        // TLS 1.3 integrity-only suites and the *_WITH_NULL_* suites), so a
        // suite whose encryption is "None" must classify as NULL, not Low.
        let mut cipher = base_cipher();
        cipher.encryption = "None".to_string();
        cipher.bits = 0;
        assert!(cipher.is_null_encryption());
        assert_eq!(cipher.strength(), CipherStrength::NULL);
    }

    #[test]
    fn test_cipher_forward_secrecy_and_aead() {
        let cipher = base_cipher();
        assert!(cipher.has_forward_secrecy());
        assert!(cipher.is_aead());
    }

    #[test]
    fn test_cipher_helpers_without_forward_secrecy() {
        let mut cipher = base_cipher();
        cipher.protocol = "TLSv1.2".to_string();
        cipher.key_exchange = "RSA".to_string();
        cipher.openssl_name = "TLS_RSA_WITH_AES_128_CBC_SHA".to_string();
        cipher.iana_name = "TLS_RSA_WITH_AES_128_CBC_SHA".to_string();
        cipher.encryption = "AES-CBC".to_string();

        assert!(!cipher.has_forward_secrecy());
        assert!(!cipher.is_aead());
    }

    #[test]
    fn test_cipher_forward_secrecy_does_not_substring_match_protocol() {
        let mut cipher = base_cipher();
        cipher.protocol = "TLSv1.30".to_string();
        cipher.key_exchange = "any".to_string();
        cipher.openssl_name = "TLS_AES_128_GCM_SHA256".to_string();
        cipher.iana_name = "TLS_AES_128_GCM_SHA256".to_string();

        assert!(!cipher.has_forward_secrecy());
    }

    #[test]
    fn finite_field_dhe_is_told_apart_from_ecdhe_static_dh_and_psk() {
        let mut cipher = base_cipher();
        for (iana_name, dhe) in [
            ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", true),
            ("tls_dhe_dss_with_3des_ede_cbc_sha", true),
            ("TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", true),
            ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", false),
            ("TLS_DH_RSA_WITH_AES_128_GCM_SHA256", false),
            ("TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", false),
            ("TLS_AES_128_GCM_SHA256", false),
        ] {
            cipher.iana_name = iana_name.to_string();
            assert_eq!(cipher.is_finite_field_dhe(), dhe, "{iana_name}");
        }
    }

    #[test]
    fn test_cipher_strength_display() {
        assert_eq!(format!("{}", CipherStrength::High), "HIGH");
    }

    #[test]
    fn test_cipher_is_aead_chacha20() {
        let mut cipher = base_cipher();
        cipher.encryption = "CHACHA20-POLY1305".to_string();
        assert!(cipher.is_aead());
    }

    #[test]
    fn test_cipher_helpers_are_case_insensitive() {
        let mut cipher = base_cipher();
        cipher.protocol = "tlsv1.3".to_string();
        cipher.key_exchange = "ecdhe".to_string();
        cipher.openssl_name = "tls_aes_128_gcm_sha256".to_string();
        cipher.iana_name = "tls_aes_128_gcm_sha256".to_string();
        cipher.encryption = "aesgcm".to_string();

        assert!(cipher.has_forward_secrecy());
        assert!(cipher.is_aead());

        cipher.encryption = "null".to_string();
        assert_eq!(cipher.strength(), CipherStrength::NULL);
    }
}
