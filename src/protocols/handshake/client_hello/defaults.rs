use super::ClientHelloBuilder;
use crate::Result;
use crate::constants::VERSION_TLS_1_3;
use crate::protocols::Protocol;

const TLS13_SUPPORTED_GROUPS: &[u16] = &[
    0x001d, 0x0017, 0x001e, 0x0019, 0x0018, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
];
const LEGACY_SUPPORTED_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019];
/// TLS 1.3 probe signature schemes. ML-DSA (mldsa44/65/87, 0x0904-0x0906)
/// comes last so a server holding only an ML-DSA certificate still answers,
/// while classical servers keep choosing the schemes listed first.
pub(crate) const TLS13_SIGNATURE_ALGORITHMS: &[(u8, u8)] = &[
    (0x04, 0x03),
    (0x05, 0x03),
    (0x06, 0x03),
    (0x08, 0x07),
    (0x08, 0x08),
    (0x08, 0x09),
    (0x08, 0x0a),
    (0x08, 0x0b),
    (0x08, 0x04),
    (0x08, 0x05),
    (0x08, 0x06),
    (0x04, 0x01),
    (0x05, 0x01),
    (0x06, 0x01),
    (0x09, 0x04),
    (0x09, 0x05),
    (0x09, 0x06),
];
const LEGACY_SIGNATURE_ALGORITHMS: &[(u8, u8)] = &[
    (0x04, 0x03),
    (0x05, 0x03),
    (0x06, 0x03),
    (0x04, 0x01),
    (0x05, 0x01),
    (0x06, 0x01),
];

/// Suites for probes whose verdict does not depend on the negotiated suite.
/// AEAD suites (ECDSA and RSA authentication) come first so TLS 1.2 servers
/// that disable CBC or static RSA still return a ServerHello; CBC and static
/// RSA suites cover TLS 1.0/1.1 and legacy servers. 3DES, RC4 and NULL suites
/// come last so RC4-, 3DES- or NULL-only servers (rc4-md5/null.badssl.com)
/// still answer, e.g. the fallback-SCSV baseline handshake.
pub(crate) const BROAD_PROBE_CIPHERS: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009e, 0x009f, 0x009c, 0x009d, 0xc009, 0xc013,
    0xc00a, 0xc014, 0x0033, 0x0039, 0x002f, 0x0035, 0xc012, 0x0016, 0x000a, 0xc011, 0x0005, 0x0004,
    0xc010, 0x0002, 0x0001,
];

/// Extensions that ECDHE-only and ECDSA-only TLS 1.2 servers need before they
/// answer a hand-assembled ClientHello with a ServerHello: supported_groups
/// (x25519, secp256r1, secp384r1), ec_point_formats (uncompressed) and
/// signature_algorithms (ECDSA, RSA-PSS and RSA PKCS#1 with SHA-2).
pub(crate) const RAW_PROBE_COMPATIBILITY_EXTENSIONS: &[u8] = &[
    0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, //
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, //
    0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05, 0x04, 0x01,
    0x05, 0x01,
];

impl ClientHelloBuilder {
    /// Offer a broad suite list so the probe reaches ServerHello on modern
    /// (AEAD-only, ECDSA-only) and legacy (CBC, static RSA) servers alike.
    pub fn for_broad_compatibility(&mut self) -> &mut Self {
        self.add_ciphers(BROAD_PROBE_CIPHERS);
        self
    }

    pub fn for_vulnerability_testing(&mut self) -> &mut Self {
        self.add_ciphers(&[0xc02f, 0xc030, 0x009e, 0x009c, 0x002f, 0x0035]);
        self
    }

    pub fn for_rsa_key_exchange(&mut self) -> &mut Self {
        self.add_ciphers(&[0x002f, 0x0035, 0x009c]);
        self
    }

    pub fn for_cbc_ciphers(&mut self) -> &mut Self {
        self.add_ciphers(&[0x002f, 0x0035, 0x003c, 0x003d]);
        self
    }

    pub fn build_with_defaults(&mut self, hostname: Option<&str>) -> Result<Vec<u8>> {
        if matches!(self.protocol, Protocol::TLS13) {
            self.add_tls13_defaults(hostname)?;
        } else {
            self.add_legacy_defaults(hostname)?;
        }

        self.build()
    }

    fn add_tls13_defaults(&mut self, hostname: Option<&str>) -> Result<()> {
        if let Some(host) = hostname {
            self.add_sni(host)?;
        }
        self.add_ec_point_formats();
        self.add_supported_groups(TLS13_SUPPORTED_GROUPS)?;
        self.add_session_ticket();
        self.add_encrypt_then_mac();
        self.add_extended_master_secret();
        self.add_status_request();
        self.add_signature_algorithms(TLS13_SIGNATURE_ALGORITHMS)?;
        self.add_supported_versions(&[VERSION_TLS_1_3])?;
        self.add_psk_key_exchange_modes();
        self.add_key_share(0x001d)?;
        Ok(())
    }

    fn add_legacy_defaults(&mut self, hostname: Option<&str>) -> Result<()> {
        if let Some(host) = hostname {
            self.add_sni(host)?;
        }
        self.add_supported_groups(LEGACY_SUPPORTED_GROUPS)?;
        self.add_signature_algorithms(LEGACY_SIGNATURE_ALGORITHMS)?;
        self.add_session_ticket();
        self.add_extended_master_secret();
        self.add_renegotiation_info();
        self.add_status_request();
        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broad_probe_ciphers_reach_rc4_3des_and_null_only_servers() {
        for suite in [
            0x000a, 0x0016, 0xc012, 0x0004, 0x0005, 0xc011, 0x0001, 0x0002, 0xc010,
        ] {
            assert!(BROAD_PROBE_CIPHERS.contains(&suite), "missing {suite:#06x}");
        }
    }

    #[test]
    fn tls13_defaults_offer_ml_dsa_after_classical_schemes() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS13);
        builder
            .add_tls13_defaults(None)
            .expect("TLS 1.3 defaults should build");
        let sigalgs = builder
            .extensions
            .iter()
            .find(|extension| extension.extension_type == 0x000d)
            .expect("signature_algorithms extension");

        assert!(
            sigalgs
                .data
                .ends_with(&[0x09, 0x04, 0x09, 0x05, 0x09, 0x06])
        );
        assert_eq!(&sigalgs.data[2..4], &[0x04, 0x03]);
        assert!(!LEGACY_SIGNATURE_ALGORITHMS.contains(&(0x09, 0x05)));
    }

    #[test]
    fn tls13_defaults_omit_sni_without_hostname() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS13);

        builder
            .add_tls13_defaults(None)
            .expect("TLS 1.3 defaults should build without a hostname");

        assert!(
            builder
                .extensions
                .iter()
                .all(|extension| extension.extension_type != 0x0000)
        );
    }
}
