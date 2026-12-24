use super::IntoleranceTester;
use crate::Result;
use crate::constants::{
    CONTENT_TYPE_HANDSHAKE, EXTENSION_EC_POINT_FORMATS, EXTENSION_KEY_SHARE, EXTENSION_SERVER_NAME,
    EXTENSION_SIGNATURE_ALGORITHMS, EXTENSION_SUPPORTED_GROUPS, EXTENSION_SUPPORTED_VERSIONS,
    HANDSHAKE_TYPE_CLIENT_HELLO, VERSION_TLS_1_0, VERSION_TLS_1_2, VERSION_TLS_1_3,
};
use bytes::{BufMut, BytesMut};

/// The ClientHello family a probe sends.
///
/// `Tls12` is the classic TLS 1.2 offer the intolerance tests were designed
/// around. A TLS 1.3-only server refuses it with `protocol_version` whatever
/// the probe varies, so every comparison falls back to `Tls13`, which adds the
/// extensions TLS 1.3 requires (`supported_versions`, `key_share`, groups and
/// signature algorithms) and the TLS 1.3 suites. A TLS 1.2 server ignores the
/// additions and answers in TLS 1.2, as it does for any browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HelloProfile {
    Tls12,
    Tls13,
}

/// The probe ClientHellos the intolerance tests compare.
#[derive(Debug, Clone, Copy)]
pub(super) enum HelloKind {
    /// No optional extensions but SNI (and those the profile requires). SNI
    /// stays in every hello: on a server that routes by name, a hello without
    /// it reaches another virtual host, whose answer says nothing about the
    /// scanned one.
    Minimal,
    /// SNI, groups, point formats and signature algorithms.
    Extended,
    /// The minimal hello in a record carrying this record-layer version.
    Versioned(u16),
    /// The extended hello claiming this `client_version` (`legacy_version`),
    /// as a client offering a version above TLS 1.2 without
    /// `supported_versions` does.
    ClientVersion(u16),
    /// Padded past 256 bytes.
    Long,
}

/// TLS 1.2-and-older suites every probe offers: ECDHE with RSA and ECDSA
/// certificates (AES-GCM and ChaCha20), static RSA, and the CBC, DHE and 3DES
/// suites legacy servers are limited to, so neither an ECDSA-only nor a
/// CBC- or DHE-only server refuses the baseline for want of a suite. The
/// list stays short enough that the extended hello is under 256 bytes, the
/// size the long-handshake check varies.
const TLS12_PROBE_CIPHERS: [u16; 19] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d, 0x009e, 0xc009, 0xc013, 0xc00a,
    0xc014, 0x0033, 0x0039, 0x002f, 0x0035, 0xc012, 0x000a,
];
/// TLS 1.3 suites offered by the `Tls13` profile.
const TLS13_PROBE_CIPHERS: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// X25519 first (the only key share sent), then the NIST curves.
const PROBE_GROUPS: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];
/// The `Tls13` profile also lists the ML-KEM groups (X25519MLKEM768,
/// SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768) after the classical ones
/// without a key share, so a server that accepts only a post-quantum group
/// answers with a HelloRetryRequest instead of refusing the baseline.
const TLS13_PROBE_GROUPS: [u16; 8] = [
    0x001d, 0x0017, 0x0018, 0x0019, 0x11ec, 0x11eb, 0x11ed, 0x0201,
];
/// ECDSA, RSA-PSS, Ed25519, RSA PKCS#1 and ML-DSA (FIPS 204) schemes, so a
/// server can sign the handshake with whatever certificate it holds.
const PROBE_SIGNATURE_SCHEMES: [u16; 13] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905,
    0x0906,
];
const X25519_GROUP: u16 = 0x001d;
const PADDING_EXTENSION: u16 = 0x0015;

impl IntoleranceTester {
    pub(super) fn build_hello(&self, kind: HelloKind, profile: HelloProfile) -> Result<Vec<u8>> {
        match kind {
            HelloKind::Minimal => self.build_minimal_client_hello(profile),
            HelloKind::Extended => self.build_extended_client_hello(profile),
            HelloKind::Versioned(version) => self.build_versioned_client_hello(version, profile),
            HelloKind::ClientVersion(version) => {
                let hostname = crate::utils::network::sni_hostname_for_target(
                    &self.target.hostname,
                    self.sni_hostname.as_deref(),
                );
                self.build_named_client_hello(hostname.as_deref(), version, profile)
            }
            HelloKind::Long => self.build_long_client_hello(profile),
        }
    }

    pub(super) fn build_minimal_client_hello(&self, profile: HelloProfile) -> Result<Vec<u8>> {
        self.build_versioned_client_hello(VERSION_TLS_1_0, profile)
    }

    pub(super) fn build_extended_client_hello(&self, profile: HelloProfile) -> Result<Vec<u8>> {
        let hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        self.build_named_client_hello(hostname.as_deref(), VERSION_TLS_1_2, profile)
    }

    pub(super) fn build_versioned_client_hello(
        &self,
        record_version: u16,
        profile: HelloProfile,
    ) -> Result<Vec<u8>> {
        let mut buf = self.begin_client_hello(record_version, VERSION_TLS_1_2);
        self.write_randomized_hello_prefix(&mut buf, profile)?;
        let mut extensions = BytesMut::new();
        self.add_target_sni(&mut extensions)?;
        if profile == HelloProfile::Tls13 {
            self.add_supported_groups_extension(&mut extensions, profile)?;
            self.add_signature_algorithms_extension(&mut extensions)?;
            self.add_tls13_extensions(&mut extensions);
        }
        self.write_extensions(&mut buf, &extensions)?;
        self.finalize_client_hello(buf)
    }

    pub(super) fn build_long_client_hello(&self, profile: HelloProfile) -> Result<Vec<u8>> {
        let mut buf = self.begin_client_hello(VERSION_TLS_1_0, VERSION_TLS_1_2);
        self.write_randomized_hello_prefix(&mut buf, profile)?;

        let mut extensions = BytesMut::new();
        self.add_target_sni(&mut extensions)?;
        if profile == HelloProfile::Tls13 {
            self.add_supported_groups_extension(&mut extensions, profile)?;
            self.add_signature_algorithms_extension(&mut extensions)?;
            self.add_tls13_extensions(&mut extensions);
        }

        let current_size = buf.len() + 2 + extensions.len();
        let padding_needed = if current_size < 300 {
            300 - current_size
        } else {
            100
        };

        extensions.put_u16(PADDING_EXTENSION);
        extensions.put_u16(crate::protocols::tls_vector::u16_len(
            padding_needed,
            "padding extension",
        )?);
        extensions.put_slice(&vec![0u8; padding_needed]);

        self.write_extensions(&mut buf, &extensions)?;
        self.finalize_client_hello(buf)
    }

    fn build_named_client_hello(
        &self,
        hostname: Option<&str>,
        client_version: u16,
        profile: HelloProfile,
    ) -> Result<Vec<u8>> {
        let mut buf = self.begin_client_hello(VERSION_TLS_1_0, client_version);
        self.write_randomized_hello_prefix(&mut buf, profile)?;

        let mut extensions = BytesMut::new();
        if let Some(hostname) = hostname {
            self.add_sni_extension(&mut extensions, hostname)?;
        }
        self.add_supported_groups_extension(&mut extensions, profile)?;
        self.add_ec_point_formats_extension(&mut extensions);
        self.add_signature_algorithms_extension(&mut extensions)?;
        if profile == HelloProfile::Tls13 {
            self.add_tls13_extensions(&mut extensions);
        }

        self.write_extensions(&mut buf, &extensions)?;
        self.finalize_client_hello(buf)
    }

    /// Write the extensions block; a hello with none omits the block entirely,
    /// as an SSLv3-era client would.
    fn write_extensions(&self, buf: &mut BytesMut, extensions: &BytesMut) -> Result<()> {
        if extensions.is_empty() {
            return Ok(());
        }
        buf.put_u16(crate::protocols::tls_vector::u16_len(
            extensions.len(),
            "extensions",
        )?);
        buf.put_slice(extensions);
        Ok(())
    }

    /// `supported_versions` (TLS 1.3, TLS 1.2) and an X25519 `key_share`.
    fn add_tls13_extensions(&self, buf: &mut BytesMut) {
        buf.put_u16(EXTENSION_SUPPORTED_VERSIONS);
        buf.put_u16(5);
        buf.put_u8(4);
        buf.put_u16(VERSION_TLS_1_3);
        buf.put_u16(VERSION_TLS_1_2);

        let key: [u8; 32] = rand::random();
        buf.put_u16(EXTENSION_KEY_SHARE);
        buf.put_u16(38); // client_shares vector length + one entry
        buf.put_u16(36); // one KeyShareEntry: group, length, key
        buf.put_u16(X25519_GROUP);
        buf.put_u16(32);
        buf.put_slice(&key);
    }

    fn begin_client_hello(&self, record_version: u16, client_version: u16) -> BytesMut {
        let mut buf = BytesMut::new();
        buf.put_u8(CONTENT_TYPE_HANDSHAKE);
        buf.put_u16(record_version);
        buf.put_u16(0);
        buf.put_u8(HANDSHAKE_TYPE_CLIENT_HELLO);
        buf.put_u8(0);
        buf.put_u16(0);
        buf.put_u16(client_version);
        buf
    }

    fn write_randomized_hello_prefix(
        &self,
        buf: &mut BytesMut,
        profile: HelloProfile,
    ) -> Result<()> {
        let mut ciphers = Vec::with_capacity(TLS13_PROBE_CIPHERS.len() + TLS12_PROBE_CIPHERS.len());
        if profile == HelloProfile::Tls13 {
            ciphers.extend(TLS13_PROBE_CIPHERS);
        }
        ciphers.extend(TLS12_PROBE_CIPHERS);
        buf.put_u32(crate::protocols::timestamp_from_system_time(
            std::time::SystemTime::now(),
        ));
        buf.put_slice(&[0u8; 28]);
        // Session ID: TLS 1.3 middlebox compatibility mode sends 32 bytes;
        // a TLS 1.2 offer sends none.
        if profile == HelloProfile::Tls13 {
            let session_id: [u8; 32] = rand::random();
            buf.put_u8(32);
            buf.put_slice(&session_id);
        } else {
            buf.put_u8(0);
        }

        buf.put_u16(crate::protocols::tls_vector::u16_byte_len(
            ciphers.len(),
            "cipher suites",
        )?);
        for cipher in ciphers {
            buf.put_u16(cipher);
        }

        buf.put_u8(1);
        buf.put_u8(0);
        Ok(())
    }

    fn finalize_client_hello(&self, buf: BytesMut) -> Result<Vec<u8>> {
        let mut result = buf.to_vec();
        let length_pos = 3;
        let hs_length_pos = 6;

        let total_length = result.len() - length_pos - 2;
        let hs_length = result.len() - hs_length_pos - 3;

        result[length_pos..length_pos + 2].copy_from_slice(
            &crate::protocols::tls_vector::u16_len(total_length, "TLS record")?.to_be_bytes(),
        );
        result[hs_length_pos..hs_length_pos + 3].copy_from_slice(
            &crate::protocols::tls_vector::u24_len(hs_length, "handshake")?,
        );

        Ok(result)
    }

    /// SNI naming the scanned host (or `--sni-name`); none for an IP target.
    fn add_target_sni(&self, buf: &mut BytesMut) -> Result<()> {
        match crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        ) {
            Some(hostname) => self.add_sni_extension(buf, &hostname),
            None => Ok(()),
        }
    }

    pub(super) fn add_sni_extension(&self, buf: &mut BytesMut, hostname: &str) -> Result<()> {
        buf.put_u16(EXTENSION_SERVER_NAME);

        let hostname_len = crate::protocols::tls_vector::u16_len(hostname.len(), "SNI hostname")?;
        let list_len = hostname_len.checked_add(3).ok_or_else(|| {
            crate::TlsError::Other("SNI hostname exceeds maximum length".to_string())
        })?;
        let ext_data_len = list_len.checked_add(2).ok_or_else(|| {
            crate::TlsError::Other("SNI extension exceeds maximum length".to_string())
        })?;
        buf.put_u16(ext_data_len);

        buf.put_u16(list_len);
        buf.put_u8(0);
        buf.put_u16(hostname_len);
        buf.put_slice(hostname.as_bytes());
        Ok(())
    }

    pub(super) fn add_supported_groups_extension(
        &self,
        buf: &mut BytesMut,
        profile: HelloProfile,
    ) -> Result<()> {
        buf.put_u16(EXTENSION_SUPPORTED_GROUPS);
        let curves: &[u16] = match profile {
            HelloProfile::Tls12 => &PROBE_GROUPS,
            HelloProfile::Tls13 => &TLS13_PROBE_GROUPS,
        };
        let curves_len =
            crate::protocols::tls_vector::u16_byte_len(curves.len(), "supported groups")?;
        buf.put_u16(curves_len + 2);
        buf.put_u16(curves_len);
        for &curve in curves {
            buf.put_u16(curve);
        }
        Ok(())
    }

    pub(super) fn add_ec_point_formats_extension(&self, buf: &mut BytesMut) {
        buf.put_u16(EXTENSION_EC_POINT_FORMATS);
        buf.put_u16(2);
        buf.put_u8(1);
        buf.put_u8(0);
    }

    pub(super) fn add_signature_algorithms_extension(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u16(EXTENSION_SIGNATURE_ALGORITHMS);
        let algorithms = PROBE_SIGNATURE_SCHEMES;

        let algorithms_len =
            crate::protocols::tls_vector::u16_byte_len(algorithms.len(), "signature algorithms")?;
        buf.put_u16(algorithms_len + 2);
        buf.put_u16(algorithms_len);
        for scheme in algorithms {
            buf.put_u16(scheme);
        }
        Ok(())
    }
}
