#[path = "client_hello/defaults.rs"]
mod defaults;
#[path = "client_hello/encoding.rs"]
mod encoding;

pub(crate) use defaults::{
    BROAD_PROBE_CIPHERS, RAW_PROBE_COMPATIBILITY_EXTENSIONS, TLS13_SIGNATURE_ALGORITHMS,
};

use crate::constants::{
    COMPRESSION_DEFLATE, COMPRESSION_NULL, EXTENSION_ALPN, EXTENSION_EC_POINT_FORMATS,
    EXTENSION_ENCRYPT_THEN_MAC, EXTENSION_EXTENDED_MASTER_SECRET, EXTENSION_KEY_SHARE,
    EXTENSION_PADDING, EXTENSION_RENEGOTIATION_INFO, EXTENSION_SERVER_NAME,
    EXTENSION_SESSION_TICKET, EXTENSION_SIGNATURE_ALGORITHMS, EXTENSION_SUPPORTED_GROUPS,
    EXTENSION_SUPPORTED_VERSIONS,
};
use crate::protocols::{Extension, Protocol, tls_vector};
use crate::{Result, TlsError};
use bytes::{BufMut, BytesMut};

fn checked_alpn_total_len(total: usize, protocol_len: usize) -> Result<usize> {
    total
        .checked_add(1)
        .and_then(|total| total.checked_add(protocol_len))
        .ok_or_else(|| TlsError::Other("ALPN protocols exceed maximum length".to_string()))
}

fn map_x25519_failure<T>(
    result: std::result::Result<T, ring::error::Unspecified>,
    message: &'static str,
) -> Result<T> {
    result.map_err(|_| TlsError::Other(message.to_string()))
}

/// Generate an ephemeral X25519 public key. The private half is dropped:
/// raw probes only classify the server's reply and never finish the handshake.
pub(crate) fn x25519_public_key() -> Result<Vec<u8>> {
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

/// ClientHello message builder
pub struct ClientHelloBuilder {
    pub(super) protocol: Protocol,
    pub(super) cipher_suites: Vec<u16>,
    pub(super) extensions: Vec<Extension>,
    pub(super) session_id: Vec<u8>,
    pub(super) compression_methods: Vec<u8>,
    pub(super) random: [u8; 32],
}

impl ClientHelloBuilder {
    pub fn new(protocol: Protocol) -> Self {
        let mut random = [0u8; 32];
        let timestamp = crate::protocols::timestamp_from_system_time(std::time::SystemTime::now());
        random[0..4].copy_from_slice(&timestamp.to_be_bytes());
        use rand::Rng;
        rand::rng().fill_bytes(&mut random[4..]);

        Self {
            protocol,
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
            session_id: Vec::new(),
            compression_methods: vec![COMPRESSION_NULL],
            random,
        }
    }

    pub fn add_cipher(&mut self, hexcode: u16) -> &mut Self {
        self.cipher_suites.push(hexcode);
        self
    }

    pub fn add_ciphers(&mut self, hexcodes: &[u16]) -> &mut Self {
        self.cipher_suites.extend_from_slice(hexcodes);
        self
    }

    pub fn add_extension(&mut self, extension: Extension) -> &mut Self {
        self.extensions.push(extension);
        self
    }

    pub fn add_sni(&mut self, hostname: &str) -> Result<&mut Self> {
        let mut data = BytesMut::new();
        let hostname_len = tls_vector::u16_len(hostname.len(), "SNI hostname")?;
        let list_len = hostname_len
            .checked_add(3)
            .ok_or_else(|| TlsError::Other("SNI hostname exceeds maximum length".to_string()))?;
        data.put_u16(list_len);
        data.put_u8(0);
        data.put_u16(hostname_len);
        data.put_slice(hostname.as_bytes());
        self.extensions
            .push(Extension::new(EXTENSION_SERVER_NAME, data.to_vec()));
        Ok(self)
    }

    pub fn add_supported_groups(&mut self, curves: &[u16]) -> Result<&mut Self> {
        let mut data = BytesMut::new();
        data.put_u16(tls_vector::u16_byte_len(curves.len(), "supported groups")?);
        for curve in curves {
            data.put_u16(*curve);
        }
        self.extensions
            .push(Extension::new(EXTENSION_SUPPORTED_GROUPS, data.to_vec()));
        Ok(self)
    }

    pub fn add_signature_algorithms(&mut self, algorithms: &[(u8, u8)]) -> Result<&mut Self> {
        let mut data = BytesMut::new();
        data.put_u16(tls_vector::u16_byte_len(
            algorithms.len(),
            "signature algorithms",
        )?);
        for (hash, sig) in algorithms {
            data.put_u8(*hash);
            data.put_u8(*sig);
        }
        self.extensions.push(Extension::new(
            EXTENSION_SIGNATURE_ALGORITHMS,
            data.to_vec(),
        ));
        Ok(self)
    }

    pub fn add_alpn(&mut self, protocols: &[&str]) -> Result<&mut Self> {
        let mut data = BytesMut::new();
        let total_len = protocols.iter().try_fold(0usize, |total, protocol| {
            tls_vector::u8_len(protocol.len(), "ALPN protocol")?;
            checked_alpn_total_len(total, protocol.len())
        })?;
        data.put_u16(tls_vector::u16_len(total_len, "ALPN protocols")?);
        for protocol in protocols {
            data.put_u8(tls_vector::u8_len(protocol.len(), "ALPN protocol")?);
            data.put_slice(protocol.as_bytes());
        }
        self.extensions
            .push(Extension::new(EXTENSION_ALPN, data.to_vec()));
        Ok(self)
    }

    pub fn add_ec_point_formats(&mut self) -> &mut Self {
        let mut data = BytesMut::new();
        data.put_u8(1);
        data.put_u8(0);
        self.extensions
            .push(Extension::new(EXTENSION_EC_POINT_FORMATS, data.to_vec()));
        self
    }

    pub fn add_session_ticket(&mut self) -> &mut Self {
        self.extensions
            .push(Extension::new(EXTENSION_SESSION_TICKET, vec![]));
        self
    }

    pub fn add_session_ticket_with_data(&mut self, ticket_data: &[u8]) -> &mut Self {
        self.extensions.push(Extension::new(
            EXTENSION_SESSION_TICKET,
            ticket_data.to_vec(),
        ));
        self
    }

    pub fn set_session_id(&mut self, session_id: &[u8]) -> &mut Self {
        self.session_id = session_id.to_vec();
        self
    }

    pub fn add_encrypt_then_mac(&mut self) -> &mut Self {
        self.extensions
            .push(Extension::new(EXTENSION_ENCRYPT_THEN_MAC, vec![]));
        self
    }

    pub fn add_extended_master_secret(&mut self) -> &mut Self {
        self.extensions
            .push(Extension::new(EXTENSION_EXTENDED_MASTER_SECRET, vec![]));
        self
    }

    pub fn add_renegotiation_info(&mut self) -> &mut Self {
        let mut data = BytesMut::new();
        data.put_u8(0);
        self.extensions
            .push(Extension::new(EXTENSION_RENEGOTIATION_INFO, data.to_vec()));
        self
    }

    pub fn add_status_request(&mut self) -> &mut Self {
        let mut data = BytesMut::new();
        data.put_u8(1);
        data.put_u16(0);
        data.put_u16(0);
        self.extensions.push(Extension::new(0x0005, data.to_vec()));
        self
    }

    pub fn add_supported_versions(&mut self, versions: &[u16]) -> Result<&mut Self> {
        let mut data = BytesMut::new();
        let versions_byte_len = std::mem::size_of_val(versions);
        data.put_u8(tls_vector::u8_len(versions_byte_len, "supported versions")?);
        for version in versions {
            data.put_u16(*version);
        }
        self.extensions
            .push(Extension::new(EXTENSION_SUPPORTED_VERSIONS, data.to_vec()));
        Ok(self)
    }

    pub fn add_key_share(&mut self, group: u16) -> crate::Result<&mut Self> {
        let public_key = if group == 0x001d {
            x25519_public_key()?
        } else if group == 0x0017 {
            use rand::Rng;
            let mut key = vec![0u8; 65];
            rand::rng().fill_bytes(&mut key);
            key
        } else {
            use rand::Rng;
            let mut key = vec![0u8; 32];
            rand::rng().fill_bytes(&mut key);
            key
        };
        self.add_key_shares(&[(group, public_key)])
    }

    /// Offer several key shares, in client preference order, in one
    /// key_share extension (RFC 8446 §4.2.8), as browsers do when they send
    /// a post-quantum hybrid share next to a classical one.
    pub fn add_key_shares(&mut self, shares: &[(u16, Vec<u8>)]) -> crate::Result<&mut Self> {
        let mut entries = BytesMut::new();
        for (group, public_key) in shares {
            entries.put_u16(*group);
            entries.put_u16(tls_vector::u16_len(
                public_key.len(),
                "key share public key",
            )?);
            entries.put_slice(public_key);
        }
        let mut data = BytesMut::new();
        data.put_u16(tls_vector::u16_len(entries.len(), "key share")?);
        data.put_slice(&entries);
        self.extensions
            .push(Extension::new(EXTENSION_KEY_SHARE, data.to_vec()));
        Ok(self)
    }

    /// RFC 7685 padding extension carrying `len` zero bytes.
    pub fn add_padding(&mut self, len: usize) -> crate::Result<&mut Self> {
        tls_vector::u16_len(len, "padding extension")?;
        self.extensions
            .push(Extension::new(EXTENSION_PADDING, vec![0u8; len]));
        Ok(self)
    }

    pub fn add_psk_key_exchange_modes(&mut self) -> &mut Self {
        let mut data = BytesMut::new();
        data.put_u8(1);
        data.put_u8(1);
        self.extensions.push(Extension::new(0x002d, data.to_vec()));
        self
    }

    pub fn add_npn(&mut self) -> &mut Self {
        self.extensions.push(Extension::new(0x3374, vec![]));
        self
    }

    pub fn with_compression(&mut self, enable_deflate: bool) -> &mut Self {
        if enable_deflate {
            self.compression_methods = vec![COMPRESSION_DEFLATE, COMPRESSION_NULL];
        } else {
            self.compression_methods = vec![COMPRESSION_NULL];
        }
        self
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_CLIENT_HELLO};

    #[test]
    fn test_client_hello_basic() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(&[0xc030, 0xc02f, 0x009e]);
        let hello = builder.build().expect("test assertion should succeed");
        assert!(hello.len() > 40);
        assert_eq!(hello[0], CONTENT_TYPE_HANDSHAKE);
        assert_eq!(hello[5], HANDSHAKE_TYPE_CLIENT_HELLO);
    }

    #[test]
    fn test_client_hello_rejects_oversized_cipher_list() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(&vec![0x1301; 32768]);

        let err = builder
            .build()
            .expect_err("oversized cipher list should fail");

        assert!(
            err.to_string()
                .contains("cipher suite list exceeds maximum length")
        );
    }

    #[test]
    fn test_client_hello_rejects_oversized_supported_versions() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS13);
        let versions = vec![0x0304; 128];

        let err = match builder.add_supported_versions(&versions) {
            Ok(_) => panic!("oversized supported_versions should fail"),
            Err(err) => err,
        };

        assert!(
            err.to_string()
                .contains("supported versions exceeds maximum length")
        );
    }

    #[test]
    fn test_client_hello_with_sni() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(&[0xc030]);
        builder
            .add_sni("example.com")
            .expect("test assertion should succeed");
        let hello = builder.build().expect("test assertion should succeed");
        assert!(hello.len() > 60);
    }

    #[test]
    fn test_client_hello_rejects_sni_name_that_exceeds_extension_limit() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        let hostname = "a".repeat(usize::from(u16::MAX) - 2);

        let err = match builder.add_sni(&hostname) {
            Ok(_) => panic!("SNI list length must fit in the TLS vector"),
            Err(error) => error,
        };

        assert!(
            err.to_string()
                .contains("SNI hostname exceeds maximum length")
        );
    }

    #[test]
    fn test_client_hello_defaults() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(&[0xc030, 0xc02f]);
        let hello = builder
            .build_with_defaults(Some("example.com"))
            .expect("test assertion should succeed");
        assert!(hello.len() > 100);
    }

    #[test]
    fn test_client_hello_defaults_without_sni() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(&[0xc030]);
        let hello = builder
            .build_with_defaults(None)
            .expect("test assertion should succeed");
        assert!(hello.len() > 40);
    }

    #[test]
    fn test_client_hello_with_status_request() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(&[0xc030]);
        builder.add_status_request();
        let hello = builder.build().expect("test assertion should succeed");
        assert!(hello.len() > 40);
        assert!(hello.windows(2).any(|w| w == [0x00, 0x05]));
    }

    #[test]
    fn test_build_minimal_record_length_matches() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_cipher(0x1301);
        let hello = builder
            .build_minimal()
            .expect("test assertion should succeed");
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len, hello.len() - 5);
    }

    #[test]
    fn test_client_hello_with_alpn_extension_present() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_cipher(0xc02f);
        builder
            .add_alpn(&["h2", "http/1.1"])
            .expect("test assertion should succeed");
        let hello = builder.build().expect("test assertion should succeed");
        assert!(hello.windows(2).any(|w| w == EXTENSION_ALPN.to_be_bytes()));
    }

    #[test]
    fn test_alpn_rejects_protocol_name_longer_than_wire_limit() {
        let oversized = "a".repeat(usize::from(u8::MAX) + 1);
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);

        assert!(builder.add_alpn(&[oversized.as_str()]).is_err());
        assert!(
            !builder
                .extensions
                .iter()
                .any(|extension| extension.extension_type == EXTENSION_ALPN)
        );
    }

    #[test]
    fn alpn_total_length_rejects_integer_overflow() {
        assert!(
            checked_alpn_total_len(usize::MAX, 1)
                .expect_err("ALPN total length overflow should fail")
                .to_string()
                .contains("ALPN protocols exceed maximum length")
        );
    }

    #[test]
    fn x25519_crypto_failures_keep_actionable_error_context() {
        for message in [
            "X25519 key generation failed",
            "X25519 public key derivation failed",
        ] {
            let error = map_x25519_failure::<()>(Err(ring::error::Unspecified), message)
                .expect_err("ring failures should map to the operation-specific error");
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn test_client_hello_rejects_oversized_extension_data() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_cipher(0xc02f);
        builder.add_extension(Extension::new(0x1234, vec![0u8; u16::MAX as usize + 1]));

        let err = builder.build().unwrap_err();
        assert!(format!("{err}").contains("extension data exceeds maximum length"));
    }

    #[test]
    fn test_key_share_encoding_supports_x25519_p256_and_unknown_groups() {
        for group in [0x001d, 0x0017, 0x1234] {
            let mut builder = ClientHelloBuilder::new(Protocol::TLS13);
            builder.add_cipher(0x1301);
            builder
                .add_key_share(group)
                .expect("key share should be encoded");

            let hello = builder.build().expect("ClientHello should build");
            assert!(
                hello
                    .windows(2)
                    .any(|bytes| bytes == EXTENSION_KEY_SHARE.to_be_bytes()),
                "key share extension should exist for group {group:#06x}"
            );
        }
    }

    #[test]
    fn test_minimal_client_hello_can_disable_deflate_compression() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_cipher(0x1301).with_compression(false);

        let hello = builder
            .build_minimal()
            .expect("ClientHello without DEFLATE should build");

        assert_eq!(hello.last(), Some(&COMPRESSION_NULL));
        assert_eq!(
            u16::from_be_bytes([hello[3], hello[4]]) as usize,
            hello.len() - 5
        );
    }
}
