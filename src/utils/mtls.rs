// mTLS (Mutual TLS) utilities for client authentication

use crate::Result;
use openssl::pkey::PKey;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::TlsConnector;
use tracing::warn;

const MAX_MTLS_PEM_BYTES: u64 = 16 * 1024 * 1024;

/// mTLS configuration
pub struct MtlsConfig {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
}

impl Clone for MtlsConfig {
    fn clone(&self) -> Self {
        Self {
            cert_chain: self.cert_chain.clone(),
            private_key: self.private_key.clone_key(),
        }
    }
}

fn parse_certs(pem_bytes: &[u8]) -> crate::Result<Vec<CertificateDer<'static>>> {
    let items = pem::parse_many(pem_bytes).map_err(|e| crate::error::TlsError::MtlsError {
        message: format!("Failed to parse PEM: {}", e),
    })?;
    Ok(items
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.into_contents()))
        .collect())
}

fn read_mtls_pem(path: &Path, label: &str) -> Result<Vec<u8>> {
    let size = fs::metadata(path)
        .map_err(|e| crate::error::TlsError::MtlsError {
            message: format!("Failed to open {label} {}: {}", path.display(), e),
        })?
        .len();
    if size > MAX_MTLS_PEM_BYTES {
        return Err(crate::error::TlsError::MtlsError {
            message: format!(
                "{label} too large: {} bytes (max {})",
                size, MAX_MTLS_PEM_BYTES
            ),
        });
    }
    fs::read(path).map_err(|e| crate::error::TlsError::MtlsError {
        message: format!("Failed to open {label} {}: {}", path.display(), e),
    })
}

fn parse_keys(
    pem_bytes: &[u8],
    key_password: Option<&str>,
) -> crate::Result<Vec<PrivateKeyDer<'static>>> {
    let items = pem::parse_many(pem_bytes).map_err(|e| crate::error::TlsError::MtlsError {
        message: format!("Failed to parse PEM: {}", e),
    })?;
    let mut keys = Vec::new();
    for item in items {
        let encrypted = item.tag() == "ENCRYPTED PRIVATE KEY"
            || item
                .headers()
                .get("Proc-Type")
                .is_some_and(|value| value.eq_ignore_ascii_case("4,ENCRYPTED"));
        if encrypted {
            let password = key_password.ok_or_else(|| crate::error::TlsError::MtlsError {
                message: "Encrypted private key requires --pkpass".to_string(),
            })?;
            let pem_bytes = pem::encode(&item);
            let key =
                PKey::private_key_from_pem_passphrase(pem_bytes.as_bytes(), password.as_bytes())
                    .map_err(|e| crate::error::TlsError::MtlsError {
                        message: format!("Failed to decrypt private key: {}", e),
                    })?;
            keys.push(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key.private_key_to_pkcs8()?,
            )));
            continue;
        }
        match item.tag() {
            "PRIVATE KEY" => keys.push(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                item.into_contents(),
            ))),
            "RSA PRIVATE KEY" => keys.push(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                item.into_contents(),
            ))),
            "EC PRIVATE KEY" => keys.push(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
                item.into_contents(),
            ))),
            // A combined cert+key PEM (--mtls) carries the chain alongside the
            // key; certificates are parsed separately and are not "unsupported".
            "CERTIFICATE" => {}
            _ => {
                #[rustfmt::skip]
                warn!(event_name = "mtls.pem.item.unsupported", outcome = "skipped", "Skipping unsupported PEM item in mTLS config");
            }
        }
    }
    Ok(keys)
}

fn single_private_key(
    mut keys: Vec<PrivateKeyDer<'static>>,
    source: &str,
) -> crate::Result<PrivateKeyDer<'static>> {
    if keys.is_empty() {
        crate::tls_bail!("No private key found in {}", source);
    }
    if keys.len() > 1 {
        crate::tls_bail!("Multiple private keys found in {}", source);
    }
    Ok(keys
        .pop()
        .expect("private key presence and count are checked above"))
}

impl MtlsConfig {
    /// Load mTLS configuration from separate certificate and key files
    pub fn from_separate_files<P: AsRef<Path>>(
        cert_path: P,
        key_path: P,
        key_password: Option<&str>,
    ) -> Result<Self> {
        let cert_bytes = read_mtls_pem(cert_path.as_ref(), "certificate file")?;
        let certs = parse_certs(&cert_bytes)?;
        if certs.is_empty() {
            crate::tls_bail!("No certificates found in certificate file");
        }

        let key_bytes = read_mtls_pem(key_path.as_ref(), "private key file")?;
        let keys = parse_keys(&key_bytes, key_password)?;

        Ok(Self {
            cert_chain: certs,
            private_key: single_private_key(keys, "key file")?,
        })
    }

    /// Load mTLS configuration from a PEM file containing both cert chain and private key
    pub fn from_pem_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::from_pem_file_with_password(path, None)
    }

    /// Load mTLS configuration from a PEM file, optionally decrypting its private key.
    pub fn from_pem_file_with_password<P: AsRef<Path>>(
        path: P,
        key_password: Option<&str>,
    ) -> Result<Self> {
        let pem_bytes = read_mtls_pem(path.as_ref(), "mTLS PEM file")?;

        let certs = parse_certs(&pem_bytes)?;
        if certs.is_empty() {
            crate::tls_bail!("No certificates found in PEM file");
        }

        let keys = parse_keys(&pem_bytes, key_password)?;

        Ok(Self {
            cert_chain: certs,
            private_key: single_private_key(keys, "PEM file")?,
        })
    }

    /// PEM bundle (certificate chain followed by the private key) for HTTP
    /// clients that take a client identity as PEM, such as reqwest.
    pub fn identity_pem(&self) -> Vec<u8> {
        let key_tag = match &self.private_key {
            PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
            PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
            _ => "PRIVATE KEY",
        };
        let mut items: Vec<pem::Pem> = self
            .cert_chain
            .iter()
            .map(|cert| pem::Pem::new("CERTIFICATE", cert.as_ref().to_vec()))
            .collect();
        items.push(pem::Pem::new(
            key_tag,
            self.private_key.secret_der().to_vec(),
        ));
        pem::encode_many(&items).into_bytes()
    }

    /// Build a TLS connector with client authentication.
    ///
    /// Server-certificate verification is deliberately disabled: like every
    /// other scanner inspection path, protocol/cipher detection and certificate
    /// retrieval must succeed against bad-cert hosts (mTLS endpoints commonly
    /// sit behind private/self-signed CAs). Trust is assessed separately by the
    /// certificate validator on the retrieved chain.
    pub fn build_tls_connector(&self) -> Result<TlsConnector> {
        let config = crate::utils::insecure_tls::insecure_client_config_with_client_auth(
            self.cert_chain.clone(),
            self.private_key.clone_key(),
        )
        .map_err(|e| crate::error::TlsError::MtlsError {
            message: format!("Failed to build TLS config with client auth: {}", e),
        })?;

        Ok(TlsConnector::from(Arc::new(config)))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use tempfile::NamedTempFile;

    struct TestWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for TestWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn pem_file(contents: &str) -> NamedTempFile {
        let mut file = NamedTempFile::new().expect("test assertion should succeed");
        write!(file, "{contents}").expect("test assertion should succeed");
        file.flush().expect("test assertion should succeed");
        file
    }

    #[test]
    fn test_mtls_config_parsing() {
        let pem_data = r#"-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKHHCgVZU6RqMA0GCSqGSIb3DQEBCwUAMBkxFzAVBgNVBAMMDnRl
c3QtY2VydGlmaWNhdGUwHhcNMjMwMTAxMDAwMDAwWhcNMjQwMTAxMDAwMDAwWjAZ
MRcwFQYDVQQDDA50ZXN0LWNlcnRpZmljYXRlMFwwDQYJKoZIhvcNAQEBBQADSwAw
SAJBANLJhPHhITqQbPklG3ibCVxwGMRfp/v4XqhfdQHdcVfHap6NQ5Wok/9X0ULi
C8owp8JKwHQ5XPY0cZIhQRhZQIcCAwEAATANBgkqhkiG9w0BAQsFAANBAJ3+FJLb
jvSPe2pxLGJBqf0LcPB2s6yKLKCjFPPdWHMQUxu1u6OsUVaLEWakj0TJzO5RW0Kg
jY0qL8fStJpDQTc=
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA0smE8eEhOpBs+SUb
eJsJXHAYxF+n+/heqF91Ad1xV8dqno1DlaiT/1fRQuILyjCnwkrAdDlc9jRxkiFB
GFlAhwIDAQABAkEAiNeuOSngRKRqzGBuqLEawO0pPNSaFH1qFjJCvzCiPjJLp5P2
2YFy5t3O1UBQA5T3w9pFBwXfJ0rBmA9mM7H0AQIhAP1/hzQMN/vJpfGYp/MVWQXP
9kRjjxQ1PpmvHSRqNK0PAiEA1I7H0zCJFCVq3x8pWfKx3cV/XYXJ7lkOmqvphqDT
OQECIEk9KlW7J7hFNa9TCw6N3Kv0K1yVphQBhOvCF3OzRq1vAiEAuAhKNSMsZ7vQ
z2H2IWYh2fKcFO6s7AYL6G0KOm6KQAECIBNKDX+4tN7R4x/pNMxsqHrG4k5pZGRq
KHvHJKYnrKyB
-----END PRIVATE KEY-----"#;

        let temp_file = pem_file(pem_data);
        let config = MtlsConfig::from_pem_file(temp_file.path())
            .expect("certificate and matching key fixture should parse");
        assert!(!config.cert_chain.is_empty());
    }

    #[test]
    fn build_tls_connector_accepts_a_valid_self_signed_client_identity() {
        let identity = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test identity should generate");
        let config = MtlsConfig {
            cert_chain: vec![CertificateDer::from(identity.cert.der().as_ref().to_vec())],
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                identity.signing_key.serialize_der(),
            )),
        };

        config
            .build_tls_connector()
            .expect("valid client identity should build TLS connector");
    }

    #[test]
    fn malformed_pem_and_missing_files_are_reported() {
        assert!(
            parse_certs(b"-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----").is_err()
        );
        assert!(
            parse_keys(
                b"-----BEGIN PRIVATE KEY-----\n%%%\n-----END PRIVATE KEY-----",
                None
            )
            .is_err()
        );

        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let err = MtlsConfig::from_pem_file(directory.path().join("missing.pem"))
            .err()
            .expect("missing PEM file should fail");
        assert!(err.to_string().contains("Failed to open mTLS PEM file"));
        assert!(err.to_string().contains("missing.pem"));

        let err = MtlsConfig::from_pem_file(directory.path())
            .err()
            .expect("reading a directory as a PEM file should fail");
        assert!(err.to_string().contains("Failed to open mTLS PEM file"));
    }

    #[test]
    fn unsupported_pem_items_are_skipped_while_parsing_keys() {
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        // A certificate next to the key is expected (combined --mtls PEM) and
        // must not warn; only genuinely unknown items do.
        let pem = format!(
            "{}{}",
            cert.cert.pem(),
            pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", vec![0x30, 0x00]))
        );
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer({
                let output = Arc::clone(&output);
                move || TestWriter(Arc::clone(&output))
            })
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            assert!(
                parse_keys(pem.as_bytes(), None)
                    .expect("certificate PEM should be skipped when parsing keys")
                    .is_empty()
            );
        });
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "mtls.pem.item.unsupported");
        assert_eq!(event["fields"]["outcome"], "skipped");
    }

    #[test]
    fn identity_pem_round_trips_chain_and_key_for_every_key_type() {
        let cert = rcgen::generate_simple_self_signed(vec!["client.example".to_string()])
            .expect("test certificate should generate");
        let cert_der = CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let rsa = openssl::rsa::Rsa::generate(1024).expect("RSA key should generate");
        let ec = openssl::ec::EcKey::generate(
            &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
                .expect("P-256 group"),
        )
        .expect("EC key should generate");
        let keys = [
            (
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
                "PRIVATE KEY",
            ),
            (
                PrivateKeyDer::Pkcs1(rustls_pki_types::PrivatePkcs1KeyDer::from(
                    rsa.private_key_to_der().expect("RSA DER"),
                )),
                "RSA PRIVATE KEY",
            ),
            (
                PrivateKeyDer::Sec1(rustls_pki_types::PrivateSec1KeyDer::from(
                    ec.private_key_to_der().expect("EC DER"),
                )),
                "EC PRIVATE KEY",
            ),
        ];

        for (private_key, tag) in keys {
            let config = MtlsConfig {
                cert_chain: vec![cert_der.clone()],
                private_key,
            };
            let bundle = config.identity_pem();
            let items = pem::parse_many(&bundle).expect("identity PEM parses");

            assert_eq!(items.len(), 2);
            assert_eq!(items[0].tag(), "CERTIFICATE");
            assert_eq!(items[0].contents(), cert_der.as_ref());
            assert_eq!(items[1].tag(), tag);
            assert_eq!(items[1].contents(), config.private_key.secret_der());
        }
    }

    #[test]
    fn unencrypted_rsa_and_ec_keys_are_classified_by_pem_type() {
        let rsa_pem = openssl::rsa::Rsa::generate(1024)
            .expect("RSA key should generate")
            .private_key_to_pem()
            .expect("RSA key should serialize");
        let rsa_keys = parse_keys(&rsa_pem, None).expect("RSA key should parse");
        assert!(matches!(rsa_keys.as_slice(), [PrivateKeyDer::Pkcs1(_)]));

        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
            .expect("P-256 group should exist");
        let ec_pem = openssl::ec::EcKey::generate(&group)
            .expect("EC key should generate")
            .private_key_to_pem()
            .expect("EC key should serialize");
        let ec_keys = parse_keys(&ec_pem, None).expect("EC key should parse");
        assert!(matches!(ec_keys.as_slice(), [PrivateKeyDer::Sec1(_)]));
    }

    #[test]
    fn encrypted_keys_require_a_correct_password() {
        use openssl::rsa::Rsa;
        use openssl::symm::Cipher;

        let pem = Rsa::generate(2048)
            .expect("RSA key should generate")
            .private_key_to_pem_passphrase(Cipher::aes_256_cbc(), b"secret")
            .expect("encrypted key should serialize");

        assert!(parse_keys(&pem, None).is_err());
        assert!(parse_keys(&pem, Some("wrong password")).is_err());
    }

    #[test]
    fn test_mtls_from_pem_file_empty_fails() {
        let temp_file = NamedTempFile::new().expect("test assertion should succeed");
        let err = MtlsConfig::from_pem_file(temp_file.path())
            .err()
            .expect("should fail on empty PEM");
        assert!(err.to_string().contains("No certificates"));
    }

    #[test]
    fn test_mtls_decrypts_encrypted_private_key_with_password() {
        use openssl::rsa::Rsa;
        use openssl::symm::Cipher;

        let rsa = Rsa::generate(2048).expect("RSA key should be generated");
        let pem = rsa
            .private_key_to_pem_passphrase(Cipher::aes_256_cbc(), b"secret")
            .expect("encrypted key should be encoded");

        let keys = parse_keys(&pem, Some("secret")).expect("encrypted key should decrypt");
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn test_mtls_from_pem_file_rejects_oversized_file_before_read() {
        let temp_file = NamedTempFile::new().expect("test assertion should succeed");
        temp_file
            .as_file()
            .set_len(MAX_MTLS_PEM_BYTES + 1)
            .expect("test file should be resized");

        let err = MtlsConfig::from_pem_file(temp_file.path())
            .err()
            .expect("oversized PEM should fail before parse");

        assert!(err.to_string().contains("mTLS PEM file too large"));
    }

    #[test]
    fn test_mtls_from_separate_files_empty_fails() {
        let cert_file = NamedTempFile::new().expect("test assertion should succeed");
        let key_file = NamedTempFile::new().expect("test assertion should succeed");

        let err = MtlsConfig::from_separate_files(cert_file.path(), key_file.path(), None)
            .err()
            .expect("should fail on empty cert/key");
        assert!(err.to_string().contains("No certificates"));
    }

    #[test]
    fn test_mtls_from_separate_files_missing_data() {
        let cert_file = pem_file("not a cert\n");
        let key_file = NamedTempFile::new().expect("test assertion should succeed");

        let err = MtlsConfig::from_separate_files(cert_file.path(), key_file.path(), None)
            .err()
            .expect("should fail on invalid input");
        assert!(err.to_string().contains("No certificates"));
    }

    #[test]
    fn test_mtls_from_pem_file_without_private_key() {
        let err = MtlsConfig::from_pem_file("data/Mozilla.pem")
            .err()
            .expect("should fail without private key");
        assert!(err.to_string().contains("No private key"));
    }

    #[test]
    fn test_mtls_from_pem_file_rejects_multiple_private_keys() {
        let temp_file = pem_file(
            r#"-----BEGIN CERTIFICATE-----
AQID
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
BAUG
-----END PRIVATE KEY-----
-----BEGIN PRIVATE KEY-----
BwgJ
-----END PRIVATE KEY-----"#,
        );

        let err = MtlsConfig::from_pem_file(temp_file.path())
            .err()
            .expect("multiple private keys should fail");

        assert!(err.to_string().contains("Multiple private keys"));
    }

    #[test]
    fn test_mtls_from_separate_files_missing_key() {
        let key_file = NamedTempFile::new().expect("test assertion should succeed");
        let err = MtlsConfig::from_separate_files(
            std::path::PathBuf::from("data/Mozilla.pem"),
            key_file.path().to_path_buf(),
            None,
        )
        .err()
        .expect("should fail without private key");
        assert!(err.to_string().contains("No private key"));
    }

    #[test]
    fn test_mtls_config_clone_preserves_fields() {
        let config = MtlsConfig {
            cert_chain: vec![CertificateDer::from(vec![0x01, 0x02])],
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x03, 0x04])),
        };

        let cloned = config.clone();
        assert_eq!(cloned.cert_chain.len(), 1);
        assert!(matches!(cloned.private_key, PrivateKeyDer::Pkcs8(_)));
    }
}
