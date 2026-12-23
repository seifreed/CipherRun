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

/// The client certificate (the first one in the file) must carry the public
/// half of the private key, as curl and `openssl s_client` require
/// (`X509_check_private_key`). A mismatch otherwise surfaced only as a failed
/// handshake on every probe, reported as inconclusive results.
fn ensure_key_matches_certificate(
    cert_chain: &[CertificateDer<'static>],
    private_key: &PrivateKeyDer<'static>,
    cert_source: &Path,
    key_source: &Path,
) -> Result<()> {
    let leaf = cert_chain
        .first()
        .expect("callers reject a certificate file without certificates");
    let invalid = |what: String| crate::error::TlsError::MtlsError { message: what };
    let certificate = openssl::x509::X509::from_der(leaf.as_ref()).map_err(|e| {
        invalid(format!(
            "Invalid client certificate in {}: {e}",
            cert_source.display()
        ))
    })?;
    let key = PKey::private_key_from_der(private_key.secret_der()).map_err(|e| {
        invalid(format!(
            "Invalid private key in {}: {e}",
            key_source.display()
        ))
    })?;
    if !certificate.public_key()?.public_eq(&key) {
        return Err(invalid(format!(
            "Private key in {} does not match the client certificate in {}",
            key_source.display(),
            cert_source.display()
        )));
    }
    Ok(())
}

impl MtlsConfig {
    /// Load mTLS configuration from separate certificate and key files
    pub fn from_separate_files<P: AsRef<Path>>(
        cert_path: P,
        key_path: P,
        key_password: Option<&str>,
    ) -> Result<Self> {
        let (cert_path, key_path) = (cert_path.as_ref(), key_path.as_ref());
        let cert_bytes = read_mtls_pem(cert_path, "certificate file")?;
        let certs = parse_certs(&cert_bytes)?;
        if certs.is_empty() {
            crate::tls_bail!(
                "No certificates found in certificate file {} (PEM expected)",
                cert_path.display()
            );
        }

        let key_bytes = read_mtls_pem(key_path, "private key file")?;
        let keys = parse_keys(&key_bytes, key_password)?;
        let private_key = single_private_key(keys, &format!("key file {}", key_path.display()))?;
        ensure_key_matches_certificate(&certs, &private_key, cert_path, key_path)?;

        Ok(Self {
            cert_chain: certs,
            private_key,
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
        let path = path.as_ref();
        let pem_bytes = read_mtls_pem(path, "mTLS PEM file")?;

        let certs = parse_certs(&pem_bytes)?;
        if certs.is_empty() {
            crate::tls_bail!("No certificates found in {} (PEM expected)", path.display());
        }

        let keys = parse_keys(&pem_bytes, key_password)?;
        let private_key = single_private_key(keys, &format!("PEM file {}", path.display()))?;
        ensure_key_matches_certificate(&certs, &private_key, path, path)?;

        Ok(Self {
            cert_chain: certs,
            private_key,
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
        let identity = rcgen::generate_simple_self_signed(vec!["client.example".to_string()])
            .expect("test identity should generate");
        let temp_file = pem_file(&format!(
            "{}{}",
            identity.cert.pem(),
            identity.signing_key.serialize_pem()
        ));
        let config = MtlsConfig::from_pem_file(temp_file.path())
            .expect("certificate and matching key fixture should parse");
        assert!(!config.cert_chain.is_empty());
    }

    #[test]
    fn a_key_that_does_not_match_the_certificate_is_rejected_naming_both_files() {
        let identity = rcgen::generate_simple_self_signed(vec!["client.example".to_string()])
            .expect("test identity should generate");
        let other = rcgen::generate_simple_self_signed(vec!["other.example".to_string()])
            .expect("second identity should generate");
        let cert_file = pem_file(&identity.cert.pem());
        let key_file = pem_file(&other.signing_key.serialize_pem());

        let message = MtlsConfig::from_separate_files(cert_file.path(), key_file.path(), None)
            .err()
            .expect("a mismatched key must be rejected")
            .to_string();
        assert!(message.contains("does not match"), "{message}");
        assert!(message.contains(&key_file.path().display().to_string()));
        assert!(message.contains(&cert_file.path().display().to_string()));

        let bundle = pem_file(&format!(
            "{}{}",
            identity.cert.pem(),
            other.signing_key.serialize_pem()
        ));
        let message = MtlsConfig::from_pem_file(bundle.path())
            .err()
            .expect("a mismatched combined PEM must be rejected")
            .to_string();
        assert!(message.contains("does not match"), "{message}");

        let matching_key = pem_file(&identity.signing_key.serialize_pem());
        MtlsConfig::from_separate_files(cert_file.path(), matching_key.path(), None)
            .expect("the matching key should load");
    }

    #[test]
    fn undecodable_certificate_or_key_is_rejected_at_load() {
        let identity = rcgen::generate_simple_self_signed(vec!["client.example".to_string()])
            .expect("test identity should generate");
        let garbage_cert = pem::encode(&pem::Pem::new("CERTIFICATE", vec![1, 2, 3]));
        let bundle = pem_file(&format!(
            "{garbage_cert}{}",
            identity.signing_key.serialize_pem()
        ));
        let message = MtlsConfig::from_pem_file(bundle.path())
            .err()
            .expect("an undecodable certificate must be rejected")
            .to_string();
        assert!(message.contains("Invalid client certificate"), "{message}");

        let garbage_key = pem::encode(&pem::Pem::new("PRIVATE KEY", vec![1, 2, 3]));
        let bundle = pem_file(&format!("{}{garbage_key}", identity.cert.pem()));
        let message = MtlsConfig::from_pem_file(bundle.path())
            .err()
            .expect("an undecodable key must be rejected")
            .to_string();
        assert!(message.contains("Invalid private key"), "{message}");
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
