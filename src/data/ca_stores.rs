// CA Stores Loader - Loads PEM certificate stores

use crate::Result;
use std::sync::Arc;
use x509_parser::prelude::*;

/// Global CA stores loaded at startup
///
/// Uses OnceLock for safe initialization with proper error handling.
static CA_STORES_INNER: std::sync::OnceLock<Arc<CAStores>> = std::sync::OnceLock::new();

/// Get the global CA stores
///
/// Returns the stores if already initialized, or initializes it on first call.
/// Initialization errors are fatal because an empty trust store would make
/// certificate validation results misleading.
pub fn ca_stores() -> Arc<CAStores> {
    CA_STORES_INNER
        .get_or_init(|| ca_stores_from_load_result(CAStores::load()))
        .clone()
}

fn ca_stores_from_load_result(result: Result<CAStores>) -> Arc<CAStores> {
    Arc::new(result.unwrap_or_else(|error| {
        let event_name = "ca_stores.load_failed";
        let component = "data.ca_stores";
        let operation = "load_embedded_ca_stores";
        let error_type = "TlsError";
        let error_code = "CA_STORE_LOAD_FAILED";
        let outcome = "fatal";
        let message = "Failed to load embedded CA stores";
        tracing::error!(
            event_name, component, operation, error_type, error_code, outcome, message
        );
        panic!("Failed to load CA stores: {error}");
    }))
}

/// Legacy static for backward compatibility
/// Delegates to `ca_stores()` to avoid loading data twice into memory
pub static CA_STORES: std::sync::LazyLock<Arc<CAStores>> = std::sync::LazyLock::new(ca_stores);

/// A single CA certificate
#[derive(Debug, Clone)]
pub struct CACertificate {
    /// Subject
    pub subject: String,
    /// Issuer
    pub issuer: String,
    /// Serial number
    pub serial: String,
    /// Not before
    pub not_before: String,
    /// Not after
    pub not_after: String,
    /// Raw DER bytes
    pub der: Vec<u8>,
}

/// CA certificate store
#[derive(Debug)]
pub struct CAStore {
    pub name: String,
    pub certificates: Vec<CACertificate>,
}

impl CAStore {
    /// Load from PEM data
    fn from_pem(name: &str, data: &str) -> Result<Self> {
        let mut certificates = Vec::new();

        for pem_result in Pem::iter_from_buffer(data.as_bytes()) {
            let pem = pem_result.map_err(|e| crate::TlsError::ParseError {
                message: format!("Failed to parse PEM certificate in {name}: {e:?}"),
            })?;
            if pem.label != "CERTIFICATE" {
                continue;
            }
            let (rest, cert) = X509Certificate::from_der(&pem.contents).map_err(|e| {
                crate::TlsError::ParseError {
                    message: format!("Failed to parse CA certificate in {name}: {e:?}"),
                }
            })?;
            if !rest.is_empty() {
                return Err(crate::TlsError::ParseError {
                    message: format!(
                        "CA certificate in {name} contains {} trailing byte(s)",
                        rest.len()
                    ),
                });
            }
            let ca_cert = CACertificate {
                subject: cert.subject().to_string(),
                issuer: cert.issuer().to_string(),
                serial: format!("{:x}", cert.serial),
                not_before: cert.validity().not_before.to_string(),
                not_after: cert.validity().not_after.to_string(),
                der: pem.contents.to_vec(),
            };
            certificates.push(ca_cert);
        }

        if certificates.is_empty() {
            return Err(crate::TlsError::ParseError {
                message: format!("CA store {name} contains no certificates"),
            });
        }

        Ok(Self {
            name: name.to_string(),
            certificates,
        })
    }
}

/// All CA stores
pub struct CAStores {
    pub mozilla: CAStore,
    pub apple: CAStore,
    pub android: CAStore,
    pub linux: CAStore,
    pub microsoft: CAStore,
    pub java: CAStore,
}

impl CAStores {
    /// Load all CA stores from embedded data
    pub fn load() -> Result<Self> {
        Ok(Self {
            mozilla: CAStore::from_pem("Mozilla", include_str!("../../data/Mozilla.pem"))?,
            apple: CAStore::from_pem("Apple", include_str!("../../data/Apple.pem"))?,
            android: CAStore::from_pem("Android", include_str!("../../data/Android.pem"))?,
            linux: CAStore::from_pem("Linux", include_str!("../../data/Linux.pem"))?,
            microsoft: CAStore::from_pem("Microsoft", include_str!("../../data/Microsoft.pem"))?,
            java: CAStore::from_pem("Java", include_str!("../../data/Java.pem"))?,
        })
    }

    /// Create empty stores (fallback for loading errors)
    pub fn empty() -> Self {
        Self {
            mozilla: CAStore {
                name: "Mozilla".to_string(),
                certificates: Vec::new(),
            },
            apple: CAStore {
                name: "Apple".to_string(),
                certificates: Vec::new(),
            },
            android: CAStore {
                name: "Android".to_string(),
                certificates: Vec::new(),
            },
            linux: CAStore {
                name: "Linux".to_string(),
                certificates: Vec::new(),
            },
            microsoft: CAStore {
                name: "Microsoft".to_string(),
                certificates: Vec::new(),
            },
            java: CAStore {
                name: "Java".to_string(),
                certificates: Vec::new(),
            },
        }
    }

    /// Get all stores as a slice
    pub fn all_stores(&self) -> Vec<&CAStore> {
        vec![
            &self.mozilla,
            &self.apple,
            &self.android,
            &self.linux,
            &self.microsoft,
            &self.java,
        ]
    }

    /// Get store by name
    pub fn get_store(&self, name: &str) -> Option<&CAStore> {
        match name.to_lowercase().as_str() {
            "mozilla" | "firefox" | "nss" => Some(&self.mozilla),
            "apple" | "macos" | "ios" => Some(&self.apple),
            "android" => Some(&self.android),
            "linux" => Some(&self.linux),
            "microsoft" | "windows" => Some(&self.microsoft),
            "java" | "jdk" => Some(&self.java),
            _ => None,
        }
    }

    /// Total certificate count across all stores
    pub fn total_certificates(&self) -> usize {
        self.all_stores().iter().map(|s| s.certificates.len()).sum()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_ca_stores() {
        let stores = CA_STORES.as_ref();

        for store in stores.all_stores() {
            assert!(!store.certificates.is_empty(), "{}", store.name);
        }

        assert!(stores.total_certificates() > 100);
    }

    #[test]
    fn test_get_store_by_name() {
        let stores = CA_STORES.as_ref();

        for name in "mozilla firefox nss apple macos ios android linux windows microsoft java jdk"
            .split_whitespace()
        {
            assert!(stores.get_store(name).is_some(), "{name}");
        }
        assert!(stores.get_store("unknown").is_none());
    }

    #[test]
    fn test_empty_stores_have_all_names_and_no_certificates() {
        let stores = CAStores::empty();

        assert_eq!(
            stores
                .all_stores()
                .iter()
                .map(|store| store.name.as_str())
                .collect::<Vec<_>>(),
            ["Mozilla", "Apple", "Android", "Linux", "Microsoft", "Java"]
        );
        assert_eq!(stores.total_certificates(), 0);
    }

    #[test]
    fn test_ca_certificate_fields() {
        let stores = CA_STORES.as_ref();

        if let Some(cert) = stores.mozilla.certificates.first() {
            assert!(!cert.subject.is_empty());
            assert!(!cert.issuer.is_empty());
            assert!(!cert.serial.is_empty());
            assert!(!cert.not_before.is_empty());
            assert!(!cert.not_after.is_empty());
            assert!(!cert.der.is_empty());
        }
    }

    #[test]
    fn test_all_stores_and_total_count() {
        let stores = CA_STORES.as_ref();
        let all = stores.all_stores();
        assert_eq!(all.len(), 6);

        let summed: usize = all.iter().map(|store| store.certificates.len()).sum();
        assert_eq!(stores.total_certificates(), summed);
    }

    #[test]
    fn test_ca_store_rejects_trailing_certificate_der() {
        let first_cert = ::pem::parse_many(include_str!("../../data/Mozilla.pem").as_bytes())
            .expect("embedded Mozilla store should parse")
            .into_iter()
            .find(|pem| pem.tag() == "CERTIFICATE")
            .expect("embedded Mozilla store should contain certificates");
        let mut der = first_cert.into_contents();
        der.push(0x00);
        let pem = ::pem::encode(&::pem::Pem::new("CERTIFICATE", der));

        let err = CAStore::from_pem("Test", &pem).expect_err("trailing DER should fail");
        assert!(format!("{err}").contains("trailing byte"));
    }

    #[test]
    fn test_ca_store_rejects_empty_certificate_store() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let err = CAStore::from_pem("Empty", pem).expect_err("empty CA store should fail");

        assert!(format!("{err}").contains("contains no certificates"));
    }

    #[test]
    fn test_ca_store_rejects_malformed_pem_and_invalid_certificate_der() {
        let malformed_pem =
            "-----BEGIN CERTIFICATE-----\n%%% not base64 %%%\n-----END CERTIFICATE-----\n";
        assert!(CAStore::from_pem("Malformed", malformed_pem).is_err());

        let invalid_der = ::pem::encode(&::pem::Pem::new("CERTIFICATE", vec![0x30, 0x00]));
        assert!(CAStore::from_pem("Invalid DER", &invalid_der).is_err());
    }

    #[test]
    fn test_ca_stores_load_error_is_logged_before_panicking() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

        struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for CapturedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
            type Writer = CapturedWriter;

            fn make_writer(&'a self) -> Self::Writer {
                CapturedWriter(self.0.clone())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::ERROR)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        let panic = crate::test_tracing::with_subscriber(subscriber, || {
            std::panic::catch_unwind(|| {
                let _ =
                    ca_stores_from_load_result(Err(crate::TlsError::Other("broken store".into())));
            })
            .expect_err("CA store load failures must remain fatal")
        });
        let panic_message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(panic_message.contains("Failed to load CA stores"));

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("ca_stores.load_failed"), "{output}");
        assert!(output.contains("CA_STORE_LOAD_FAILED"), "{output}");
        assert!(output.contains("outcome=\"fatal\""), "{output}");
        assert!(!output.contains("broken store"), "{output}");
    }
}
