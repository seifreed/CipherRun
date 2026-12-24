// Certificate Revocation Checker - Check certificate revocation status via OCSP and CRL

mod crl;
pub(crate) mod http;
mod ocsp;
mod stapling;

use super::parser::CertificateInfo;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use x509_parser::prelude::{FromDer, X509Certificate};

fn log_crl_failed(error: &crate::error::TlsError, duration_ms: u64) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "certificate.revocation.crl.failed", error_type = "revocation_check", error_code = error.observability_code(), duration_ms, "CRL check failed");
}

fn parse_x509_der_exact<'a>(der: &'a [u8], context: &str) -> Result<X509Certificate<'a>> {
    let (rest, cert) =
        X509Certificate::from_der(der).map_err(|e| crate::error::TlsError::ParseError {
            message: format!("Failed to parse {context}: {:?}", e),
        })?;
    if !rest.is_empty() {
        return Err(crate::error::TlsError::ParseError {
            message: format!("{context} contains trailing bytes"),
        });
    }
    Ok(cert)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) fn certificate_with_revocation_endpoints() -> CertificateInfo {
    certificate_with_endpoint_uris(b"http://127.0.0.1/ocsp", b"http://127.0.0.1/root.crl")
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) fn certificate_with_endpoint_uris(ocsp_uri: &[u8], crl_uri: &[u8]) -> CertificateInfo {
    let mut access_description = vec![
        0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x86,
    ];
    access_description.push(ocsp_uri.len() as u8);
    access_description.extend_from_slice(ocsp_uri);
    let mut access_sequence = vec![0x30, access_description.len() as u8];
    access_sequence.extend_from_slice(&access_description);
    let mut aia = vec![0x30, access_sequence.len() as u8];
    aia.extend_from_slice(&access_sequence);

    let mut uri_name = vec![0x86, crl_uri.len() as u8];
    uri_name.extend_from_slice(crl_uri);
    let mut full_name = vec![0xa0, uri_name.len() as u8];
    full_name.extend_from_slice(&uri_name);
    let mut distribution_point = vec![0xa0, full_name.len() as u8];
    distribution_point.extend_from_slice(&full_name);
    let mut point = vec![0x30, distribution_point.len() as u8];
    point.extend_from_slice(&distribution_point);
    let mut crl_points = vec![0x30, point.len() as u8];
    crl_points.extend_from_slice(&point);

    cert_with_raw_extensions_der(&[
        ("1.3.6.1.5.5.7.1.1", aia.as_slice()),
        ("2.5.29.31", crl_points.as_slice()),
    ])
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) fn cert_with_raw_extension_der(oid: &str, contents: &[u8]) -> CertificateInfo {
    cert_with_raw_extensions_der(&[(oid, contents)])
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) fn cert_with_raw_extensions_der(extensions: &[(&str, &[u8])]) -> CertificateInfo {
    use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use openssl::hash::MessageDigest as OpensslMessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "malformed-extension.example.com")
        .unwrap();
    let name = name.build();

    let mut builder = X509Builder::new().unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    for (oid, contents) in extensions {
        let oid = Asn1Object::from_str(oid).unwrap();
        let contents = Asn1OctetString::new_from_bytes(contents).unwrap();
        let extension = X509Extension::new_from_der(&oid, false, &contents).unwrap();
        builder.append_extension(extension).unwrap();
    }
    builder.sign(&pkey, OpensslMessageDigest::sha256()).unwrap();

    CertificateInfo {
        der_bytes: builder.build().to_der().unwrap(),
        ..Default::default()
    }
}

/// Revocation check result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationResult {
    pub status: RevocationStatus,
    pub method: RevocationMethod,
    pub details: String,
    pub ocsp_stapling: bool,
    pub ocsp_stapling_details: Option<OcspStaplingResult>,
    pub must_staple: bool,
}

/// Revocation status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationStatus {
    Good,
    Revoked,
    Unknown,
    Error,
    NotChecked,
}

/// Revocation checking method
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationMethod {
    OCSP,
    CRL,
    OCSPStapling,
    None,
}

/// OCSP Stapling detection result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcspStaplingResult {
    /// Whether OCSP stapling is supported by the server
    pub stapling_supported: bool,
    /// Whether a stapled OCSP response was provided
    pub stapled_response_present: bool,
    /// Whether the stapled response is valid (if present)
    pub stapled_response_valid: Option<bool>,
    /// Details about the detection
    pub details: String,
}

/// Certificate revocation checker
pub struct RevocationChecker {
    pub(crate) check_timeout: Duration,
    pub(crate) phone_out_enabled: bool,
}

#[async_trait::async_trait]
trait RevocationMethodChecks: Sync {
    async fn check_ocsp(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        url: &str,
    ) -> Result<RevocationStatus>;

    async fn check_crl(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        url: &str,
    ) -> Result<RevocationStatus>;
}

#[async_trait::async_trait]
impl RevocationMethodChecks for RevocationChecker {
    async fn check_ocsp(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        url: &str,
    ) -> Result<RevocationStatus> {
        RevocationChecker::check_ocsp(self, cert, issuer, url).await
    }

    async fn check_crl(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        url: &str,
    ) -> Result<RevocationStatus> {
        RevocationChecker::check_crl(self, cert, issuer, url).await
    }
}

impl RevocationChecker {
    /// Create new revocation checker
    pub fn new(phone_out_enabled: bool) -> Self {
        Self {
            check_timeout: Duration::from_secs(10),
            phone_out_enabled,
        }
    }

    /// Check if phone-out is enabled
    pub fn is_phone_out_enabled(&self) -> bool {
        self.phone_out_enabled
    }

    /// Check revocation status for a certificate
    pub async fn check_revocation_status(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
    ) -> Result<RevocationResult> {
        self.check_revocation_status_with(cert, issuer, self).await
    }

    async fn check_revocation_status_with(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        methods: &impl RevocationMethodChecks,
    ) -> Result<RevocationResult> {
        // If phone-out is disabled, skip actual checks
        if !self.phone_out_enabled {
            return Ok(RevocationResult {
                status: RevocationStatus::NotChecked,
                method: RevocationMethod::None,
                details: "Phone-out disabled, revocation checking skipped".to_string(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple: self.check_must_staple(cert)?,
            });
        }

        // Check OCSP Must-Staple extension
        let must_staple = self.check_must_staple(cert)?;
        let mut failed_methods = Vec::new();

        // OCSP answer that is neither Good nor Revoked (an unverifiable, stale
        // or "unknown" response): kept as the result only if the CRL cannot
        // give a definite answer either.
        let mut inconclusive_ocsp = None;

        // Try OCSP first (faster and preferred)
        if let Some(ocsp_url) = self.extract_ocsp_url(cert)? {
            match methods.check_ocsp(cert, issuer, &ocsp_url).await {
                Ok(status @ (RevocationStatus::Good | RevocationStatus::Revoked)) => {
                    return Ok(RevocationResult {
                        status,
                        method: RevocationMethod::OCSP,
                        details: format!("OCSP check via {}", ocsp_url),
                        ocsp_stapling: false,
                        ocsp_stapling_details: None,
                        must_staple,
                    });
                }
                Ok(status) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "certificate.revocation.ocsp.inconclusive", outcome = "fallback_to_crl", status = ?status, "OCSP gave no definite answer; falling back to CRL");
                    inconclusive_ocsp = Some(RevocationResult {
                        status,
                        method: RevocationMethod::OCSP,
                        details: format!("OCSP check via {ocsp_url} returned {status:?}"),
                        ocsp_stapling: false,
                        ocsp_stapling_details: None,
                        must_staple,
                    });
                }
                Err(e) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "certificate.revocation.ocsp.failed", outcome = "fallback_to_crl", error_type = "revocation_check", "OCSP check failed; falling back to CRL");
                    failed_methods.push((RevocationMethod::OCSP, e.to_string()));
                }
            }
        }

        // Fallback to CRL if OCSP fails
        if let Some(crl_url) = self.extract_crl_url(cert)? {
            let started = std::time::Instant::now();
            match methods.check_crl(cert, issuer, &crl_url).await {
                Ok(status) => {
                    let ocsp_note = inconclusive_ocsp
                        .as_ref()
                        .map(|ocsp| format!(" ({}; CRL used instead)", ocsp.details))
                        .unwrap_or_default();
                    return Ok(RevocationResult {
                        status,
                        method: RevocationMethod::CRL,
                        details: format!("CRL check via {crl_url}{ocsp_note}"),
                        ocsp_stapling: false,
                        ocsp_stapling_details: None,
                        must_staple,
                    });
                }
                Err(e) => {
                    log_crl_failed(
                        &e,
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    );
                    failed_methods.push((RevocationMethod::CRL, e.to_string()));
                }
            }
        }

        // The CRL could not settle it: report the OCSP answer as it was.
        if let Some(mut ocsp) = inconclusive_ocsp {
            let crl_failure: String = failed_methods
                .iter()
                .filter(|(method, _)| *method == RevocationMethod::CRL)
                .map(|(_, error)| format!("; CRL fallback failed: {error}"))
                .collect();
            ocsp.details.push_str(&crl_failure);
            return Ok(ocsp);
        }

        // If both methods unavailable or failed
        Ok(Self::unresolved_revocation_result(
            must_staple,
            &failed_methods,
        ))
    }

    /// Whether `cert` names neither an OCSP responder (AIA) nor a CRL
    /// distribution point: no lookup, `--phone-out` or not, can check it.
    pub(crate) fn names_no_revocation_source(&self, cert: &CertificateInfo) -> Result<bool> {
        Ok(self.extract_ocsp_url(cert)?.is_none() && self.extract_crl_url(cert)?.is_none())
    }

    /// The result of a check for a certificate without OCSP or CRL source.
    pub(crate) fn no_revocation_source_result(must_staple: bool) -> RevocationResult {
        Self::unresolved_revocation_result(must_staple, &[])
    }

    fn unresolved_revocation_result(
        must_staple: bool,
        failed_methods: &[(RevocationMethod, String)],
    ) -> RevocationResult {
        if failed_methods.is_empty() {
            return RevocationResult {
                status: RevocationStatus::Unknown,
                method: RevocationMethod::None,
                details: "No revocation checking method available".to_string(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple,
            };
        }

        let attempted = failed_methods
            .iter()
            .map(|(method, err)| format!("{method:?}: {err}"))
            .collect::<Vec<_>>()
            .join("; ");

        RevocationResult {
            status: RevocationStatus::Error,
            method: RevocationMethod::None,
            details: format!("All revocation checking methods failed ({attempted})"),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple,
        }
    }
}

impl RevocationResult {
    /// Get human-readable summary
    pub fn summary(&self) -> String {
        match self.status {
            RevocationStatus::Good => "Certificate is not revoked".to_string(),
            RevocationStatus::Revoked => "Certificate has been REVOKED".to_string(),
            RevocationStatus::Unknown => "Revocation status unknown".to_string(),
            RevocationStatus::Error => "Error checking revocation status".to_string(),
            RevocationStatus::NotChecked => "Revocation status not checked".to_string(),
        }
    }

    /// Check if status indicates a problem
    pub fn is_problematic(&self) -> bool {
        matches!(
            self.status,
            RevocationStatus::Revoked | RevocationStatus::Error
        )
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    #[derive(Clone)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    struct LogWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| std::io::Error::other("log buffer lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = LogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogWriter(Arc::clone(&self.0))
        }
    }

    #[test]
    fn test_log_crl_failed_emits_structured_debug_event() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(LogBuffer(Arc::clone(&output)))
            .finish();
        let error = crate::error::TlsError::Other("fixture error".to_string());

        crate::test_tracing::with_subscriber(subscriber, || log_crl_failed(&error, 12));

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(logs.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "certificate.revocation.crl.failed"
        );
        assert_eq!(event["fields"]["error_code"], error.observability_code());
        assert_eq!(event["fields"]["duration_ms"], 12);
    }

    fn revocation_result(
        status: RevocationStatus,
        method: RevocationMethod,
        details: &str,
    ) -> RevocationResult {
        RevocationResult {
            status,
            method,
            details: details.to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        }
    }

    #[test]
    fn test_revocation_checker_creation() {
        let checker = RevocationChecker::new(true);
        assert!(checker.phone_out_enabled);
    }

    #[test]
    fn crl_failure_event_has_safe_error_code_and_duration() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Output(Arc<Mutex<Vec<u8>>>);
        struct Writer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Output {
            type Writer = Writer;

            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let error = crate::error::TlsError::HttpError {
            status: 0,
            details: "private.example/api-key-like-value".to_string(),
        };

        crate::test_tracing::with_subscriber(subscriber, || log_crl_failed(&error, 29));

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(
            event["fields"]["event_name"],
            "certificate.revocation.crl.failed"
        );
        assert_eq!(event["fields"]["error_code"], "http_error");
        assert_eq!(event["fields"]["duration_ms"], 29);
        assert!(!output.contains("private.example"));
        assert!(!output.contains("api-key-like-value"));
    }

    #[tokio::test]
    async fn test_disabled_phone_out() {
        let checker = RevocationChecker::new(false);
        let cert = CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=CA".to_string(),
            serial_number: "123".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2025-01-01".to_string(),
            expiry_countdown: Some("expires in 1 year".to_string()),
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            public_key_algorithm: "rsaEncryption".to_string(),
            public_key_size: Some(2048),
            rsa_exponent: None,
            san: vec![],
            is_ca: false,
            key_usage: vec![],
            extended_key_usage: vec![],
            extended_validation: false,
            ev_oids: vec![],
            pin_sha256: None,
            fingerprint_sha256: None,
            debian_weak_key: None,
            aia_url: None,
            certificate_transparency: None,
            der_bytes: vec![],
        };

        let result = checker
            .check_revocation_status(&cert, None)
            .await
            .expect("test assertion should succeed");
        assert_eq!(result.status, RevocationStatus::NotChecked);
        assert_eq!(result.method, RevocationMethod::None);
    }

    struct TestRevocationMethodChecks {
        ocsp_result: Option<RevocationStatus>,
        crl_result: Option<RevocationStatus>,
        ocsp_calls: std::sync::atomic::AtomicUsize,
        crl_calls: std::sync::atomic::AtomicUsize,
    }

    impl TestRevocationMethodChecks {
        fn new(
            ocsp_result: Option<RevocationStatus>,
            crl_result: Option<RevocationStatus>,
        ) -> Self {
            Self {
                ocsp_result,
                crl_result,
                ocsp_calls: std::sync::atomic::AtomicUsize::new(0),
                crl_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl RevocationMethodChecks for TestRevocationMethodChecks {
        async fn check_ocsp(
            &self,
            _cert: &CertificateInfo,
            _issuer: Option<&CertificateInfo>,
            _url: &str,
        ) -> Result<RevocationStatus> {
            self.ocsp_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.ocsp_result
                .ok_or_else(|| crate::error::TlsError::Other("fixture OCSP failure".to_string()))
        }

        async fn check_crl(
            &self,
            _cert: &CertificateInfo,
            _issuer: Option<&CertificateInfo>,
            _url: &str,
        ) -> Result<RevocationStatus> {
            self.crl_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.crl_result
                .ok_or_else(|| crate::error::TlsError::Other("fixture CRL failure".to_string()))
        }
    }

    #[tokio::test]
    async fn revocation_details_carry_no_raw_control_characters_from_the_certificate() {
        // OCSP and CRL URLs with ESC sequences (clear screen, set window
        // title) end up in the details every report format prints.
        let checker = RevocationChecker::new(true);
        let cert = certificate_with_endpoint_uris(
            b"http://ocsp.test/\x1b]0;pwned\x07",
            b"http://crl.test/\x1b[2J.crl",
        );
        let methods = TestRevocationMethodChecks::new(
            Some(RevocationStatus::Unknown),
            Some(RevocationStatus::Good),
        );

        let result = checker
            .check_revocation_status_with(&cert, None, &methods)
            .await
            .expect("the CRL answer should be returned");

        assert_eq!(
            result.details,
            "CRL check via http://crl.test/%1B[2J.crl (OCSP check via \
             http://ocsp.test/%1B]0;pwned returned Unknown; CRL used instead)"
        );
    }

    #[tokio::test]
    async fn disabled_phone_out_skips_injected_revocation_methods() {
        let checker = RevocationChecker::new(false);
        let cert = certificate_with_revocation_endpoints();
        let methods = TestRevocationMethodChecks::new(
            Some(RevocationStatus::Revoked),
            Some(RevocationStatus::Revoked),
        );

        let result = checker
            .check_revocation_status_with(&cert, None, &methods)
            .await
            .expect("disabled phone-out is not an error");

        assert_eq!(result.status, RevocationStatus::NotChecked);
        assert_eq!(result.method, RevocationMethod::None);
        assert_eq!(
            methods.ocsp_calls.load(std::sync::atomic::Ordering::SeqCst)
                + methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn successful_ocsp_result_is_returned_without_crl_fallback() {
        let checker = RevocationChecker::new(true);
        let cert = certificate_with_revocation_endpoints();
        let methods = TestRevocationMethodChecks::new(
            Some(RevocationStatus::Good),
            Some(RevocationStatus::Revoked),
        );

        let result = checker
            .check_revocation_status_with(&cert, None, &methods)
            .await
            .expect("a successful OCSP result should be returned");

        assert_eq!(result.status, RevocationStatus::Good);
        assert_eq!(result.method, RevocationMethod::OCSP);
        assert_eq!(
            methods.ocsp_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn successful_crl_result_is_returned_after_ocsp_failure() {
        let checker = RevocationChecker::new(true);
        let cert = certificate_with_revocation_endpoints();
        let methods = TestRevocationMethodChecks::new(None, Some(RevocationStatus::Revoked));

        let result = checker
            .check_revocation_status_with(&cert, None, &methods)
            .await
            .expect("a successful CRL fallback should be returned");

        assert_eq!(result.status, RevocationStatus::Revoked);
        assert_eq!(result.method, RevocationMethod::CRL);
        assert_eq!(
            methods.ocsp_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn inconclusive_ocsp_answers_fall_back_to_crl() {
        let checker = RevocationChecker::new(true);
        let cert = certificate_with_revocation_endpoints();
        for ocsp in [RevocationStatus::Error, RevocationStatus::Unknown] {
            // The CRL answers: it decides, and the OCSP answer is noted.
            let methods = TestRevocationMethodChecks::new(Some(ocsp), Some(RevocationStatus::Good));
            let result = checker
                .check_revocation_status_with(&cert, None, &methods)
                .await
                .expect("CRL fallback");
            assert_eq!(result.status, RevocationStatus::Good, "{ocsp:?}");
            assert_eq!(result.method, RevocationMethod::CRL);
            assert!(result.details.contains(&format!("returned {ocsp:?}")));
            assert!(result.details.contains("CRL used instead"));
            assert_eq!(
                methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
                1
            );

            // The CRL fails too: the OCSP answer stands, never "not revoked".
            let methods = TestRevocationMethodChecks::new(Some(ocsp), None);
            let result = checker
                .check_revocation_status_with(&cert, None, &methods)
                .await
                .expect("OCSP answer kept");
            assert_eq!(result.status, ocsp);
            assert_eq!(result.method, RevocationMethod::OCSP);
            assert!(result.details.contains(&format!("returned {ocsp:?}")));
            assert!(
                result
                    .details
                    .contains("CRL fallback failed: fixture CRL failure")
            );
        }

        // A definite OCSP answer is never second-guessed by the CRL.
        let methods = TestRevocationMethodChecks::new(
            Some(RevocationStatus::Revoked),
            Some(RevocationStatus::Good),
        );
        let result = checker
            .check_revocation_status_with(&cert, None, &methods)
            .await
            .expect("OCSP answer");
        assert_eq!(result.status, RevocationStatus::Revoked);
        assert_eq!(
            methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn failed_ocsp_and_crl_return_error_after_both_attempts() {
        let checker = RevocationChecker::new(true);
        let cert = certificate_with_revocation_endpoints();
        let methods = TestRevocationMethodChecks::new(None, None);
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(LogBuffer(Arc::clone(&output)))
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime should initialize");

        let result = crate::test_tracing::with_subscriber(subscriber, || {
            runtime.block_on(checker.check_revocation_status_with(&cert, None, &methods))
        })
        .expect("method failures should produce a diagnostic result");

        assert_eq!(result.status, RevocationStatus::Error);
        assert_eq!(result.method, RevocationMethod::None);
        assert!(result.details.contains("OCSP"));
        assert!(result.details.contains("CRL"));
        assert_eq!(
            methods.ocsp_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).expect("logging output should be JSON"))
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0]["fields"]["event_name"],
            "certificate.revocation.ocsp.failed"
        );
        assert_eq!(events[0]["fields"]["outcome"], "fallback_to_crl");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "certificate.revocation.crl.failed"
        );
        assert_eq!(events[1]["fields"]["error_type"], "revocation_check");
        assert!(!logs.contains("fixture OCSP failure"));
        assert!(!logs.contains("fixture CRL failure"));
    }

    #[tokio::test]
    async fn missing_revocation_endpoints_returns_unknown_without_probes() {
        let checker = RevocationChecker::new(true);
        let cert = CertificateInfo::default();
        let methods = TestRevocationMethodChecks::new(
            Some(RevocationStatus::Good),
            Some(RevocationStatus::Good),
        );

        let result = checker
            .check_revocation_status_with(&cert, None, &methods)
            .await
            .expect("missing endpoints should return an unknown result");

        assert_eq!(result.status, RevocationStatus::Unknown);
        assert_eq!(result.method, RevocationMethod::None);
        assert_eq!(
            methods.ocsp_calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            methods.crl_calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn ocsp_loopback_aia_is_rejected_and_reported_without_network_access() {
        let cert = certificate_with_revocation_endpoints();

        let result = RevocationChecker::new(true)
            .check_revocation_status(&cert, None)
            .await
            .expect("an unsafe OCSP URL should become a diagnostic result");

        assert_eq!(result.status, RevocationStatus::Error);
        assert_eq!(result.method, RevocationMethod::None);
        assert!(result.details.contains("OCSP"));
        assert!(result.details.contains("CRL"));
        assert!(
            result.details.contains("private/internal IP"),
            "{}",
            result.details
        );
    }

    #[test]
    fn test_revocation_result_summary_and_problematic() {
        let good = revocation_result(RevocationStatus::Good, RevocationMethod::OCSP, "ok");
        assert!(good.summary().contains("not revoked"));
        assert!(!good.is_problematic());

        let revoked =
            revocation_result(RevocationStatus::Revoked, RevocationMethod::CRL, "revoked");
        assert!(revoked.summary().contains("REVOKED"));
        assert!(revoked.is_problematic());

        let error = revocation_result(RevocationStatus::Error, RevocationMethod::OCSP, "error");
        assert!(error.summary().contains("Error"));
        assert!(error.is_problematic());
    }

    #[test]
    fn test_revocation_result_summary_not_checked() {
        let result = revocation_result(
            RevocationStatus::NotChecked,
            RevocationMethod::None,
            "not checked",
        );
        assert!(result.summary().contains("not checked"));
        assert!(!result.is_problematic());
    }

    #[test]
    fn test_unresolved_revocation_without_methods_stays_unknown() {
        let result = RevocationChecker::unresolved_revocation_result(false, &[]);

        assert_eq!(result.status, RevocationStatus::Unknown);
        assert_eq!(result.method, RevocationMethod::None);
        assert!(result.details.contains("No revocation checking method"));
        assert_eq!(result.summary(), "Revocation status unknown");
    }

    #[test]
    fn test_unresolved_revocation_with_failed_methods_is_error() {
        let failures = vec![
            (RevocationMethod::OCSP, "timeout".to_string()),
            (RevocationMethod::CRL, "bad status".to_string()),
        ];

        let result = RevocationChecker::unresolved_revocation_result(true, &failures);

        assert_eq!(result.status, RevocationStatus::Error);
        assert_eq!(result.method, RevocationMethod::None);
        assert!(result.must_staple);
        assert!(result.is_problematic());
        assert!(result.details.contains("OCSP"));
        assert!(result.details.contains("CRL"));
    }
}
