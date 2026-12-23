use super::{
    RevocationChecker, RevocationStatus, http::ValidatedRevocationHttp,
    http::validate_revocation_http_url, parse_x509_der_exact,
};
use crate::Result;
use crate::certificates::parser::CertificateInfo;
use crate::certificates::parser::extraction::certificate_url;
use openssl::hash::MessageDigest;
use openssl::ocsp::{OcspCertId, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus};
use openssl::stack::Stack;
use openssl::x509::X509;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyFlags;
use std::future::Future;
use std::pin::Pin;
use tokio::time::timeout;
use x509_parser::prelude::*;

/// Clock-skew tolerance (seconds) applied when validating an OCSP single
/// response's `thisUpdate`/`nextUpdate` window. Mirrors the leniency used for
/// CRL `nextUpdate` checks so a small amount of clock drift between the
/// responder and this host does not reject otherwise-fresh responses.
const OCSP_CLOCK_SKEW_SECS: u32 = 300;
type RevocationUrlValidation = Box<
    dyn FnOnce(
            String,
            std::time::Duration,
        ) -> Pin<Box<dyn Future<Output = Result<ValidatedRevocationHttp>> + Send>>
        + Send,
>;

fn is_http_ocsp_url(uri: &str) -> bool {
    url::Url::parse(uri).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
    })
}

fn map_openssl_error<T>(
    operation: &str,
    result: std::result::Result<T, openssl::error::ErrorStack>,
) -> Result<T> {
    result.map_err(|error| crate::error::TlsError::Other(format!("{operation}: {error}")))
}

fn map_openssl_parse_error<T>(
    context: &str,
    result: std::result::Result<T, openssl::error::ErrorStack>,
) -> Result<T> {
    result.map_err(|error| crate::error::TlsError::ParseError {
        message: format!("Failed to parse {context} DER: {error}"),
    })
}

fn classify_ocsp_cert_status(status: openssl::ocsp::OcspCertStatus) -> RevocationStatus {
    match status {
        openssl::ocsp::OcspCertStatus::GOOD => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "certificate.revocation.ocsp.completed", outcome = "good", "OCSP revocation check completed");
            RevocationStatus::Good
        }
        openssl::ocsp::OcspCertStatus::REVOKED => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "certificate.revocation.ocsp.revoked", "OCSP reports certificate revoked");
            RevocationStatus::Revoked
        }
        openssl::ocsp::OcspCertStatus::UNKNOWN => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "certificate.revocation.ocsp.completed", outcome = "unknown", "OCSP revocation check completed");
            RevocationStatus::Unknown
        }
        _ => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "certificate.revocation.ocsp.unexpected_status", error_type = "unexpected_status", "OCSP responder returned an unexpected status");
            RevocationStatus::Error
        }
    }
}

#[cfg_attr(coverage_nightly, inline(never))]
fn openssl_x509_from_der_exact(der: &[u8], context: &str) -> Result<X509> {
    parse_x509_der_exact(der, context)?;
    map_openssl_parse_error(context, X509::from_der(der))
}

impl RevocationChecker {
    /// Extract OCSP responder URL from certificate
    pub(crate) fn extract_ocsp_url(&self, cert: &CertificateInfo) -> Result<Option<String>> {
        // Handle empty DER bytes gracefully
        if cert.der_bytes.is_empty() {
            return Ok(None);
        }

        let parsed_cert = parse_x509_der_exact(&cert.der_bytes, "certificate")?;

        // Look for Authority Information Access extension
        if let Some(ext) = parsed_cert
            .get_extension_unique(&oid_registry::OID_PKIX_AUTHORITY_INFO_ACCESS)
            .map_err(|error| crate::TlsError::ParseError {
                message: format!("Failed to parse Authority Information Access extension: {error}"),
            })?
        {
            match ext.parsed_extension() {
                ParsedExtension::AuthorityInfoAccess(aia) => {
                    for access_desc in &aia.accessdescs {
                        // OCSP OID: 1.3.6.1.5.5.7.48.1
                        if access_desc.access_method.to_string() == "1.3.6.1.5.5.7.48.1"
                            && let GeneralName::URI(uri) = &access_desc.access_location
                            && is_http_ocsp_url(uri)
                        {
                            return Ok(Some(certificate_url(uri)));
                        }
                    }
                }
                other => {
                    return Err(crate::TlsError::ParseError {
                        message: format!(
                            "Failed to parse Authority Information Access extension: {other:?}"
                        ),
                    });
                }
            }
        }

        Ok(None)
    }

    /// Check OCSP revocation status
    #[cfg_attr(coverage_nightly, inline(never))]
    pub(crate) async fn check_ocsp(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        ocsp_url: &str,
    ) -> Result<RevocationStatus> {
        self.check_ocsp_with_url_validator(
            cert,
            issuer,
            ocsp_url,
            Box::new(|url, timeout| {
                Box::pin(async move { validate_revocation_http_url(&url, timeout).await })
            }),
        )
        .await
    }

    async fn check_ocsp_with_url_validator(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        ocsp_url: &str,
        validate: RevocationUrlValidation,
    ) -> Result<RevocationStatus> {
        let validated = validate(ocsp_url.to_owned(), self.check_timeout).await?;
        self.check_ocsp_with_validated_http(cert, issuer, validated)
            .await
    }

    async fn check_ocsp_with_validated_http(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
        validated: ValidatedRevocationHttp,
    ) -> Result<RevocationStatus> {
        // Build OCSP request
        let request_body = self.build_ocsp_request(cert, issuer)?;

        // Send HTTP POST to OCSP responder. Resolution was validated and pinned
        // above because the URL comes from the untrusted certificate.
        // Handle timeout separately from HTTP errors
        // This allows callers to distinguish between:
        // - Timeout: might want to retry or fall back to CRL
        // - HTTP error: might indicate server issue, should fall back to CRL
        let response = match timeout(
            self.check_timeout,
            validated
                .client
                .post(validated.url)
                .header("Content-Type", "application/ocsp-request")
                .body(request_body)
                .send(),
        )
        .await
        {
            Ok(Ok(resp)) => resp,
            Ok(Err(http_err)) => {
                // HTTP error (connection failed, DNS resolution, etc.)
                // Return Err to allow caller to fall back to CRL
                #[rustfmt::skip]
                tracing::warn!(event_name = "certificate.revocation.ocsp.request.failed", error_type = "transport", outcome = "fallback_to_crl", "OCSP HTTP request failed");
                return Err(crate::error::TlsError::Other(format!(
                    "OCSP HTTP request failed: {}",
                    http_err
                )));
            }
            Err(_) => {
                // Timeout occurred - OCSP server might be slow
                // Log and return Unknown status - caller may want to retry or use CRL
                #[rustfmt::skip]
                tracing::warn!(event_name = "certificate.revocation.ocsp.request.timeout", outcome = "fallback_to_crl", timeout_ms = self.check_timeout.as_millis() as u64, "OCSP request timed out");
                return Err(crate::error::TlsError::Timeout {
                    duration: Some(self.check_timeout),
                });
            }
        };

        if !response.status().is_success() {
            return Err(crate::error::TlsError::Other(format!(
                "OCSP responder returned error: {}",
                response.status()
            )));
        }

        // Cap the body: the OCSP responder URL comes from the (untrusted)
        // certificate's AIA extension, so an unbounded read is an OOM vector.
        // OCSP responses are small (a single signed status), so 1 MiB is ample.
        const MAX_OCSP_BYTES: u64 = 1024 * 1024;
        let response_bytes =
            crate::utils::http::read_response_body_capped(response, MAX_OCSP_BYTES, "OCSP").await?;

        // Parse OCSP response
        self.parse_ocsp_response(&response_bytes, cert, issuer)
    }

    /// Build OCSP request using OpenSSL
    #[cfg_attr(coverage_nightly, inline(never))]
    fn build_ocsp_request(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
    ) -> Result<Vec<u8>> {
        // Issuer certificate is required for building OCSP requests
        let issuer_info = issuer.ok_or_else(|| {
            crate::error::TlsError::Other("Issuer certificate required for OCSP request".into())
        })?;

        let cert_x509 = openssl_x509_from_der_exact(&cert.der_bytes, "certificate")?;
        let issuer_x509 =
            openssl_x509_from_der_exact(&issuer_info.der_bytes, "issuer certificate")?;

        // Create OCSP certificate ID
        // This combines the certificate serial number with hashes of the issuer's name and public key
        let cert_id = map_openssl_error(
            "Failed to create OCSP CertId",
            OcspCertId::from_cert(MessageDigest::sha1(), &cert_x509, &issuer_x509),
        )?;

        // Build OCSP request
        let mut ocsp_req = map_openssl_error("Failed to create OCSP request", OcspRequest::new())?;

        map_openssl_error(
            "Failed to add CertId to OCSP request",
            ocsp_req.add_id(cert_id),
        )?;

        // Note: Nonce is not added because some OCSP responders don't support it
        let request_der =
            map_openssl_error("Failed to serialize OCSP request to DER", ocsp_req.to_der())?;

        Ok(request_der)
    }

    /// Parse OCSP response using OpenSSL
    #[cfg_attr(coverage_nightly, inline(never))]
    pub(super) fn parse_ocsp_response(
        &self,
        response_bytes: &[u8],
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
    ) -> Result<RevocationStatus> {
        // Parse the OCSP response from DER bytes
        let ocsp_response = OcspResponse::from_der(response_bytes).map_err(|e| {
            crate::error::TlsError::ParseError {
                message: format!("Failed to parse OCSP response: {}", e),
            }
        })?;

        // Check the response status
        let response_status = ocsp_response.status();

        match response_status {
            OcspResponseStatus::SUCCESSFUL => {
                // Response is successful, extract the basic response
            }
            OcspResponseStatus::MALFORMED_REQUEST => {
                return Err(crate::error::TlsError::Other(
                    "OCSP responder reported malformed request".into(),
                ));
            }
            OcspResponseStatus::INTERNAL_ERROR => {
                return Err(crate::error::TlsError::Other(
                    "OCSP responder reported internal error".into(),
                ));
            }
            OcspResponseStatus::TRY_LATER => {
                return Err(crate::error::TlsError::Other(
                    "OCSP responder is temporarily unavailable".into(),
                ));
            }
            OcspResponseStatus::SIG_REQUIRED => {
                return Err(crate::error::TlsError::Other(
                    "OCSP responder requires signed request".into(),
                ));
            }
            OcspResponseStatus::UNAUTHORIZED => {
                return Err(crate::error::TlsError::Other(
                    "OCSP responder reported unauthorized request".into(),
                ));
            }
            _ => {
                return Err(crate::error::TlsError::Other(format!(
                    "OCSP responder returned unknown status: {:?}",
                    response_status
                )));
            }
        }

        // Get the basic response from the OCSP response
        let basic_response = ocsp_response.basic().map_err(|e| {
            crate::error::TlsError::Other(format!("Failed to get basic OCSP response: {}", e))
        })?;

        // Recreate the certificate ID to look up the status
        let issuer_info = issuer.ok_or_else(|| {
            crate::error::TlsError::Other(
                "Issuer certificate required for OCSP response parsing".into(),
            )
        })?;

        let cert_x509 = openssl_x509_from_der_exact(&cert.der_bytes, "certificate")?;
        let issuer_x509 =
            openssl_x509_from_der_exact(&issuer_info.der_bytes, "issuer certificate")?;

        // SECURITY: verify the OCSP response signature before trusting any status.
        // Without this, a forged or MITM'd response over the (plain-HTTP) AIA fetch
        // could report a revoked certificate as Good. The responder must chain to the
        // issuing CA — either the issuer signs directly, or a delegated responder cert
        // embedded in the response chains to it. Unverifiable responses are reported
        // as an error (problematic) rather than trusted.
        //
        // The issuer is almost always an intermediate CA, not a self-signed root,
        // so it is trusted as a partial-chain anchor: without PARTIAL_CHAIN,
        // OpenSSL looks for the intermediate's own issuer, fails with "unable to
        // get local issuer certificate", and every real-world response reads as
        // an error. The issuer is also offered as a candidate signer because
        // responders that sign directly with the CA key need not embed it.
        let mut store_builder =
            map_openssl_error("Failed to build OCSP trust store", X509StoreBuilder::new())?;
        map_openssl_error(
            "Failed to add issuer to OCSP trust store",
            store_builder.add_cert(issuer_x509.clone()),
        )?;
        map_openssl_error(
            "Failed to set OCSP trust store flags",
            store_builder.set_flags(X509VerifyFlags::PARTIAL_CHAIN),
        )?;
        let store = store_builder.build();
        let mut signer_candidates =
            map_openssl_error("Failed to allocate OCSP cert stack", Stack::new())?;
        map_openssl_error(
            "Failed to add issuer to OCSP signer candidates",
            signer_candidates.push(issuer_x509.clone()),
        )?;
        if basic_response
            .verify(&signer_candidates, &store, OcspFlag::empty())
            .is_err()
        {
            #[rustfmt::skip]
            tracing::warn!(event_name = "certificate.revocation.ocsp.signature.failed", error_type = "signature_verification", "OCSP response signature could not be verified; not trusting status");
            return Ok(RevocationStatus::Error);
        }

        let cert_id = map_openssl_error(
            "Failed to create OCSP CertId",
            OcspCertId::from_cert(MessageDigest::sha1(), &cert_x509, &issuer_x509),
        )?;

        // Find the status for our certificate
        if let Some(status) = basic_response.find_status(&cert_id) {
            // Reject stale or not-yet-valid responses. Without this, a signed
            // GOOD response captured before the certificate was revoked (or one
            // long past its nextUpdate) could be replayed over the plaintext AIA
            // fetch and trusted, producing a false-negative revocation verdict.
            // This mirrors the CRL path, which rejects an expired nextUpdate.
            if status.check_validity(OCSP_CLOCK_SKEW_SECS, None).is_err() {
                #[rustfmt::skip]
                tracing::warn!(event_name = "certificate.revocation.ocsp.invalid_window", error_type = "validity_window", "OCSP response is outside its validity window");
                return Ok(RevocationStatus::Error);
            }

            return Ok(classify_ocsp_cert_status(status.status));
        }

        // No certificate status found in response for this cert_id
        #[rustfmt::skip]
        tracing::warn!(event_name = "certificate.revocation.ocsp.status_missing", outcome = "unknown", "OCSP response contained no status for the certificate");
        Ok(RevocationStatus::Unknown)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::{
        cert_with_raw_extension_der, cert_with_raw_extensions_der,
    };
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use url::Url;

    async fn local_ocsp_responder(
        response: Option<&'static [u8]>,
    ) -> (ValidatedRevocationHttp, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("loopback listener should have an address");
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("OCSP client should connect");
            let mut stream = BufReader::new(stream);
            let mut line = Vec::new();
            loop {
                line.clear();
                let read = stream
                    .read_until(b'\n', &mut line)
                    .await
                    .expect("OCSP request headers should be readable");
                if read == 0 || line == b"\r\n" {
                    break;
                }
            }

            if let Some(response) = response {
                if response.starts_with(b"HTTP/1.") {
                    stream
                        .get_mut()
                        .write_all(response)
                        .await
                        .expect("OCSP response should be writable");
                } else {
                    let headers = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response.len()
                    );
                    stream
                        .get_mut()
                        .write_all(headers.as_bytes())
                        .await
                        .expect("OCSP response headers should be writable");
                    stream
                        .get_mut()
                        .write_all(response)
                        .await
                        .expect("OCSP response body should be writable");
                }
            }
        });
        let url = Url::parse(&format!("http://{address}/ocsp")).expect("loopback URL should parse");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test client should build");
        (ValidatedRevocationHttp { url, client }, task)
    }

    fn valid_ocsp_certificate() -> CertificateInfo {
        cert_with_raw_extension_der("1.2.3.4", b"\x05\x00")
    }

    fn aia_with_location(tag: u8, location: &str) -> Vec<u8> {
        aia_with_method(0x01, tag, location)
    }

    fn aia_with_method(method: u8, tag: u8, location: &str) -> Vec<u8> {
        let location = location.as_bytes();
        let mut description = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, method];
        description.extend_from_slice(&[tag, location.len() as u8]);
        description.extend_from_slice(location);

        let mut access_description = vec![0x30, description.len() as u8];
        access_description.extend_from_slice(&description);
        let mut aia = vec![0x30, access_description.len() as u8];
        aia.extend_from_slice(&access_description);
        aia
    }

    #[test]
    fn test_extract_ocsp_url_accepts_http_aia_and_ignores_other_locations() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &aia_with_location(0x86, "https://ocsp.example.test/status"),
        );
        assert_eq!(
            checker.extract_ocsp_url(&cert).unwrap().as_deref(),
            Some("https://ocsp.example.test/status")
        );

        let credentials = cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &aia_with_location(0x86, "https://user:secret@ocsp.example.test/status"),
        );
        assert!(checker.extract_ocsp_url(&credentials).unwrap().is_none());

        let non_uri = cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &aia_with_location(0x82, "ocsp.example.test"),
        );
        assert!(checker.extract_ocsp_url(&non_uri).unwrap().is_none());
    }

    #[test]
    fn test_extract_ocsp_url_percent_encodes_control_characters() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &aia_with_location(0x86, "http://ocsp.test/\u{1b}[2J\u{1b}[31m"),
        );
        assert_eq!(
            checker.extract_ocsp_url(&cert).unwrap().as_deref(),
            Some("http://ocsp.test/%1B[2J%1B[31m")
        );
    }

    #[test]
    fn test_extract_ocsp_url_ignores_non_ocsp_methods_and_non_http_uris() {
        let checker = RevocationChecker::new(false);
        let ca_issuer = cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &aia_with_method(0x02, 0x86, "https://ca.example.test/issuer"),
        );
        let unsupported_scheme = cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &aia_with_location(0x86, "ldap://ocsp.example.test/status"),
        );
        let no_aia = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");

        assert!(checker.extract_ocsp_url(&ca_issuer).unwrap().is_none());
        assert!(
            checker
                .extract_ocsp_url(&unsupported_scheme)
                .unwrap()
                .is_none()
        );
        assert!(checker.extract_ocsp_url(&no_aia).unwrap().is_none());
    }

    #[test]
    fn test_extract_urls_empty_der() {
        let checker = RevocationChecker::new(true);
        let cert = CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=CA".to_string(),
            serial_number: "123".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2025-01-01".to_string(),
            expiry_countdown: None,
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

        assert!(checker.extract_ocsp_url(&cert).unwrap().is_none());
    }

    #[test]
    fn test_extract_ocsp_url_invalid_der_returns_error() {
        let checker = RevocationChecker::new(false);
        let cert = CertificateInfo {
            der_bytes: vec![0x01, 0x02, 0x03],
            ..Default::default()
        };

        let err = checker.extract_ocsp_url(&cert).unwrap_err();
        assert!(format!("{err}").contains("Failed to parse certificate"));
    }

    #[test]
    fn test_extract_ocsp_url_rejects_trailing_der_bytes() {
        let checker = RevocationChecker::new(false);
        let mut cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        cert.der_bytes.push(0xff);

        let err = checker.extract_ocsp_url(&cert).unwrap_err();
        assert!(format!("{err}").contains("trailing bytes"));
    }

    #[test]
    fn test_build_ocsp_request_rejects_trailing_certificate_der_bytes() {
        let checker = RevocationChecker::new(false);
        let mut cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        let issuer = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        cert.der_bytes.push(0xff);

        let err = checker
            .build_ocsp_request(&cert, Some(&issuer))
            .expect_err("trailing certificate DER bytes should fail");

        assert!(format!("{err}").contains("trailing bytes"));
    }

    #[test]
    fn test_is_http_ocsp_url_rejects_credentials() {
        assert!(!is_http_ocsp_url("https://user:pass@example.com/ocsp"));
    }

    #[test]
    fn test_build_ocsp_request_rejects_trailing_issuer_der_bytes() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        let mut issuer = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        issuer.der_bytes.push(0xff);

        let err = checker
            .build_ocsp_request(&cert, Some(&issuer))
            .expect_err("trailing issuer DER bytes should fail");

        assert!(format!("{err}").contains("trailing bytes"));
    }

    #[test]
    fn test_build_ocsp_request_requires_issuer() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");

        let err = checker
            .build_ocsp_request(&cert, None)
            .expect_err("OCSP request requires the issuer certificate");

        assert!(format!("{err}").contains("Issuer certificate required"));
    }

    #[test]
    fn test_build_ocsp_request_accepts_valid_certificates() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");

        let request = checker
            .build_ocsp_request(&cert, Some(&cert))
            .expect("valid certificate and issuer should create an OCSP request");

        assert!(!request.is_empty());
        assert!(OcspRequest::from_der(&request).is_ok());
    }

    fn response_der(status: OcspResponseStatus) -> Vec<u8> {
        OcspResponse::create(status, None)
            .expect("OCSP response status should be constructible")
            .to_der()
            .expect("OCSP response should serialize")
    }

    fn signed_response_certificates() -> (CertificateInfo, CertificateInfo) {
        let issuer = CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/issuer.der").to_vec(),
            ..Default::default()
        };
        let cert = CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/leaf.der").to_vec(),
            ..Default::default()
        };
        (cert, issuer)
    }

    fn long_lived_ocsp_certificates() -> (CertificateInfo, CertificateInfo) {
        let issuer = CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/stale-issuer.der").to_vec(),
            ..Default::default()
        };
        let cert = CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/stale-leaf.der").to_vec(),
            ..Default::default()
        };
        (cert, issuer)
    }

    fn unlisted_response_certificate() -> CertificateInfo {
        CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/unlisted-leaf.der").to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn test_parse_ocsp_response_rejects_responder_error_statuses() {
        let checker = RevocationChecker::new(false);
        let cert = CertificateInfo::default();
        let cases = [
            (OcspResponseStatus::MALFORMED_REQUEST, "malformed request"),
            (OcspResponseStatus::INTERNAL_ERROR, "internal error"),
            (OcspResponseStatus::TRY_LATER, "temporarily unavailable"),
            (OcspResponseStatus::SIG_REQUIRED, "requires signed request"),
            (OcspResponseStatus::UNAUTHORIZED, "unauthorized request"),
        ];

        for (status, expected) in cases {
            let response = response_der(status);
            let err = checker
                .parse_ocsp_response(&response, &cert, None)
                .expect_err("responder error status should not produce a verdict");
            assert!(
                format!("{err}").contains(expected),
                "status {status:?}: {err}"
            );
        }
    }

    #[test]
    fn test_parse_ocsp_response_rejects_unknown_status() {
        let checker = RevocationChecker::new(false);
        let response = response_der(OcspResponseStatus::from_raw(7));

        let err = checker
            .parse_ocsp_response(&response, &CertificateInfo::default(), None)
            .expect_err("unknown responder status should fail");

        assert!(format!("{err}").contains("OCSP responder returned unknown status"));
    }

    #[test]
    fn test_parse_ocsp_response_rejects_invalid_der() {
        let checker = RevocationChecker::new(false);

        let err = checker
            .parse_ocsp_response(&[0xff], &CertificateInfo::default(), None)
            .expect_err("invalid OCSP DER should fail");

        assert!(format!("{err}").contains("Failed to parse OCSP response"));
    }

    #[test]
    fn test_openssl_x509_parser_rejects_non_certificate_der() {
        let error = openssl_x509_from_der_exact(b"\x30\x00", "certificate")
            .expect_err("a DER sequence without an X.509 certificate must fail parsing");

        assert!(matches!(error, crate::error::TlsError::ParseError { .. }));
    }

    #[test]
    fn openssl_errors_retain_the_operation_and_parse_context() {
        let operation_error = map_openssl_error(
            "Failed to create OCSP request",
            Err::<(), _>(openssl::error::ErrorStack::get()),
        )
        .expect_err("OpenSSL operation failures should become diagnostic errors");
        assert!(
            operation_error
                .to_string()
                .contains("Failed to create OCSP request")
        );

        let parse_error = map_openssl_parse_error(
            "issuer certificate",
            Err::<(), _>(openssl::error::ErrorStack::get()),
        )
        .expect_err("OpenSSL parse failures should retain the certificate context");
        assert!(matches!(
            parse_error,
            crate::error::TlsError::ParseError { message }
                if message.contains("issuer certificate DER")
        ));
    }

    #[test]
    fn unexpected_ocsp_certificate_status_is_an_error() {
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish();
        let status = crate::test_tracing::with_subscriber(subscriber, || {
            classify_ocsp_cert_status(openssl::ocsp::OcspCertStatus::from_raw(99))
        });
        assert_eq!(status, RevocationStatus::Error);
    }

    #[test]
    fn test_parse_successful_response_without_body_fails() {
        let checker = RevocationChecker::new(false);
        let response = response_der(OcspResponseStatus::SUCCESSFUL);

        let err = checker
            .parse_ocsp_response(&response, &CertificateInfo::default(), None)
            .expect_err("successful response without body should fail");

        assert!(format!("{err}").contains("Failed to get basic OCSP response"));
    }

    #[test]
    fn test_parse_signed_good_response_verifies_signature_and_freshness() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = signed_response_certificates();
        let response = include_bytes!("testdata/ocsp/good-response.der");

        assert_eq!(
            checker
                .parse_ocsp_response(response, &cert, Some(&issuer))
                .expect("trusted, fresh OCSP response should produce a verdict"),
            RevocationStatus::Good
        );
    }

    fn intermediate_ocsp_certificates() -> (CertificateInfo, CertificateInfo) {
        let issuer = CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/intermediate-issuer.der").to_vec(),
            ..Default::default()
        };
        let cert = CertificateInfo {
            der_bytes: include_bytes!("testdata/ocsp/intermediate-leaf.der").to_vec(),
            ..Default::default()
        };
        (cert, issuer)
    }

    /// Real responders sign with (or delegate from) an intermediate CA, not a
    /// self-signed root. The issuer must be trusted as a partial-chain anchor,
    /// and a response that does not embed the signing CA certificate must still
    /// verify against the issuer we already hold.
    #[test]
    fn test_parse_response_signed_by_intermediate_issuer_is_trusted() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = intermediate_ocsp_certificates();

        for (case, response) in [
            (
                "embedded signer",
                &include_bytes!("testdata/ocsp/intermediate-good-response.der")[..],
            ),
            (
                "no embedded certificates",
                &include_bytes!("testdata/ocsp/intermediate-good-response-no-certs.der")[..],
            ),
            (
                "delegated responder with id-kp-OCSPSigning",
                &include_bytes!("testdata/ocsp/intermediate-delegated-response.der")[..],
            ),
        ] {
            assert_eq!(
                checker
                    .parse_ocsp_response(response, &cert, Some(&issuer))
                    .expect("an intermediate-signed OCSP response should produce a verdict"),
                RevocationStatus::Good,
                "{case}"
            );
        }
    }

    /// Trusting the intermediate as a partial-chain anchor must not admit
    /// signers the issuer never authorised: a same-name impostor CA, or a
    /// certificate issued by the CA without the OCSP signing purpose.
    #[test]
    fn test_parse_response_from_unauthorised_signer_is_not_trusted() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = intermediate_ocsp_certificates();

        for (case, response) in [
            (
                "impostor CA with the issuer's name",
                &include_bytes!("testdata/ocsp/intermediate-impostor-response.der")[..],
            ),
            (
                "issued responder without id-kp-OCSPSigning",
                &include_bytes!("testdata/ocsp/intermediate-delegated-no-eku-response.der")[..],
            ),
        ] {
            assert_eq!(
                checker
                    .parse_ocsp_response(response, &cert, Some(&issuer))
                    .expect("an unauthorised OCSP signer must not produce a verdict"),
                RevocationStatus::Error,
                "{case}"
            );
        }
    }

    #[test]
    fn test_parse_signed_stale_response_is_not_trusted() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = long_lived_ocsp_certificates();
        let response = include_bytes!("testdata/ocsp/stale-response.der");

        assert_eq!(
            checker
                .parse_ocsp_response(response, &cert, Some(&issuer))
                .expect("a stale but correctly signed OCSP response should be rejected safely"),
            RevocationStatus::Error
        );
    }

    #[test]
    fn test_parse_signed_unknown_status_returns_unknown() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = long_lived_ocsp_certificates();
        let response = include_bytes!("testdata/ocsp/unknown-response.der");

        assert_eq!(
            checker
                .parse_ocsp_response(response, &cert, Some(&issuer))
                .expect("a trusted OCSP unknown status should remain unknown"),
            RevocationStatus::Unknown
        );
    }

    #[test]
    fn test_parse_signed_response_requires_issuer_certificate() {
        let checker = RevocationChecker::new(false);
        let (cert, _) = signed_response_certificates();
        let response = include_bytes!("testdata/ocsp/good-response.der");

        let error = checker
            .parse_ocsp_response(response, &cert, None)
            .expect_err("OCSP response validation requires the issuer certificate");

        assert!(error.to_string().contains("Issuer certificate required"));
    }

    #[test]
    fn test_parse_signed_response_rejects_trailing_certificate_and_issuer_der() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = signed_response_certificates();
        let response = include_bytes!("testdata/ocsp/good-response.der");

        let mut trailing_cert = cert.clone();
        trailing_cert.der_bytes.push(0);
        let cert_error = checker
            .parse_ocsp_response(response, &trailing_cert, Some(&issuer))
            .expect_err("certificate DER with trailing bytes must be rejected");
        assert!(cert_error.to_string().contains("trailing bytes"));

        let mut trailing_issuer = issuer.clone();
        trailing_issuer.der_bytes.push(0);
        let issuer_error = checker
            .parse_ocsp_response(response, &cert, Some(&trailing_issuer))
            .expect_err("issuer DER with trailing bytes must be rejected");
        assert!(issuer_error.to_string().contains("trailing bytes"));
    }

    #[test]
    fn test_parse_signed_response_rejects_invalid_signature() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = signed_response_certificates();
        let response = include_bytes!("testdata/ocsp/bad-signature-response.der");

        assert_eq!(
            checker
                .parse_ocsp_response(response, &cert, Some(&issuer))
                .expect("an untrusted OCSP signature must not produce a verdict"),
            RevocationStatus::Error
        );
    }

    #[test]
    fn test_parse_signed_revoked_response_returns_revoked() {
        let checker = RevocationChecker::new(false);
        let (cert, issuer) = signed_response_certificates();
        let response = include_bytes!("testdata/ocsp/revoked-response.der");

        assert_eq!(
            checker
                .parse_ocsp_response(response, &cert, Some(&issuer))
                .expect("trusted, fresh OCSP revocation response should produce a verdict"),
            RevocationStatus::Revoked
        );
    }

    #[test]
    fn test_parse_signed_response_without_certificate_status_returns_unknown() {
        let checker = RevocationChecker::new(false);
        let (_, issuer) = signed_response_certificates();
        let unlisted_cert = unlisted_response_certificate();
        let response = include_bytes!("testdata/ocsp/good-response.der");
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .finish();

        let result = crate::test_tracing::with_subscriber(subscriber, || {
            checker.parse_ocsp_response(response, &unlisted_cert, Some(&issuer))
        });
        assert_eq!(
            result.expect("a valid response without this certificate status is unknown"),
            RevocationStatus::Unknown
        );
    }

    #[test]
    fn test_extract_ocsp_url_malformed_aia_returns_error() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extension_der("1.3.6.1.5.5.7.1.1", b"\x05\x00");

        let err = checker.extract_ocsp_url(&cert).unwrap_err();
        assert!(format!("{err}").contains("Authority Information Access extension"));
    }

    #[test]
    fn test_extract_ocsp_url_rejects_duplicate_aia_extensions() {
        let checker = RevocationChecker::new(false);
        let cert = cert_with_raw_extensions_der(&[
            (
                "1.3.6.1.5.5.7.1.1",
                &aia_with_location(0x86, "https://first.example.test/ocsp"),
            ),
            (
                "1.3.6.1.5.5.7.1.1",
                &aia_with_location(0x86, "https://second.example.test/ocsp"),
            ),
        ]);

        let error = checker
            .extract_ocsp_url(&cert)
            .expect_err("duplicate AIA extensions must not select an arbitrary responder");

        assert!(
            error
                .to_string()
                .contains("Authority Information Access extension")
        );
    }

    #[test]
    fn test_is_http_ocsp_url_rejects_non_http_schemes() {
        assert!(is_http_ocsp_url("http://ocsp.example.com"));
        assert!(is_http_ocsp_url("https://ocsp.example.com"));
        assert!(is_http_ocsp_url("HTTP://ocsp.example.com"));
        assert!(is_http_ocsp_url("HTTPS://ocsp.example.com"));
        assert!(!is_http_ocsp_url("ldap://ocsp.example.com"));
        assert!(!is_http_ocsp_url("httpx://ocsp.example.com"));
        assert!(!is_http_ocsp_url("http://"));
    }

    #[tokio::test]
    async fn test_check_ocsp_rejects_private_url_before_request() {
        let checker = RevocationChecker::new(false);
        let cert = CertificateInfo::default();

        let err = checker
            .check_ocsp(&cert, None, "http://127.0.0.1/ocsp")
            .await
            .expect_err("private OCSP URL should be rejected before request");

        assert!(format!("{err}").contains("private/internal IP"));
    }

    #[tokio::test]
    async fn test_check_ocsp_rejects_unsupported_schemes_and_credentials_before_request() {
        let checker = RevocationChecker::new(false);
        let cert = CertificateInfo::default();

        for url in [
            "ftp://ocsp.example.test/status",
            "https://user:secret@ocsp.example.test/status",
        ] {
            assert!(
                checker.check_ocsp(&cert, None, url).await.is_err(),
                "unsafe responder URL should be rejected before the HTTP request: {url}"
            );
        }
    }

    #[tokio::test]
    async fn test_check_ocsp_with_validated_http_rejects_responder_status() {
        let checker = RevocationChecker::new(false);
        let (validated, responder) = local_ocsp_responder(Some(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ))
        .await;
        let cert = valid_ocsp_certificate();

        let error = checker
            .check_ocsp_with_validated_http(&cert, Some(&cert), validated)
            .await
            .expect_err("non-success OCSP status should fail");
        assert!(
            error
                .to_string()
                .contains("OCSP responder returned error: 503")
        );
        responder.await.expect("responder task should finish");
    }

    #[tokio::test]
    async fn test_check_ocsp_with_validated_http_reads_and_parses_response_body() {
        let checker = RevocationChecker::new(false);
        let (validated, responder) = local_ocsp_responder(Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\xff",
        ))
        .await;
        let cert = valid_ocsp_certificate();

        let error = checker
            .check_ocsp_with_validated_http(&cert, Some(&cert), validated)
            .await
            .expect_err("malformed OCSP response body should fail parsing");
        assert!(error.to_string().contains("Failed to parse OCSP response"));
        responder.await.expect("responder task should finish");
    }

    #[tokio::test]
    async fn test_check_ocsp_with_validated_http_accepts_signed_response() {
        let checker = RevocationChecker::new(false);
        let (validated, responder) =
            local_ocsp_responder(Some(include_bytes!("testdata/ocsp/good-response.der"))).await;
        let (cert, issuer) = signed_response_certificates();

        assert_eq!(
            checker
                .check_ocsp_with_validated_http(&cert, Some(&issuer), validated)
                .await
                .expect("valid signed response should be parsed after HTTP delivery"),
            RevocationStatus::Good
        );
        responder.await.expect("responder task should finish");
    }

    #[tokio::test]
    async fn test_check_ocsp_with_url_validator_accepts_signed_response() {
        let checker = RevocationChecker::new(false);
        let (validated, responder) =
            local_ocsp_responder(Some(include_bytes!("testdata/ocsp/good-response.der"))).await;
        let (cert, issuer) = signed_response_certificates();

        assert_eq!(
            checker
                .check_ocsp_with_url_validator(
                    &cert,
                    Some(&issuer),
                    "https://ocsp.example.test/status",
                    Box::new(|url, _| {
                        Box::pin(async move {
                            assert_eq!(url, "https://ocsp.example.test/status");
                            Ok(validated)
                        })
                    }),
                )
                .await
                .expect("validated signed OCSP response should produce a verdict"),
            RevocationStatus::Good
        );
        responder.await.expect("responder task should finish");
    }

    #[tokio::test]
    async fn test_check_ocsp_with_validated_http_rejects_oversized_body() {
        let checker = RevocationChecker::new(false);
        let (validated, responder) = local_ocsp_responder(Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n",
        ))
        .await;
        let cert = valid_ocsp_certificate();

        let error = checker
            .check_ocsp_with_validated_http(&cert, Some(&cert), validated)
            .await
            .expect_err("oversized OCSP response should fail");
        assert!(error.to_string().contains("OCSP response too large"));
        responder.await.expect("responder task should finish");
    }

    #[tokio::test]
    async fn test_check_ocsp_with_validated_http_reports_transport_failure() {
        let checker = RevocationChecker::new(false);
        let (validated, responder) = local_ocsp_responder(None).await;
        let cert = valid_ocsp_certificate();

        let error = checker
            .check_ocsp_with_validated_http(&cert, Some(&cert), validated)
            .await
            .expect_err("closed responder connection should fail");
        assert!(error.to_string().contains("OCSP HTTP request failed"));
        responder.await.expect("responder task should finish");
    }

    #[tokio::test]
    async fn test_check_ocsp_with_validated_http_reports_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("loopback listener should have an address");
        let responder = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("OCSP client should connect");
            let mut stream = BufReader::new(stream);
            let mut line = Vec::new();
            loop {
                line.clear();
                let read = stream
                    .read_until(b'\n', &mut line)
                    .await
                    .expect("OCSP request headers should be readable");
                if read == 0 || line == b"\r\n" {
                    break;
                }
            }
            std::future::pending::<()>().await;
        });
        let url = Url::parse(&format!("http://{address}/ocsp")).expect("loopback URL should parse");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test client should build");
        let checker = RevocationChecker {
            check_timeout: Duration::from_millis(200),
            phone_out_enabled: false,
        };
        let cert = valid_ocsp_certificate();

        let error = checker
            .check_ocsp_with_validated_http(
                &cert,
                Some(&cert),
                ValidatedRevocationHttp { url, client },
            )
            .await
            .expect_err("unresponsive responder should time out");
        assert!(error.to_string().contains("timed out"));
        responder.abort();
    }
}
