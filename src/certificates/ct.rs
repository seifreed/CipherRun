// Certificate Transparency (CT) verification
// RFC 6962 - Certificate Transparency

use crate::Result;
use crate::certificates::parser::CertificateInfo;
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;

const MAX_CRT_SH_BYTES: u64 = 16 * 1024 * 1024;

/// Certificate Transparency verification result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtVerificationResult {
    pub has_sct: bool,
    pub sct_count: usize,
    pub sct_sources: Vec<SctSource>,
    pub compliant: bool,
    pub details: Vec<String>,
    #[serde(default)]
    pub log_lookup_inconclusive: bool,
}

/// SCT (Signed Certificate Timestamp) source
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SctSource {
    /// SCT embedded in certificate extension
    X509Extension,
    /// SCT in TLS extension
    TlsExtension,
    /// SCT stapled in OCSP response
    OcspStapling,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CtLogLookup {
    Found,
    NotFound,
    Inconclusive(String),
}

/// Certificate Transparency verifier
pub struct CtVerifier {
    phone_out: bool,
}

impl CtVerifier {
    pub fn new(phone_out: bool) -> Self {
        Self { phone_out }
    }

    /// Verify Certificate Transparency for a certificate
    pub async fn verify(&self, cert: &CertificateInfo) -> Result<CtVerificationResult> {
        self.verify_with_ct_log_endpoint(cert, "https://crt.sh")
            .await
    }

    async fn verify_with_ct_log_endpoint(
        &self,
        cert: &CertificateInfo,
        endpoint: &str,
    ) -> Result<CtVerificationResult> {
        let mut result = CtVerificationResult {
            has_sct: false,
            sct_count: 0,
            sct_sources: Vec::new(),
            compliant: false,
            details: Vec::new(),
            log_lookup_inconclusive: false,
        };

        // Check for SCT in X.509 certificate extension
        if let Some(sct_count) = self.check_x509_sct_extension(cert)? {
            result.has_sct = true;
            result.sct_count += sct_count;
            result.sct_sources.push(SctSource::X509Extension);
            result
                .details
                .push(format!("Found {} SCT(s) in X.509 extension", sct_count));
        }

        // Check if certificate is in CT logs (requires network access)
        if self.phone_out {
            let started = std::time::Instant::now();
            let lookup = self.check_ct_logs(cert, endpoint).await;
            let duration_ms = started.elapsed().as_millis() as u64;
            match &lookup {
                Ok(outcome) => {
                    let outcome = match outcome {
                        CtLogLookup::Found => "found",
                        CtLogLookup::NotFound => "not_found",
                        CtLogLookup::Inconclusive(_) => "inconclusive",
                    };
                    let event_name = "certificate.ct.lookup.completed";
                    let message = "Certificate Transparency lookup completed";
                    tracing::debug!(event_name, outcome, duration_ms, message);
                }
                Err(_) => {
                    let event_name = "certificate.ct.lookup.failed";
                    let error_type = "external_lookup";
                    let message = "Certificate Transparency lookup failed";
                    tracing::warn!(event_name, error_type, duration_ms, message);
                }
            }

            match lookup {
                Ok(CtLogLookup::Found) => {
                    result
                        .details
                        .push("Certificate found in public CT logs".to_string());
                }
                Ok(CtLogLookup::NotFound) => {
                    result
                        .details
                        .push("Certificate NOT found in public CT logs".to_string());
                }
                Ok(CtLogLookup::Inconclusive(reason)) => {
                    result.log_lookup_inconclusive = true;
                    result
                        .details
                        .push(format!("CT log lookup inconclusive: {}", reason));
                }
                Err(err) => {
                    result.log_lookup_inconclusive = true;
                    result
                        .details
                        .push(format!("CT log lookup inconclusive: {}", err));
                }
            }
        }

        // Determine compliance
        // Modern browsers require at least 2 SCTs from different logs
        result.compliant = result.sct_count >= 2;

        if result.sct_count == 0 {
            result
                .details
                .push("WARNING: No SCTs found - not CT compliant".to_string());
        } else if result.sct_count == 1 {
            result
                .details
                .push("WARNING: Only 1 SCT found - browsers require at least 2".to_string());
        } else {
            result.details.push(format!(
                "✓ Certificate is CT compliant ({} SCTs)",
                result.sct_count
            ));
        }

        Ok(result)
    }

    /// Check for SCT extension in X.509 certificate
    fn check_x509_sct_extension(&self, cert: &CertificateInfo) -> Result<Option<usize>> {
        // SCT extension OID: 1.3.6.1.4.1.11129.2.4.2
        const SCT_EXTENSION_OID: &str = "1.3.6.1.4.1.11129.2.4.2";

        // Parse the raw certificate to check extensions
        let (rest, parsed_cert) = X509Certificate::from_der(&cert.der_bytes).map_err(|_| {
            crate::error::TlsError::ParseError {
                message: "Failed to parse certificate".into(),
            }
        })?;
        if !rest.is_empty() {
            return Err(crate::error::TlsError::ParseError {
                message: "Certificate DER contains trailing bytes".to_string(),
            });
        }

        // Look for SCT extension
        for ext in parsed_cert.extensions() {
            let oid_str = ext.oid.to_id_string();
            if oid_str == SCT_EXTENSION_OID {
                return Ok(Some(self.count_scts_in_extension_value(ext.value)?));
            }
        }

        Ok(None)
    }

    /// Count SCTs given the raw certificate-extension value bytes.
    ///
    /// RFC 6962 §3.3: after x509-parser strips the mandatory extnValue OCTET
    /// STRING, the SCT extension still wraps the SignedCertificateTimestampList
    /// in an inner DER OCTET STRING. It must be unwrapped first; counting against
    /// the raw value would read the inner OCTET STRING tag/length as the SCT-list
    /// length and yield a wrong (usually zero) count.
    pub(crate) fn count_scts_in_extension_value(&self, ext_value: &[u8]) -> Result<usize> {
        let parsed_inner = der_parser::der::parse_der_octetstring(ext_value);
        let sct_list: &[u8] = match &parsed_inner {
            Ok((rest, _)) if !rest.is_empty() => {
                return Err(crate::TlsError::ParseError {
                    message: "Malformed SCT extension: trailing bytes after inner OCTET STRING"
                        .to_string(),
                });
            }
            Ok((_, obj)) => obj.as_slice().unwrap_or(ext_value),
            Err(error) if ext_value.first() == Some(&0x04) => {
                return Err(crate::TlsError::ParseError {
                    message: format!(
                        "Malformed SCT extension: invalid inner OCTET STRING: {error}"
                    ),
                });
            }
            Err(_) => ext_value,
        };

        self.count_scts_in_list(sct_list)
    }

    /// Count SCTs in SCT list
    fn count_scts_in_list(&self, sct_list: &[u8]) -> Result<usize> {
        if sct_list.len() < 2 {
            return Err(crate::error::TlsError::ParseError {
                message: "Malformed SCT list: too short".to_string(),
            });
        }

        // Read total length (big-endian u16)
        let total_len = u16::from_be_bytes([sct_list[0], sct_list[1]]) as usize;

        // Validate that we have enough data for the declared length
        // The total_len represents the number of bytes that follow the 2-byte length field
        if total_len + 2 > sct_list.len() {
            return Err(crate::error::TlsError::ParseError {
                message: format!(
                    "Malformed SCT list: declared length {} exceeds data length {}",
                    total_len + 2,
                    sct_list.len()
                ),
            });
        }
        if total_len + 2 != sct_list.len() {
            return Err(crate::error::TlsError::ParseError {
                message: "Malformed SCT list: trailing bytes after declared length".to_string(),
            });
        }

        let mut count = 0;
        let mut pos = 2usize;
        let end_pos = 2 + total_len;

        // Parse each SCT entry within the declared length
        while pos + 2 <= end_pos {
            // Each SCT starts with 2-byte length
            let sct_len = u16::from_be_bytes([sct_list[pos], sct_list[pos + 1]]) as usize;
            pos += 2;

            let next_pos = pos + sct_len;

            if next_pos > end_pos {
                return Err(crate::error::TlsError::ParseError {
                    message: format!(
                        "Malformed SCT entry: SCT at offset {} with length {} extends past list end {}",
                        pos, sct_len, end_pos
                    ),
                });
            }

            // Skip SCT data
            pos = next_pos;
            count += 1;
        }
        if pos != end_pos {
            return Err(crate::error::TlsError::ParseError {
                message: "Malformed SCT entry: trailing bytes in SCT list".to_string(),
            });
        }

        Ok(count)
    }

    /// Check if certificate appears in public CT logs
    async fn check_ct_logs(&self, cert: &CertificateInfo, endpoint: &str) -> Result<CtLogLookup> {
        if !self.phone_out {
            return Ok(CtLogLookup::Inconclusive(
                "phone-out CT lookup disabled".to_string(),
            ));
        }

        // Use crt.sh API to check if certificate is logged
        // This is a public service that indexes CT logs
        let fingerprint = match &cert.fingerprint_sha256 {
            Some(fp) => fp.replace(':', ""),
            None => {
                return Ok(CtLogLookup::Inconclusive(
                    "certificate has no SHA-256 fingerprint".to_string(),
                ));
            }
        };
        let url = format!(
            "{}/?q={}&output=json",
            endpoint.trim_end_matches('/'),
            fingerprint
        );

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;

        match client.get(&url).send().await {
            Ok(response) => {
                if response.status().is_success() {
                    // Cap the body to avoid an unbounded read from a MITM'd or
                    // misbehaving crt.sh; a per-fingerprint query is small JSON.
                    let body = crate::utils::http::read_response_body_capped(
                        response,
                        MAX_CRT_SH_BYTES,
                        "crt.sh",
                    )
                    .await?;
                    Self::parse_ct_log_response_bytes(&body)
                } else {
                    Err(crate::TlsError::HttpError {
                        status: response.status().as_u16(),
                        details: "crt.sh CT lookup returned non-success status".to_string(),
                    })
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    fn parse_ct_log_response_bytes(body: &[u8]) -> Result<CtLogLookup> {
        let text = std::str::from_utf8(body).map_err(|error| crate::TlsError::ParseError {
            message: format!("CT log response was not valid UTF-8: {error}"),
        })?;
        Self::parse_ct_log_response(text)
    }

    fn parse_ct_log_response(text: &str) -> Result<CtLogLookup> {
        let value: serde_json::Value = serde_json::from_str(text)?;
        match value {
            serde_json::Value::Array(entries) if entries.is_empty() => Ok(CtLogLookup::NotFound),
            serde_json::Value::Array(_) => Ok(CtLogLookup::Found),
            _ => Err(crate::TlsError::ParseError {
                message: "CT log response was not a JSON array".to_string(),
            }),
        }
    }

    /// Check CT policy compliance for different contexts
    pub fn check_policy_compliance(
        &self,
        result: &CtVerificationResult,
        validity_months: i64,
    ) -> CtPolicyCompliance {
        // Google CT Policy (Chrome requirement)
        // https://github.com/chromium/ct-policy
        let required_scts = if validity_months > 39 {
            3 // Certificates valid for > 39 months need 3 SCTs
        } else {
            2 // Certificates valid for ≤ 39 months need 2 SCTs
        };

        let chrome_compliant = result.sct_count >= required_scts;

        // Apple CT Policy (Safari requirement)
        // Similar to Google but with some differences
        let apple_compliant = result.sct_count >= 2;

        CtPolicyCompliance {
            chrome_compliant,
            safari_compliant: apple_compliant,
            required_scts,
            actual_scts: result.sct_count,
        }
    }
}

/// CT Policy compliance status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtPolicyCompliance {
    pub chrome_compliant: bool,
    pub safari_compliant: bool,
    pub required_scts: usize,
    pub actual_scts: usize,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::cert_with_raw_extension_der;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tracing_subscriber::fmt::MakeWriter;

    struct Output(Arc<Mutex<Vec<u8>>>);
    struct Writer(Arc<Mutex<Vec<u8>>>);

    impl Write for Writer {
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

    async fn mock_ct_endpoint(status: u16, body: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test CT endpoint should bind");
        let address = listener
            .local_addr()
            .expect("test CT endpoint should resolve");
        tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("test CT request should arrive");
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await;
            let reason = if (200..300).contains(&status) {
                "OK"
            } else {
                "Unavailable"
            };
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .expect("test CT response headers should send");
            stream
                .write_all(body)
                .await
                .expect("test CT response body should send");
        });
        format!("http://{address}")
    }

    async fn oversized_ct_endpoint() -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test CT endpoint should bind");
        let address = listener
            .local_addr()
            .expect("test CT endpoint should resolve");
        tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("test CT request should arrive");
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        MAX_CRT_SH_BYTES + 1
                    )
                    .as_bytes(),
                )
                .await
                .expect("test CT response headers should send");
        });
        format!("http://{address}")
    }

    fn cert_info_with_der(der_bytes: Vec<u8>) -> CertificateInfo {
        CertificateInfo {
            subject: "CN=example.com".to_string(),
            issuer: "CN=example.com".to_string(),
            serial_number: "01".to_string(),
            not_before: "2024-01-01 00:00:00 +0000".to_string(),
            not_after: "2025-01-01 00:00:00 +0000".to_string(),
            expiry_countdown: None,
            signature_algorithm: "sha256".to_string(),
            public_key_algorithm: "rsaEncryption".to_string(),
            public_key_size: Some(2048),
            rsa_exponent: None,
            san: vec!["example.com".to_string()],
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
            der_bytes,
        }
    }

    fn ct_result(sct_count: usize, compliant: bool) -> CtVerificationResult {
        CtVerificationResult {
            has_sct: true,
            sct_count,
            sct_sources: vec![SctSource::X509Extension],
            compliant,
            details: vec![],
            log_lookup_inconclusive: false,
        }
    }

    #[test]
    fn test_ct_verifier_creation() {
        let verifier = CtVerifier::new(false);
        assert!(!verifier.phone_out);
    }

    #[test]
    fn test_count_scts_in_list() {
        let verifier = CtVerifier::new(false);
        let sct_list = vec![
            0x00, 0x0c, // total length
            0x00, 0x03, 0x01, 0x02, 0x03, // entry 1
            0x00, 0x05, 0x04, 0x05, 0x06, 0x07, 0x08, // entry 2
        ];
        let count = verifier
            .count_scts_in_list(&sct_list)
            .expect("test assertion should succeed");
        assert_eq!(count, 2);
    }

    #[test]
    fn test_count_scts_in_extension_value_unwraps_der_octet_string() {
        let verifier = CtVerifier::new(false);
        // Inner SignedCertificateTimestampList: 2-byte total length + 2 entries.
        let sct_list = [
            0x00, 0x0c, // total length
            0x00, 0x03, 0x01, 0x02, 0x03, // entry 1
            0x00, 0x05, 0x04, 0x05, 0x06, 0x07, 0x08, // entry 2
        ];
        // RFC 6962 double-wrap: the extension value is a DER OCTET STRING
        // (tag 0x04, length 14) wrapping the SCT list.
        let mut ext_value = vec![0x04, sct_list.len() as u8];
        ext_value.extend_from_slice(&sct_list);

        let count = verifier
            .count_scts_in_extension_value(&ext_value)
            .expect("test assertion should succeed");
        assert_eq!(
            count, 2,
            "must unwrap the inner OCTET STRING before counting"
        );
    }

    #[test]
    fn test_count_scts_in_extension_value_accepts_unwrapped_sct_list() {
        let verifier = CtVerifier::new(false);
        let unwrapped_sct_list = [0x00, 0x04, 0x00, 0x02, 0xaa, 0xbb];

        assert_eq!(
            verifier
                .count_scts_in_extension_value(&unwrapped_sct_list)
                .expect("an unwrapped SCT list should be accepted"),
            1
        );
    }

    #[test]
    fn test_count_scts_in_extension_value_rejects_malformed_inputs() {
        let verifier = CtVerifier::new(false);
        for (ext_value, expected) in [
            (vec![0x04, 0x02, 0x00, 0x00, 0xff], "trailing bytes"),
            (vec![0x04, 0x01, 0x00], "too short"),
            (vec![0x04, 0x82, 0x00], "invalid inner OCTET STRING"),
        ] {
            let err = verifier
                .count_scts_in_extension_value(&ext_value)
                .expect_err("malformed SCT extension value should fail");

            assert!(err.to_string().contains(expected));
        }
    }

    #[test]
    fn test_count_scts_in_list_rejects_malformed_inputs() {
        let verifier = CtVerifier::new(false);
        for sct_list in [vec![], vec![0x00]] {
            let err = verifier
                .count_scts_in_list(&sct_list)
                .expect_err("truncated SCT list header should fail");
            assert!(err.to_string().contains("too short"));
        }

        for (sct_list, expected) in [
            (vec![0x00, 0x04, 0x00, 0x05, 0x01], "declared length"),
            (vec![0x00, 0x03, 0x00, 0x04, 0xaa], "extends past list end"),
            (
                vec![0x00, 0x04, 0x00, 0x01, 0xaa, 0xff],
                "trailing bytes in SCT list",
            ),
            (
                vec![0x00, 0x05, 0x00, 0x03, 0x01, 0x02, 0x03, 0xff],
                "trailing bytes",
            ),
            (
                vec![0x00, 0x06, 0x00, 0x03, 0x01, 0x02, 0x03, 0xff],
                "trailing bytes",
            ),
        ] {
            let err = verifier
                .count_scts_in_list(&sct_list)
                .expect_err("malformed SCT list should fail");
            assert!(err.to_string().contains(expected));
        }
    }

    #[tokio::test]
    async fn test_verify_without_sct() {
        let verifier = CtVerifier::new(false);
        let cert = rcgen::generate_simple_self_signed(["example.com".to_string()])
            .expect("test assertion should succeed");

        let cert_info = cert_info_with_der(cert.cert.der().as_ref().to_vec());

        let result = verifier
            .verify(&cert_info)
            .await
            .expect("test assertion should succeed");
        assert!(!result.has_sct);
        assert_eq!(result.sct_count, 0);
        assert!(!result.compliant);
        assert!(!result.log_lookup_inconclusive);
    }

    #[tokio::test]
    async fn test_verify_embedded_scts_reports_count_and_compliance() {
        let verifier = CtVerifier::new(false);
        for (extension_value, expected_count, expected_compliance) in [
            (
                &[0x04, 0x06, 0x00, 0x04, 0x00, 0x02, 0xaa, 0xbb][..],
                1,
                false,
            ),
            (
                &[
                    0x04, 0x0a, 0x00, 0x08, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x02, 0xcc, 0xdd,
                ][..],
                2,
                true,
            ),
        ] {
            let cert = cert_with_raw_extension_der("1.3.6.1.4.1.11129.2.4.2", extension_value);
            let result = verifier
                .verify(&cert)
                .await
                .expect("certificate with a valid SCT extension should verify");

            assert!(result.has_sct);
            assert_eq!(result.sct_count, expected_count);
            assert_eq!(result.compliant, expected_compliance);
            assert!(matches!(
                result.sct_sources.as_slice(),
                [SctSource::X509Extension]
            ));
            assert!(
                result
                    .details
                    .iter()
                    .any(|detail| detail.contains("SCT(s)"))
            );
        }
    }

    #[test]
    fn test_check_x509_sct_extension_rejects_trailing_der_bytes() {
        let verifier = CtVerifier::new(false);
        let cert = rcgen::generate_simple_self_signed(["example.com".to_string()])
            .expect("test assertion should succeed");
        let mut der_bytes = cert.cert.der().as_ref().to_vec();
        der_bytes.push(0xff);

        let cert_info = CertificateInfo {
            der_bytes,
            ..Default::default()
        };

        let err = verifier
            .check_x509_sct_extension(&cert_info)
            .expect_err("trailing DER bytes should fail");
        assert!(err.to_string().contains("trailing bytes"));
    }

    #[test]
    fn test_check_x509_sct_extension_rejects_invalid_der() {
        let verifier = CtVerifier::new(false);
        let cert_info = cert_info_with_der(vec![]);

        let err = verifier
            .check_x509_sct_extension(&cert_info)
            .expect_err("invalid certificate DER should fail");
        assert!(err.to_string().contains("Failed to parse certificate"));
    }

    #[tokio::test]
    async fn test_verify_phone_out_without_fingerprint_marks_lookup_inconclusive() {
        let verifier = CtVerifier::new(true);
        let cert = rcgen::generate_simple_self_signed(["example.com".to_string()])
            .expect("test assertion should succeed");

        let cert_info = cert_info_with_der(cert.cert.der().as_ref().to_vec());

        let result = verifier
            .verify(&cert_info)
            .await
            .expect("test assertion should succeed");

        assert!(result.log_lookup_inconclusive);
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("CT log lookup inconclusive"))
        );
    }

    #[test]
    fn test_sct_source() {
        let source = SctSource::X509Extension;
        assert!(matches!(source, SctSource::X509Extension));
    }

    #[test]
    fn test_policy_compliance() {
        let verifier = CtVerifier::new(false);
        let result = ct_result(3, true);

        let compliance = verifier.check_policy_compliance(&result, 24);
        assert!(compliance.chrome_compliant);
        assert!(compliance.safari_compliant);
    }

    #[test]
    fn test_policy_compliance_requires_three_for_long_validity() {
        let verifier = CtVerifier::new(false);
        let result = ct_result(2, false);

        let compliance = verifier.check_policy_compliance(&result, 60);
        assert!(!compliance.chrome_compliant);
        assert!(compliance.safari_compliant);
        assert_eq!(compliance.required_scts, 3);
    }

    #[test]
    fn test_parse_ct_log_response_found_and_not_found() {
        assert_eq!(
            CtVerifier::parse_ct_log_response(r#"[{"id":1}]"#).expect("parse should succeed"),
            CtLogLookup::Found
        );
        assert_eq!(
            CtVerifier::parse_ct_log_response("[]").expect("parse should succeed"),
            CtLogLookup::NotFound
        );
    }

    #[test]
    fn test_parse_ct_log_response_rejects_non_array() {
        let err = CtVerifier::parse_ct_log_response(r#"{"error":"rate limited"}"#)
            .expect_err("non-array CT response should be inconclusive to caller");

        assert!(err.to_string().contains("not a JSON array"));
    }

    #[test]
    fn test_parse_ct_log_response_bytes_rejects_invalid_utf8() {
        let err = CtVerifier::parse_ct_log_response_bytes(b"[{\"name\":\"\xff\"}]")
            .expect_err("invalid UTF-8 response should fail");

        assert!(err.to_string().contains("not valid UTF-8"));
    }

    #[tokio::test]
    async fn test_ct_log_lookup_handles_found_empty_invalid_and_http_error_responses() {
        let verifier = CtVerifier::new(true);
        let cert = CertificateInfo {
            fingerprint_sha256: Some("aa:bb".to_string()),
            ..cert_info_with_der(vec![])
        };

        for (status, body, expected) in [
            (200, b"[{\"id\":1}]".as_slice(), Some(CtLogLookup::Found)),
            (200, b"[]".as_slice(), Some(CtLogLookup::NotFound)),
            (200, b"{}".as_slice(), None),
            (200, b"not json".as_slice(), None),
            (503, b"[]".as_slice(), None),
        ] {
            let endpoint = mock_ct_endpoint(status, body).await;
            let result = verifier.check_ct_logs(&cert, &endpoint).await;
            match expected {
                Some(expected) => assert_eq!(result.expect("CT response should parse"), expected),
                None => assert!(result.is_err(), "unexpected response result: {result:?}"),
            }
        }
    }

    #[test]
    fn test_verify_reports_ct_lookup_outcomes_from_local_http_responses() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime should build");
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(Output(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            runtime.block_on(async {
                let verifier = CtVerifier::new(true);
                let certificate = rcgen::generate_simple_self_signed(["example.com".to_string()])
                    .expect("test certificate should generate");
                let cert = CertificateInfo {
                    fingerprint_sha256: Some("aa:bb".to_string()),
                    ..cert_info_with_der(certificate.cert.der().as_ref().to_vec())
                };

                for (status, body, expected_detail, inconclusive) in [
                    (
                        200,
                        b"[{\"id\":1}]".as_slice(),
                        "found in public CT logs",
                        false,
                    ),
                    (200, b"[]".as_slice(), "NOT found in public CT logs", false),
                    (200, b"{}".as_slice(), "CT log lookup inconclusive", true),
                    (
                        200,
                        b"not json".as_slice(),
                        "CT log lookup inconclusive",
                        true,
                    ),
                    (503, b"[]".as_slice(), "CT log lookup inconclusive", true),
                ] {
                    let endpoint = mock_ct_endpoint(status, body).await;
                    let result = verifier
                        .verify_with_ct_log_endpoint(&cert, &endpoint)
                        .await
                        .expect("external lookup failures are reported as inconclusive results");
                    assert_eq!(result.log_lookup_inconclusive, inconclusive);
                    assert!(
                        result
                            .details
                            .iter()
                            .any(|detail| detail.contains(expected_detail)),
                        "unexpected CT details: {:?}",
                        result.details
                    );
                }
            });
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let completed: Vec<_> = events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "certificate.ct.lookup.completed")
            .collect();
        assert_eq!(completed.len(), 2);
        assert!(
            completed
                .iter()
                .any(|event| event["fields"]["outcome"] == "found")
        );
        assert!(
            completed
                .iter()
                .any(|event| event["fields"]["outcome"] == "not_found")
        );
        assert!(completed.iter().all(|event| {
            event["fields"]["duration_ms"].is_number()
                && event["fields"]["message"] == "Certificate Transparency lookup completed"
        }));
        let failed: Vec<_> = events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "certificate.ct.lookup.failed")
            .collect();
        assert_eq!(failed.len(), 3);
        assert!(failed.iter().all(|event| {
            event["level"] == "WARN"
                && event["fields"]["error_type"] == "external_lookup"
                && event["fields"]["duration_ms"].is_number()
                && event["fields"]["message"] == "Certificate Transparency lookup failed"
        }));
    }

    #[tokio::test]
    async fn test_ct_log_lookup_reports_disabled_and_transport_failure_outcomes() {
        let cert = CertificateInfo {
            fingerprint_sha256: Some("aa:bb".to_string()),
            ..cert_info_with_der(vec![])
        };
        assert_eq!(
            CtVerifier::new(false)
                .check_ct_logs(&cert, "http://127.0.0.1:1")
                .await
                .expect("disabled phone-out should not request the endpoint"),
            CtLogLookup::Inconclusive("phone-out CT lookup disabled".to_string())
        );

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test endpoint should bind");
        let address = listener.local_addr().expect("test endpoint should resolve");
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let result = CtVerifier::new(true)
            .check_ct_logs(&cert, &format!("http://{address}"))
            .await;
        assert!(result.is_err(), "connection close should be observable");
    }

    #[tokio::test]
    async fn test_verify_propagates_invalid_certificate_and_sct_extension_errors() {
        let verifier = CtVerifier::new(false);
        assert!(verifier.verify(&cert_info_with_der(vec![])).await.is_err());

        let malformed_extension =
            cert_with_raw_extension_der("1.3.6.1.4.1.11129.2.4.2", &[0x04, 0x82, 0x00]);
        assert!(verifier.verify(&malformed_extension).await.is_err());
    }

    #[tokio::test]
    async fn test_verify_reports_oversized_ct_log_response_as_inconclusive() {
        let verifier = CtVerifier::new(true);
        let certificate = rcgen::generate_simple_self_signed(["example.com".to_string()])
            .expect("test certificate should generate");
        let cert = CertificateInfo {
            fingerprint_sha256: Some("aa:bb".to_string()),
            ..cert_info_with_der(certificate.cert.der().as_ref().to_vec())
        };
        let endpoint = oversized_ct_endpoint().await;

        let result = verifier
            .verify_with_ct_log_endpoint(&cert, &endpoint)
            .await
            .expect("oversized external responses should not fail certificate verification");
        assert!(result.log_lookup_inconclusive);
        assert!(
            result
                .details
                .iter()
                .any(|detail| { detail.contains("CT log lookup inconclusive") })
        );
    }
}
