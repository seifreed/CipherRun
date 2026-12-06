/// Strict Revocation Checking - Hard fail mode for revocation check errors
///
/// This module extends the revocation checking functionality to support strict
/// (hard fail) mode, where any error during revocation checking causes the entire
/// scan to fail. This is useful for:
/// - Strict security compliance requirements
/// - Ensuring revocation information is always available
/// - Failing fast on connectivity or infrastructure issues
/// - Meeting security standards that require successful revocation verification
use super::revocation::{RevocationChecker, RevocationResult, RevocationStatus};
use crate::Result;
use crate::certificates::parser::CertificateInfo;
use serde::{Deserialize, Serialize};

/// Strict revocation checker that can hard-fail on errors
pub struct StrictRevocationChecker {
    base_checker: RevocationChecker,
    hard_fail_mode: bool,
}

impl StrictRevocationChecker {
    /// Create a new strict revocation checker
    ///
    /// # Arguments
    /// * `phone_out_enabled` - Whether revocation checking is enabled
    /// * `hard_fail_mode` - Whether to hard-fail on revocation check errors
    ///
    /// # Returns
    /// A new StrictRevocationChecker instance
    pub fn new(phone_out_enabled: bool, hard_fail_mode: bool) -> Self {
        Self {
            base_checker: RevocationChecker::new(phone_out_enabled),
            hard_fail_mode,
        }
    }

    /// Check revocation status with optional hard-fail behavior
    ///
    /// If hard_fail_mode is enabled, any errors during revocation checking
    /// will cause this function to return an error, failing the entire scan.
    /// If hard_fail_mode is disabled, errors result in Unknown status instead.
    ///
    /// # Arguments
    /// * `cert` - The certificate to check
    /// * `issuer` - Optional issuer certificate
    ///
    /// # Returns
    /// A Result containing RevocationResult on success, or error on hard failure
    ///
    /// # Errors
    /// If hard_fail_mode is enabled and revocation checking fails, returns an error
    pub async fn check_revocation_with_hardfail(
        &self,
        cert: &CertificateInfo,
        issuer: Option<&CertificateInfo>,
    ) -> Result<StrictRevocationResult> {
        match self
            .base_checker
            .check_revocation_status(cert, issuer)
            .await
        {
            Ok(result) => self.enforce_hard_fail_policy(result),
            Err(e) => {
                if self.hard_fail_mode {
                    // Hard fail: return error with details
                    Err(crate::TlsError::InvalidHandshake {
                        details: format!("Hard fail mode: revocation check error: {}", e),
                    })
                } else {
                    self.soft_fail_result(cert, e.to_string())
                }
            }
        }
    }

    fn enforce_hard_fail_policy(&self, result: RevocationResult) -> Result<StrictRevocationResult> {
        let error_details = if self.hard_fail_mode {
            match result.status {
                RevocationStatus::Revoked => Some(format!(
                    "Hard fail mode: certificate is revoked: {}",
                    result.details
                )),
                RevocationStatus::Error => Some(format!(
                    "Hard fail mode: revocation check failed with error: {}",
                    result.details
                )),
                RevocationStatus::Unknown => Some(
                    "Hard fail mode: revocation status unknown - OCSP/CRL check inconclusive"
                        .to_string(),
                ),
                RevocationStatus::Good | RevocationStatus::NotChecked => None,
            }
        } else {
            None
        };

        if let Some(details) = error_details {
            return Err(crate::TlsError::InvalidHandshake { details });
        }

        Ok(StrictRevocationResult {
            base_result: result,
            hard_fail_mode_enabled: self.hard_fail_mode,
            error_details: None,
        })
    }

    /// Check revocation status for a certificate chain
    ///
    /// Processes all certificates in the chain, stopping on first hard failure
    /// if hard_fail_mode is enabled.
    ///
    /// # Arguments
    /// * `certificates` - Vector of certificates to check
    ///
    /// # Returns
    /// A vector of StrictRevocationResult for each certificate
    ///
    /// # Errors
    /// If hard_fail_mode is enabled and any certificate fails, returns error
    pub async fn check_revocation_chain(
        &self,
        certificates: &[CertificateInfo],
    ) -> Result<Vec<StrictRevocationResult>> {
        let mut results = Vec::new();

        for (i, cert) in certificates.iter().enumerate() {
            // For chain checks, use the next certificate as issuer if available
            let issuer = certificates.get(i + 1);

            match self.check_revocation_with_hardfail(cert, issuer).await {
                Ok(result) => results.push(result),
                Err(e) => {
                    if self.hard_fail_mode {
                        return Err(e);
                    }
                    // Soft fail: continue with remaining certificates
                    results.push(self.soft_fail_result(cert, e.to_string())?);
                }
            }
        }

        Ok(results)
    }

    /// Check if hard-fail mode is enabled
    pub fn is_hard_fail_enabled(&self) -> bool {
        self.hard_fail_mode
    }

    /// Check if phone-out is enabled
    pub fn is_phone_out_enabled(&self) -> bool {
        self.base_checker.is_phone_out_enabled()
    }

    fn soft_fail_result(
        &self,
        cert: &CertificateInfo,
        error: String,
    ) -> Result<StrictRevocationResult> {
        let must_staple = self.base_checker.check_must_staple(cert)?;

        Ok(StrictRevocationResult {
            base_result: RevocationResult {
                status: RevocationStatus::Unknown,
                method: super::revocation::RevocationMethod::None,
                details: format!("Revocation check error (soft fail): {}", error),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple,
            },
            hard_fail_mode_enabled: false,
            error_details: Some(error),
        })
    }
}

/// Extended revocation result with hard-fail tracking
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrictRevocationResult {
    /// The base revocation result
    pub base_result: RevocationResult,
    /// Whether hard-fail mode was enabled during this check
    pub hard_fail_mode_enabled: bool,
    /// Error details if hard-fail was triggered
    pub error_details: Option<String>,
}

impl StrictRevocationResult {
    /// Get the revocation status
    pub fn status(&self) -> RevocationStatus {
        self.base_result.status
    }

    /// Get the revocation method
    pub fn method(&self) -> super::revocation::RevocationMethod {
        self.base_result.method
    }

    /// Get the details string
    pub fn details(&self) -> &str {
        &self.base_result.details
    }

    /// Check if revocation is good
    pub fn is_good(&self) -> bool {
        self.base_result.status == RevocationStatus::Good
    }

    /// Check if certificate is revoked
    pub fn is_revoked(&self) -> bool {
        self.base_result.status == RevocationStatus::Revoked
    }

    /// Check if revocation status is unknown
    pub fn is_unknown(&self) -> bool {
        self.base_result.status == RevocationStatus::Unknown
    }

    /// Check if revocation check errored
    pub fn is_error(&self) -> bool {
        self.base_result.status == RevocationStatus::Error
    }
}

/// Builder for creating StrictRevocationChecker with fluent API
pub struct StrictRevocationCheckerBuilder {
    phone_out_enabled: bool,
    hard_fail_mode: bool,
}

impl Default for StrictRevocationCheckerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl StrictRevocationCheckerBuilder {
    /// Create a new builder
    pub fn new() -> Self {
        Self {
            phone_out_enabled: false,
            hard_fail_mode: false,
        }
    }

    /// Enable phone-out (revocation checking)
    pub fn with_phone_out(mut self, enabled: bool) -> Self {
        self.phone_out_enabled = enabled;
        self
    }

    /// Enable hard-fail mode
    pub fn with_hard_fail(mut self, enabled: bool) -> Self {
        self.hard_fail_mode = enabled;
        self
    }

    /// Build the checker
    pub fn build(self) -> StrictRevocationChecker {
        StrictRevocationChecker::new(self.phone_out_enabled, self.hard_fail_mode)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use openssl::hash::MessageDigest as OpensslMessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

    fn cert_with_must_staple_and_malformed_aia() -> crate::certificates::parser::CertificateInfo {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "revocation.example.com")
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

        let must_staple_oid = Asn1Object::from_str("1.3.6.1.5.5.7.1.24").unwrap();
        let must_staple = Asn1OctetString::new_from_bytes(b"\x30\x03\x02\x01\x05").unwrap();
        builder
            .append_extension(
                X509Extension::new_from_der(&must_staple_oid, false, &must_staple).unwrap(),
            )
            .unwrap();

        let aia_oid = Asn1Object::from_str("1.3.6.1.5.5.7.1.1").unwrap();
        let malformed_aia = Asn1OctetString::new_from_bytes(b"\x05\x00").unwrap();
        builder
            .append_extension(X509Extension::new_from_der(&aia_oid, false, &malformed_aia).unwrap())
            .unwrap();

        builder.sign(&pkey, OpensslMessageDigest::sha256()).unwrap();

        crate::certificates::parser::CertificateInfo {
            der_bytes: builder.build().to_der().unwrap(),
            ..Default::default()
        }
    }

    fn certificate_without_revocation_urls() -> CertificateInfo {
        let cert = rcgen::generate_simple_self_signed(vec!["revocation.example.com".to_string()])
            .expect("test certificate should generate");
        CertificateInfo {
            der_bytes: cert.cert.der().as_ref().to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn test_builder_defaults() {
        let checker = StrictRevocationCheckerBuilder::new().build();
        assert!(!checker.is_hard_fail_enabled());

        let checker = StrictRevocationCheckerBuilder::default().build();
        assert!(!checker.is_hard_fail_enabled());
        assert!(!checker.is_phone_out_enabled());
    }

    #[test]
    fn test_builder_with_hard_fail() {
        let checker = StrictRevocationCheckerBuilder::new()
            .with_hard_fail(true)
            .build();
        assert!(checker.is_hard_fail_enabled());
    }

    #[tokio::test]
    async fn test_soft_fail_preserves_must_staple() {
        let checker = StrictRevocationCheckerBuilder::new()
            .with_phone_out(true)
            .with_hard_fail(false)
            .build();
        let cert = cert_with_must_staple_and_malformed_aia();

        let result = checker
            .check_revocation_with_hardfail(&cert, None)
            .await
            .expect("soft fail should return a result");

        assert!(result.is_unknown());
        assert!(result.base_result.must_staple);
        assert!(result.error_details.is_some());
    }

    #[tokio::test]
    async fn test_soft_fail_does_not_hide_must_staple_parse_error() {
        let checker = StrictRevocationCheckerBuilder::new()
            .with_phone_out(true)
            .with_hard_fail(false)
            .build();
        let cert = CertificateInfo {
            der_bytes: vec![0x30, 0x01, 0x00],
            ..Default::default()
        };

        let err = checker
            .check_revocation_with_hardfail(&cert, None)
            .await
            .expect_err("invalid DER should not become must_staple=false");

        assert!(err.to_string().contains("Failed to parse certificate"));
    }

    #[tokio::test]
    async fn test_hard_fail_wraps_revocation_check_errors() {
        let checker = StrictRevocationChecker::new(true, true);
        let cert = CertificateInfo {
            der_bytes: vec![0x30, 0x01, 0x00],
            ..Default::default()
        };

        let error = checker
            .check_revocation_with_hardfail(&cert, None)
            .await
            .expect_err("hard-fail mode should reject revocation parser errors");

        assert!(
            error
                .to_string()
                .contains("Hard fail mode: revocation check error")
        );
    }

    #[tokio::test]
    async fn test_hard_fail_rejects_unknown_revocation_status_without_network_access() {
        let checker = StrictRevocationChecker::new(true, true);
        let cert = certificate_without_revocation_urls();

        let error = checker
            .check_revocation_with_hardfail(&cert, None)
            .await
            .expect_err("hard-fail mode should reject unavailable revocation methods");

        assert!(error.to_string().contains("revocation status unknown"));
    }

    #[tokio::test]
    async fn test_revocation_chain_checks_each_certificate_without_remote_lookups() {
        let checker = StrictRevocationChecker::new(false, false);
        let chain = vec![certificate_without_revocation_urls(); 2];

        let results = checker
            .check_revocation_chain(&chain)
            .await
            .expect("phone-out-disabled chain check should succeed");

        assert_eq!(results.len(), 2);
        assert!(
            results
                .iter()
                .all(|result| { result.base_result.status == RevocationStatus::NotChecked })
        );
    }

    #[tokio::test]
    async fn test_revocation_chain_propagates_soft_and_hard_failures() {
        let invalid_certificate = CertificateInfo {
            der_bytes: vec![0x30, 0x01, 0x00],
            ..Default::default()
        };

        let soft_fail = StrictRevocationChecker::new(true, false);
        let error = soft_fail
            .check_revocation_chain(std::slice::from_ref(&invalid_certificate))
            .await
            .expect_err("an unparseable must-staple certificate must remain an error");
        assert!(error.to_string().contains("Failed to parse certificate"));

        let hard_fail = StrictRevocationChecker::new(true, true);
        let error = hard_fail
            .check_revocation_chain(std::slice::from_ref(&invalid_certificate))
            .await
            .expect_err("hard-fail chains must stop at the first certificate error");
        assert!(error.to_string().contains("Hard fail mode"));
    }

    #[tokio::test]
    async fn test_revocation_chain_with_no_certificates_returns_empty_results() {
        let checker = StrictRevocationChecker::new(false, false);

        assert!(
            checker
                .check_revocation_chain(&[])
                .await
                .expect("an empty chain should not require checks")
                .is_empty()
        );
    }

    fn strict_result(status: RevocationStatus, details: &str) -> StrictRevocationResult {
        StrictRevocationResult {
            base_result: RevocationResult {
                status,
                method: super::super::revocation::RevocationMethod::OCSP,
                details: details.to_string(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple: false,
            },
            hard_fail_mode_enabled: false,
            error_details: None,
        }
    }

    fn revocation_result(status: RevocationStatus, details: &str) -> RevocationResult {
        RevocationResult {
            status,
            method: super::super::revocation::RevocationMethod::None,
            details: details.to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        }
    }

    #[test]
    fn hard_fail_policy_rejects_revoked_error_and_unknown_statuses() {
        let checker = StrictRevocationChecker::new(false, true);

        for (status, details, expected) in [
            (
                RevocationStatus::Revoked,
                "revoked fixture",
                "certificate is revoked: revoked fixture",
            ),
            (
                RevocationStatus::Error,
                "error fixture",
                "revocation check failed with error: error fixture",
            ),
            (
                RevocationStatus::Unknown,
                "ignored details",
                "revocation status unknown - OCSP/CRL check inconclusive",
            ),
        ] {
            let error = checker
                .enforce_hard_fail_policy(revocation_result(status, details))
                .expect_err("strict mode must reject inconclusive or failing results");

            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn hard_fail_policy_preserves_good_and_not_checked_statuses() {
        let checker = StrictRevocationChecker::new(false, true);

        for status in [RevocationStatus::Good, RevocationStatus::NotChecked] {
            let result = checker
                .enforce_hard_fail_policy(revocation_result(status, "status details"))
                .expect("good and explicitly untested results are not hard failures");

            assert_eq!(result.base_result.status, status);
            assert!(result.hard_fail_mode_enabled);
            assert!(result.error_details.is_none());
        }
    }

    #[test]
    fn soft_fail_policy_preserves_revoked_status_without_relabeling_it() {
        let checker = StrictRevocationChecker::new(false, false);

        let result = checker
            .enforce_hard_fail_policy(revocation_result(
                RevocationStatus::Revoked,
                "revoked fixture",
            ))
            .expect("soft mode must return the base result");

        assert_eq!(result.base_result.status, RevocationStatus::Revoked);
        assert!(!result.hard_fail_mode_enabled);
        assert!(result.error_details.is_none());
    }

    #[test]
    fn test_strict_result_status_checks() {
        let result = strict_result(RevocationStatus::Good, "Test");

        assert_eq!(result.status(), RevocationStatus::Good);
        assert_eq!(
            result.method(),
            super::super::revocation::RevocationMethod::OCSP
        );
        assert_eq!(result.details(), "Test");
        assert!(result.is_good());
        assert!(!result.is_revoked());
        assert!(!result.is_unknown());
        assert!(!result.is_error());
    }

    #[test]
    fn test_strict_result_revoked() {
        let result = strict_result(RevocationStatus::Revoked, "Certificate is revoked");

        assert!(!result.is_good());
        assert!(result.is_revoked());
        assert!(!result.is_unknown());
        assert!(!result.is_error());
    }
}
