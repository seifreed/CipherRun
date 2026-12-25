// Certificate Validator - Validate certificates against CA stores and check validity

mod critical_extensions;
mod expiration;
mod hostname_match;
mod key_strength;
mod name_constraints;
mod path_length;
mod signature;
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod test_support;
mod trust_chain;

use super::parser::{CertificateChain, CertificateInfo};
use super::trust_stores::{TrustStoreValidator, TrustValidationResult};
use crate::Result;
use crate::data::CA_STORES;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Parse a certificate date string into a `DateTime<Utc>`.
/// Supports multiple date formats commonly found in certificates.
pub fn parse_cert_date(date_str: &str) -> Option<DateTime<Utc>> {
    use chrono::NaiveDateTime;

    let trimmed = date_str.trim();

    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }

    // Offset-aware formats (e.g., "2024-01-01 00:00:00 +0000").
    // The `%b %e/%d ... %Y %z` variants match the x509-parser `ASN1Time`
    // Display output, e.g. "Apr  2 21:18:57 2026 +00:00" (space-padded day).
    const AWARE_FORMATS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S %z",
        "%b %e %H:%M:%S %Y %z",
        "%b %d %H:%M:%S %Y %z",
    ];
    for fmt in AWARE_FORMATS {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }

    // UTC/GMT suffixes are timezone names chrono cannot parse reliably here,
    // so strip only those known UTC designators and parse as UTC.
    let without_utc_suffix = trimmed
        .strip_suffix(" UTC")
        .or_else(|| trimmed.strip_suffix(" GMT"))
        .unwrap_or(trimmed);

    const NAIVE_FORMATS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S", // common internal format after UTC/GMT stripping
        "%b %d %H:%M:%S %Y", // zero-padded day:  "Jan 01 00:00:00 2024"
        "%b %e %H:%M:%S %Y", // space-padded day: "Jan  1 00:00:00 2024"
    ];
    for fmt in NAIVE_FORMATS {
        if let Ok(dt) = NaiveDateTime::parse_from_str(without_utc_suffix, fmt) {
            return Some(dt.and_utc());
        }
    }

    None
}

/// Certificate validation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub issues: Vec<ValidationIssue>,
    pub trust_chain_valid: bool,
    pub hostname_match: bool,
    pub not_expired: bool,
    pub signature_valid: bool,
    pub trusted_ca: Option<String>,
    /// Multi-platform trust validation result
    pub platform_trust: Option<TrustValidationResult>,
    /// The leaf and every certificate above it a client verifies on the
    /// issuance path this result judges (see
    /// [`CertificateValidator::validate_chain`]), built with the trust store
    /// and `--add-ca` roots of the validator: what compliance, `--policy` and
    /// client simulations judge, so they see the path the grade does. `None`
    /// for a result not produced by a validator in this run (a stored scan).
    #[serde(skip)]
    pub verified_path: Option<Vec<CertificateInfo>>,
}

/// Validation issue
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: IssueSeverity,
    pub issue_type: IssueType,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssueSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl IssueSeverity {
    /// Returns a colored string representation for terminal display
    pub fn colored_display(&self) -> colored::ColoredString {
        use colored::Colorize;
        match self {
            Self::Critical => "CRITICAL".red().bold(),
            Self::High => "HIGH".red(),
            Self::Medium => "MEDIUM".yellow(),
            Self::Low => "LOW".normal(),
            Self::Info => "INFO".cyan(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssueType {
    Expired,
    NotYetValid,
    HostnameMismatch,
    SelfSigned,
    UntrustedCA,
    ChainIncomplete,
    WeakSignature,
    ShortKeyLength,
    /// The leaf's RSA public exponent is 1, so "encrypting" or verifying is
    /// the identity function: anyone can forge the server's signatures.
    /// SSL Labs grades it F (rating guide 2009l).
    InsecureRsaExponent,
    ExpiringSoon,
    MissingExtension,
    InvalidDate,
    /// The server sent the chain out of issuance order or with certificates
    /// that are not part of the path. Clients reorder it, so trust is
    /// unaffected (SSL Labs reports "Incorrect order" / "Contains extra certs").
    ChainOrder,
    /// A publicly trusted leaf valid for more than 398 days, which Chrome and
    /// Apple platforms reject.
    ValidityTooLong,
    /// The leaf requires OCSP stapling (OCSP Must-Staple) but the server sent
    /// no stapled response; Firefox hard-fails the connection.
    MustStapleNotStapled,
    /// A leaf or intermediate key of a type no major browser accepts in
    /// WebPKI (DSA, GOST, an unrecognised OID), so clients cannot verify the
    /// server or the chain: SSL Labs reports the certificate as not trusted
    /// and grades it T.
    UnsupportedKeyAlgorithm,
}

/// Certificate validator
pub struct CertificateValidator {
    hostname: String,
    skip_warnings: bool,
    /// Optional trust store validator for multi-platform validation
    trust_validator: Option<TrustStoreValidator>,
    additional_ca_entries: Vec<AdditionalCaEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct AdditionalCaEntry {
    pub source: String,
    pub subject: String,
    pub der: Vec<u8>,
}

/// Start of the `trusted_ca` label of a path anchored by an `--add-ca` root.
pub(crate) const ADDITIONAL_CA_ANCHOR_PREFIX: &str = "Additional CA (";

const MAX_ADDITIONAL_CA_FILE_BYTES: u64 = 1024 * 1024;
const MAX_ADDITIONAL_CA_FILES: usize = 1024;

impl CertificateValidator {
    /// Create new validator for a hostname
    pub fn new(hostname: String) -> Self {
        Self {
            hostname,
            skip_warnings: false,
            trust_validator: None,
            additional_ca_entries: Vec::new(),
        }
    }

    /// Create validator with warning skip option
    pub fn with_skip_warnings(hostname: String, skip: bool) -> Self {
        Self {
            hostname,
            skip_warnings: skip,
            trust_validator: None,
            additional_ca_entries: Vec::new(),
        }
    }

    /// Create validator with multi-platform trust validation enabled
    pub fn with_platform_trust(hostname: String) -> Result<Self> {
        Ok(Self {
            hostname,
            skip_warnings: false,
            trust_validator: Some(TrustStoreValidator::new()?),
            additional_ca_entries: Vec::new(),
        })
    }

    pub fn with_platform_trust_and_additional_ca(hostname: String, path: &Path) -> Result<Self> {
        let mut validator = Self::with_platform_trust(hostname)?;
        validator.additional_ca_entries = Self::load_additional_ca_entries(path)?;
        Ok(validator)
    }

    fn load_additional_ca_entries(path: &Path) -> Result<Vec<AdditionalCaEntry>> {
        let mut entries = Vec::new();

        if path.is_dir() {
            let mut files_seen = 0usize;
            for item in std::fs::read_dir(path)? {
                let item = item?;
                if item.file_type()?.is_file() {
                    if files_seen >= MAX_ADDITIONAL_CA_FILES {
                        return Err(crate::TlsError::InvalidInput {
                            message: format!(
                                "Too many additional CA files in {}: max {}",
                                path.display(),
                                MAX_ADDITIONAL_CA_FILES
                            ),
                        });
                    }
                    files_seen += 1;
                    Self::load_additional_ca_file(&item.path(), &mut entries)?;
                }
            }
        } else {
            Self::load_additional_ca_file(path, &mut entries)?;
        }

        if entries.is_empty() {
            return Err(crate::TlsError::Other(format!(
                "No CA certificates could be loaded from {}",
                path.display()
            )));
        }

        Ok(entries)
    }

    fn load_additional_ca_file(path: &Path, entries: &mut Vec<AdditionalCaEntry>) -> Result<()> {
        let size = std::fs::metadata(path)?.len();
        if size > MAX_ADDITIONAL_CA_FILE_BYTES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Additional CA file '{}' is too large: {} bytes (max {})",
                    path.display(),
                    size,
                    MAX_ADDITIONAL_CA_FILE_BYTES
                ),
            });
        }

        let bytes = std::fs::read(path)?;
        let certificates = openssl::x509::X509::stack_from_pem(&bytes)
            .ok()
            .filter(|certificates| !certificates.is_empty())
            .or_else(|| {
                openssl::x509::X509::from_pem(&bytes)
                    .ok()
                    .map(|cert| vec![cert])
            })
            .or_else(|| {
                openssl::x509::X509::from_der(&bytes)
                    .ok()
                    .map(|cert| vec![cert])
            });
        let Some(certificates) = certificates else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "certificate.ca_file.skipped", error_type = "parse_error", "Skipping additional CA file");
            return Ok(());
        };

        for certificate in certificates {
            let der = certificate.to_der()?;
            let parsed = super::parser::CertificateParser::parse_certificate(&der)?;
            entries.push(AdditionalCaEntry {
                source: path.display().to_string(),
                subject: parsed.subject,
                der,
            });
        }

        Ok(())
    }

    /// An intermediate whose extendedKeyUsage omits serverAuth (and
    /// anyExtendedKeyUsage) restricts every certificate below it: Chrome,
    /// Firefox, Apple and Windows refuse such a path for a TLS server (EKU
    /// chaining, CA/B Forum BR 7.1.2.2). Self-issued roots are not checked,
    /// as clients do not apply a trust anchor's EKU. Returns `false`, with a
    /// Critical `UntrustedCA` issue, for each such intermediate.
    fn check_chain_server_auth(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let mut valid = true;
        for ca in self.path_certificates_above_leaf(chain) {
            if ca.eku_forbids_tls_server_auth() {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Chain invalid: intermediate '{}' has an extendedKeyUsage without serverAuth ({}), so it cannot issue TLS server certificates",
                        ca.subject,
                        ca.extended_key_usage.join(", ")
                    ),
                });
                valid = false;
            }
        }
        valid
    }

    /// Validate certificate chain: the issuance path a client would use, not
    /// the presented order. When the presented certificates allow several
    /// paths (a cross-signed or renewed intermediate sent beside another
    /// issuance of the same CA), the first valid one is judged, as Chrome's
    /// path builder backtracks from a failing path to the next candidate
    /// issuer; when none is valid, the one with the least severe issues.
    pub fn validate_chain(&self, presented: &CertificateChain) -> Result<ValidationResult> {
        Ok(self.best_issuance_path(presented).1)
    }

    /// The issuance path [`Self::validate_chain`] judges, with its result.
    pub(crate) fn best_issuance_path(
        &self,
        presented: &CertificateChain,
    ) -> (CertificateChain, ValidationResult) {
        let mut paths = presented.issuance_paths().into_iter();
        let (first, reordered) = paths.next().unwrap_or_else(|| presented.issuance_path());
        let mut best = (
            first.clone(),
            self.validate_path(presented, &first, reordered),
        );
        for (path, reordered) in paths {
            if best.1.valid {
                break;
            }
            let result = self.validate_path(presented, &path, reordered);
            if path_rank(&result) < path_rank(&best.1) {
                #[rustfmt::skip]
                tracing::debug!(event_name = "certificate.path.alternate_selected", path_length = path.certificates.len(), valid = result.valid, "Judging an alternate issuance path over the first one");
                best = (path, result);
            }
        }
        best
    }

    /// Validate one issuance path built from `presented`.
    fn validate_path(
        &self,
        presented: &CertificateChain,
        path: &CertificateChain,
        reordered: bool,
    ) -> ValidationResult {
        let mut issues = Vec::new();
        let mut valid = true;

        if reordered {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Low,
                issue_type: IssueType::ChainOrder,
                description: format!(
                    "Certificate chain is out of order or contains certificates outside the issuance path ({} sent, {} used)",
                    presented.certificates.len(),
                    path.certificates.len()
                ),
            });
        }
        let chain = path;

        // Get leaf certificate
        let leaf = match chain.leaf() {
            Some(cert) => cert,
            None => {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::ChainIncomplete,
                    description: "No leaf certificate found".to_string(),
                });
                return ValidationResult {
                    verified_path: Some(Vec::new()),
                    valid: false,
                    issues,
                    trust_chain_valid: false,
                    hostname_match: false,
                    not_expired: false,
                    signature_valid: false,
                    trusted_ca: None,
                    platform_trust: None,
                };
            }
        };

        // 1. Check expiration (leaf, then every intermediate — an expired
        //    intermediate invalidates the whole path, as browsers enforce).
        //    Non-short-circuit `&` so both run and report their own issues.
        let not_expired = self.check_expiration(leaf, &mut issues)
            & self.check_chain_expiration(chain, &mut issues);
        valid &= not_expired;

        // 2. Check hostname
        let hostname_match = self.check_hostname(leaf, &mut issues);
        valid &= hostname_match;

        // 3. Check key strength (leaf, then every intermediate on the path)
        let key_strength_ok = self.check_key_strength(leaf, &mut issues)
            & self.check_chain_key_strength(chain, &mut issues);
        valid &= key_strength_ok;

        // 3b. Leaf must be usable for TLS server authentication. A leaf whose
        //     extendedKeyUsage is present but omits serverAuth (and
        //     anyExtendedKeyUsage) is rejected by browsers for TLS regardless of
        //     trust-chain validity (RFC 5280 §4.2.1.12).
        let server_auth_ok = if leaf.eku_forbids_tls_server_auth() {
            issues.push(ValidationIssue {
                severity: IssueSeverity::High,
                issue_type: IssueType::MissingExtension,
                description: "Leaf certificate's extendedKeyUsage does not permit TLS server authentication (missing serverAuth)".to_string(),
            });
            false
        } else {
            true
        };
        valid &= server_auth_ok;

        // 4. Check signature algorithm (leaf + intermediates; self-signed root
        //    is skipped since its signature is not verified during path building)
        self.check_signature_algorithm(leaf, &mut issues);
        self.check_chain_signature_algorithms(chain, &mut issues);
        let signature_valid = !issues
            .iter()
            .any(|i| matches!(i.issue_type, IssueType::WeakSignature));
        valid &= signature_valid;

        // 5. Validate trust chain
        let (mut trust_chain_valid, trusted_ca) = self.validate_trust_chain(chain, &mut issues);
        // Whether the path reaches a trust anchor, before the CA constraints
        // below can reject it: only a path that does not may lack an issuer.
        let reaches_anchor = trust_chain_valid;
        // 5a. Names the CAs on the path were constrained to (RFC 5280
        //     §4.2.1.10): a leaf outside them is rejected like a bad path.
        trust_chain_valid &= self.check_name_constraints(chain, &mut issues);
        trust_chain_valid &= self.check_chain_server_auth(chain, &mut issues);
        // 5c. Critical extensions clients do not process (RFC 5280 §4.2).
        trust_chain_valid &= self.check_critical_extensions(chain, &mut issues);
        // 5d. pathLenConstraint of every CA on the path (RFC 5280 §4.2.1.9).
        trust_chain_valid &= self.check_path_length(chain, &mut issues);
        valid &= trust_chain_valid;

        // 5b. Browser limit on the leaf's validity period (public roots only).
        let public_anchor = trusted_ca.as_deref().filter(|_| trust_chain_valid);
        valid &= self.check_validity_period(leaf, public_anchor, &mut issues);

        // 6. Check chain completeness. Omitting the self-signed root is correct
        //    server practice (RFC 8446 §4.4.2): a chain that already links to a
        //    trust-store anchor is complete. Only a chain that neither carries a
        //    root nor reaches a trusted issuer may be missing intermediates; a
        //    chain ending in a self-issued certificate has no issuer to omit.
        let ends_self_issued = chain
            .certificates
            .last()
            .is_some_and(|cert| cert.subject == cert.issuer);
        if !chain.is_complete() && !reaches_anchor && !ends_self_issued {
            issues.push(ValidationIssue {
                severity: IssueSeverity::Medium,
                issue_type: IssueType::ChainIncomplete,
                description: "Certificate chain may be incomplete (no root CA)".to_string(),
            });
        }

        // 7. Perform multi-platform trust validation if enabled
        let platform_trust = if let Some(ref validator) = self.trust_validator {
            match validator.validate_chain(chain) {
                Ok(result) => Some(result),
                Err(e) => {
                    issues.push(ValidationIssue {
                        severity: IssueSeverity::Info,
                        issue_type: IssueType::UntrustedCA,
                        description: format!("Platform trust validation failed: {}", e),
                    });
                    None
                }
            }
        } else {
            None
        };

        let verified_path = std::iter::once(leaf)
            .chain(self.path_certificates_above_leaf(chain))
            .cloned()
            .collect();
        ValidationResult {
            verified_path: Some(verified_path),
            valid,
            issues,
            trust_chain_valid,
            hostname_match,
            not_expired,
            signature_valid,
            trusted_ca,
            platform_trust,
        }
    }
}

/// How badly a path fails, lowest best: valid first, then trusted, then by
/// the number of Critical, High, Medium and Low issues.
fn path_rank(result: &ValidationResult) -> (bool, bool, [usize; 4]) {
    let count = |severity: IssueSeverity| {
        result
            .issues
            .iter()
            .filter(|issue| issue.severity == severity)
            .count()
    };
    (
        !result.valid,
        !result.trust_chain_valid,
        [
            count(IssueSeverity::Critical),
            count(IssueSeverity::High),
            count(IssueSeverity::Medium),
            count(IssueSeverity::Low),
        ],
    )
}

impl ValidationResult {
    /// Get summary text
    pub fn summary(&self) -> String {
        if self.valid {
            "Certificate is valid and trusted".to_string()
        } else {
            format!(
                "Certificate validation failed ({} issues)",
                self.issues.len()
            )
        }
    }

    /// Get critical issues
    pub fn critical_issues(&self) -> Vec<&ValidationIssue> {
        self.issues
            .iter()
            .filter(|i| matches!(i.severity, IssueSeverity::Critical))
            .collect()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn test_parse_cert_date_formats() {
        assert!(parse_cert_date("2024-01-01 00:00:00 +0000").is_some());
        assert!(parse_cert_date("2024-01-01 00:00:00 +00:00").is_some());
        assert!(parse_cert_date("2024-01-01T00:00:00Z").is_some());
        assert!(parse_cert_date("2024-01-01 00:00:00 UTC").is_some());
        assert!(parse_cert_date("2024-01-01 00:00:00 GMT").is_some());
        assert!(parse_cert_date("Jan 01 00:00:00 2024 GMT").is_some());
        // x509-parser ASN1Time Display output, with timezone offset.
        // Space-padded single-digit day ("Apr  2") is the common case.
        assert!(parse_cert_date("Apr  2 21:18:57 2026 +00:00").is_some());
        assert!(parse_cert_date("Apr 02 21:18:57 2026 +00:00").is_some());
        assert!(parse_cert_date("Apr  2 21:18:57 2026 +0000").is_some());
        assert!(parse_cert_date("not a date").is_none());
    }

    #[test]
    fn test_validation_result_summary_and_critical() {
        let result = ValidationResult {
            verified_path: None,
            valid: false,
            issues: vec![ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type: IssueType::Expired,
                description: "expired".to_string(),
            }],
            trust_chain_valid: false,
            hostname_match: false,
            not_expired: false,
            signature_valid: false,
            trusted_ca: None,
            platform_trust: None,
        };
        assert!(result.summary().contains("1 issues"));
        assert_eq!(result.critical_issues().len(), 1);

        let valid_result = ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: Some("Test CA".to_string()),
            platform_trust: None,
        };
        assert_eq!(valid_result.summary(), "Certificate is valid and trusted");
    }

    #[test]
    fn issue_severity_displays_each_label() {
        for (severity, label) in [
            (IssueSeverity::Critical, "CRITICAL"),
            (IssueSeverity::High, "HIGH"),
            (IssueSeverity::Medium, "MEDIUM"),
            (IssueSeverity::Low, "LOW"),
            (IssueSeverity::Info, "INFO"),
        ] {
            assert!(severity.colored_display().to_string().contains(label));
        }
    }

    #[test]
    fn validate_chain_reports_missing_leaf_without_panicking() {
        let chain = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };
        let result = CertificateValidator::new("example.com".to_string())
            .validate_chain(&chain)
            .expect("an empty chain should return a validation result");

        assert!(!result.valid);
        assert_eq!(result.issues.len(), 1);
        assert_eq!(result.issues[0].issue_type, IssueType::ChainIncomplete);
        assert_eq!(result.issues[0].severity, IssueSeverity::Critical);
        assert_eq!(result.summary(), "Certificate validation failed (1 issues)");
    }

    #[test]
    fn test_validate_chain_rejects_leaf_without_server_auth_eku() {
        let leaf = CertificateInfo {
            subject: "CN=leaf.example.com".to_string(),
            issuer: "CN=leaf.example.com".to_string(),
            not_before: "2024-01-01 00:00:00 +0000".to_string(),
            not_after: "2035-01-01 00:00:00 +0000".to_string(),
            san: vec!["leaf.example.com".to_string()],
            public_key_size: Some(2048),
            // EKU present but only client auth — invalid for a TLS server leaf.
            extended_key_usage: vec!["Client Authentication".to_string()],
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let validator = CertificateValidator::new("leaf.example.com".to_string());
        let result = validator
            .validate_chain(&chain)
            .expect("validation should produce a result");

        assert!(!result.valid);
        assert!(
            result.issues.iter().any(|i| {
                i.issue_type == IssueType::MissingExtension && i.description.contains("serverAuth")
            }),
            "Expected leaf serverAuth-EKU rejection"
        );
    }

    #[test]
    fn intermediates_without_server_auth_eku_break_the_chain() {
        let (root_params, root_key) = {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("root");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "EKU Root");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            (params, rcgen::KeyPair::generate().expect("root key"))
        };
        let root = root_params.self_signed(&root_key).expect("root");
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let chain_with = |usages: Vec<rcgen::ExtendedKeyUsagePurpose>| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ica");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "EKU Intermediate");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.extended_key_usages = usages;
            let key = rcgen::KeyPair::generate().expect("ica key");
            let intermediate = params.signed_by(&key, &root_issuer).expect("ica");
            let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
            let mut leaf_params =
                rcgen::CertificateParams::new(vec!["www.example.com".to_string()]).expect("leaf");
            leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let leaf = leaf_params
                .signed_by(&leaf_key, &rcgen::Issuer::from_params(&params, &key))
                .expect("leaf");
            let parse = |der: &[u8]| {
                crate::certificates::parser::CertificateParser::parse_certificate(der)
                    .expect("parses")
            };
            CertificateChain {
                certificates: vec![parse(leaf.der()), parse(intermediate.der())],
                chain_length: 2,
                chain_size_bytes: 0,
            }
        };
        let mut validator = CertificateValidator::new("www.example.com".to_string());
        validator.additional_ca_entries.push(AdditionalCaEntry {
            source: "eku".to_string(),
            subject: "CN=EKU Root".to_string(),
            der: root.der().to_vec(),
        });
        use rcgen::ExtendedKeyUsagePurpose::{Any, ClientAuth, EmailProtection, ServerAuth};
        for (usages, trusted) in [
            (vec![], true),
            (vec![ServerAuth, ClientAuth], true),
            (vec![Any], true),
            (vec![EmailProtection], false),
            (vec![ClientAuth], false),
        ] {
            let result = validator
                .validate_chain(&chain_with(usages.clone()))
                .expect("validation");
            assert_eq!(
                result.trust_chain_valid, trusted,
                "{usages:?}: {:?}",
                result.issues
            );
            assert_eq!(result.valid, trusted, "{usages:?}: {:?}", result.issues);
            assert_eq!(
                result
                    .issues
                    .iter()
                    .any(|issue| issue.issue_type == IssueType::UntrustedCA
                        && issue.description.contains("without serverAuth")),
                !trusted
            );
        }
    }

    /// One intermediate key issued three times: by the trusted root, by the
    /// trusted root with a validity that ended in 2021, and by an untrusted
    /// root (a cross-signature), with the leaf it signed. Returns the parsed
    /// leaf, valid, expired and cross-signed intermediates, and a validator
    /// trusting the first root.
    fn alternate_issuances() -> ([CertificateInfo; 4], CertificateValidator) {
        let ca = |name: &str| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
        };
        let (root_params, root_key) = (ca("Alt Root"), rcgen::KeyPair::generate().expect("key"));
        let root = root_params.self_signed(&root_key).expect("root");
        let (other_params, other_key) =
            (ca("Other Root"), rcgen::KeyPair::generate().expect("key"));
        let (int_params, int_key) = (ca("Alt Int"), rcgen::KeyPair::generate().expect("key"));
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let valid = int_params.signed_by(&int_key, &root_issuer).expect("int");
        let mut expired_params = int_params.clone();
        expired_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        expired_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let expired = expired_params
            .signed_by(&int_key, &root_issuer)
            .expect("int");
        let cross = int_params
            .signed_by(
                &int_key,
                &rcgen::Issuer::from_params(&other_params, &other_key),
            )
            .expect("int");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["www.example.com".to_string()])
            .expect("leaf")
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_params(&int_params, &int_key),
            )
            .expect("leaf");
        let parse = |der: &[u8]| {
            crate::certificates::parser::CertificateParser::parse_certificate(der).expect("parses")
        };
        let mut validator = CertificateValidator::new("www.example.com".to_string());
        validator.additional_ca_entries.push(AdditionalCaEntry {
            source: "alt".to_string(),
            subject: "CN=Alt Root".to_string(),
            der: root.der().to_vec(),
        });
        (
            [
                parse(leaf.der()),
                parse(valid.der()),
                parse(expired.der()),
                parse(cross.der()),
            ],
            validator,
        )
    }

    fn presented(certificates: &[&CertificateInfo]) -> CertificateChain {
        CertificateChain {
            certificates: certificates.iter().map(|cert| (*cert).clone()).collect(),
            chain_length: certificates.len(),
            chain_size_bytes: 0,
        }
    }

    #[test]
    fn a_valid_alternate_issuance_of_an_intermediate_is_used() {
        // Chrome's path builder backtracks from a path through an expired
        // or untrusted copy of an intermediate to another issuance of it.
        let ([leaf, valid, expired, cross], validator) = alternate_issuances();
        for first in [&expired, &cross] {
            let result = validator
                .validate_chain(&presented(&[&leaf, first, &valid]))
                .expect("validation");
            assert!(result.valid, "{:?}", result.issues);
            assert!(result.trust_chain_valid && result.not_expired);
            assert!(
                result
                    .issues
                    .iter()
                    .any(|issue| issue.issue_type == IssueType::ChainOrder)
            );
        }
        // Compliance and policy judge the same path. They do not know the
        // `--add-ca` root, so the expired copy is what sets the paths apart.
        let path = CertificateValidator::verified_path_certificates(&presented(&[
            &leaf, &expired, &valid,
        ]));
        assert_eq!(path[1].der_bytes, valid.der_bytes);
        // A valid first path is kept without trying the others.
        let result = validator
            .validate_chain(&presented(&[&leaf, &valid, &expired]))
            .expect("validation");
        assert!(result.valid, "{:?}", result.issues);
        // Only a failing copy: its failure is reported.
        let result = validator
            .validate_chain(&presented(&[&leaf, &expired]))
            .expect("validation");
        assert!(!result.not_expired);
    }

    #[test]
    fn without_a_valid_path_the_least_failing_one_is_reported() {
        let ([leaf, _, expired, cross], validator) = alternate_issuances();
        // The expired copy reaches the trusted root, the cross-signed one an
        // unknown root: the trusted path is reported whichever comes first.
        for chain in [[&leaf, &expired, &cross], [&leaf, &cross, &expired]] {
            let result = validator
                .validate_chain(&presented(&chain))
                .expect("validation");
            assert!(!result.valid);
            assert!(result.trust_chain_valid, "{:?}", result.issues);
            assert!(!result.not_expired);
            // The result carries the path it judged (the expired copy that
            // reaches the `--add-ca` root), which compliance, `--policy` and
            // client simulations judge too. Built without that root, the
            // path would go through the cross-signed copy when it is sent
            // first, judging a path the validator rejected.
            let path = result.verified_path.expect("validator records its path");
            let subjects: Vec<&[u8]> = path.iter().map(|c| c.der_bytes.as_slice()).collect();
            assert_eq!(subjects, [&leaf.der_bytes[..], &expired.der_bytes[..]]);
        }
        let cross_first = CertificateValidator::verified_path_certificates(&presented(&[
            &leaf, &cross, &expired,
        ]));
        assert_eq!(cross_first[1].der_bytes, cross.der_bytes);
    }

    #[test]
    fn test_additional_ca_rejects_oversized_file_before_read() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = temp_dir.path().join("ca.pem");
        let file = File::create(&path).expect("test assertion should succeed");
        file.set_len(MAX_ADDITIONAL_CA_FILE_BYTES + 1)
            .expect("test assertion should succeed");

        let err = CertificateValidator::load_additional_ca_entries(&path)
            .expect_err("oversized additional CA file should fail before reading");

        assert!(err.to_string().contains("Additional CA file"));
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn test_additional_ca_loads_pem_and_der_and_skips_invalid_directory_entries() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let certified = rcgen::generate_simple_self_signed(vec!["ca.example".to_string()])
            .expect("test certificate should generate");
        let pem_path = temp_dir.path().join("ca.pem");
        std::fs::write(&pem_path, certified.cert.pem()).expect("PEM should write");
        let der_path = temp_dir.path().join("ca.der");
        std::fs::write(&der_path, certified.cert.der()).expect("DER should write");
        openssl::x509::X509::from_der(certified.cert.der())
            .expect("OpenSSL should parse the DER fixture");
        std::fs::write(temp_dir.path().join("notes.txt"), b"not a certificate")
            .expect("invalid entry should write");
        std::fs::create_dir(temp_dir.path().join("nested"))
            .expect("nested directory should be created");

        let pem_entries = CertificateValidator::load_additional_ca_entries(&pem_path)
            .expect("PEM certificate should load");
        assert_eq!(pem_entries.len(), 1);
        assert!(!pem_entries[0].subject.is_empty());

        let der_entries = CertificateValidator::load_additional_ca_entries(&der_path)
            .expect("DER certificate should load");
        assert_eq!(der_entries.len(), 1);
        assert_eq!(der_entries[0].der, certified.cert.der().as_ref());

        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();
        let directory_entries = crate::test_tracing::with_subscriber(subscriber, || {
            CertificateValidator::load_additional_ca_entries(temp_dir.path())
        })
        .expect("directory should load its valid CA files");
        assert_eq!(directory_entries.len(), 2);
        assert!(
            directory_entries
                .iter()
                .all(|entry| !entry.subject.is_empty())
        );
    }

    #[test]
    fn additional_ca_parser_accepts_valid_pem_before_malformed_pem_block() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let certified = rcgen::generate_simple_self_signed(vec!["ca.example".to_string()])
            .expect("test certificate should generate");
        let path = temp_dir.path().join("ca-with-trailing-garbage.pem");
        let mut pem = certified.cert.pem().into_bytes();
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n");
        std::fs::write(&path, pem).expect("PEM fixture should write");

        let mut entries = Vec::new();
        CertificateValidator::load_additional_ca_file(&path, &mut entries)
            .expect("valid certificate should be accepted");

        assert_eq!(entries.len(), 1);
        assert!(!entries[0].subject.is_empty());
    }

    #[test]
    fn validate_chain_reports_complete_self_signed_chain_shape() {
        let root = CertificateInfo {
            subject: "CN=root.example".to_string(),
            issuer: "CN=root.example".to_string(),
            not_before: "2024-01-01 00:00:00 +0000".to_string(),
            not_after: "2035-01-01 00:00:00 +0000".to_string(),
            san: vec!["root.example".to_string()],
            public_key_size: Some(4096),
            is_ca: true,
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![root],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let result = CertificateValidator::new("root.example".to_string())
            .validate_chain(&chain)
            .expect("complete chain should produce a validation result");

        assert!(chain.is_complete());
        assert!(
            !result
                .issues
                .iter()
                .any(|issue| issue.description.contains("chain may be incomplete"))
        );
    }

    #[test]
    fn chain_without_root_is_incomplete_only_when_it_reaches_no_trusted_issuer() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Completeness Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().expect("CA key");
        let ca_der = ca_params.self_signed(&ca_key).expect("CA").der().to_vec();
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf_der = CertificateParams::new(vec!["example.com".to_string()])
            .expect("leaf params")
            .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
            .expect("leaf")
            .der()
            .to_vec();
        let chain = CertificateChain {
            certificates: vec![
                crate::certificates::parser::CertificateParser::parse_certificate(&leaf_der)
                    .expect("leaf should parse"),
            ],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let reports_incomplete = |result: &ValidationResult| {
            result
                .issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::ChainIncomplete)
        };

        // The root is omitted (correct server practice) but the issuer is trusted.
        let mut validator = CertificateValidator::new("example.com".to_string());
        validator.additional_ca_entries.push(AdditionalCaEntry {
            source: "test".to_string(),
            subject: crate::certificates::parser::CertificateParser::parse_certificate(&ca_der)
                .expect("CA should parse")
                .subject,
            der: ca_der,
        });
        let trusted = validator.validate_chain(&chain).expect("validation");
        assert!(trusted.trust_chain_valid);
        assert!(!reports_incomplete(&trusted));

        // The same chain with an unknown issuer may be missing intermediates.
        let untrusted = CertificateValidator::new("example.com".to_string())
            .validate_chain(&chain)
            .expect("validation");
        assert!(!untrusted.trust_chain_valid);
        assert!(reports_incomplete(&untrusted));

        // A self-signed end-entity certificate is untrusted, not incomplete.
        let self_signed_key = KeyPair::generate().expect("self-signed key");
        let mut self_signed_params =
            CertificateParams::new(vec!["example.com".to_string()]).expect("params");
        self_signed_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "example.com");
        let self_signed_der = self_signed_params
            .self_signed(&self_signed_key)
            .expect("self-signed")
            .der()
            .to_vec();
        let self_signed_chain = CertificateChain {
            certificates: vec![
                crate::certificates::parser::CertificateParser::parse_certificate(&self_signed_der)
                    .expect("self-signed should parse"),
            ],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let self_signed = CertificateValidator::new("example.com".to_string())
            .validate_chain(&self_signed_chain)
            .expect("validation");
        assert!(!self_signed.trust_chain_valid);
        assert!(!reports_incomplete(&self_signed));
    }

    #[test]
    fn validate_chain_reports_platform_trust_errors_as_information() {
        let known_ca = crate::data::CA_STORES
            .as_ref()
            .all_stores()
            .iter()
            .find_map(|store| store.certificates.first())
            .expect("a platform trust store should contain a CA");
        let leaf = CertificateInfo {
            subject: "CN=leaf.example.com".to_string(),
            issuer: known_ca.subject.clone(),
            not_before: "2024-01-01 00:00:00 +0000".to_string(),
            not_after: "2035-01-01 00:00:00 +0000".to_string(),
            san: vec!["leaf.example.com".to_string()],
            public_key_size: Some(2048),
            der_bytes: vec![0x00],
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 1,
        };
        let mut validator = CertificateValidator::new("leaf.example.com".to_string());
        validator.trust_validator =
            Some(TrustStoreValidator::new().expect("platform trust validator should initialize"));

        let result = validator
            .validate_chain(&chain)
            .expect("platform trust errors should not fail chain validation itself");

        assert!(result.platform_trust.is_none());
        assert!(result.issues.iter().any(|issue| {
            issue.severity == IssueSeverity::Info
                && issue.issue_type == IssueType::UntrustedCA
                && issue
                    .description
                    .contains("Platform trust validation failed")
        }));
    }

    #[test]
    fn platform_trust_accepts_additional_ca_directory_and_validates_chain() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let certified = rcgen::generate_simple_self_signed(vec!["ca.example".to_string()])
            .expect("test CA should generate");
        let ca_path = temp_dir.path().join("ca.pem");
        std::fs::write(&ca_path, certified.cert.pem()).expect("CA PEM should write");

        let validator = CertificateValidator::with_platform_trust_and_additional_ca(
            "leaf.example.com".to_string(),
            &ca_path,
        )
        .expect("platform trust validator should load the additional CA");
        assert_eq!(validator.additional_ca_entries.len(), 1);

        let chain = CertificateChain {
            certificates: vec![CertificateInfo {
                subject: "CN=leaf.example.com".to_string(),
                issuer: "CN=ca.example".to_string(),
                not_before: "2024-01-01 00:00:00 +0000".to_string(),
                not_after: "2035-01-01 00:00:00 +0000".to_string(),
                san: vec!["leaf.example.com".to_string()],
                public_key_size: Some(2048),
                ..Default::default()
            }],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let result = validator
            .validate_chain(&chain)
            .expect("platform chain validation should return diagnostics");

        assert!(result.platform_trust.is_some());
    }

    #[test]
    fn test_additional_ca_rejects_empty_directory_and_missing_file() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let empty_directory = temp_dir.path().join("empty");
        std::fs::create_dir(&empty_directory).expect("directory should create");
        let error = CertificateValidator::load_additional_ca_entries(&empty_directory)
            .expect_err("directory without CAs should fail");
        assert!(error.to_string().contains("No CA certificates"));

        let missing_file = temp_dir.path().join("missing.pem");
        assert!(CertificateValidator::load_additional_ca_entries(&missing_file).is_err());
    }

    #[test]
    fn test_additional_ca_directory_enforces_file_count_limit() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        for index in 0..=MAX_ADDITIONAL_CA_FILES {
            std::fs::write(temp_dir.path().join(format!("{index}.pem")), b"")
                .expect("fixture file should write");
        }

        let error = CertificateValidator::load_additional_ca_entries(temp_dir.path())
            .expect_err("directories beyond the configured file limit should fail");

        assert!(error.to_string().contains("Too many additional CA files"));
    }
}
