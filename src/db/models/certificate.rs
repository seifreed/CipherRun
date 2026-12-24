// Certificate Record Model
// Represents X.509 certificates with deduplication by fingerprint

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Certificate record in database (deduplicated by SHA256 fingerprint)
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CertificateRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<i64>,
    pub fingerprint_sha256: String, // Unique identifier
    pub subject: String,
    pub issuer: String,
    pub serial_number: Option<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub signature_algorithm: Option<String>,
    pub public_key_algorithm: Option<String>,
    pub public_key_size: Option<i32>,
    #[sqlx(default)]
    pub san_domains: Vec<String>, // Array of SAN domains
    pub is_ca: bool,
    #[sqlx(default)]
    pub key_usage: Vec<String>,
    #[sqlx(default)]
    pub extended_key_usage: Vec<String>,
    pub der_bytes: Option<Vec<u8>>, // Full DER encoding
    pub created_at: DateTime<Utc>,
}

/// Certificate chain junction table record
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ScanCertificateRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub scan_id: i64,
    pub cert_id: i64,
    pub chain_position: i32, // 0 = leaf, 1 = intermediate, etc.
    /// Endpoint that served the chain (multi-IP address or MX host); `None`
    /// for the scan's representative chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[sqlx(default)]
    pub endpoint: Option<String>,
}

impl CertificateRecord {
    pub(crate) fn parse_json_text_array(
        raw: Option<&str>,
        field_name: &str,
    ) -> crate::Result<Vec<String>> {
        match raw.map(str::trim) {
            None | Some("") => Ok(Vec::new()),
            Some(raw) => serde_json::from_str(raw).map_err(|e| {
                crate::TlsError::DatabaseError(format!("Invalid JSON in {}: {}", field_name, e))
            }),
        }
    }

    /// Create new certificate record
    pub fn new(
        fingerprint_sha256: String,
        subject: String,
        issuer: String,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        is_ca: bool,
    ) -> Self {
        Self {
            cert_id: None,
            fingerprint_sha256,
            subject,
            issuer,
            serial_number: None,
            not_before,
            not_after,
            signature_algorithm: None,
            public_key_algorithm: None,
            public_key_size: None,
            san_domains: Vec::new(),
            is_ca,
            key_usage: Vec::new(),
            extended_key_usage: Vec::new(),
            der_bytes: None,
            created_at: Utc::now(),
        }
    }
}

/// A `certificates` row as the migrations store it: SANs and key usages are
/// JSON text (`TEXT` on PostgreSQL), not SQL arrays, so they cannot decode
/// straight into [`CertificateRecord`]'s `Vec<String>` fields.
#[derive(Debug, FromRow)]
pub(crate) struct StoredCertificateRow {
    cert_id: Option<i64>,
    fingerprint_sha256: String,
    subject: String,
    issuer: String,
    serial_number: Option<String>,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    signature_algorithm: Option<String>,
    public_key_algorithm: Option<String>,
    public_key_size: Option<i32>,
    san_domains: Option<String>,
    is_ca: bool,
    key_usage: Option<String>,
    extended_key_usage: Option<String>,
    der_bytes: Option<Vec<u8>>,
    created_at: DateTime<Utc>,
}

impl StoredCertificateRow {
    /// Parse the JSON list columns into a [`CertificateRecord`].
    pub(crate) fn into_record(self) -> crate::Result<CertificateRecord> {
        Ok(CertificateRecord {
            cert_id: self.cert_id,
            fingerprint_sha256: self.fingerprint_sha256,
            subject: self.subject,
            issuer: self.issuer,
            serial_number: self.serial_number,
            not_before: self.not_before,
            not_after: self.not_after,
            signature_algorithm: self.signature_algorithm,
            public_key_algorithm: self.public_key_algorithm,
            public_key_size: self.public_key_size,
            san_domains: CertificateRecord::parse_json_text_array(
                self.san_domains.as_deref(),
                "san_domains",
            )?,
            is_ca: self.is_ca,
            key_usage: CertificateRecord::parse_json_text_array(
                self.key_usage.as_deref(),
                "key_usage",
            )?,
            extended_key_usage: CertificateRecord::parse_json_text_array(
                self.extended_key_usage.as_deref(),
                "extended_key_usage",
            )?,
            der_bytes: self.der_bytes,
            created_at: self.created_at,
        })
    }
}

impl ScanCertificateRecord {
    /// Create new scan-certificate junction record
    pub fn new(scan_id: i64, cert_id: i64, chain_position: i32) -> Self {
        Self {
            id: None,
            scan_id,
            cert_id,
            chain_position,
            endpoint: None,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_certificate_record_creation() {
        let now = Utc::now();
        let cert = CertificateRecord::new(
            "abc123".to_string(),
            "CN=example.com".to_string(),
            "CN=CA".to_string(),
            now,
            now,
            false,
        );

        assert_eq!(cert.fingerprint_sha256, "abc123");
        assert_eq!(cert.subject, "CN=example.com");
        assert!(!cert.is_ca);
    }

    #[test]
    fn test_scan_certificate_junction() {
        let junction = ScanCertificateRecord::new(1, 100, 0);
        assert_eq!(junction.scan_id, 1);
        assert_eq!(junction.cert_id, 100);
        assert_eq!(junction.chain_position, 0);
    }

    #[test]
    fn test_parse_json_text_array_tolerates_empty_values() {
        for value in [None, Some(""), Some("[]")] {
            assert_eq!(
                CertificateRecord::parse_json_text_array(value, "san_domains").unwrap(),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn test_parse_json_text_array_rejects_invalid_json() {
        let err =
            CertificateRecord::parse_json_text_array(Some("not-json"), "san_domains").unwrap_err();
        assert!(format!("{}", err).contains("Invalid JSON in san_domains"));
    }
}
