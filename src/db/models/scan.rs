// Scan Record Model
// Represents a complete scan in the database

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Scan record in database
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ScanRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_id: Option<i64>,
    pub target_hostname: String,
    pub target_port: i32,
    pub scan_timestamp: DateTime<Utc>,
    pub overall_grade: Option<String>,
    pub overall_score: Option<i32>,
    pub scan_duration_ms: Option<i64>,
    #[sqlx(default)]
    pub revocation_json: Option<String>,
    pub scanner_version: Option<String>,
    #[sqlx(default)]
    pub principal_id: Option<String>,
    #[sqlx(default)]
    pub tenant_id: Option<String>,
    #[sqlx(default)]
    pub created_by_key_id: Option<String>,
    /// JSON array of the vulnerability types the scan settled (confirmed
    /// vulnerable or not vulnerable). `None` for scans stored before this was
    /// recorded.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub conclusive_vulnerability_checks: Option<String>,
}

impl ScanRecord {
    /// Create new scan record
    pub fn new(hostname: String, port: u16) -> Self {
        Self {
            scan_id: None,
            target_hostname: hostname,
            target_port: port as i32,
            scan_timestamp: Utc::now(),
            overall_grade: None,
            overall_score: None,
            scan_duration_ms: None,
            revocation_json: None,
            scanner_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            conclusive_vulnerability_checks: None,
        }
    }

    /// Set rating
    pub fn with_rating(mut self, grade: String, score: u8) -> Self {
        self.overall_grade = Some(grade);
        self.overall_score = Some(score as i32);
        self
    }

    /// Set scan duration.
    pub fn with_duration(mut self, duration_ms: u64) -> crate::Result<Self> {
        let duration =
            i64::try_from(duration_ms).map_err(|error| crate::TlsError::InvalidInput {
                message: format!("scan_duration_ms is too large: {error}"),
            })?;
        self.scan_duration_ms = Some(duration);
        Ok(self)
    }

    /// Set serialized revocation data for the scan.
    pub fn with_revocation_json(mut self, revocation_json: Option<String>) -> Self {
        self.revocation_json = revocation_json;
        self
    }

    /// Set the vulnerability checks the scan settled (JSON array).
    pub fn with_conclusive_vulnerability_checks(mut self, checks: Option<String>) -> Self {
        self.conclusive_vulnerability_checks = checks;
        self
    }

    pub fn with_owner(
        mut self,
        principal_id: Option<String>,
        tenant_id: Option<String>,
        created_by_key_id: Option<String>,
    ) -> Self {
        self.principal_id = principal_id;
        self.tenant_id = tenant_id;
        self.created_by_key_id = created_by_key_id;
        self
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_record_creation() {
        let scan = ScanRecord::new("example.com".to_string(), 443);
        assert_eq!(scan.target_hostname, "example.com");
        assert_eq!(scan.target_port, 443);
        assert!(scan.scan_id.is_none());
    }

    #[test]
    fn test_scan_record_with_rating() {
        let scan = ScanRecord::new("example.com".to_string(), 443).with_rating("A".to_string(), 90);

        assert_eq!(scan.overall_grade, Some("A".to_string()));
        assert_eq!(scan.overall_score, Some(90));
    }

    #[test]
    fn test_scan_record_rejects_overflowing_duration() {
        let err = ScanRecord::new("example.com".to_string(), 443)
            .with_duration(u64::MAX)
            .expect_err("overflowing duration should fail");

        assert!(err.to_string().contains("scan_duration_ms"));
    }
}
