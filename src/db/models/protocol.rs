// Protocol Record Model
// Represents detected TLS/SSL protocols for a scan

use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Protocol record in database
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ProtocolRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_id: Option<i64>,
    pub scan_id: i64,
    pub protocol_name: String, // "TLS 1.2", "TLS 1.3", etc.
    pub enabled: bool,
    pub preferred: bool,
    /// The protocol test ended inconclusive: `enabled` is false because
    /// support could not be established, not because it was refused.
    #[sqlx(default)]
    #[serde(default)]
    pub inconclusive: bool,
    /// Failed probes may have left this protocol's stored cipher list
    /// missing suites the server accepts.
    #[sqlx(default)]
    #[serde(default)]
    pub cipher_list_incomplete: bool,
    /// The protocol's cipher suites were enumerated, so no cipher row means
    /// none was accepted; false for scans stored before it was recorded.
    #[sqlx(default)]
    #[serde(default)]
    pub ciphers_enumerated: bool,
    /// The address of a multi-IP scan this row describes; `None` for the
    /// scan's aggregate row (every row stored before per-address rows).
    #[sqlx(default)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

impl ProtocolRecord {
    /// Create new protocol record
    pub fn new(scan_id: i64, protocol_name: String, enabled: bool, preferred: bool) -> Self {
        Self {
            protocol_id: None,
            scan_id,
            protocol_name,
            enabled,
            preferred,
            inconclusive: false,
            cipher_list_incomplete: false,
            ciphers_enumerated: false,
            endpoint: None,
        }
    }

    /// Mark what the scan could not establish for this protocol.
    pub fn with_uncertainty(mut self, inconclusive: bool, cipher_list_incomplete: bool) -> Self {
        self.inconclusive = inconclusive;
        self.cipher_list_incomplete = cipher_list_incomplete;
        self
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_record_creation() {
        let protocol = ProtocolRecord::new(1, "TLS 1.3".to_string(), true, true);
        assert_eq!(protocol.scan_id, 1);
        assert_eq!(protocol.protocol_name, "TLS 1.3");
        assert!(protocol.enabled);
        assert!(protocol.preferred);
    }
}
