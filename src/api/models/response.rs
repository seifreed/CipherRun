// API Response Models

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StreamTicketResponse {
    pub ticket: String,
    pub expires_at: DateTime<Utc>,
    pub websocket_url: String,
}

/// Answer to a successful `DELETE /api/v1/scan/{id}`
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CancelScanResponse {
    /// Confirmation message
    pub message: String,

    /// ID of the cancelled scan
    pub scan_id: String,
}

/// Scan response (returned when creating a scan)
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanResponse {
    /// Unique scan ID
    pub scan_id: String,

    /// Current scan status
    pub status: ScanStatus,

    /// Target being scanned
    pub target: String,

    /// WebSocket URL for real-time progress
    #[serde(skip_serializing_if = "Option::is_none")]
    pub websocket_url: Option<String>,

    /// When the scan was queued
    pub queued_at: DateTime<Utc>,

    /// Estimated completion time
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_completion: Option<DateTime<Utc>>,
}

/// Scan status response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanStatusResponse {
    /// Unique scan ID
    pub scan_id: String,

    /// Current status
    pub status: ScanStatus,

    /// Progress percentage (0-100)
    pub progress: u8,

    /// Current stage being executed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_stage: Option<String>,

    /// Estimated seconds until completion of a running scan, counted down
    /// from the last progress update; absent when there is no estimate yet or
    /// the estimate has passed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_seconds: Option<u64>,

    /// When scan started
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,

    /// Earliest time the next attempt of a queued scan may start, while it
    /// waits out the backoff after a failed attempt (`error` holds that
    /// attempt's failure); absent otherwise
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<DateTime<Utc>>,

    /// When scan completed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,

    /// Error message if failed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    /// Link to results (if completed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results_url: Option<String>,

    /// Whether a completed scan's results leave part of the scan out: a
    /// phase that could not complete, or an address or MX host that could
    /// not be scanned (`failed_phases`, `failed_endpoints`). The scan still
    /// ran, so its status stays `completed`; the CLI exits 1 for the same
    /// scan. Absent while the scan is not completed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<bool>,

    /// The phases of a completed scan that could not complete
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_phases: Vec<ScanPhaseFailure>,

    /// The addresses of a multi-IP scan, and the MX hosts or MX addresses of
    /// a `--mx` scan, that a completed scan could not scan
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_endpoints: Vec<ScanEndpointFailure>,
}

/// A scan phase that could not complete
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScanPhaseFailure {
    /// The phase, as its progress stage names it
    pub phase: String,

    /// Why it could not complete
    pub error: String,

    /// Where it failed, outermost first: an address of a multi-IP scan, an
    /// MX host, or both; absent for the scanned target itself
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub location: Vec<String>,
}

/// An address or MX host a scan could not scan
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScanEndpointFailure {
    /// The address (`192.0.2.1`), MX host (`mx.example.net`) or MX host
    /// address (`mx.example.net (192.0.2.1)`)
    pub endpoint: String,

    /// Why it could not be scanned
    pub error: String,
}

/// What a completed scan's results leave out, by the same rule that makes
/// the CLI exit 1 (`ScanResults::is_incomplete`)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCompleteness {
    pub incomplete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_phases: Vec<ScanPhaseFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_endpoints: Vec<ScanEndpointFailure>,
}

impl ScanCompleteness {
    pub fn of(results: &crate::scanner::ScanResults) -> Self {
        let failed_phases = results
            .failed_phases()
            .into_iter()
            .map(|failed| ScanPhaseFailure {
                phase: failed.phase.to_string(),
                error: failed.error.to_string(),
                location: failed.location,
            })
            .collect();
        let failed_endpoints = results
            .failed_addresses()
            .into_iter()
            .map(|(ip, error)| (ip.to_string(), error.to_string()))
            .chain(results.scan_metadata.failed_mx_endpoints.iter().cloned())
            .map(|(endpoint, error)| ScanEndpointFailure { endpoint, error })
            .collect();
        Self {
            incomplete: results.is_incomplete(),
            failed_phases,
            failed_endpoints,
        }
    }

    /// The scan warnings that report each gap, as the scan results show
    /// them (`<location>: <phase> could not complete: <error>`,
    /// `<endpoint>: scan failed (<error>)`).
    pub fn warnings(&self) -> Vec<String> {
        let phases = self.failed_phases.iter().map(|failed| {
            let mut warning: String = failed
                .location
                .iter()
                .map(|location| format!("{location}: "))
                .collect();
            warning.push_str(&crate::scanner::results::failed_phase_warning(
                &failed.phase,
                &failed.error,
            ));
            warning
        });
        let endpoints = self
            .failed_endpoints
            .iter()
            .map(|failed| format!("{}: scan failed ({})", failed.endpoint, failed.error));
        phases.chain(endpoints).collect()
    }
}

/// Scan status enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    /// Scan is queued waiting for execution
    Queued,

    /// Scan is currently running
    Running,

    /// Scan completed successfully
    Completed,

    /// Scan failed with error
    Failed,

    /// Scan was cancelled
    Cancelled,
}

/// Health check response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    /// Service status
    pub status: String,

    /// Service version
    pub version: String,

    /// Uptime in seconds
    pub uptime_seconds: u64,

    /// Database status: `connected`, `not_configured`, or `unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,

    /// Job queue status: `connected` or `unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
}

/// Statistics response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StatsResponse {
    /// Scans in the job store, in any status. The scan figures count the
    /// jobs the store holds (finished ones until `job_retention_seconds`
    /// ends), whichever API node or worker ran them
    pub total_scans: u64,

    /// Completed scans in the job store
    pub completed_scans: u64,

    /// Failed scans in the job store, dead-lettered ones included
    pub failed_scans: u64,

    /// Average run time of the completed scans in the job store, in seconds
    pub avg_scan_duration_seconds: f64,

    /// Scans in the job store queued in the last 24 hours
    pub scans_last_24h: u64,

    /// Scans in the job store queued in the last 7 days
    pub scans_last_7d: u64,

    /// Most scanned domains (top 10)
    pub top_domains: Vec<DomainStats>,

    /// Requests served by this API process
    pub api_usage: ApiUsageStats,
}

/// Domain statistics
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DomainStats {
    /// Domain name
    pub domain: String,

    /// Number of scans
    pub scan_count: u64,

    /// Last scan time
    pub last_scan: DateTime<Utc>,
}

/// API usage statistics
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiUsageStats {
    /// Requests in last hour
    pub requests_last_hour: u64,

    /// Requests in last day
    pub requests_last_day: u64,

    /// Average response time in milliseconds
    pub avg_response_time_ms: f64,
}

/// Certificate list response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CertificateListResponse {
    /// Total count of certificates
    pub total: usize,

    /// Current page offset
    pub offset: usize,

    /// Page size limit
    pub limit: usize,

    /// Certificate summaries
    pub certificates: Vec<CertificateSummary>,
}

/// Certificate summary
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CertificateSummary {
    /// SHA-256 fingerprint
    pub fingerprint: String,

    /// Subject common name
    pub common_name: String,

    /// Subject alternative names
    pub san: Vec<String>,

    /// Issuer
    pub issuer: String,

    /// Valid from
    pub valid_from: DateTime<Utc>,

    /// Valid until
    pub valid_until: DateTime<Utc>,

    /// Days until expiry
    pub days_until_expiry: i64,

    /// Certificate is expired
    pub is_expired: bool,

    /// Certificate is expiring soon (< 30 days)
    pub is_expiring_soon: bool,

    /// Associated hostnames
    pub hostnames: Vec<String>,

    /// Endpoints of multi-IP and MX scans that served this certificate: IP
    /// addresses, MX host names, and `host (address)` for one address of a
    /// multi-IP MX host. Empty when only single-address scans saw it.
    #[serde(default)]
    pub endpoints: Vec<String>,
}

/// Policy response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PolicyResponse {
    /// Policy ID
    pub id: String,

    /// Policy name
    pub name: String,

    /// Description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Rules in YAML format
    pub rules: String,

    /// Enabled status
    pub enabled: bool,

    /// Created timestamp
    pub created_at: DateTime<Utc>,

    /// Updated timestamp
    pub updated_at: DateTime<Utc>,
}

/// Policy evaluation result
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PolicyEvaluationResponse {
    /// Policy ID
    pub policy_id: String,

    /// Policy name
    pub policy_name: String,

    /// Target evaluated
    pub target: String,

    /// Overall compliance status
    pub compliant: bool,

    /// Individual check results
    pub checks: Vec<PolicyCheckResult>,

    /// Evaluation timestamp
    pub evaluated_at: DateTime<Utc>,

    /// Scan used for evaluation
    pub scan_id: String,

    /// Whether the scan the policy judged left part of the target out: a
    /// phase that could not complete, or an address or MX host that could
    /// not be scanned (`failed_phases`, `failed_endpoints`). `compliant`
    /// judges what the scan measured; the CLI exits 1 for the same scan
    pub incomplete: bool,

    /// The phases of the scan that could not complete
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_phases: Vec<ScanPhaseFailure>,

    /// The addresses or MX hosts the scan could not scan
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_endpoints: Vec<ScanEndpointFailure>,
}

/// Individual policy check result
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PolicyCheckResult {
    /// Check name
    pub check: String,

    /// Check passed
    pub passed: bool,

    /// Severity level
    pub severity: String,

    /// Failure message if not passed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,

    /// Expected value
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,

    /// Actual value
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
}

/// Scan history response
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanHistoryResponse {
    /// Domain
    pub domain: String,

    /// Port
    pub port: u16,

    /// Total scans in history
    pub total_scans: usize,

    /// Historical scan records
    pub scans: Vec<ScanHistoryItem>,
}

/// Individual scan history item
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanHistoryItem {
    /// Scan ID
    pub scan_id: u64,

    /// Scan timestamp
    pub timestamp: DateTime<Utc>,

    /// Overall grade
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grade: Option<String>,

    /// Overall score
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,

    /// Scan duration in milliseconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// WebSocket progress message
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProgressMessage {
    /// Message type
    pub msg_type: String,

    /// Scan ID
    pub scan_id: String,

    /// Progress percentage (0-100)
    pub progress: u8,

    /// Current stage
    pub stage: String,

    /// Stage details
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,

    /// When a scan waiting out its retry backoff may start its next attempt
    /// (`retrying` messages only), as `retry_at` in `GET /api/v1/scan/{id}`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<DateTime<Utc>>,

    /// Whether the completed scan's results leave part of the scan out
    /// (`completed` messages only), as `incomplete` in
    /// `GET /api/v1/scan/{id}`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<bool>,

    /// The phases that could not complete (`completed` messages only)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_phases: Vec<ScanPhaseFailure>,

    /// The addresses or MX hosts that could not be scanned (`completed`
    /// messages only)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_endpoints: Vec<ScanEndpointFailure>,

    /// Timestamp
    pub timestamp: DateTime<Utc>,
}

impl ProgressMessage {
    /// Create a new progress message
    pub fn new(scan_id: impl Into<String>, progress: u8, stage: impl Into<String>) -> Self {
        Self {
            msg_type: "progress".to_string(),
            scan_id: scan_id.into(),
            progress,
            stage: stage.into(),
            details: None,
            retry_at: None,
            incomplete: None,
            failed_phases: Vec::new(),
            failed_endpoints: Vec::new(),
            timestamp: Utc::now(),
        }
    }

    /// Create a completion message
    pub fn completed(scan_id: impl Into<String>) -> Self {
        Self {
            msg_type: "completed".to_string(),
            scan_id: scan_id.into(),
            progress: 100,
            stage: "completed".to_string(),
            details: None,
            retry_at: None,
            incomplete: None,
            failed_phases: Vec::new(),
            failed_endpoints: Vec::new(),
            timestamp: Utc::now(),
        }
    }

    /// The completion message of a scan, with what its results leave out
    /// (none for a job completed before this was recorded)
    pub fn completed_with(
        scan_id: impl Into<String>,
        completeness: Option<&ScanCompleteness>,
    ) -> Self {
        let mut message = Self::completed(scan_id);
        if let Some(completeness) = completeness {
            message.incomplete = Some(completeness.incomplete);
            message.failed_phases = completeness.failed_phases.clone();
            message.failed_endpoints = completeness.failed_endpoints.clone();
        }
        message
    }

    /// Create a failure message
    pub fn failed(scan_id: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            msg_type: "failed".to_string(),
            scan_id: scan_id.into(),
            progress: 0,
            stage: "failed".to_string(),
            details: Some(error.into()),
            retry_at: None,
            incomplete: None,
            failed_phases: Vec::new(),
            failed_endpoints: Vec::new(),
            timestamp: Utc::now(),
        }
    }

    /// Create the message of a failed attempt returned to the queue, whose
    /// next attempt starts no earlier than `retry_at`
    pub fn retrying(
        scan_id: impl Into<String>,
        error: impl Into<String>,
        retry_at: DateTime<Utc>,
    ) -> Self {
        Self {
            msg_type: "progress".to_string(),
            scan_id: scan_id.into(),
            progress: 0,
            stage: "retrying".to_string(),
            details: Some(error.into()),
            retry_at: Some(retry_at),
            incomplete: None,
            failed_phases: Vec::new(),
            failed_endpoints: Vec::new(),
            timestamp: Utc::now(),
        }
    }

    /// Create a cancellation message
    pub fn cancelled(scan_id: impl Into<String>, progress: u8) -> Self {
        Self {
            msg_type: "cancelled".to_string(),
            scan_id: scan_id.into(),
            progress,
            stage: "cancelled".to_string(),
            details: None,
            retry_at: None,
            incomplete: None,
            failed_phases: Vec::new(),
            failed_endpoints: Vec::new(),
            timestamp: Utc::now(),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_status_serialization_lowercase() {
        let status = ScanStatus::Queued;
        let json = serde_json::to_string(&status).expect("test assertion should succeed");
        assert_eq!(json, "\"queued\"");
    }

    #[test]
    fn completion_without_recorded_completeness_carries_no_gaps() {
        let message = ProgressMessage::completed_with("scan-1", None);
        assert_eq!(message.msg_type, "completed");
        assert_eq!(message.incomplete, None);
        assert!(message.failed_phases.is_empty());
        assert!(message.failed_endpoints.is_empty());
    }

    #[test]
    fn test_progress_message_helpers() {
        let msg = ProgressMessage::new("scan1", 10, "starting");
        assert_eq!(msg.msg_type, "progress");
        assert_eq!(msg.scan_id, "scan1");
        assert_eq!(msg.progress, 10);
        assert_eq!(msg.stage, "starting");

        let done = ProgressMessage::completed("scan2");
        assert_eq!(done.msg_type, "completed");
        assert_eq!(done.progress, 100);

        let failed = ProgressMessage::failed("scan3", "boom");
        assert_eq!(failed.msg_type, "failed");
        assert_eq!(failed.progress, 0);
        assert_eq!(failed.details.as_deref(), Some("boom"));

        let cancelled = ProgressMessage::cancelled("scan4", 42);
        assert_eq!(cancelled.msg_type, "cancelled");
        assert_eq!(cancelled.progress, 42);
        assert_eq!(cancelled.stage, "cancelled");

        let retry_at = Utc::now() + chrono::Duration::seconds(10);
        let retrying = ProgressMessage::retrying("scan5", "connection refused", retry_at);
        assert_eq!(retrying.msg_type, "progress");
        assert_eq!(retrying.stage, "retrying");
        assert_eq!(retrying.details.as_deref(), Some("connection refused"));
        let json = serde_json::to_value(&retrying).expect("test assertion should succeed");
        assert_eq!(json["retry_at"], serde_json::json!(retry_at));
        let plain = serde_json::to_value(&msg).expect("test assertion should succeed");
        assert!(plain.get("retry_at").is_none());
    }

    #[test]
    fn test_health_response_roundtrip() {
        let resp = HealthResponse {
            status: "ok".to_string(),
            version: "0.1.0".to_string(),
            uptime_seconds: 10,
            database: Some("connected".to_string()),
            queue: Some("connected".to_string()),
        };

        let json = serde_json::to_string(&resp).expect("serialize");
        let decoded: HealthResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.status, "ok");
        assert_eq!(decoded.database.as_deref(), Some("connected"));
        assert_eq!(decoded.queue.as_deref(), Some("connected"));
    }

    #[test]
    fn test_stats_response_roundtrip() {
        let resp = StatsResponse {
            total_scans: 10,
            completed_scans: 8,
            failed_scans: 2,
            avg_scan_duration_seconds: 1.5,
            scans_last_24h: 4,
            scans_last_7d: 9,
            top_domains: Vec::new(),
            api_usage: ApiUsageStats {
                requests_last_hour: 3,
                requests_last_day: 25,
                avg_response_time_ms: 120.0,
            },
        };

        let json = serde_json::to_string(&resp).expect("serialize");
        let decoded: StatsResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.total_scans, 10);
        assert_eq!(decoded.api_usage.requests_last_day, 25);
    }

    #[test]
    fn test_scan_status_deserialization() {
        let status: ScanStatus =
            serde_json::from_str("\"completed\"").expect("test assertion should succeed");
        assert_eq!(status, ScanStatus::Completed);
    }
}
