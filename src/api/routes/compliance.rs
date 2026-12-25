// Compliance Routes

use crate::api::extract::{Path, Query};
use crate::api::models::response::{ScanCompleteness, ScanEndpointFailure, ScanPhaseFailure};
use crate::api::{
    adapters::compliance as compliance_adapter,
    models::error::{ApiError, ApiErrorResponse},
    presenters::compliance::present_compliance_report,
    state::AppState,
};
use crate::compliance::{BuiltinFrameworkSource, ComplianceFramework, ComplianceReport, Reporter};
use axum::{
    Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

/// Compliance check query parameters
#[derive(Debug, Deserialize, utoipa::IntoParams, ToSchema)]
pub struct ComplianceQuery {
    /// Target to check (hostname:port)
    #[serde(default)]
    pub target: Option<String>,

    /// Output format (json, terminal, csv)
    #[serde(default = "default_format")]
    pub format: String,

    /// Include detailed requirement information
    #[serde(default)]
    pub detailed: bool,
}

fn default_format() -> String {
    "json".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComplianceResponseFormat {
    Json,
    Terminal,
    Csv,
}

impl ComplianceResponseFormat {
    fn parse(value: &str) -> Result<Self, ApiError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "terminal" => Ok(Self::Terminal),
            "csv" => Ok(Self::Csv),
            other => Err(ApiError::BadRequest(format!(
                "Unsupported compliance format '{}'. Supported formats: json, terminal, csv",
                other
            ))),
        }
    }

    fn render(
        self,
        framework: &ComplianceFramework,
        report: &ComplianceReport,
        completeness: &ScanCompleteness,
        detailed: bool,
    ) -> Response {
        match self {
            Self::Json => Json(present_compliance_report(
                framework,
                report,
                completeness,
                detailed,
            ))
            .into_response(),
            Self::Terminal => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                terminal_report(report, completeness),
            )
                .into_response(),
            Self::Csv => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
                Reporter::to_csv_content(report),
            )
                .into_response(),
        }
    }
}

/// Compliance check response
/// The terminal report, preceded by what the scan left out when it is
/// incomplete, so the verdict is not read as covering the whole target.
fn terminal_report(report: &ComplianceReport, completeness: &ScanCompleteness) -> String {
    let mut text = String::new();
    if completeness.incomplete {
        text.push_str("Scan incomplete: the verdict judges only what the scan measured\n");
        for warning in completeness.warnings() {
            text.push_str(&format!("  - {warning}\n"));
        }
        text.push('\n');
    }
    text.push_str(&Reporter::to_terminal(report));
    text
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ComplianceCheckResponse {
    /// Scope limitation for external TLS posture checks
    pub disclaimer: String,

    /// Framework ID
    pub framework_id: String,

    /// Framework name
    pub framework_name: String,

    /// Framework version
    pub framework_version: String,

    /// Independently versioned CipherRun rule pack
    pub rule_pack_version: Option<String>,

    /// SHA-256 of the exact loaded rule pack YAML
    pub rule_pack_sha256: Option<String>,

    /// Primary publication version mapped by this pack
    pub source_version: Option<String>,

    /// Primary publication URL mapped by this pack
    pub source_url: Option<String>,

    /// Target evaluated
    pub target: String,

    /// Overall compliance status
    pub status: String,

    /// Compliance summary
    pub summary: ComplianceSummary,

    /// Detailed requirement results
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Vec<RequirementResult>>,

    /// Evaluation timestamp
    pub evaluated_at: String,

    /// Whether the scan the framework judged left part of the target out: a
    /// phase that could not complete, or an address or MX host that could
    /// not be scanned (`failed_phases`, `failed_endpoints`). `status`
    /// judges what the scan measured; the CLI exits 1 for the same scan
    pub incomplete: bool,

    /// The phases of the scan that could not complete
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_phases: Vec<ScanPhaseFailure>,

    /// The addresses or MX hosts the scan could not scan
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_endpoints: Vec<ScanEndpointFailure>,
}

/// Compliance summary
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ComplianceSummary {
    /// Total requirements
    pub total: usize,

    /// Passed requirements
    pub passed: usize,

    /// Failed requirements
    pub failed: usize,

    /// Warnings
    pub warnings: usize,

    /// Compliance percentage
    pub compliance_percentage: f64,
}

/// Individual requirement result
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RequirementResult {
    /// Requirement ID
    pub id: String,

    /// Requirement name
    pub name: String,

    /// Category
    pub category: String,

    /// Status (pass, fail, warning)
    pub status: String,

    /// Severity
    pub severity: String,

    /// Number of violations
    pub violation_count: usize,

    /// Violation details
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violations: Option<Vec<ViolationDetail>>,

    /// Remediation guidance
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Violation detail
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ViolationDetail {
    /// Rule type that was violated
    pub rule_type: String,

    /// Violation message
    pub message: String,

    /// Evidence
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// Check compliance
///
/// Runs a compliance check against a specific framework
#[utoipa::path(
    get,
    path = "/api/v1/compliance/{framework}",
    tag = "compliance",
    params(
        ("framework" = String, Path, description = "Compliance framework (pci-dss-v4, nist-sp800-52r2, etc.)"),
        ComplianceQuery
    ),
    responses(
        (status = 200, description = "Compliance report", content(
            (ComplianceCheckResponse = "application/json"),
            (String = "text/plain"),
            (String = "text/csv")
        )),
        (status = 400, description = "Invalid framework or target", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks User permission", body = ApiErrorResponse),
        (status = 404, description = "Framework not found", body = ApiErrorResponse),
        (status = 500, description = "The scan of the target failed for a reason other than the target itself, or the report could not be built (error code `INTERNAL_ERROR`)", body = ApiErrorResponse),
        (status = 502, description = "The target could not be resolved (error code `TARGET_DNS_FAILED`), refused the connection (`TARGET_UNREACHABLE`) or did not complete the TLS handshake (`TARGET_HANDSHAKE_FAILED`)", body = ApiErrorResponse),
        (status = 504, description = "The target did not answer in time (error code `TARGET_TIMEOUT`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
pub async fn check_compliance(
    State(_state): State<Arc<AppState>>,
    Path(framework_id): Path<String>,
    Query(query): Query<ComplianceQuery>,
) -> Result<Response, ApiError> {
    check_compliance_with_runner(
        State(_state),
        Path(framework_id),
        Query(query),
        &DefaultComplianceRunner,
    )
    .await
}

#[async_trait::async_trait]
trait ComplianceRunner: Send + Sync {
    async fn run(
        &self,
        framework: &ComplianceFramework,
        target: &str,
        allowed_cidrs: &[ipnetwork::IpNetwork],
    ) -> Result<(ScanCompleteness, ComplianceReport), ApiError>;
}

struct DefaultComplianceRunner;

#[async_trait::async_trait]
impl ComplianceRunner for DefaultComplianceRunner {
    async fn run(
        &self,
        framework: &ComplianceFramework,
        target: &str,
        allowed_cidrs: &[ipnetwork::IpNetwork],
    ) -> Result<(ScanCompleteness, ComplianceReport), ApiError> {
        compliance_adapter::run_compliance_check_with_defaults(framework, target, allowed_cidrs)
            .await
    }
}

async fn check_compliance_with_runner(
    State(state): State<Arc<AppState>>,
    Path(framework_id): Path<String>,
    Query(query): Query<ComplianceQuery>,
    runner: &dyn ComplianceRunner,
) -> Result<Response, ApiError> {
    // Validate target is provided
    let target = query
        .target
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("Target parameter is required".to_string()))?;
    let format = ComplianceResponseFormat::parse(&query.format)?;

    // Load compliance framework via adapter
    let framework = compliance_adapter::load_framework(&BuiltinFrameworkSource, &framework_id)?;

    // Run scan and evaluate compliance via adapter
    let (completeness, report) = runner
        .run(&framework, target, &state.config.worker_allowed_cidrs)
        .await?;

    Ok(format.render(&framework, &report, &completeness, query.detailed))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::extract::{Path, Query};
    use crate::api::test_support::build_test_state;
    use crate::compliance::{
        ComplianceFramework, ComplianceReport, RequirementResult as ComplianceRequirementResult,
        RequirementStatus, Severity, Violation,
    };
    use axum::body::to_bytes;
    use axum::extract::State;

    fn test_framework() -> ComplianceFramework {
        ComplianceFramework {
            id: "pci-dss-v4".to_string(),
            name: "PCI DSS".to_string(),
            version: "4.0".to_string(),
            description: String::new(),
            organization: String::new(),
            effective_date: None,
            requirements: Vec::new(),
        }
    }

    fn test_report() -> ComplianceReport {
        let framework = test_framework();
        let mut report = ComplianceReport::new(&framework, "example.com:443".to_string());
        report.add_requirement_result(ComplianceRequirementResult {
            requirement_id: "REQ-1".to_string(),
            name: "Strong TLS".to_string(),
            description: String::new(),
            category: "protocols".to_string(),
            severity: Severity::High,
            status: RequirementStatus::Fail,
            violations: vec![Violation {
                violation_type: "protocol".to_string(),
                description: "TLS 1.0 enabled".to_string(),
                evidence: "tls1.0".to_string(),
                severity: Severity::High,
            }],
            remediation: "Disable TLS 1.0".to_string(),
        });
        report.finalize();
        report
    }

    struct SuccessfulComplianceRunner(Vec<ipnetwork::IpNetwork>);

    #[async_trait::async_trait]
    impl ComplianceRunner for SuccessfulComplianceRunner {
        async fn run(
            &self,
            _framework: &ComplianceFramework,
            target: &str,
            allowed_cidrs: &[ipnetwork::IpNetwork],
        ) -> Result<(ScanCompleteness, ComplianceReport), ApiError> {
            assert_eq!(allowed_cidrs, self.0.as_slice());
            let mut report = test_report();
            report.target = target.to_string();
            Ok((ScanCompleteness::default(), report))
        }
    }

    #[tokio::test]
    async fn test_check_compliance_missing_target() {
        let state = build_test_state();
        let query = ComplianceQuery {
            target: None,
            format: "json".to_string(),
            detailed: false,
        };

        let err = check_compliance(State(state), Path("pci-dss-v4".to_string()), Query(query))
            .await
            .expect_err("missing target should error");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_check_compliance_unknown_framework() {
        let state = build_test_state();
        let query = ComplianceQuery {
            target: Some("example.com:443".to_string()),
            format: "json".to_string(),
            detailed: false,
        };

        let err = check_compliance(
            State(state),
            Path("unknown-framework".to_string()),
            Query(query),
        )
        .await
        .expect_err("unknown framework should error");

        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_check_compliance_invalid_format() {
        let state = build_test_state();
        let query = ComplianceQuery {
            target: Some("example.com:443".to_string()),
            format: "yaml".to_string(),
            detailed: false,
        };

        let err = check_compliance(State(state), Path("pci-dss-v4".to_string()), Query(query))
            .await
            .expect_err("invalid format should error");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_check_compliance_rejects_private_target() {
        let state = build_test_state();
        let query = ComplianceQuery {
            target: Some("127.0.0.1:443".to_string()),
            format: "json".to_string(),
            detailed: false,
        };

        let err = check_compliance(State(state), Path("pci-dss-v4".to_string()), Query(query))
            .await
            .expect_err("private target should error");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_check_compliance_success_renders_the_report() {
        let runner = SuccessfulComplianceRunner(Vec::new());
        let response = check_compliance_with_runner(
            State(build_test_state()),
            Path("pci-dss-v4".to_string()),
            Query(ComplianceQuery {
                target: Some("example.com:443".to_string()),
                format: "json".to_string(),
                detailed: false,
            }),
            &runner,
        )
        .await
        .expect("compliance report should render");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should read");
        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("body should be valid json");
        assert_eq!(json["framework_id"], "pci-dss-v4");
        assert_eq!(json["target"], "example.com:443");
    }

    struct IncompleteComplianceRunner;

    #[async_trait::async_trait]
    impl ComplianceRunner for IncompleteComplianceRunner {
        async fn run(
            &self,
            _framework: &ComplianceFramework,
            target: &str,
            _allowed_cidrs: &[ipnetwork::IpNetwork],
        ) -> Result<(ScanCompleteness, ComplianceReport), ApiError> {
            let mut report = test_report();
            report.target = target.to_string();
            let completeness = ScanCompleteness {
                incomplete: true,
                failed_phases: vec![ScanPhaseFailure {
                    phase: "Probes while the server blocked this client".to_string(),
                    error: "turned 3 probe(s) away".to_string(),
                    location: vec!["192.0.2.1".to_string()],
                }],
                failed_endpoints: vec![ScanEndpointFailure {
                    endpoint: "192.0.2.2".to_string(),
                    error: "connection refused".to_string(),
                }],
            };
            Ok((completeness, report))
        }
    }

    async fn compliance_body(format: &str, runner: &dyn ComplianceRunner) -> String {
        let response = check_compliance_with_runner(
            State(build_test_state()),
            Path("pci-dss-v4".to_string()),
            Query(ComplianceQuery {
                target: Some("example.com:443".to_string()),
                format: format.to_string(),
                detailed: false,
            }),
            runner,
        )
        .await
        .expect("compliance report should render");
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should read");
        String::from_utf8(body.to_vec()).expect("body should be UTF-8")
    }

    #[tokio::test]
    async fn test_check_compliance_says_whether_the_scan_was_incomplete() {
        let json: serde_json::Value =
            serde_json::from_str(&compliance_body("json", &IncompleteComplianceRunner).await)
                .unwrap();
        assert_eq!(json["incomplete"], true);
        assert_eq!(
            json["failed_phases"][0]["phase"],
            "Probes while the server blocked this client"
        );
        assert_eq!(json["failed_endpoints"][0]["endpoint"], "192.0.2.2");
        let text = compliance_body("terminal", &IncompleteComplianceRunner).await;
        assert!(
            text.starts_with(
                "Scan incomplete: the verdict judges only what the scan measured\n  - 192.0.2.1: Probes while the server blocked this client could not complete: turned 3 probe(s) away\n  - 192.0.2.2: scan failed (connection refused)\n\n"
            ),
            "{text}"
        );

        let complete = SuccessfulComplianceRunner(Vec::new());
        let json: serde_json::Value =
            serde_json::from_str(&compliance_body("json", &complete).await).unwrap();
        assert_eq!(json["incomplete"], false);
        assert!(json.get("failed_phases").is_none());
        assert!(json.get("failed_endpoints").is_none());
        let text = compliance_body("terminal", &complete).await;
        assert!(!text.contains("Scan incomplete"), "{text}");
    }

    #[tokio::test]
    async fn test_check_compliance_scans_within_the_worker_cidr_scope() {
        let allowed: Vec<ipnetwork::IpNetwork> = vec!["10.20.0.0/16".parse().unwrap()];
        let base = Arc::try_unwrap(build_test_state())
            .unwrap_or_else(|_| panic!("fresh state has one owner"));
        let config = crate::api::config::ApiConfig {
            worker_allowed_cidrs: allowed.clone(),
            ..crate::api::config::ApiConfig::default()
        };
        let state = Arc::new(AppState {
            config: Arc::new(config),
            ..base
        });

        let response = check_compliance_with_runner(
            State(state),
            Path("pci-dss-v4".to_string()),
            Query(ComplianceQuery {
                target: Some("internal.example.com:443".to_string()),
                format: "json".to_string(),
                detailed: false,
            }),
            &SuccessfulComplianceRunner(allowed),
        )
        .await
        .expect("compliance report should render");

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn test_default_format_is_json() {
        assert_eq!(default_format(), "json");
    }

    #[test]
    fn test_compliance_query_defaults() {
        let query: ComplianceQuery =
            serde_json::from_str("{}").expect("test assertion should succeed");
        assert!(query.target.is_none());
        assert_eq!(query.format, "json");
        assert!(!query.detailed);
    }

    #[test]
    fn test_parse_compliance_response_format() {
        assert_eq!(
            ComplianceResponseFormat::parse("json").expect("json should parse"),
            ComplianceResponseFormat::Json
        );
        assert_eq!(
            ComplianceResponseFormat::parse("TERMINAL").expect("terminal should parse"),
            ComplianceResponseFormat::Terminal
        );
        assert_eq!(
            ComplianceResponseFormat::parse(" csv ").expect("csv should parse"),
            ComplianceResponseFormat::Csv
        );
        assert!(matches!(
            ComplianceResponseFormat::parse("xml"),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn test_render_compliance_response_json() {
        let framework = test_framework();
        let report = test_report();

        let response = ComplianceResponseFormat::Json.render(
            &framework,
            &report,
            &ScanCompleteness::default(),
            true,
        );

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should read");
        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("body should be valid json");

        assert_eq!(content_type.as_deref(), Some("application/json"));
        assert_eq!(json["framework_id"], "pci-dss-v4");
        assert_eq!(json["target"], "example.com:443");
    }

    #[tokio::test]
    async fn test_render_compliance_response_terminal() {
        let framework = test_framework();
        let report = test_report();

        let response = ComplianceResponseFormat::Terminal.render(
            &framework,
            &report,
            &ScanCompleteness::default(),
            true,
        );

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should read");
        let text = String::from_utf8(body.to_vec()).expect("body should be utf-8");

        assert_eq!(content_type.as_deref(), Some("text/plain; charset=utf-8"));
        assert!(text.contains("Compliance Report"));
        assert!(text.contains("PCI DSS"));
    }

    #[tokio::test]
    async fn test_render_compliance_response_csv() {
        let framework = test_framework();
        let report = test_report();

        let response = ComplianceResponseFormat::Csv.render(
            &framework,
            &report,
            &ScanCompleteness::default(),
            true,
        );

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should read");
        let csv = String::from_utf8(body.to_vec()).expect("body should be utf-8");

        assert_eq!(content_type.as_deref(), Some("text/csv; charset=utf-8"));
        assert!(csv.contains("Requirement ID,Name,Category,Severity,Status,Violations,Evidence"));
        assert!(csv.contains("\"REQ-1\""));
    }
}
