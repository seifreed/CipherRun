use crate::api::adapters::map_scan_error;
use crate::api::models::error::ApiError;
use crate::api::models::response::ScanCompleteness;
use crate::api::presenters::target_input::full_scan_request_from_target;
use crate::application::ports::ScannerPort;
use crate::application::use_cases::EvaluateCompliance;
use crate::application::{ComplianceEvaluatorPort, ComplianceFrameworkSource, ScanAssessment};
use crate::compliance::ComplianceFramework;

/// Load a compliance framework by ID, mapping errors to ApiError.
pub fn load_framework(
    source: &dyn ComplianceFrameworkSource,
    framework_id: &str,
) -> Result<ComplianceFramework, ApiError> {
    source.load_framework(framework_id).map_err(|e| {
        if e.to_string().contains("Unknown framework") {
            ApiError::NotFound(format!("Unknown compliance framework: {}", framework_id))
        } else {
            ApiError::internal_with_diagnostic("load_compliance_framework", e.observability_code())
        }
    })
}

/// Run a full compliance check using the default scanner and evaluator implementations.
pub async fn run_compliance_check_with_defaults(
    framework: &ComplianceFramework,
    target: &str,
    allowed_cidrs: &[ipnetwork::IpNetwork],
) -> Result<(ScanCompleteness, crate::compliance::ComplianceReport), ApiError> {
    let scanner = crate::scanner::DefaultScannerPort;
    let evaluator = crate::compliance::engine::DefaultComplianceEvaluator;
    run_compliance_check(&scanner, &evaluator, framework, target, allowed_cidrs).await
}

/// Run a full compliance check: scan target, then evaluate against framework.
/// Returns what the scan left out (a phase that could not complete, an
/// address or MX host it could not scan) with the report, so the response
/// says when the verdict judges an incomplete scan.
///
/// `allowed_cidrs` is the administrator's `worker_allowed_cidrs` scope, so a
/// compliance scan reaches the same private networks as a queued scan.
pub async fn run_compliance_check(
    scanner: &dyn ScannerPort,
    evaluator: &dyn ComplianceEvaluatorPort,
    framework: &ComplianceFramework,
    target: &str,
    allowed_cidrs: &[ipnetwork::IpNetwork],
) -> Result<(ScanCompleteness, crate::compliance::ComplianceReport), ApiError> {
    let request = full_scan_request_from_target(target, allowed_cidrs)?;

    let scan_results = scanner
        .scan(request)
        .await
        .map_err(|error| map_scan_error("scan_for_compliance", error))?;

    let assessment = ScanAssessment::from_scan_results(&scan_results);
    let report =
        EvaluateCompliance::execute(evaluator, framework, &assessment).map_err(|error| {
            ApiError::internal_with_diagnostic("evaluate_compliance", error.observability_code())
        })?;

    Ok((ScanCompleteness::of(&scan_results), report))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use parking_lot::Mutex;
    use std::sync::Arc;

    struct RecordingScanner {
        captured: Arc<Mutex<Vec<crate::application::ScanRequest>>>,
    }

    #[async_trait]
    impl ScannerPort for RecordingScanner {
        async fn scan(
            &self,
            request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            self.captured.lock().push(request.clone());
            Ok(crate::scanner::ScanResults {
                target: request.target.clone().unwrap_or_default(),
                ..Default::default()
            })
        }
    }

    struct PassThroughEvaluator;

    impl ComplianceEvaluatorPort for PassThroughEvaluator {
        fn evaluate(
            &self,
            framework: &ComplianceFramework,
            assessment: &ScanAssessment,
        ) -> crate::Result<crate::compliance::ComplianceReport> {
            Ok(crate::compliance::ComplianceReport::new(
                framework,
                assessment.target.clone(),
            ))
        }
    }

    struct FailingFrameworkSource(&'static str);

    impl ComplianceFrameworkSource for FailingFrameworkSource {
        fn load_framework(&self, _framework_id: &str) -> crate::Result<ComplianceFramework> {
            Err(crate::TlsError::Other(self.0.to_string()))
        }
    }

    struct FailingScanner;

    #[async_trait]
    impl ScannerPort for FailingScanner {
        async fn scan(
            &self,
            _request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            Err(crate::TlsError::Other("scanner failed".to_string()))
        }
    }

    struct RefusingScanner;

    #[async_trait]
    impl ScannerPort for RefusingScanner {
        async fn scan(
            &self,
            _request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            Err(crate::TlsError::InvalidInput {
                message: "Resolved target uses private/reserved address ::1".to_string(),
            })
        }
    }

    struct FailingEvaluator;

    impl ComplianceEvaluatorPort for FailingEvaluator {
        fn evaluate(
            &self,
            _framework: &ComplianceFramework,
            _assessment: &ScanAssessment,
        ) -> crate::Result<crate::compliance::ComplianceReport> {
            Err(crate::TlsError::Other("evaluator failed".to_string()))
        }
    }

    fn test_framework() -> ComplianceFramework {
        ComplianceFramework {
            id: "test".to_string(),
            name: "Test Framework".to_string(),
            version: "1.0".to_string(),
            description: "Test framework".to_string(),
            organization: "Test Org".to_string(),
            effective_date: None,
            requirements: Vec::new(),
        }
    }

    #[tokio::test]
    async fn run_compliance_check_uses_full_scan_request() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let scanner = RecordingScanner {
            captured: captured.clone(),
        };
        let evaluator = PassThroughEvaluator;

        let (completeness, report) = run_compliance_check(
            &scanner,
            &evaluator,
            &test_framework(),
            "example.com:8443",
            &["10.0.0.0/8".parse().unwrap()],
        )
        .await
        .expect("compliance check should succeed");

        let captured = captured.lock();
        assert_eq!(captured.len(), 1);
        let request = &captured[0];
        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert!(request.scan.scope.full);
        assert!(request.scan.proto.enabled);
        assert!(request.scan.ciphers.each_cipher);
        assert!(request.scan.vulns.vulnerabilities);
        assert!(request.scan.certs.analyze_certificates);
        assert!(request.should_run_http_headers_phase());
        assert!(request.fingerprint.client_simulation);
        assert_eq!(
            request.network.allow_cidrs,
            vec!["10.0.0.0/8".parse::<ipnetwork::IpNetwork>().unwrap()]
        );
        assert_eq!(report.target, "example.com:8443");
        assert!(!completeness.incomplete);
    }

    struct IncompleteScanner;

    #[async_trait]
    impl ScannerPort for IncompleteScanner {
        async fn scan(
            &self,
            request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            let mut results = crate::scanner::ScanResults {
                target: request.target.clone().unwrap_or_default(),
                ..Default::default()
            };
            results.add_failed_phase("Analyzing Certificate", "handshake failed");
            Ok(results)
        }
    }

    #[tokio::test]
    async fn run_compliance_check_reports_what_an_incomplete_scan_left_out() {
        let (completeness, _report) = run_compliance_check(
            &IncompleteScanner,
            &PassThroughEvaluator,
            &test_framework(),
            "example.com:443",
            &[],
        )
        .await
        .expect("compliance check should succeed");

        assert!(completeness.incomplete);
        assert_eq!(completeness.failed_phases[0].phase, "Analyzing Certificate");
    }

    #[tokio::test]
    async fn run_compliance_check_admits_private_ip_inside_allowed_cidrs() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let scanner = RecordingScanner {
            captured: captured.clone(),
        };

        run_compliance_check(
            &scanner,
            &PassThroughEvaluator,
            &test_framework(),
            "127.0.0.1:8443",
            &["127.0.0.0/8".parse().unwrap()],
        )
        .await
        .expect("loopback inside the allowed scope should be scanned");

        assert_eq!(captured.lock()[0].target.as_deref(), Some("127.0.0.1:8443"));
    }

    #[tokio::test]
    async fn run_compliance_check_rejects_private_target() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let scanner = RecordingScanner {
            captured: captured.clone(),
        };
        let evaluator = PassThroughEvaluator;

        let err = run_compliance_check(
            &scanner,
            &evaluator,
            &test_framework(),
            "127.0.0.1:443",
            &[],
        )
        .await
        .expect_err("private target should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
        assert!(captured.lock().is_empty());
    }

    #[test]
    fn load_framework_maps_unknown_and_unexpected_errors() {
        let unknown = load_framework(&FailingFrameworkSource("Unknown framework"), "missing")
            .expect_err("unknown framework should be reported");
        assert!(matches!(unknown, ApiError::NotFound(_)));

        let failure = load_framework(&FailingFrameworkSource("storage failed"), "test")
            .expect_err("unexpected source error should be reported");
        assert!(matches!(failure, ApiError::Internal(_)));
    }

    #[tokio::test]
    async fn target_refused_by_the_scanner_is_a_bad_request() {
        // A hostname that resolves to a private address passes the submit-time
        // check and is refused only by the scanner: that is the caller's
        // error, as for policy evaluation, not a 500.
        let error = run_compliance_check(
            &RefusingScanner,
            &PassThroughEvaluator,
            &test_framework(),
            "example.com:443",
            &[],
        )
        .await
        .expect_err("refused target should be reported");

        match error {
            ApiError::BadRequest(message) => assert!(message.contains("private")),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn maps_scanner_and_evaluator_failures_to_internal_errors() {
        let scanner_error = run_compliance_check(
            &FailingScanner,
            &PassThroughEvaluator,
            &test_framework(),
            "example.com:443",
            &[],
        )
        .await
        .expect_err("scanner failure should be reported");
        assert!(matches!(scanner_error, ApiError::Internal(_)));

        let captured = Arc::new(Mutex::new(Vec::new()));
        let evaluator_error = run_compliance_check(
            &RecordingScanner { captured },
            &FailingEvaluator,
            &test_framework(),
            "example.com:443",
            &[],
        )
        .await
        .expect_err("evaluator failure should be reported");
        assert!(matches!(evaluator_error, ApiError::Internal(_)));
    }
}
