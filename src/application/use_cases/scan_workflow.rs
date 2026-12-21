use crate::Result;
use crate::application::{
    ComplianceEvaluatorPort, ComplianceFrameworkSource, PolicyEvaluatorPort, PolicySource,
    ScanAssessment, ScanExecutionReport, ScanRequest, ScanResults, ScanResultsStoreFactory,
    ScannerPort, use_cases::*,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

/// Pure data describing what the workflow should do.
#[derive(Clone, Default)]
pub struct ScanWorkflowInput {
    pub request: ScanRequest,
    pub compliance_framework: Option<String>,
    pub policy_path: Option<PathBuf>,
    pub store_results: bool,
    pub database_config_path: Option<PathBuf>,
}

/// Injected service dependencies for executing the workflow.
pub struct ScanWorkflowServices {
    pub scanner_port: Arc<dyn ScannerPort>,
    pub compliance_framework_source: Option<Arc<dyn ComplianceFrameworkSource>>,
    pub compliance_evaluator: Option<Arc<dyn ComplianceEvaluatorPort>>,
    pub policy_source: Option<Arc<dyn PolicySource>>,
    pub policy_evaluator: Option<Arc<dyn PolicyEvaluatorPort>>,
    pub scan_results_store_factory: Option<Arc<dyn ScanResultsStoreFactory>>,
}

/// Application workflow for the single-target scan flow.
pub struct ScanWorkflow;

impl ScanWorkflow {
    fn compliance_source(
        services: &ScanWorkflowServices,
    ) -> Result<&dyn ComplianceFrameworkSource> {
        services
            .compliance_framework_source
            .as_deref()
            .ok_or_else(|| crate::TlsError::ConfigError {
                message: "Compliance framework source is required when compliance is requested"
                    .to_string(),
            })
    }

    fn policy_source(services: &ScanWorkflowServices) -> Result<&dyn PolicySource> {
        services
            .policy_source
            .as_deref()
            .ok_or_else(|| crate::TlsError::ConfigError {
                message: "Policy source is required when policy evaluation is requested"
                    .to_string(),
            })
    }

    fn compliance_evaluator(
        services: &ScanWorkflowServices,
    ) -> Result<&dyn ComplianceEvaluatorPort> {
        services
            .compliance_evaluator
            .as_deref()
            .ok_or_else(|| crate::TlsError::ConfigError {
                message: "Compliance evaluator is required when compliance is requested"
                    .to_string(),
            })
    }

    fn policy_evaluator(services: &ScanWorkflowServices) -> Result<&dyn PolicyEvaluatorPort> {
        services
            .policy_evaluator
            .as_deref()
            .ok_or_else(|| crate::TlsError::ConfigError {
                message: "Policy evaluator is required when policy evaluation is requested"
                    .to_string(),
            })
    }

    fn results_store_factory(
        services: &ScanWorkflowServices,
    ) -> Result<&dyn ScanResultsStoreFactory> {
        services
            .scan_results_store_factory
            .as_deref()
            .ok_or_else(|| crate::TlsError::ConfigError {
                message: "Scan results store factory is required when result storage is requested"
                    .to_string(),
            })
    }

    fn build_assessment(scan_results: &ScanResults) -> ScanAssessment {
        ScanAssessment::from_scan_results(scan_results)
    }

    pub async fn execute(
        input: ScanWorkflowInput,
        services: &ScanWorkflowServices,
    ) -> Result<ScanExecutionReport> {
        let started = Instant::now();
        let compliance_requested = input.compliance_framework.is_some();
        let policy_requested = input.policy_path.is_some();
        let persistence_requested = input.store_results;
        let result: Result<ScanExecutionReport> = async {
            if input.store_results && input.database_config_path.is_none() {
                return Err(crate::TlsError::ConfigError {
                    message: "store_results=true requires a database_config_path so results can be persisted"
                        .to_string(),
                });
            }

            // Load the requested framework and policy before scanning so a
            // missing or invalid file fails fast instead of after a full scan.
            let compliance = match input.compliance_framework.as_deref() {
                Some(framework_id) => Some((
                    Self::compliance_evaluator(services)?,
                    Self::compliance_source(services)?.load_framework(framework_id)?,
                )),
                None => None,
            };
            let policy = match input.policy_path.as_deref() {
                Some(policy_path) => Some((
                    Self::policy_evaluator(services)?,
                    Self::policy_source(services)?.load_policy(policy_path)?,
                )),
                None => None,
            };

            let request = input.request.clone();
            let scan_results = RunScan::execute(request, services.scanner_port.as_ref()).await?;
            let mut assessment = None;

            let compliance_report = match compliance {
                Some((evaluator, framework)) => {
                    let assessment =
                        assessment.get_or_insert_with(|| Self::build_assessment(&scan_results));
                    Some(EvaluateCompliance::execute(evaluator, &framework, assessment)?)
                }
                None => None,
            };

            let policy_result = match policy {
                Some((evaluator, policy)) => {
                    let assessment =
                        assessment.get_or_insert_with(|| Self::build_assessment(&scan_results));
                    Some(EvaluatePolicy::execute(evaluator, &policy, assessment)?)
                }
                None => None,
            };

            let stored_scan_id = match (input.store_results, input.database_config_path.as_deref())
            {
                (true, Some(config_path)) => Some(
                    StoreScanResults::execute_with_factory(
                        Self::results_store_factory(services)?,
                        config_path,
                        &scan_results,
                    )
                    .await?,
                ),
                _ => None,
            };

            Ok(ScanExecutionReport::new(
                scan_results,
                compliance_report,
                policy_result,
                stored_scan_id,
            ))
        }
        .await;

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok(_) => {
                #[rustfmt::skip]
                tracing::info!(event_name = "scan.workflow.finished", operation = "scan_workflow", compliance_requested, policy_requested, persistence_requested, duration_ms, outcome = "success", "Scan workflow finished");
            }
            Err(error)
                if matches!(
                    error.observability_code(),
                    "configuration_error" | "invalid_input"
                ) =>
            {
                #[rustfmt::skip]
                tracing::warn!(event_name = "scan.workflow.failed", operation = "scan_workflow", compliance_requested, policy_requested, persistence_requested, duration_ms, error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Scan workflow failed");
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::error!(event_name = "scan.workflow.failed", operation = "scan_workflow", compliance_requested, policy_requested, persistence_requested, duration_ms, error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Scan workflow failed");
            }
        }
        result
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::{
        ComplianceEvaluatorPort, ComplianceFrameworkSource, PolicyEvaluatorPort, PolicySource,
        ScanResults, ScannerPort,
    };
    use async_trait::async_trait;

    struct EmptyScanner;

    #[async_trait]
    impl ScannerPort for EmptyScanner {
        async fn scan(&self, _request: ScanRequest) -> Result<ScanResults> {
            Ok(ScanResults::default())
        }
    }

    struct ValidTargetScanner;

    #[async_trait]
    impl ScannerPort for ValidTargetScanner {
        async fn scan(&self, _request: ScanRequest) -> Result<ScanResults> {
            Ok(ScanResults {
                target: "example.com".to_string(),
                ..ScanResults::default()
            })
        }
    }

    struct FailingScanner;

    #[async_trait]
    impl ScannerPort for FailingScanner {
        async fn scan(&self, _request: ScanRequest) -> Result<ScanResults> {
            Err(crate::TlsError::InvalidInput {
                message: "invalid test target".to_string(),
            })
        }
    }

    struct UnexpectedFailingScanner;

    #[async_trait]
    impl ScannerPort for UnexpectedFailingScanner {
        async fn scan(&self, _request: ScanRequest) -> Result<ScanResults> {
            Err(crate::TlsError::Other(
                "sensitive scanner detail".to_string(),
            ))
        }
    }

    struct UnusedComplianceEvaluator;

    impl ComplianceEvaluatorPort for UnusedComplianceEvaluator {
        fn evaluate(
            &self,
            _framework: &crate::compliance::ComplianceFramework,
            _assessment: &ScanAssessment,
        ) -> Result<crate::compliance::ComplianceReport> {
            unreachable!("missing framework source should fail before evaluation")
        }
    }

    struct FixedStore;

    #[async_trait]
    impl crate::application::ScanResultsStore for FixedStore {
        async fn store_scan(&self, _scan: &crate::application::PersistedScan) -> Result<i64> {
            Ok(42)
        }
    }

    struct FixedStoreFactory;

    #[async_trait]
    impl ScanResultsStoreFactory for FixedStoreFactory {
        async fn open(
            &self,
            _config_path: &std::path::Path,
        ) -> Result<Box<dyn crate::application::ScanResultsStore>> {
            Ok(Box::new(FixedStore))
        }
    }

    struct UnusedPolicyEvaluator;

    impl crate::application::PolicyEvaluatorPort for UnusedPolicyEvaluator {
        fn evaluate(
            &self,
            _policy: &crate::policy::Policy,
            _assessment: &ScanAssessment,
        ) -> Result<crate::policy::PolicyResult> {
            unreachable!("missing policy source should fail before evaluation")
        }
    }

    struct TestFrameworkSource;

    impl ComplianceFrameworkSource for TestFrameworkSource {
        fn load_framework(
            &self,
            framework_id: &str,
        ) -> Result<crate::compliance::ComplianceFramework> {
            Ok(crate::compliance::ComplianceFramework {
                id: framework_id.to_string(),
                name: "Test framework".to_string(),
                version: "1".to_string(),
                description: String::new(),
                organization: String::new(),
                effective_date: None,
                requirements: Vec::new(),
            })
        }
    }

    impl ComplianceEvaluatorPort for TestFrameworkSource {
        fn evaluate(
            &self,
            framework: &crate::compliance::ComplianceFramework,
            assessment: &ScanAssessment,
        ) -> Result<crate::compliance::ComplianceReport> {
            Ok(crate::compliance::ComplianceReport::new(
                framework,
                assessment.target.clone(),
            ))
        }
    }

    struct FailingEvaluator;

    impl ComplianceEvaluatorPort for FailingEvaluator {
        fn evaluate(
            &self,
            _framework: &crate::compliance::ComplianceFramework,
            _assessment: &ScanAssessment,
        ) -> Result<crate::compliance::ComplianceReport> {
            Err(crate::TlsError::Other("evaluation failed".to_string()))
        }
    }

    struct TestPolicyProvider;

    impl PolicySource for TestPolicyProvider {
        fn load_policy(&self, _path: &std::path::Path) -> Result<crate::policy::Policy> {
            Ok(crate::policy::Policy {
                name: "test-policy".to_string(),
                version: "1".to_string(),
                description: None,
                organization: None,
                effective_date: None,
                extends: None,
                protocols: None,
                ciphers: None,
                certificates: None,
                vulnerabilities: None,
                rating: None,
                compliance: None,
                exceptions: Vec::new(),
            })
        }
    }

    impl PolicyEvaluatorPort for TestPolicyProvider {
        fn evaluate(
            &self,
            policy: &crate::policy::Policy,
            assessment: &ScanAssessment,
        ) -> Result<crate::policy::PolicyResult> {
            let mut result = crate::policy::PolicyResult::new(policy.clone(), Vec::new());
            result.target = assessment.target.clone();
            Ok(result)
        }
    }

    impl PolicyEvaluatorPort for FailingEvaluator {
        fn evaluate(
            &self,
            _policy: &crate::policy::Policy,
            _assessment: &ScanAssessment,
        ) -> Result<crate::policy::PolicyResult> {
            Err(crate::TlsError::Other("evaluation failed".to_string()))
        }
    }

    fn make_services(scanner_port: Arc<dyn ScannerPort>) -> ScanWorkflowServices {
        ScanWorkflowServices {
            scanner_port,
            compliance_framework_source: None,
            compliance_evaluator: None,
            policy_source: None,
            policy_evaluator: None,
            scan_results_store_factory: None,
        }
    }

    fn default_input() -> ScanWorkflowInput {
        ScanWorkflowInput::default()
    }

    fn is_config_error(result: Result<ScanExecutionReport>) -> bool {
        matches!(result, Err(crate::TlsError::ConfigError { .. }))
    }

    #[tokio::test]
    async fn execute_returns_scan_report_without_optional_operations() {
        let services = make_services(Arc::new(EmptyScanner));

        let report = ScanWorkflow::execute(default_input(), &services)
            .await
            .expect("default workflow should succeed");

        assert!(!report.has_compliance_report());
        assert!(!report.has_policy_result());
        assert!(!report.has_stored_scan());
    }

    #[tokio::test]
    async fn execute_evaluates_compliance_and_policy_from_one_scan_assessment() {
        let provider = Arc::new(TestFrameworkSource);
        let services = ScanWorkflowServices {
            scanner_port: Arc::new(ValidTargetScanner),
            compliance_framework_source: Some(provider.clone()),
            compliance_evaluator: Some(provider),
            policy_source: Some(Arc::new(TestPolicyProvider)),
            policy_evaluator: Some(Arc::new(TestPolicyProvider)),
            scan_results_store_factory: None,
        };
        let input = ScanWorkflowInput {
            compliance_framework: Some("baseline".to_string()),
            policy_path: Some(PathBuf::from("policy.yml")),
            ..default_input()
        };

        let report = ScanWorkflow::execute(input, &services)
            .await
            .expect("both optional evaluations should succeed");

        assert!(report.has_compliance_report());
        assert!(report.has_policy_result());
    }

    #[tokio::test]
    async fn execute_propagates_compliance_and_policy_evaluation_errors() {
        let framework_source = Arc::new(TestFrameworkSource);
        let policy_source = Arc::new(TestPolicyProvider);
        let failing_evaluator = Arc::new(FailingEvaluator);
        let compliance_services = ScanWorkflowServices {
            scanner_port: Arc::new(ValidTargetScanner),
            compliance_framework_source: Some(framework_source),
            compliance_evaluator: Some(failing_evaluator.clone()),
            policy_source: None,
            policy_evaluator: None,
            scan_results_store_factory: None,
        };
        let policy_services = ScanWorkflowServices {
            scanner_port: Arc::new(ValidTargetScanner),
            compliance_framework_source: None,
            compliance_evaluator: None,
            policy_source: Some(policy_source),
            policy_evaluator: Some(failing_evaluator),
            scan_results_store_factory: None,
        };

        for (input, services) in [
            (
                ScanWorkflowInput {
                    compliance_framework: Some("baseline".to_string()),
                    ..default_input()
                },
                &compliance_services,
            ),
            (
                ScanWorkflowInput {
                    policy_path: Some(PathBuf::from("policy.yml")),
                    ..default_input()
                },
                &policy_services,
            ),
        ] {
            assert!(matches!(
                ScanWorkflow::execute(input, services).await,
                Err(crate::TlsError::Other(message)) if message == "evaluation failed"
            ));
        }
    }

    #[tokio::test]
    async fn execute_logs_unexpected_failure_at_error_level_without_raw_details() {
        use std::io::Write;
        use std::sync::Mutex;
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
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

        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let services = make_services(Arc::new(UnexpectedFailingScanner));

        assert!(
            ScanWorkflow::execute(default_input(), &services)
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await
                .is_err()
        );

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "ERROR");
        assert_eq!(event["fields"]["event_name"], "scan.workflow.failed");
        assert_eq!(event["fields"]["error_type"], "TlsError");
        assert_eq!(event["fields"]["error_code"], "other");
        assert_eq!(event["fields"]["outcome"], "failed");
        assert!(!output.contains("sensitive scanner detail"));
    }

    #[tokio::test]
    async fn execute_rejects_persistence_without_database_path() {
        let services = make_services(Arc::new(EmptyScanner));
        let input = ScanWorkflowInput {
            store_results: true,
            ..default_input()
        };

        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));
    }

    #[tokio::test]
    async fn execute_persists_scan_and_returns_stored_id() {
        let mut services = make_services(Arc::new(ValidTargetScanner));
        services.scan_results_store_factory = Some(Arc::new(FixedStoreFactory));
        let input = ScanWorkflowInput {
            store_results: true,
            database_config_path: Some(PathBuf::from("database.toml")),
            ..default_input()
        };

        let report = ScanWorkflow::execute(input, &services)
            .await
            .expect("configured scan persistence should succeed");

        assert_eq!(report.stored_scan_id(), Some(42));
    }

    #[tokio::test]
    async fn execute_reports_missing_compliance_dependencies() {
        let services = make_services(Arc::new(EmptyScanner));
        let input = ScanWorkflowInput {
            compliance_framework: Some("baseline".to_string()),
            ..default_input()
        };
        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));

        let mut services = make_services(Arc::new(EmptyScanner));
        services.compliance_evaluator = Some(Arc::new(UnusedComplianceEvaluator));
        let input = ScanWorkflowInput {
            compliance_framework: Some("baseline".to_string()),
            ..default_input()
        };
        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));
    }

    #[tokio::test]
    async fn execute_reports_missing_policy_dependencies() {
        let services = make_services(Arc::new(EmptyScanner));
        let input = ScanWorkflowInput {
            policy_path: Some(PathBuf::from("policy.yaml")),
            ..default_input()
        };
        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));

        let mut services = make_services(Arc::new(EmptyScanner));
        services.policy_evaluator = Some(Arc::new(UnusedPolicyEvaluator));
        let input = ScanWorkflowInput {
            policy_path: Some(PathBuf::from("policy.yaml")),
            ..default_input()
        };
        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));
    }

    #[tokio::test]
    async fn execute_reports_missing_results_store_factory() {
        let services = make_services(Arc::new(EmptyScanner));
        let input = ScanWorkflowInput {
            store_results: true,
            database_config_path: Some(PathBuf::from("database.toml")),
            ..default_input()
        };

        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));
    }

    struct UnreachableScanner;

    #[async_trait]
    impl ScannerPort for UnreachableScanner {
        async fn scan(&self, _request: ScanRequest) -> Result<ScanResults> {
            unreachable!("the scan must not start when the policy or framework cannot load")
        }
    }

    struct MissingPolicySource;

    impl PolicySource for MissingPolicySource {
        fn load_policy(&self, _path: &std::path::Path) -> Result<crate::policy::Policy> {
            Err(crate::TlsError::ConfigError {
                message: "policy file not found".to_string(),
            })
        }
    }

    struct MissingFrameworkSource;

    impl ComplianceFrameworkSource for MissingFrameworkSource {
        fn load_framework(
            &self,
            _framework_id: &str,
        ) -> Result<crate::compliance::ComplianceFramework> {
            Err(crate::TlsError::ConfigError {
                message: "framework not found".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn execute_loads_policy_and_framework_before_scanning() {
        let mut services = make_services(Arc::new(UnreachableScanner));
        services.policy_source = Some(Arc::new(MissingPolicySource));
        services.policy_evaluator = Some(Arc::new(UnusedPolicyEvaluator));
        let input = ScanWorkflowInput {
            policy_path: Some(PathBuf::from("missing.yaml")),
            ..default_input()
        };
        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));

        let mut services = make_services(Arc::new(UnreachableScanner));
        services.compliance_framework_source = Some(Arc::new(MissingFrameworkSource));
        services.compliance_evaluator = Some(Arc::new(UnusedComplianceEvaluator));
        let input = ScanWorkflowInput {
            compliance_framework: Some("missing".to_string()),
            ..default_input()
        };
        assert!(is_config_error(
            ScanWorkflow::execute(input, &services).await
        ));
    }

    #[tokio::test]
    async fn execute_returns_scanner_errors() {
        let services = make_services(Arc::new(FailingScanner));

        assert!(matches!(
            ScanWorkflow::execute(default_input(), &services).await,
            Err(crate::TlsError::InvalidInput { .. })
        ));
    }
}
