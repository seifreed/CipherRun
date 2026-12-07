use crate::Result;
use crate::application::{ComplianceEvaluatorPort, ComplianceFrameworkSource, ScanAssessment};
use crate::compliance::ComplianceReport;

/// Application use case for compliance evaluation.
pub struct EvaluateCompliance;

impl EvaluateCompliance {
    pub fn execute(
        evaluator: &dyn ComplianceEvaluatorPort,
        framework: &crate::compliance::ComplianceFramework,
        assessment: &ScanAssessment,
    ) -> Result<ComplianceReport> {
        evaluator.evaluate(framework, assessment)
    }

    pub fn execute_with_provider(
        evaluator: &dyn ComplianceEvaluatorPort,
        provider: &dyn ComplianceFrameworkSource,
        framework_id: &str,
        assessment: &ScanAssessment,
    ) -> Result<ComplianceReport> {
        let framework = provider.load_framework(framework_id)?;
        Self::execute(evaluator, &framework, assessment)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::EvaluateCompliance;
    use crate::application::{ComplianceEvaluatorPort, ComplianceFrameworkSource, ScanAssessment};
    use crate::compliance::{ComplianceFramework, ComplianceReport};

    struct StaticFrameworkSource(bool);

    impl ComplianceFrameworkSource for StaticFrameworkSource {
        fn load_framework(&self, _framework_id: &str) -> crate::Result<ComplianceFramework> {
            if self.0 {
                Ok(ComplianceFramework {
                    id: "test-framework".to_string(),
                    name: "Test framework".to_string(),
                    version: "1".to_string(),
                    description: String::new(),
                    organization: String::new(),
                    effective_date: None,
                    requirements: Vec::new(),
                })
            } else {
                Err(crate::TlsError::Other("framework load failed".to_string()))
            }
        }
    }

    struct EchoEvaluator;

    impl ComplianceEvaluatorPort for EchoEvaluator {
        fn evaluate(
            &self,
            framework: &ComplianceFramework,
            assessment: &ScanAssessment,
        ) -> crate::Result<ComplianceReport> {
            Ok(ComplianceReport::new(framework, assessment.target.clone()))
        }
    }

    #[test]
    fn loads_framework_and_forwards_it_to_the_evaluator() {
        let assessment = ScanAssessment {
            target: "example.com:443".to_string(),
            ..Default::default()
        };

        let report = EvaluateCompliance::execute_with_provider(
            &EchoEvaluator,
            &StaticFrameworkSource(true),
            "test-framework",
            &assessment,
        )
        .unwrap();

        assert_eq!(report.framework.id, "test-framework");
        assert_eq!(report.target, "example.com:443");
    }

    #[test]
    fn propagates_framework_source_errors_without_evaluating() {
        let error = EvaluateCompliance::execute_with_provider(
            &EchoEvaluator,
            &StaticFrameworkSource(false),
            "missing-framework",
            &ScanAssessment::default(),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            crate::TlsError::Other(message) if message == "framework load failed"
        ));
    }
}
