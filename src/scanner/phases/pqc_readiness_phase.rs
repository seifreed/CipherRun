// PQC Readiness Phase — assesses post-quantum cryptography readiness of the target

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::pqc::PqcReadinessScorer;
use crate::protocols::pq_client_hello::{PqClientHelloTester, PqClientHelloToleranceResult};
use async_trait::async_trait;

#[derive(Default)]
pub struct PqcReadinessPhase;

impl PqcReadinessPhase {
    pub fn new() -> Self {
        Self
    }

    /// Probe large and fragmented post-quantum ClientHellos with the scan's
    /// SNI, STARTTLS and timeout settings (the proxy applies via the task scope).
    async fn client_hello_tolerance(context: &ScanContext) -> PqClientHelloToleranceResult {
        PqClientHelloTester::new(context.target())
            .with_sni(context.args.tls.sni_name.clone())
            .with_starttls(
                context.args.starttls_protocol(),
                context.args.starttls.xmpphost.clone(),
            )
            .with_starttls_server_mode(context.args.starttls_server_mode())
            .with_timeouts(
                context.adaptive.connect_timeout(),
                context.adaptive.socket_timeout(),
            )
            .test()
            .await
    }
}

#[async_trait]
impl ScanPhase for PqcReadinessPhase {
    fn name(&self) -> &'static str {
        "Analyzing Post-Quantum Readiness"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        args.scan.ciphers.pqc_readiness || args.scan.scope.full
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        let groups = context
            .results
            .advanced
            .as_ref()
            .and_then(|a| a.key_exchange_groups.as_ref());

        let cert_chain = context.results.certificate_chain.as_ref().map(|c| &c.chain);

        let mut assessment =
            PqcReadinessScorer::assess(groups, cert_chain, &context.results.protocols);
        assessment.apply_client_hello_tolerance(Self::client_hello_tolerance(context).await);
        context.results.advanced_mut().pqc_readiness = Some(assessment);
        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pqc_readiness_phase_name() {
        assert_eq!(
            PqcReadinessPhase::new().name(),
            "Analyzing Post-Quantum Readiness"
        );
        assert_eq!(PqcReadinessPhase.name(), "Analyzing Post-Quantum Readiness");
    }

    #[tokio::test]
    async fn test_execute_stores_assessment_without_optional_inputs() {
        let mut context = super::super::test_scan_context(ScanRequest::default());

        PqcReadinessPhase::new()
            .execute(&mut context)
            .await
            .expect("assessment should succeed without optional inputs");

        assert!(context.results.advanced.unwrap().pqc_readiness.is_some());
    }

    #[tokio::test]
    async fn test_execute_accepts_available_groups_and_certificate_chain() {
        let mut context = super::super::test_scan_context(ScanRequest::default());
        context.results.advanced = Some(crate::scanner::AdvancedResults {
            key_exchange_groups: Some(crate::protocols::groups::GroupEnumerationResult {
                groups: Vec::new(),
                measured: false,
                details: String::new(),
            }),
            ..Default::default()
        });
        context.results.certificate_chain = Some(crate::scanner::CertificateAnalysisResult {
            chain: crate::certificates::parser::CertificateChain {
                certificates: Vec::new(),
                chain_length: 0,
                chain_size_bytes: 0,
            },
            validation: crate::certificates::validator::ValidationResult {
                valid: false,
                issues: Vec::new(),
                trust_chain_valid: false,
                hostname_match: false,
                not_expired: false,
                signature_valid: false,
                trusted_ca: None,
                platform_trust: None,
            },
            revocation: None,
        });

        PqcReadinessPhase::new()
            .execute(&mut context)
            .await
            .expect("assessment should accept available inputs");

        assert!(context.results.advanced.unwrap().pqc_readiness.is_some());
    }

    #[test]
    fn test_should_run_with_flag() {
        let phase = PqcReadinessPhase::new();
        let mut args = ScanRequest::default();
        args.scan.ciphers.pqc_readiness = true;
        assert!(phase.should_run(&args));
    }

    #[test]
    fn test_should_run_with_full() {
        let phase = PqcReadinessPhase::new();
        let mut args = ScanRequest::default();
        args.scan.scope.full = true;
        assert!(phase.should_run(&args));
    }

    #[test]
    fn test_should_not_run_by_default() {
        let phase = PqcReadinessPhase::new();
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));
    }

    #[tokio::test]
    async fn test_execute_attaches_client_hello_tolerance() {
        // The test target (127.0.0.1:443) refuses connections, so the baseline
        // fails and the verdict must stay inconclusive without a score change.
        let mut context = super::super::test_scan_context(ScanRequest::default());

        PqcReadinessPhase::new()
            .execute(&mut context)
            .await
            .expect("assessment should succeed");

        let assessment = context.results.advanced.unwrap().pqc_readiness.unwrap();
        let tolerance = assessment
            .client_hello_tolerance
            .expect("ClientHello tolerance is attached");
        assert_eq!(
            tolerance.verdict,
            crate::protocols::pq_client_hello::ClientHelloToleranceVerdict::Inconclusive
        );
    }
}
