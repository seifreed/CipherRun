// PQC Readiness Phase — assesses post-quantum cryptography readiness of the target

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::pqc::PqcReadinessScorer;
use crate::pqc::dnssec::{self, DnssecAssessment, DnssecRecordSource};
use crate::pqc::dnssec_resolver::HickoryDnssecSource;
use crate::protocols::pq_client_hello::{PqClientHelloTester, PqClientHelloToleranceResult};
use async_trait::async_trait;
use std::sync::Arc;

#[derive(Default)]
pub struct PqcReadinessPhase {
    /// DNSSEC record source; `None` builds one from the scan's resolver configuration.
    dnssec_source: Option<Arc<dyn DnssecRecordSource>>,
}

impl PqcReadinessPhase {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use `source` for the DNSSEC lookups instead of the configured resolver.
    pub fn with_dnssec_source(source: Arc<dyn DnssecRecordSource>) -> Self {
        Self {
            dnssec_source: Some(source),
        }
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

    async fn assess_dnssec(&self, context: &ScanContext) -> DnssecAssessment {
        let hostname = context.target.hostname.as_str();
        if let Some(source) = &self.dnssec_source {
            return dnssec::assess(source.as_ref(), hostname).await;
        }
        match HickoryDnssecSource::from_resolvers(&context.args.network.resolvers) {
            Ok(source) => dnssec::assess(&source, hostname).await,
            Err(error) => DnssecAssessment::unavailable(hostname, error.observability_code()),
        }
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
        assessment.dnssec = Some(self.assess_dnssec(context).await);
        assessment.apply_client_hello_tolerance(Self::client_hello_tolerance(context).await);
        context.results.advanced_mut().pqc_readiness = Some(assessment);
        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    use crate::pqc::dnssec::{DnskeyInfo, DnssecStatus, DnssecValidation, DsRecordInfo};

    /// Canned unsigned zone: `example.com` is the apex and has no DNSSEC records.
    struct UnsignedZone;

    #[async_trait]
    impl DnssecRecordSource for UnsignedZone {
        async fn is_zone_apex(&self, name: &str) -> std::result::Result<bool, String> {
            Ok(name == "example.com")
        }

        async fn ds_records(&self, _zone: &str) -> std::result::Result<Vec<DsRecordInfo>, String> {
            Ok(Vec::new())
        }

        async fn dnskeys(&self, _zone: &str) -> std::result::Result<Vec<DnskeyInfo>, String> {
            Ok(Vec::new())
        }

        async fn validate(&self, _zone: &str) -> DnssecValidation {
            DnssecValidation::Insecure
        }
    }

    fn offline_phase() -> PqcReadinessPhase {
        PqcReadinessPhase::with_dnssec_source(Arc::new(UnsignedZone))
    }

    #[test]
    fn test_pqc_readiness_phase_name() {
        assert_eq!(
            PqcReadinessPhase::new().name(),
            "Analyzing Post-Quantum Readiness"
        );
        assert_eq!(offline_phase().name(), "Analyzing Post-Quantum Readiness");
    }

    #[tokio::test]
    async fn test_execute_stores_assessment_without_optional_inputs() {
        let mut context = super::super::test_scan_context(ScanRequest::default());

        offline_phase()
            .execute(&mut context)
            .await
            .expect("assessment should succeed without optional inputs");

        let assessment = context.results.advanced.unwrap().pqc_readiness.unwrap();
        let dnssec = assessment.dnssec.expect("DNSSEC assessment is attached");
        assert_eq!(dnssec.zone.as_deref(), Some("example.com"));
        assert_eq!(dnssec.status, DnssecStatus::Unsigned);
        assert_eq!(
            UnsignedZone.validate("example.com").await,
            DnssecValidation::Insecure
        );
    }

    #[tokio::test]
    async fn test_configured_resolver_is_used_and_bad_configuration_is_inconclusive() {
        let target = crate::utils::network::Target::with_ips(
            "192.0.2.10".to_string(),
            443,
            vec!["192.0.2.10".parse().unwrap()],
        )
        .unwrap();
        let context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);
        let dnssec = PqcReadinessPhase::new().assess_dnssec(&context).await;
        assert_eq!(dnssec.status, DnssecStatus::NotApplicable);

        let mut request = ScanRequest::default();
        request.network.resolvers = vec!["not-an-ip".to_string()];
        let context = super::super::test_scan_context(request);
        let dnssec = PqcReadinessPhase::new().assess_dnssec(&context).await;
        assert_eq!(dnssec.status, DnssecStatus::Inconclusive);
        assert!(dnssec.error.is_some());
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

        offline_phase()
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

        offline_phase()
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
