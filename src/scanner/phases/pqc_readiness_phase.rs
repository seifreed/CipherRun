// PQC Readiness Phase — assesses post-quantum cryptography readiness of the target

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::pqc::PqcReadinessScorer;
use crate::pqc::dnssec::{self, DnssecAssessment, DnssecRecordSource};
use crate::pqc::dnssec_memo;
use crate::pqc::dnssec_resolver::HickoryDnssecSource;
use crate::pqc::group_negotiation::{
    self, CLASSICAL_FIRST, ClientGroupProfile, GroupNegotiationResult, OPENSSL_35_DEFAULT,
    classical_first_fallback,
};
use crate::protocols::groups::GroupEnumerationResult;
use crate::protocols::pq_client_hello::{PqClientHelloTester, PqClientHelloToleranceResult};
use async_trait::async_trait;
use std::sync::Arc;

/// IANA code point of x25519.
const X25519: u16 = 0x001d;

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
        Self::raw_hello_tester(context).test().await
    }

    /// Which group the server negotiates with `profile`'s group offer.
    async fn group_negotiation(
        context: &ScanContext,
        profile: &ClientGroupProfile,
    ) -> GroupNegotiationResult {
        group_negotiation::negotiate(&Self::raw_hello_tester(context), profile).await
    }

    fn raw_hello_tester(context: &ScanContext) -> PqClientHelloTester {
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
    }

    /// DNSSEC belongs to the hostname's zone, so within a multi-IP scan it is
    /// assessed once and every address reuses the result.
    async fn assess_dnssec(&self, context: &ScanContext) -> DnssecAssessment {
        let hostname = context.target.hostname.as_str();
        dnssec_memo::assess_once(hostname, || self.lookup_dnssec(context)).await
    }

    async fn lookup_dnssec(&self, context: &ScanContext) -> DnssecAssessment {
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

/// Whether group enumeration measured x25519 as accepted; `None` when the
/// enumeration measured nothing.
fn x25519_support(groups: &GroupEnumerationResult) -> Option<bool> {
    groups.measured.then(|| {
        groups
            .groups
            .iter()
            .any(|group| group.iana_value == X25519 && group.supported)
    })
}

/// The classical-first client for the server preference probe, and whether
/// the server accepts its classical group: x25519 first, unless group
/// enumeration measured that the server rejects x25519 but accepts P-256,
/// P-384, P-521 or x448, which is then listed first instead.
fn preference_profile(
    groups: Option<&GroupEnumerationResult>,
) -> (&'static ClientGroupProfile, Option<bool>) {
    let accepts_x25519 = groups.and_then(x25519_support);
    let fallback = match (groups, accepts_x25519) {
        (Some(groups), Some(false)) => {
            let accepted: Vec<u16> = groups
                .groups
                .iter()
                .filter(|group| group.supported)
                .map(|group| group.iana_value)
                .collect();
            classical_first_fallback(&accepted)
        }
        _ => None,
    };
    match fallback {
        Some(fallback) => (fallback, Some(true)),
        None => (&CLASSICAL_FIRST, accepts_x25519),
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
        assessment
            .apply_group_negotiation(Self::group_negotiation(context, &OPENSSL_35_DEFAULT).await);
        // After the negotiation probe: the verdict uses its result.
        let (profile, accepts_classical) = preference_profile(groups);
        assessment.apply_server_group_preference(
            Self::group_negotiation(context, profile).await,
            profile,
            accepts_classical,
        );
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

    /// Signed zone whose DNSKEY lookup fails on every second call, like a flaky
    /// resolver; counts the lookups it answers.
    #[derive(Default)]
    struct FlakyZone {
        lookups: std::sync::atomic::AtomicUsize,
        dnskey_lookups: std::sync::atomic::AtomicUsize,
    }

    impl FlakyZone {
        fn count(&self) -> usize {
            self.lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl DnssecRecordSource for FlakyZone {
        async fn is_zone_apex(&self, name: &str) -> std::result::Result<bool, String> {
            self.count();
            Ok(name == "example.com")
        }

        async fn ds_records(&self, _zone: &str) -> std::result::Result<Vec<DsRecordInfo>, String> {
            self.count();
            Ok(vec![DsRecordInfo {
                key_tag: 2371,
                algorithm: 13,
                digest_type: 2,
                digest_name: "SHA-256".to_string(),
            }])
        }

        async fn dnskeys(&self, _zone: &str) -> std::result::Result<Vec<DnskeyInfo>, String> {
            self.count();
            let call = self
                .dnskey_lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call % 2 == 1 {
                return Err("dns_timeout".to_string());
            }
            Ok(vec![DnskeyInfo {
                key_tag: Some(2371),
                flags: 257,
                role: "ksk".to_string(),
                algorithm: 13,
                key_size_bits: Some(256),
            }])
        }

        async fn validate(&self, _zone: &str) -> DnssecValidation {
            self.count();
            DnssecValidation::Secure
        }
    }

    fn context_for_ip(ip: &str) -> ScanContext {
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            443,
            vec![ip.parse().unwrap()],
        )
        .unwrap();
        ScanContext::new(target, Arc::new(ScanRequest::default()), None, None)
    }

    #[tokio::test]
    async fn test_multi_ip_scan_assesses_dnssec_once_with_identical_results() {
        let source = Arc::new(FlakyZone::default());
        let phase = PqcReadinessPhase::with_dnssec_source(source.clone());
        let contexts: Vec<ScanContext> = ["192.0.2.1", "192.0.2.2", "2001:db8::1"]
            .into_iter()
            .map(context_for_ip)
            .collect();

        let results = dnssec_memo::scope(futures::future::join_all(
            contexts.iter().map(|context| phase.assess_dnssec(context)),
        ))
        .await;
        let single_assessment_lookups = source.lookups.load(std::sync::atomic::Ordering::SeqCst);

        // One assessment: one apex probe plus DS, DNSKEY and validation lookups.
        assert_eq!(single_assessment_lookups, 4);
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|result| *result == results[0]));
        assert_eq!(results[0].zone.as_deref(), Some("example.com"));

        // Without the scan scope each address looks the zone up again, and the
        // flaky resolver then gives a different verdict (the failed DNSKEY
        // lookup ends the assessment before validation: apex, DS, DNSKEY).
        let unscoped = phase.assess_dnssec(&contexts[0]).await;
        assert_ne!(unscoped.status, results[0].status);
        assert_eq!(
            source.lookups.load(std::sync::atomic::Ordering::SeqCst),
            single_assessment_lookups + 3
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
            sct_delivery: None,
            chain: crate::certificates::parser::CertificateChain {
                certificates: Vec::new(),
                chain_length: 0,
                chain_size_bytes: 0,
            },
            validation: crate::certificates::validator::ValidationResult {
                verified_path: None,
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
    fn test_x25519_support_comes_from_measured_enumeration_only() {
        use crate::protocols::groups::{GroupType, KeyExchangeGroup};
        let group = |iana_value, supported| KeyExchangeGroup {
            name: String::new(),
            iana_value,
            group_type: GroupType::EllipticCurve,
            bits: 256,
            supported,
            quantum_vulnerable: true,
        };
        let enumeration = |groups, measured| GroupEnumerationResult {
            groups,
            measured,
            details: String::new(),
        };
        assert_eq!(x25519_support(&enumeration(Vec::new(), false)), None);
        assert_eq!(
            x25519_support(&enumeration(
                vec![group(23, true), group(X25519, false)],
                true
            )),
            Some(false)
        );
        assert_eq!(
            x25519_support(&enumeration(vec![group(X25519, true)], true)),
            Some(true)
        );
    }

    #[test]
    fn test_preference_profile_falls_back_to_the_strongest_accepted_classical_group() {
        use crate::protocols::groups::{GroupType, KeyExchangeGroup};
        let enumeration = |accepted: &[u16]| GroupEnumerationResult {
            groups: [X25519, 0x0017, 0x0018, 0x0019, 0x001e, 0x11EB]
                .into_iter()
                .map(|iana_value| KeyExchangeGroup {
                    name: String::new(),
                    iana_value,
                    group_type: GroupType::EllipticCurve,
                    bits: 256,
                    supported: accepted.contains(&iana_value),
                    quantum_vulnerable: true,
                })
                .collect(),
            measured: true,
            details: String::new(),
        };
        let id = |groups: Option<&GroupEnumerationResult>| {
            let (profile, accepts) = preference_profile(groups);
            (profile.id, accepts)
        };
        // Nothing measured, or x25519 accepted: the x25519-first client.
        assert_eq!(id(None), ("classical-first", None));
        assert_eq!(
            id(Some(&enumeration(&[X25519, 0x0017]))),
            ("classical-first", Some(true))
        );
        // microsoft.com: P-256 and a hybrid, no x25519.
        assert_eq!(
            id(Some(&enumeration(&[0x0017, 0x0018, 0x11EB]))),
            ("classical-first-secp256r1", Some(true))
        );
        assert_eq!(
            id(Some(&enumeration(&[0x0018, 0x0019]))),
            ("classical-first-secp384r1", Some(true))
        );
        assert_eq!(
            id(Some(&enumeration(&[0x0019]))),
            ("classical-first-secp521r1", Some(true))
        );
        assert_eq!(
            id(Some(&enumeration(&[0x001e]))),
            ("classical-first-x448", Some(true))
        );
        // No classical group to list first: the x25519 probe stays inconclusive.
        assert_eq!(
            id(Some(&enumeration(&[0x11EB]))),
            ("classical-first", Some(false))
        );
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
        let preference = assessment
            .server_group_preference
            .as_ref()
            .expect("server group preference is attached");
        assert_eq!(
            preference.verdict,
            crate::pqc::server_group_preference::ServerGroupPreferenceVerdict::Inconclusive
        );
        assert_eq!(preference.probe.client_profile, "classical-first");
        let tolerance = assessment
            .client_hello_tolerance
            .expect("ClientHello tolerance is attached");
        assert_eq!(
            tolerance.verdict,
            crate::protocols::pq_client_hello::ClientHelloToleranceVerdict::Inconclusive
        );
    }
}
