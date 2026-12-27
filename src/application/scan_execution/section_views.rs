use crate::application::ScanResults;
use crate::scanner::CertificateAnalysisResult;

pub struct ScanPrimaryTlsView<'a> {
    pub(crate) results: &'a ScanResults,
}

pub struct ScanFeatureView<'a> {
    pub(crate) results: &'a ScanResults,
}

pub struct ScanFingerprintView<'a> {
    pub(crate) results: &'a ScanResults,
}

pub struct ScanExportView<'a> {
    pub(crate) results: &'a ScanResults,
    pub(crate) has_any_exportable_results: bool,
    pub(crate) should_export_multi_ip_json: bool,
}

impl<'a> ScanExportView<'a> {
    pub fn results(&self) -> &'a ScanResults {
        self.results
    }

    pub fn has_exportable_results(&self) -> bool {
        self.has_any_exportable_results
    }

    pub fn should_build_export_plan(&self) -> bool {
        self.has_exportable_results()
    }

    pub fn has_multi_ip_export_data(&self) -> bool {
        self.should_export_multi_ip_json
    }

    pub fn should_export_multi_ip_json(&self) -> bool {
        self.has_multi_ip_export_data()
    }
}

impl<'a> ScanPrimaryTlsView<'a> {
    pub fn should_render(&self) -> bool {
        self.has_protocol_results()
            || self.has_cipher_results()
            || self.has_certificate_results()
            || self.has_http_header_results()
            || self.has_vulnerability_results()
    }

    pub fn protocols(&self) -> Option<&'a [crate::protocols::ProtocolTestResult]> {
        (!self.results.protocols.is_empty()).then_some(&self.results.protocols)
    }

    pub fn ciphers(
        &self,
    ) -> Option<
        &'a std::collections::HashMap<
            crate::protocols::Protocol,
            crate::ciphers::tester::ProtocolCipherSummary,
        >,
    > {
        (!self.results.ciphers.is_empty()).then_some(&self.results.ciphers)
    }

    /// True when the cipher phase found the target gone.
    pub fn cipher_phase_lost_target(&self) -> bool {
        self.results.cipher_phase_lost_target()
    }

    pub fn certificate_results(&self) -> Option<&'a CertificateAnalysisResult> {
        self.results.certificate_chain.as_ref()
    }

    /// Chains the server serves for its other key types.
    pub fn additional_certificate_chains(&self) -> &'a [crate::scanner::KeyTypeCertificateChain] {
        &self.results.additional_certificate_chains
    }

    pub fn delegated_credential(
        &self,
    ) -> Option<&'a crate::certificates::delegated_credentials::DelegatedCredentialReport> {
        self.results.delegated_credential.as_ref()
    }

    pub fn http_header_results(&self) -> Option<&'a crate::http::tester::HeaderAnalysisResult> {
        self.results.http_headers()
    }

    pub fn vulnerabilities(&self) -> Option<&'a Vec<crate::vulnerabilities::VulnerabilityResult>> {
        (!self.results.vulnerabilities.is_empty()).then_some(&self.results.vulnerabilities)
    }

    fn has_protocol_results(&self) -> bool {
        !self.results.protocols.is_empty()
    }

    fn has_cipher_results(&self) -> bool {
        !self.results.ciphers.is_empty()
    }

    fn has_certificate_results(&self) -> bool {
        self.results.certificate_chain.is_some()
    }

    fn has_http_header_results(&self) -> bool {
        self.results.http_headers().is_some()
    }

    fn has_vulnerability_results(&self) -> bool {
        !self.results.vulnerabilities.is_empty()
    }
}

impl<'a> ScanFeatureView<'a> {
    pub fn should_render(&self) -> bool {
        self.client_simulations().is_some()
            || self.signature_results().is_some()
            || self.group_results().is_some()
            || self.client_ca_results().is_some()
            || self.intolerance_results().is_some()
            || self.pqc_readiness().is_some()
    }

    pub fn client_simulations(
        &self,
    ) -> Option<&'a Vec<crate::client_sim::simulator::ClientSimulationResult>> {
        self.results.client_simulations()
    }

    pub fn signature_results(
        &self,
    ) -> Option<&'a crate::protocols::signatures::SignatureEnumerationResult> {
        self.results.signature_algorithms()
    }

    pub fn group_results(&self) -> Option<&'a crate::protocols::groups::GroupEnumerationResult> {
        self.results.key_exchange_groups()
    }

    pub fn client_ca_results(&self) -> Option<&'a crate::protocols::client_cas::ClientCAsResult> {
        self.results.client_cas()
    }

    pub fn intolerance_results(
        &self,
    ) -> Option<&'a crate::protocols::intolerance::IntoleranceTestResult> {
        self.results.intolerance()
    }

    pub fn pqc_readiness(&self) -> Option<&'a crate::pqc::PqcReadinessAssessment> {
        self.results.pqc_readiness()
    }
}

impl<'a> ScanFingerprintView<'a> {
    pub fn should_render(&self) -> bool {
        self.ja3_results().is_some()
            || self.ja3s_results().is_some()
            || self.jarm_results().is_some()
            || self.cdn_detection().is_some()
            || self.load_balancer_info().is_some()
            || self.alpn_results().is_some()
            || self.rating_results().is_some()
    }

    pub fn ja3_results(
        &self,
    ) -> Option<(
        &'a crate::fingerprint::Ja3Fingerprint,
        Option<&'a crate::fingerprint::Ja3Signature>,
    )> {
        self.results
            .ja3_fingerprint()
            .map(|ja3| (ja3, self.results.ja3_match()))
    }

    pub fn ja3s_results(
        &self,
    ) -> Option<(
        &'a crate::fingerprint::Ja3sFingerprint,
        Option<&'a crate::fingerprint::Ja3sSignature>,
    )> {
        self.results
            .ja3s_fingerprint()
            .map(|ja3s| (ja3s, self.results.ja3s_match()))
    }

    pub fn jarm_results(&self) -> Option<&'a crate::fingerprint::JarmFingerprint> {
        self.results.jarm_fingerprint()
    }

    pub fn cdn_detection(&self) -> Option<&'a crate::fingerprint::CdnDetection> {
        self.results.cdn_detection()
    }

    pub fn load_balancer_info(&self) -> Option<&'a crate::fingerprint::LoadBalancerInfo> {
        self.results.load_balancer_info()
    }

    pub fn alpn_results(&self) -> Option<&'a crate::protocols::alpn::AlpnReport> {
        self.results.alpn_result()
    }

    pub fn rating_results(&self) -> Option<&'a crate::rating::RatingResult> {
        self.results.ssl_rating()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{ScanExportView, ScanFeatureView, ScanFingerprintView, ScanPrimaryTlsView};
    use crate::scanner::ScanResults;
    use crate::scanner::results::AdvancedResults;

    #[test]
    fn test_should_render_for_cdn_or_load_balancer_only_results() {
        let results = ScanResults {
            advanced: Some(AdvancedResults {
                cdn_detection: Some(crate::fingerprint::CdnDetection {
                    is_cdn: true,
                    cdn_provider: Some("Cloudflare".to_string()),
                    confidence: 0.95,
                    indicators: vec!["cf-ray".to_string()],
                }),
                load_balancer_info: Some(crate::fingerprint::LoadBalancerInfo {
                    detected: true,
                    lb_type: Some("AWS ALB".to_string()),
                    sticky_sessions: true,
                    indicators: vec!["sticky sessions".to_string()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let view = ScanFingerprintView { results: &results };

        assert!(view.should_render());
        assert!(view.cdn_detection().is_some());
        assert!(view.load_balancer_info().is_some());
    }

    #[test]
    fn empty_results_are_not_renderable_or_exportable() {
        let results = ScanResults::default();
        let primary = ScanPrimaryTlsView { results: &results };
        let features = ScanFeatureView { results: &results };
        let fingerprints = ScanFingerprintView { results: &results };
        let export = ScanExportView {
            results: &results,
            has_any_exportable_results: false,
            should_export_multi_ip_json: false,
        };

        assert!(!primary.should_render());
        assert!(primary.protocols().is_none());
        assert!(primary.ciphers().is_none());
        assert!(primary.certificate_results().is_none());
        assert!(primary.http_header_results().is_none());
        assert!(primary.vulnerabilities().is_none());

        assert!(!features.should_render());
        assert!(features.client_simulations().is_none());
        assert!(features.signature_results().is_none());
        assert!(features.group_results().is_none());
        assert!(features.client_ca_results().is_none());
        assert!(features.intolerance_results().is_none());
        assert!(features.pqc_readiness().is_none());

        assert!(!fingerprints.should_render());
        assert!(fingerprints.ja3_results().is_none());
        assert!(fingerprints.ja3s_results().is_none());
        assert!(fingerprints.jarm_results().is_none());
        assert!(fingerprints.cdn_detection().is_none());
        assert!(fingerprints.load_balancer_info().is_none());
        assert!(fingerprints.alpn_results().is_none());
        assert!(fingerprints.rating_results().is_none());

        assert!(std::ptr::eq(export.results(), &results));
        assert!(!export.has_exportable_results());
        assert!(!export.should_build_export_plan());
        assert!(!export.has_multi_ip_export_data());
        assert!(!export.should_export_multi_ip_json());
    }
}
