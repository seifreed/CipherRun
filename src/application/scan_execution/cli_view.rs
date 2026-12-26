use crate::application::ScanResults;
use crate::application::scan_execution::post_processing::{
    ScanNoticeView, ScanPostProcessingView, ScanPostView,
};
use crate::application::scan_execution::section_views::{
    ScanExportView, ScanFeatureView, ScanFingerprintView, ScanPrimaryTlsView,
};

pub struct ScanCliView<'a> {
    pub(crate) results: &'a ScanResults,
    pub(crate) post_processing: ScanPostProcessingView<'a>,
}

impl<'a> ScanCliView<'a> {
    pub fn results(&self) -> &'a ScanResults {
        self.results
    }

    pub fn has_protocol_results(&self) -> bool {
        !self.results.protocols.is_empty()
    }

    pub fn has_cipher_results(&self) -> bool {
        !self.results.ciphers.is_empty()
    }

    pub fn has_certificate_results(&self) -> bool {
        self.results.certificate_chain.is_some()
    }

    pub fn has_http_header_results(&self) -> bool {
        self.results.http_headers().is_some()
    }

    pub fn has_vulnerability_results(&self) -> bool {
        !self.results.vulnerabilities.is_empty()
    }

    pub fn has_client_simulation_results(&self) -> bool {
        self.results.client_simulations().is_some()
    }

    pub fn has_signature_results(&self) -> bool {
        self.results.signature_algorithms().is_some()
    }

    pub fn has_group_results(&self) -> bool {
        self.results.key_exchange_groups().is_some()
    }

    pub fn has_client_ca_results(&self) -> bool {
        self.results.client_cas().is_some()
    }

    pub fn has_intolerance_results(&self) -> bool {
        self.results.intolerance().is_some()
    }

    pub fn has_pqc_readiness_results(&self) -> bool {
        self.results.pqc_readiness().is_some()
    }

    pub fn has_fingerprint_results(&self) -> bool {
        self.has_ja3_results()
            || self.has_ja3s_results()
            || self.has_jarm_results()
            || self.has_cdn_detection_results()
            || self.has_load_balancer_info_results()
            || self.has_alpn_results()
            || self.has_rating_results()
    }

    pub fn should_render_primary_tls_sections(&self) -> bool {
        self.has_protocol_results()
            || self.has_cipher_results()
            || self.has_certificate_results()
            || self.has_http_header_results()
            || self.has_vulnerability_results()
    }

    pub fn should_render_primary_tls_view(&self) -> bool {
        self.should_render_primary_tls_sections() && self.primary_tls_view().should_render()
    }

    pub fn should_render_feature_sections(&self) -> bool {
        self.has_client_simulation_results()
            || self.has_signature_results()
            || self.has_group_results()
            || self.has_client_ca_results()
            || self.has_intolerance_results()
            || self.has_pqc_readiness_results()
    }

    pub fn should_render_feature_view(&self) -> bool {
        self.should_render_feature_sections() && self.feature_view().should_render()
    }

    pub fn should_render_fingerprint_and_summary_sections(&self) -> bool {
        self.has_fingerprint_results()
            || self.has_cdn_detection_results()
            || self.has_load_balancer_info_results()
            || self.has_alpn_results()
            || self.has_rating_results()
    }

    pub fn should_render_fingerprint_view(&self) -> bool {
        self.should_render_fingerprint_and_summary_sections()
            && self.fingerprint_view().should_render()
    }

    pub fn has_ja3_results(&self) -> bool {
        self.results.ja3_fingerprint().is_some()
    }

    pub fn has_ja3s_results(&self) -> bool {
        self.results.ja3s_fingerprint().is_some()
    }

    pub fn has_jarm_results(&self) -> bool {
        self.results.jarm_fingerprint().is_some()
    }

    pub fn has_cdn_detection_results(&self) -> bool {
        self.results.cdn_detection().is_some()
    }

    pub fn has_load_balancer_info_results(&self) -> bool {
        self.results.load_balancer_info().is_some()
    }

    pub fn has_alpn_results(&self) -> bool {
        self.results.alpn_result().is_some()
    }

    pub fn has_rating_results(&self) -> bool {
        self.results.ssl_rating().is_some()
    }

    pub fn has_tls_results(&self) -> bool {
        self.has_protocol_results()
            || self.has_cipher_results()
            || self.has_certificate_results()
            || self.has_http_header_results()
            || self.has_vulnerability_results()
            || self.has_client_simulation_results()
            || self.has_signature_results()
            || self.has_group_results()
            || self.has_client_ca_results()
            || self.has_intolerance_results()
            || self.has_pqc_readiness_results()
            || self.has_fingerprint_results()
            || self.has_cdn_detection_results()
            || self.has_load_balancer_info_results()
            || self.has_alpn_results()
            || self.has_rating_results()
    }

    pub fn should_render_tls_sections(&self) -> bool {
        self.has_tls_results()
    }

    pub fn has_multi_ip_export_data(&self) -> bool {
        self.results.scan_metadata.multi_ip_report.is_some()
    }

    pub fn post_processing(&self) -> &ScanPostProcessingView<'a> {
        &self.post_processing
    }

    pub fn should_fail_exit(&self) -> bool {
        self.post_processing.should_fail_exit()
    }

    pub fn should_render_post_processing(&self) -> bool {
        self.post_view().should_render()
    }

    pub fn should_skip_artifacts(&self) -> bool {
        false
    }

    pub fn should_handle_artifacts(&self) -> bool {
        !self.should_skip_artifacts()
    }

    pub fn stored_scan_id(&self) -> Option<i64> {
        self.post_processing.stored_scan_id()
    }

    pub fn should_render_storage_notice(&self) -> bool {
        self.stored_scan_id().is_some()
    }

    pub fn should_render_summary_only(&self) -> bool {
        !self.should_render_tls_sections()
    }

    pub fn should_render_detailed_results(&self) -> bool {
        self.should_render_tls_sections()
    }

    pub fn should_render_results_summary_only(&self) -> bool {
        !self.should_render_detailed_results()
    }

    pub fn should_render_results(&self) -> bool {
        self.should_render_detailed_results() || self.should_render_results_summary_only()
    }

    pub fn should_render_results_summary(&self) -> bool {
        self.should_render_tls_sections() || self.should_render_results_summary_only()
    }

    /// Whether the requested reports have anything to say: results, or a
    /// scan that could not complete (its reports say which phase or address
    /// failed, and SARIF marks the run unsuccessful).
    pub fn has_any_exportable_results(&self) -> bool {
        self.has_tls_results() || self.has_multi_ip_export_data() || self.results.is_incomplete()
    }

    pub fn should_export_multi_ip_json(&self) -> bool {
        self.has_multi_ip_export_data()
    }

    pub fn should_build_export_plan(&self) -> bool {
        self.has_any_exportable_results()
    }

    pub fn should_export_artifacts(&self) -> bool {
        self.should_handle_artifacts() && self.should_build_export_plan()
    }

    pub fn should_render_post_scan_notices(&self) -> bool {
        self.notice_view().should_render_any_notice()
    }

    pub fn should_render_artifact_notices(&self) -> bool {
        self.should_render_post_scan_notices()
    }

    pub fn should_render_artifact_notices_for(&self, has_artifacts: bool) -> bool {
        self.should_render_artifact_notices() && has_artifacts
    }

    pub fn should_render_post_scan_notices_for(&self, _has_artifacts: bool) -> bool {
        self.should_render_post_scan_notices()
    }

    pub fn should_render_post_scan_export_spacing_for(
        &self,
        has_artifacts: bool,
        exported: bool,
    ) -> bool {
        self.should_render_post_scan_notices_for(has_artifacts)
            && self
                .notice_view()
                .should_render_export_spacing_for(exported)
    }

    pub fn stored_scan_id_for_post_scan_notices(&self, has_artifacts: bool) -> Option<i64> {
        self.should_render_post_scan_notices_for(has_artifacts)
            .then_some(self.notice_view().stored_scan_id_for_notice())
            .flatten()
    }

    pub fn stored_scan_id_for_artifact_notices(&self) -> Option<i64> {
        self.stored_scan_id_for_post_scan_notices(true)
    }

    pub fn should_render_post_scan_export_spacing(&self, exported: bool) -> bool {
        self.should_render_post_scan_export_spacing_for(true, exported)
    }

    pub fn export_view(&self) -> ScanExportView<'_> {
        ScanExportView {
            results: self.results,
            has_any_exportable_results: self.has_any_exportable_results(),
            should_export_multi_ip_json: self.should_export_multi_ip_json(),
        }
    }

    pub fn notice_view(&self) -> ScanNoticeView {
        ScanNoticeView {
            stored_scan_id: self.stored_scan_id(),
        }
    }

    pub fn post_view(&self) -> ScanPostView<'_> {
        ScanPostView {
            post_processing: &self.post_processing,
        }
    }

    pub fn primary_tls_view(&self) -> ScanPrimaryTlsView<'_> {
        ScanPrimaryTlsView {
            results: self.results,
        }
    }

    pub fn feature_view(&self) -> ScanFeatureView<'_> {
        ScanFeatureView {
            results: self.results,
        }
    }

    pub fn fingerprint_view(&self) -> ScanFingerprintView<'_> {
        ScanFingerprintView {
            results: self.results,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use crate::application::ScanResults;
    use crate::application::scan_execution::post_processing::ScanPostProcessingView;
    use crate::fingerprint::{CdnDetection, LoadBalancerInfo};
    use crate::protocols::{Protocol, ProtocolTestResult};

    use super::ScanCliView;

    fn new_protocol_result(protocol: Protocol, supported: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    #[test]
    fn test_should_render_flags_without_tls_results_are_summary_only() {
        let results = ScanResults::default();
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(view.should_render_summary_only());
        assert!(!view.should_render_detailed_results());
        assert!(view.should_render_results_summary_only());
        assert!(view.should_render_results());
        assert!(view.should_render_results_summary());
    }

    #[test]
    fn test_should_render_flags_with_tls_protocol_results_are_detailed() {
        let mut results = ScanResults::default();
        results
            .protocols
            .push(new_protocol_result(Protocol::TLS12, true));
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(!view.should_render_summary_only());
        assert!(view.should_render_detailed_results());
        assert!(!view.should_render_results_summary_only());
        assert!(view.should_render_results());
        assert!(view.should_render_results_summary());
    }

    #[test]
    fn test_should_render_flags_with_cdn_detection_results_are_detailed() {
        let results = ScanResults {
            advanced: Some(crate::scanner::AdvancedResults {
                cdn_detection: Some(CdnDetection {
                    is_cdn: true,
                    cdn_provider: Some("Cloudflare".to_string()),
                    confidence: 0.95,
                    indicators: vec!["cdn".to_string()],
                }),
                load_balancer_info: Some(LoadBalancerInfo {
                    detected: true,
                    lb_type: Some("AWS ALB".to_string()),
                    sticky_sessions: true,
                    indicators: vec!["sticky sessions".to_string()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(view.should_render_fingerprint_and_summary_sections());
        assert!(view.should_render_fingerprint_view());
        assert!(view.should_render_tls_sections());
    }

    #[test]
    fn test_has_fingerprint_results_includes_advanced_fingerprint_data() {
        let results = ScanResults {
            advanced: Some(crate::scanner::AdvancedResults {
                cdn_detection: Some(CdnDetection {
                    is_cdn: false,
                    cdn_provider: None,
                    confidence: 0.1,
                    indicators: vec![],
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(view.has_fingerprint_results());
    }

    #[test]
    fn test_should_render_post_scan_notices_for_uses_storage_notice_without_artifacts() {
        let results = ScanResults::default();
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: Some(123),
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(view.should_render_post_scan_notices_for(false));
        assert_eq!(view.stored_scan_id_for_post_scan_notices(false), Some(123));
        assert!(view.should_render_post_scan_notices());
    }

    #[test]
    fn artifact_notice_accessors_reflect_post_processing_and_artifact_context() {
        let results = ScanResults::default();
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: Some(456),
            should_fail_exit: true,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(view.post_processing().should_fail_exit());
        assert!(view.should_fail_exit());
        assert!(view.should_render_storage_notice());
        assert!(view.should_render_artifact_notices());
        assert!(view.should_render_artifact_notices_for(true));
        assert!(!view.should_render_artifact_notices_for(false));
    }

    #[test]
    fn test_should_render_post_scan_notices_for_without_storage_id_requires_artifacts_context() {
        let results = ScanResults::default();
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(!view.should_render_post_scan_notices_for(false));
        assert_eq!(view.stored_scan_id_for_post_scan_notices(false), None);
        assert!(!view.should_render_post_scan_notices());
    }

    #[test]
    fn an_incomplete_scan_without_results_is_still_exported() {
        // Regression: a scan whose only phase failed (a JARM run against a
        // target that stopped answering) wrote no --json/--sarif file at all.
        let mut results = ScanResults::default();
        let post_processing = || ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: false,
        };
        let view = ScanCliView {
            results: &results,
            post_processing: post_processing(),
        };
        assert!(!view.should_export_artifacts(), "nothing to report");

        results.add_failed_phase(
            "Capturing TLS Fingerprints",
            "the target stopped answering during the scan",
        );
        let view = ScanCliView {
            results: &results,
            post_processing: post_processing(),
        };
        assert!(view.should_export_artifacts());
        assert!(view.export_view().should_build_export_plan());
    }

    #[test]
    fn policy_failure_keeps_scan_artifacts_exportable() {
        let mut results = ScanResults::default();
        results
            .protocols
            .push(new_protocol_result(Protocol::TLS12, true));
        let post_processing = ScanPostProcessingView {
            compliance_report: None,
            policy_result: None,
            stored_scan_id: None,
            should_fail_exit: true,
        };
        let view = ScanCliView {
            results: &results,
            post_processing,
        };

        assert!(!view.should_skip_artifacts());
        assert!(view.should_export_artifacts());
    }
}
