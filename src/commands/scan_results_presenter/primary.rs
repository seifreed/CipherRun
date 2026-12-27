use super::ScanResultsPresenter;
use crate::application::ScanPrimaryTlsView;

impl ScanResultsPresenter<'_> {
    pub(super) fn render_primary_tls_sections(
        &self,
        formatter: &crate::output::ScannerFormatter<'_>,
        view: &ScanPrimaryTlsView<'_>,
    ) {
        if let Some(protocols) = view.protocols() {
            formatter.display_protocol_results(protocols);
        }
        if let Some(ciphers) = view.ciphers() {
            formatter.display_cipher_results(ciphers, view.cipher_phase_lost_target());
        }
        if let Some(cert_data) = view.certificate_results() {
            formatter.display_certificate_results(cert_data);
        }
        for chain in view.additional_certificate_chains() {
            formatter.display_additional_certificate_results(chain);
        }
        if let Some(report) = view.delegated_credential() {
            formatter.display_delegated_credential(report);
        }
        if let Some(headers) = view.http_header_results() {
            formatter.display_http_headers_results(headers);
        }
        if let Some(vulnerabilities) = view.vulnerabilities() {
            formatter.display_vulnerability_results(vulnerabilities);
        }
    }
}
