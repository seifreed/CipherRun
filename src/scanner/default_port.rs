use crate::application::ScanRequest;
use crate::application::ports::ScannerPort;
use crate::scanner::{ScanResults, Scanner};
use async_trait::async_trait;

const DISCOVERY_PROGRESS_LABEL: &str =
    "Discovering sibling hosts and checking post-quantum key exchange";

/// Default ScannerPort implementation that creates and runs a Scanner directly.
pub struct DefaultScannerPort;

#[async_trait]
impl ScannerPort for DefaultScannerPort {
    async fn scan(&self, request: ScanRequest) -> crate::Result<ScanResults> {
        let discovery = crate::pqc::host_discovery::DiscoverySettings::from_request(&request);
        let target = request.target.clone();
        let show_progress = !request.presentation_mode.suppresses_progress();
        let scanner = Scanner::new(request)?;
        let results = scanner.run().await?;
        if discovery.is_some() && show_progress {
            use crate::scanner::phases::ScanProgressReporter;
            crate::scanner::phases::TerminalProgressReporter::new()
                .on_phase_start(DISCOVERY_PROGRESS_LABEL);
        }
        Ok(crate::pqc::host_discovery::attach_default(discovery, target.as_deref(), results).await)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::DefaultScannerPort;
    use crate::application::{ScanRequest, ports::ScannerPort};

    #[tokio::test]
    async fn rejects_a_request_without_a_target() {
        let mut request = ScanRequest::default();
        request.scan.proto.tls12 = true;
        let error = DefaultScannerPort.scan(request).await.unwrap_err();

        assert!(error.to_string().contains("A target is required"));
    }

    #[tokio::test]
    async fn runs_a_scan_for_a_local_target() {
        // Accept and immediately close connections: the target is reachable
        // but speaks no TLS, so the scan runs and finds nothing.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let mut request = ScanRequest {
            target: Some("127.0.0.1".to_string()),
            port: Some(port),
            ..ScanRequest::default()
        };
        request.network.allow_private = true;
        request.scan.proto.tls12 = true;

        let result = DefaultScannerPort.scan(request).await.unwrap();

        assert_eq!(result.target, format!("127.0.0.1:{port}"));
    }

    #[tokio::test]
    async fn discovery_on_an_ip_target_is_skipped_with_a_warning() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let mut request = ScanRequest {
            target: Some("127.0.0.1".to_string()),
            port: Some(port),
            ..ScanRequest::default()
        };
        request.network.allow_private = true;
        request.scan.proto.tls12 = true;
        request.scan.scope.discover_hosts = true;

        let result = DefaultScannerPort.scan(request).await.unwrap();

        assert!(result.host_discovery.is_none());
        assert!(
            result
                .scan_metadata
                .human_warnings
                .iter()
                .any(|w| w.contains("Sibling host discovery skipped"))
        );
    }
}
