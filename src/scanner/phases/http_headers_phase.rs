// HTTP Security Headers Analysis Phase - Analyzes HTTP security headers
//
// This phase is responsible for analyzing HTTP security headers returned
// by the target server and evaluating their security posture.
//
// Responsibilities (Single Responsibility Principle):
// - Configure HTTP header analyzer with CLI arguments
// - Fetch and analyze HTTP response headers
// - Evaluate security headers (HSTS, CSP, X-Frame-Options, etc.)
// - Store header analysis results in scan context
//
// Dependencies:
// - HeaderAnalyzer (domain logic for HTTP header analysis)
// - ScanRequest (scan configuration for custom headers, user agent)
// - Target (server information)
//
// Security headers analyzed:
// - HSTS (HTTP Strict Transport Security)
// - CSP (Content Security Policy)
// - X-Frame-Options (clickjacking protection)
// - X-Content-Type-Options (MIME sniffing protection)
// - X-XSS-Protection (XSS filter)
// - Referrer-Policy (referrer information control)
// - Permissions-Policy (feature policy)
// - Set-Cookie flags (Secure, HttpOnly, SameSite)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::http::tester::HeaderAnalyzer;
use async_trait::async_trait;
use base64::Engine;

/// Base64-encode `user:password` credentials for an HTTP Basic `Authorization`
/// header. The credential string is used verbatim; callers pass it in the
/// `user:password` form expected by RFC 7617.
fn encode_basic_auth(credentials: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes())
}

/// HTTP security headers analysis phase
///
/// Analyzes HTTP security headers to identify missing or misconfigured
/// security controls. This phase makes an HTTPS request to the target
/// and evaluates the response headers.
///
/// Configuration sources (from ScanRequest):
/// - Custom headers (--header "Name: Value")
/// - User agent override (--sneaky mode)
/// - Header testing enable/disable (--headers)
/// - Baseline scan policy for implicit execution
pub struct HttpHeadersPhase;

impl HttpHeadersPhase {
    /// Create a new HTTP headers analysis phase
    pub fn new() -> Self {
        Self
    }

    /// Configure HeaderAnalyzer with CLI arguments
    ///
    /// This method implements the Builder Pattern to construct a properly
    /// configured HeaderAnalyzer based on CLI flags. It applies:
    /// 1. Custom headers from --header flags
    /// 2. User agent override for sneaky mode
    ///
    /// Custom headers format: "Header-Name: Header-Value"
    /// Example: --header "Authorization: Bearer token123"
    fn configure_analyzer(&self, context: &mut ScanContext) -> HeaderAnalyzer {
        let target = context.target();

        // Collect custom headers from --reqheader, then append an Authorization
        // header derived from --basicauth so credentials reach the target.
        let mut custom_headers: Vec<(String, String)> = context
            .args
            .http
            .custom_headers
            .iter()
            .filter_map(|h| {
                // Split on first colon only
                if let Some((name, value)) = h.split_once(':') {
                    Some((name.trim().to_string(), value.trim().to_string()))
                } else {
                    // The value is not echoed: a malformed `Authorization`
                    // header still carries its credential, and warnings are
                    // written to every report.
                    context.results.add_human_warning(
                        "Ignored a --reqheader value without a colon; expected 'Name: Value'",
                    );
                    None
                }
            })
            .collect();

        if let Some(credentials) = &context.args.http.basicauth {
            custom_headers.push((
                "Authorization".to_string(),
                format!("Basic {}", encode_basic_auth(credentials)),
            ));
        }

        let mut analyzer = if custom_headers.is_empty() {
            HeaderAnalyzer::new(target)
        } else {
            HeaderAnalyzer::with_custom_headers(target, custom_headers)
        };

        // User-Agent precedence: an explicit --user-agent overrides everything,
        // otherwise --sneaky selects a common-browser user agent to avoid detection.
        if let Some(user_agent) = &context.args.http.user_agent {
            analyzer = analyzer.with_user_agent(user_agent.clone());
        } else if context.args.http.sneaky {
            use crate::utils::sneaky::SneakyConfig;
            let sneaky_config = SneakyConfig::new(true);
            analyzer = analyzer.with_user_agent(sneaky_config.user_agent().to_string());
        }

        analyzer
            .with_client_identity(context.mtls_config.as_ref())
            .with_sni(context.args.tls.sni_name.clone())
            .with_pinned_address(context.args.ip.is_some())
            .with_hsts_preload(context.args.http.hsts_preload)
            .with_allow_private(context.args.network.allow_private)
            .with_allowed_cidrs(context.args.network.allow_cidrs.clone())
    }
}

impl Default for HttpHeadersPhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for HttpHeadersPhase {
    fn name(&self) -> &'static str {
        "Analyzing HTTP Security Headers"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        // Run if:
        // - Explicit header analysis requested (--headers)
        // - Baseline scan policy enables implicit header analysis
        args.should_run_http_headers_phase()
    }

    /// The baseline sends its header request to any direct-TLS port, which
    /// may not serve HTTP (IMAPS, LDAPS) or may accept no browser (a pure
    /// ML-KEM server): like testssl.sh, which skips the HTTP checks when the
    /// service does not answer HTTP, that leaves the scan complete. A header
    /// analysis the user asked for (`--headers`, `--assume-http`,
    /// `--hsts-preload`) that fails does not.
    fn failure_leaves_scan_incomplete(&self, args: &ScanRequest) -> bool {
        args.http_headers_requested()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Configure analyzer with all CLI options
        let analyzer = self.configure_analyzer(context);

        // Fetch and analyze HTTP headers
        // The analyze() method:
        // 1. Establishes HTTPS connection to target
        // 2. Sends HTTP GET request with custom headers
        // 3. Parses response headers
        // 4. Evaluates security headers against best practices
        // 5. Assigns a security grade (A, B, C, D, F)
        let header_results = analyzer.analyze().await?;

        // Store results in context (using new ISP-compliant structure)
        context.results.http_mut().http_headers = Some(header_results);

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::phases::test_scan_context;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    async fn spawn_https_server() -> (u16, tokio::task::JoinHandle<()>) {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener
            .local_addr()
            .expect("listener should have a port")
            .port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should generate");
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                rustls_pki_types::PrivateKeyDer::Pkcs8(key_der),
            )
            .expect("test certificate should configure");
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("probe should connect");
            let mut stream = acceptor
                .accept(stream)
                .await
                .expect("TLS handshake should succeed");
            let mut request = [0; 4096];
            let _ = stream
                .read(&mut request)
                .await
                .expect("request should arrive");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nServer: phase-test\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("response should be sent");
        });
        (port, handle)
    }

    /// The baseline's header request to a service that may not serve HTTP
    /// failing leaves the scan complete; a requested analysis failing does not.
    #[test]
    fn only_a_requested_header_analysis_failing_leaves_the_scan_incomplete() {
        let phase = HttpHeadersPhase::new();
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(!phase.failure_leaves_scan_incomplete(&args));
        for set in [
            |args: &mut ScanRequest| args.scan.prefs.headers = true,
            |args: &mut ScanRequest| args.http.assume_http = true,
            |args: &mut ScanRequest| args.http.hsts_preload = true,
        ] {
            let mut args = ScanRequest::default();
            set(&mut args);
            assert!(phase.failure_leaves_scan_incomplete(&args));
        }
    }

    #[test]
    fn test_http_headers_phase_should_run() {
        let phase = HttpHeadersPhase::new();

        // Test with --headers flag
        let mut args = ScanRequest::default();
        args.scan.prefs.headers = true;
        assert!(phase.should_run(&args));

        // Test with --all flag
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(phase.should_run(&args));

        // Specific-focus scans should not implicitly enable header analysis.
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        args.scan.ciphers.show_sigs = true;
        assert!(!phase.should_run(&args));

        // Test with target specified (default scan, should NOT run)
        let args = ScanRequest {
            target: Some("example.com".to_string()),
            ..Default::default()
        };
        assert!(!phase.should_run(&args));

        // --assume-http forces header analysis even without --headers/baseline.
        let mut args = ScanRequest::default();
        args.http.assume_http = true;
        assert!(phase.should_run(&args));

        // Test with no relevant flags
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));
    }

    #[test]
    fn test_http_headers_phase_name() {
        let phase = HttpHeadersPhase::new();
        assert_eq!(phase.name(), "Analyzing HTTP Security Headers");
    }

    #[test]
    fn test_http_headers_phase_default() {
        let phase: HttpHeadersPhase = Default::default();
        assert_eq!(phase.name(), "Analyzing HTTP Security Headers");
    }

    #[tokio::test]
    async fn test_execute_stores_header_results() {
        let (port, server) = spawn_https_server().await;
        let mut context = test_scan_context(ScanRequest::default());
        context.target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid loopback address")],
        )
        .expect("loopback target should build");

        HttpHeadersPhase::new()
            .execute(&mut context)
            .await
            .expect("local HTTPS header analysis should succeed");
        server.await.expect("HTTPS server task should finish");

        assert!(
            context
                .results
                .http
                .as_ref()
                .and_then(|http| http.http_headers.as_ref())
                .is_some()
        );
    }

    #[test]
    fn test_http_headers_phase_configure_analyzer_custom_headers() {
        let mut args = ScanRequest::default();
        args.http.custom_headers = vec![
            "X-Test: value".to_string(),
            "Authorization Bearer s3cr3t".to_string(),
        ];
        let mut context = test_scan_context(args);
        let phase = HttpHeadersPhase::new();
        let _analyzer = phase.configure_analyzer(&mut context);
        let warnings = &context.results.scan_metadata.human_warnings;
        assert_eq!(
            warnings,
            &["Ignored a --reqheader value without a colon; expected 'Name: Value'"]
        );
        // Warnings reach every report, so the credential must not.
        assert!(!warnings.iter().any(|warning| warning.contains("s3cr3t")));
    }

    #[test]
    fn test_http_headers_phase_configure_analyzer_sneaky() {
        let mut args = ScanRequest::default();
        args.http.sneaky = true;
        let mut context = test_scan_context(args);
        let phase = HttpHeadersPhase::new();
        let _analyzer = phase.configure_analyzer(&mut context);
    }

    #[test]
    fn test_encode_basic_auth_matches_rfc7617_example() {
        // RFC 7617 example: "Aladdin:open sesame" -> "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        assert_eq!(
            encode_basic_auth("Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn test_configure_analyzer_explicit_user_agent_overrides_sneaky() {
        let mut args = ScanRequest::default();
        args.http.sneaky = true;
        args.http.user_agent = Some("CustomAgent/1.0".to_string());
        let mut context = test_scan_context(args);
        let phase = HttpHeadersPhase::new();
        let analyzer = phase.configure_analyzer(&mut context);
        assert_eq!(analyzer.user_agent_for_test(), "CustomAgent/1.0");
    }

    #[test]
    fn test_configure_analyzer_threads_sni_override() {
        let mut args = ScanRequest::default();
        args.tls.sni_name = Some("vhost.sni.test".to_string());
        let mut context = test_scan_context(args);
        let analyzer = HttpHeadersPhase::new().configure_analyzer(&mut context);
        assert_eq!(analyzer.sni_hostname_for_test(), Some("vhost.sni.test"));
    }

    #[test]
    fn test_configure_analyzer_threads_hsts_preload_opt_in() {
        let context = &mut test_scan_context(ScanRequest::default());
        let analyzer = HttpHeadersPhase::new().configure_analyzer(context);
        assert!(!analyzer.hsts_preload_enabled_for_test());

        let mut args = ScanRequest::default();
        args.http.hsts_preload = true;
        assert!(HttpHeadersPhase::new().should_run(&args));
        let mut context = test_scan_context(args);
        let analyzer = HttpHeadersPhase::new().configure_analyzer(&mut context);
        assert!(analyzer.hsts_preload_enabled_for_test());
    }

    #[test]
    fn test_configure_analyzer_basicauth_adds_authorization_header() {
        let mut args = ScanRequest::default();
        args.http.basicauth = Some("Aladdin:open sesame".to_string());
        let mut context = test_scan_context(args);
        let phase = HttpHeadersPhase::new();
        let analyzer = phase.configure_analyzer(&mut context);
        assert!(
            analyzer
                .custom_headers_for_test()
                .iter()
                .any(|(name, value)| {
                    name == "Authorization" && value == "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
                })
        );
    }
}
