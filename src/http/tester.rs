// HTTP Security Headers Analyzer - Fetch and analyze HTTP headers

use super::headers::{HeaderIssue, SecurityHeaderChecker};
use crate::Result;
use crate::utils::network::{Target, canonical_target};
use crate::utils::network_runtime;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// HTTP header analysis result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderAnalysisResult {
    /// Raw response headers. Serialized in sorted key order so JSON/XML output
    /// is deterministic across runs (a `HashMap` otherwise emits keys in random
    /// hash order).
    #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
    pub headers: HashMap<String, String>,
    pub issues: Vec<HeaderIssue>,
    pub score: u8,
    pub grade: SecurityGrade,

    // Advanced analysis fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsts_analysis: Option<super::headers_advanced::HstsAnalysis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hpkp_analysis: Option<super::headers_advanced::HpkpAnalysis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie_analysis: Option<super::headers_advanced::CookieAnalysis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datetime_check: Option<super::headers_advanced::DateTimeCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner_detection: Option<super::headers_advanced::BannerDetection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reverse_proxy_detection: Option<super::headers_advanced::ReverseProxyDetection>,

    // HTTP response metadata (Gap 5)
    /// HTTP status code from the response
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status_code: Option<u16>,

    /// Redirect location if status is 3xx
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,

    /// Chain of redirect locations (if following redirects)
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub redirect_chain: Vec<String>,

    /// Server hostname from the Server header or reverse DNS
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_hostname: Option<String>,
}

/// Security grade
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityGrade {
    A,
    B,
    C,
    D,
    F,
}

/// Response metadata captured during fetch
#[derive(Debug, Clone)]
struct ResponseMetadata {
    headers: HashMap<String, String>,
    set_cookie_values: Vec<String>,
    status_code: u16,
    redirect_location: Option<String>,
    server_hostname: Option<String>,
}

fn header_value_to_string(name: &str, value: &reqwest::header::HeaderValue) -> Result<String> {
    value
        .to_str()
        .map(str::to_string)
        .map_err(|error| crate::error::TlsError::ParseError {
            message: format!("Invalid HTTP response header {name}: {error}"),
        })
}

/// HTTP security headers analyzer
pub struct HeaderAnalyzer {
    target: Target,
    timeout: Duration,
    custom_headers: Vec<(String, String)>,
    user_agent: String,
    client_identity_pem: Option<Vec<u8>>,
    /// `--sni-name` override. When set it is sent as the TLS SNI and used as
    /// the HTTP `Host` header, so the request reaches the same virtual host
    /// the TLS phases scanned.
    sni_hostname: Option<String>,
}

/// Host for the header request URL: the `--sni-name` override when set, so it is
/// sent as both SNI and `Host`. A proxy CONNECTs to the URL host and reqwest cannot
/// split SNI from it, so behind `--proxy` the override is dropped rather than
/// routing the request to the wrong host.
fn request_host<'a>(behind_proxy: bool, sni: Option<&'a str>, target_host: &'a str) -> &'a str {
    match (behind_proxy, sni) {
        (false, Some(sni)) => sni,
        (true, Some(_)) => {
            tracing::warn!(
                event = "http_headers.sni_override_ignored",
                reason = "proxy",
                "--sni-name is not applied to the HTTP header request behind --proxy"
            );
            target_host
        }
        (_, None) => target_host,
    }
}

impl HeaderAnalyzer {
    /// Create new header analyzer
    pub fn new(target: Target) -> Self {
        Self {
            target,
            timeout: Duration::from_secs(10),
            custom_headers: Vec::new(),
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string(),
            client_identity_pem: None,
            sni_hostname: None,
        }
    }

    /// Create new header analyzer with custom headers
    pub fn with_custom_headers(target: Target, custom_headers: Vec<(String, String)>) -> Self {
        Self {
            target,
            timeout: Duration::from_secs(10),
            custom_headers,
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string(),
            client_identity_pem: None,
            sni_hostname: None,
        }
    }

    /// Present the `--mtls`/`--pk`+`--certs` client certificate, so header
    /// analysis works on servers that require client authentication.
    pub fn with_client_identity(mut self, mtls: Option<&crate::utils::mtls::MtlsConfig>) -> Self {
        self.client_identity_pem = mtls.map(crate::utils::mtls::MtlsConfig::identity_pem);
        self
    }

    /// Send `sni_hostname` (from `--sni-name`) as the TLS SNI and HTTP `Host`
    /// instead of the target hostname. The connection still goes to the
    /// target's resolved address.
    pub fn with_sni(mut self, sni_hostname: Option<String>) -> Self {
        self.sni_hostname = sni_hostname;
        self
    }

    /// Set user agent
    pub fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = user_agent;
        self
    }

    /// Configured user agent (test introspection only).
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(crate) fn user_agent_for_test(&self) -> &str {
        &self.user_agent
    }

    /// Configured `--sni-name` override (test introspection only).
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(crate) fn sni_hostname_for_test(&self) -> Option<&str> {
        self.sni_hostname.as_deref()
    }

    /// Configured custom headers (test introspection only).
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(crate) fn custom_headers_for_test(&self) -> &[(String, String)] {
        &self.custom_headers
    }

    /// Analyze HTTP security headers
    pub async fn analyze(&self) -> Result<HeaderAnalysisResult> {
        // Fetch headers via HTTPS
        let metadata = self.fetch_headers().await?;

        // Check headers for issues
        let issues = SecurityHeaderChecker::check_all_headers(&metadata.headers);

        // Calculate score and grade
        let score = Self::calculate_score(&issues);
        let grade = Self::calculate_grade(score);

        // Advanced analysis - integrate headers_advanced.rs functions
        use super::headers_advanced;

        // Parse HSTS
        let hsts_analysis = Some(headers_advanced::parse_hsts(&metadata.headers));

        // Parse HPKP
        let hpkp_analysis = Some(headers_advanced::parse_hpkp(&metadata.headers));

        // Parse cookies - use individually collected Set-Cookie headers
        let set_cookie_headers = metadata.set_cookie_values;
        let cookie_analysis = if !set_cookie_headers.is_empty() {
            Some(headers_advanced::parse_cookies(&set_cookie_headers))
        } else {
            None
        };

        // Check date/time synchronization
        let datetime_check = Some(headers_advanced::check_datetime(&metadata.headers));

        // Detect application banners
        let banner_detection = Some(headers_advanced::detect_banners(&metadata.headers));

        // Detect reverse proxy
        let reverse_proxy_detection =
            Some(headers_advanced::detect_reverse_proxy(&metadata.headers));

        Ok(HeaderAnalysisResult {
            headers: metadata.headers,
            issues,
            score,
            grade,
            hsts_analysis,
            hpkp_analysis,
            cookie_analysis,
            datetime_check,
            banner_detection,
            reverse_proxy_detection,
            http_status_code: Some(metadata.status_code),
            redirect_location: metadata.redirect_location,
            redirect_chain: Vec::new(), // Will be populated when following redirects
            server_hostname: metadata.server_hostname,
        })
    }

    /// Fetch HTTP headers from target
    async fn fetch_headers(&self) -> Result<ResponseMetadata> {
        let proxy = network_runtime::current_proxy();
        let request_host = request_host(
            proxy.is_some(),
            self.sni_hostname.as_deref(),
            &self.target.hostname,
        );
        let url = request_url(request_host, self.target.port);

        let mut client_builder = reqwest::Client::builder()
            .timeout(self.timeout)
            .danger_accept_invalid_certs(true) // Accept any cert since we're checking headers
            .user_agent(&self.user_agent)
            .redirect(reqwest::redirect::Policy::none()); // Do not follow redirects

        if let Some(connect_addr) = resolved_connect_addr(&self.target, request_host)? {
            client_builder = client_builder.resolve(request_host, connect_addr);
        }

        if let Some(proxy) = proxy {
            client_builder = client_builder.proxy(reqwest::Proxy::all(proxy.url())?);
        }

        if let Some(identity_pem) = &self.client_identity_pem {
            client_builder = client_builder.identity(reqwest::Identity::from_pem(identity_pem)?);
        }

        let client = client_builder.build()?;

        let mut request = client.get(&url);

        // Add custom headers if specified
        for (name, value) in &self.custom_headers {
            request = request.header(name, value);
        }

        let request_started = std::time::Instant::now();
        let response = request
            .send()
            .await
            .map_err(|e| crate::error::TlsError::Other(format!("Failed to fetch headers: {e}")))?;

        // Capture HTTP status code
        let status_code = response.status().as_u16();
        #[rustfmt::skip]
        tracing::debug!(event_name = "http.headers.fetch.completed", http_status = status_code, duration_ms = request_started.elapsed().as_millis() as u64, "HTTP header request completed");

        // Capture redirect location if this is a redirect (3xx status code)
        let redirect_location = if response.status().is_redirection() {
            #[rustfmt::skip]
            tracing::info!(event_name = "http.headers.redirect.detected", http_status = status_code, reason = response.status().canonical_reason().unwrap_or("Unknown"), "HTTP redirect detected");

            response
                .headers()
                .get("location")
                .map(|value| header_value_to_string("location", value))
                .transpose()?
        } else {
            None
        };

        // Extract server hostname from Server header
        let server_hostname = response
            .headers()
            .get("server")
            .map(|value| header_value_to_string("server", value))
            .transpose()?;

        // Collect Set-Cookie headers separately (RFC 7230 prohibits comma-joining them)
        let mut set_cookie_values: Vec<String> = Vec::new();
        // Collect all other headers, preserving duplicates by joining with comma
        // (RFC 7230 Section 3.2.2: multiple values can be combined with commas)
        let mut headers = HashMap::new();
        for (name, value) in response.headers().iter() {
            let value_str = header_value_to_string(name.as_str(), value)?;
            if name.as_str().eq_ignore_ascii_case("set-cookie") {
                // RFC 7230 §3.2.2 prohibits combining Set-Cookie values with commas.
                set_cookie_values.push(value_str);
            } else {
                headers
                    .entry(name.to_string())
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&value_str);
                    })
                    .or_insert(value_str);
            }
        }

        Ok(ResponseMetadata {
            headers,
            set_cookie_values,
            status_code,
            redirect_location,
            server_hostname,
        })
    }

    /// Calculate security score (0-100)
    fn calculate_score(issues: &[HeaderIssue]) -> u8 {
        use super::headers::IssueSeverity;

        let mut score: u8 = 100;

        for issue in issues {
            let deduction = match issue.severity {
                IssueSeverity::Critical => 20,
                IssueSeverity::High => 15,
                IssueSeverity::Medium => 10,
                IssueSeverity::Low => 5,
                IssueSeverity::Info => 0,
            };
            score = score.saturating_sub(deduction);
        }

        score
    }

    /// Calculate security grade from score
    fn calculate_grade(score: u8) -> SecurityGrade {
        match score {
            90..=100 => SecurityGrade::A,
            75..=89 => SecurityGrade::B,
            60..=74 => SecurityGrade::C,
            40..=59 => SecurityGrade::D,
            _ => SecurityGrade::F,
        }
    }
}

/// URL whose host reqwest sends as both the TLS SNI and the HTTP `Host`.
fn request_url(request_host: &str, port: u16) -> String {
    format!("https://{}/", canonical_target(request_host, port))
}

/// Address to pin `request_host` to, so the request reaches the scanned
/// target even when `request_host` is an `--sni-name` override. An IP-literal
/// host needs no pin.
fn resolved_connect_addr(target: &Target, request_host: &str) -> Result<Option<SocketAddr>> {
    if request_host.parse::<IpAddr>().is_ok() {
        Ok(None)
    } else {
        target
            .socket_addrs()
            .into_iter()
            .next()
            .map(Some)
            .ok_or_else(|| {
                crate::error::TlsError::Other(
                    "No resolved IP address available for target".to_string(),
                )
            })
    }
}

impl HeaderAnalysisResult {
    /// Get summary text
    pub fn summary(&self) -> String {
        format!(
            "Security Headers Grade: {:?} (Score: {}/100, {} issues)",
            self.grade,
            self.score,
            self.issues.len()
        )
    }

    /// Get critical and high severity issues
    pub fn critical_issues(&self) -> Vec<&HeaderIssue> {
        use super::headers::IssueSeverity;

        self.issues
            .iter()
            .filter(|i| matches!(i.severity, IssueSeverity::Critical | IssueSeverity::High))
            .collect()
    }
}

impl SecurityGrade {
    /// Get color for grade
    pub fn color(&self) -> &'static str {
        match self {
            SecurityGrade::A => "green",
            SecurityGrade::B => "blue",
            SecurityGrade::C => "yellow",
            SecurityGrade::D => "orange",
            SecurityGrade::F => "red",
        }
    }

    /// Get description
    pub fn description(&self) -> &'static str {
        match self {
            SecurityGrade::A => "Excellent security headers",
            SecurityGrade::B => "Good security headers",
            SecurityGrade::C => "Fair security headers",
            SecurityGrade::D => "Poor security headers",
            SecurityGrade::F => "Failing security headers",
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::headers::IssueType;
    use crate::utils::test_support::localhost_target;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    async fn spawn_https_server(response: String) -> u16 {
        spawn_https_server_bytes(response.into_bytes()).await
    }

    async fn spawn_https_server_bytes(response: Vec<u8>) -> u16 {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(key_der);

        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut tls_stream) = acceptor.accept(stream).await
            {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buffer = [0u8; 4096];
                let _ = tls_stream.read(&mut buffer).await;
                let _ = tls_stream.write_all(&response).await;
                let _ = tls_stream.shutdown().await;
            }
        });

        port
    }

    #[tokio::test]
    async fn client_identity_is_presented_to_servers_requiring_client_auth() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

        let _ = crate::utils::rustls_provider::install_default();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);
        let client_key = KeyPair::generate().unwrap();
        let client_cert = CertificateParams::new(vec!["client.example".to_string()])
            .unwrap()
            .signed_by(&client_key, &ca_issuer)
            .unwrap();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(std::sync::Arc::new(roots))
            .build()
            .unwrap();
        let config = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    server.signing_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let mut buffer = [0u8; 4096];
                        let _ = tls.read(&mut buffer).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        let without_identity = HeaderAnalyzer::new(localhost_target(port)).analyze().await;
        assert!(without_identity.is_err());

        let mtls = crate::utils::mtls::MtlsConfig {
            cert_chain: vec![client_cert.der().clone()],
            private_key: rustls_pki_types::PrivateKeyDer::Pkcs8(
                rustls_pki_types::PrivatePkcs8KeyDer::from(client_key.serialize_der()),
            ),
        };
        let with_identity = HeaderAnalyzer::new(localhost_target(port))
            .with_client_identity(Some(&mtls))
            .analyze()
            .await
            .expect("header analysis should succeed with the client certificate");
        assert_eq!(with_identity.http_status_code, Some(200));
    }

    #[test]
    fn test_score_calculation() {
        let issues = vec![HeaderIssue {
            header_name: "HSTS".to_string(),
            severity: crate::http::headers::IssueSeverity::High,
            issue_type: IssueType::Missing,
            description: "Missing HSTS".to_string(),
            recommendation: "Add HSTS".to_string(),
            preload_status: None,
        }];

        let score = HeaderAnalyzer::calculate_score(&issues);
        assert_eq!(score, 85); // 100 - 15
    }

    #[test]
    fn test_grade_calculation() {
        assert_eq!(HeaderAnalyzer::calculate_grade(95), SecurityGrade::A);
        assert_eq!(HeaderAnalyzer::calculate_grade(80), SecurityGrade::B);
        assert_eq!(HeaderAnalyzer::calculate_grade(65), SecurityGrade::C);
        assert_eq!(HeaderAnalyzer::calculate_grade(50), SecurityGrade::D);
        assert_eq!(HeaderAnalyzer::calculate_grade(30), SecurityGrade::F);
    }

    #[test]
    fn test_score_calculation_multiple_severities() {
        let issues = vec![
            HeaderIssue {
                header_name: "HSTS".to_string(),
                severity: crate::http::headers::IssueSeverity::High,
                issue_type: IssueType::Missing,
                description: "Missing HSTS".to_string(),
                recommendation: "Add HSTS".to_string(),
                preload_status: None,
            },
            HeaderIssue {
                header_name: "X-Content-Type-Options".to_string(),
                severity: crate::http::headers::IssueSeverity::Low,
                issue_type: IssueType::Missing,
                description: "Missing XCTO".to_string(),
                recommendation: "Add XCTO".to_string(),
                preload_status: None,
            },
        ];

        let score = HeaderAnalyzer::calculate_score(&issues);
        assert_eq!(score, 80); // 100 - 15 - 5
    }

    #[test]
    fn test_critical_header_findings_saturate_the_score_at_zero() {
        let issues = vec![
            HeaderIssue {
                header_name: "Content-Security-Policy".to_string(),
                severity: crate::http::headers::IssueSeverity::Critical,
                issue_type: IssueType::Missing,
                description: "critical fixture".to_string(),
                recommendation: "configure the policy".to_string(),
                preload_status: None,
            };
            6
        ];

        assert_eq!(HeaderAnalyzer::calculate_score(&issues), 0);
    }

    #[test]
    fn test_security_grade_color() {
        assert_eq!(SecurityGrade::A.color(), "green");
        assert_eq!(SecurityGrade::B.color(), "blue");
        assert_eq!(SecurityGrade::C.color(), "yellow");
        assert_eq!(SecurityGrade::D.color(), "orange");
        assert_eq!(SecurityGrade::F.color(), "red");
    }

    #[test]
    fn test_result_summary_and_critical_issue_filter() {
        let issue = |severity| HeaderIssue {
            header_name: format!("{severity:?}"),
            severity,
            issue_type: IssueType::Missing,
            description: "fixture".to_string(),
            recommendation: "fixture".to_string(),
            preload_status: None,
        };
        let result = HeaderAnalysisResult {
            headers: HashMap::new(),
            issues: vec![
                issue(crate::http::headers::IssueSeverity::Critical),
                issue(crate::http::headers::IssueSeverity::High),
                issue(crate::http::headers::IssueSeverity::Low),
            ],
            score: 60,
            grade: SecurityGrade::C,
            hsts_analysis: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            server_hostname: None,
        };

        assert_eq!(
            result.summary(),
            "Security Headers Grade: C (Score: 60/100, 3 issues)"
        );
        assert_eq!(result.critical_issues().len(), 2);
    }

    #[tokio::test]
    async fn test_analyze_headers_ok_response() {
        let response =
            "HTTP/1.1 200 OK\r\nServer: TestServer\r\nContent-Length: 0\r\n\r\n".to_string();
        let port = spawn_https_server(response).await;
        let target = localhost_target(port);

        let analyzer = HeaderAnalyzer::new(target);
        let result = analyzer.analyze().await.unwrap();
        assert_eq!(result.http_status_code, Some(200));
        assert_eq!(result.redirect_location, None);
        assert_eq!(result.server_hostname.as_deref(), Some("TestServer"));
        assert!(result.headers.contains_key("server"));
    }

    #[tokio::test]
    async fn test_analyze_headers_redirect() {
        let response =
            "HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n"
                .to_string();
        let port = spawn_https_server(response).await;
        let target = localhost_target(port);

        let analyzer = HeaderAnalyzer::new(target);
        let result = analyzer.analyze().await.unwrap();
        assert_eq!(result.http_status_code, Some(302));
        assert_eq!(
            result.redirect_location.as_deref(),
            Some("https://example.com/")
        );
    }

    #[tokio::test]
    async fn test_analyze_headers_preserves_cookies_and_combines_other_duplicates() {
        let response = "HTTP/1.1 200 OK\r\nSet-Cookie: first=1; Secure\r\nSet-Cookie: second=2; HttpOnly\r\nX-Duplicate: first\r\nX-Duplicate: second\r\nContent-Length: 0\r\n\r\n".to_string();
        let port = spawn_https_server(response).await;
        let target = localhost_target(port);
        let analyzer = HeaderAnalyzer::with_custom_headers(
            target,
            vec![("x-test-client".to_string(), "coverage".to_string())],
        );

        let result = analyzer
            .analyze()
            .await
            .expect("headers should be analyzed");
        let cookies = result.cookie_analysis.expect("cookies should be parsed");
        assert!(!cookies.cookies.is_empty());
        assert!(
            result.headers["x-duplicate"].contains("first")
                && result.headers["x-duplicate"].contains("second")
        );
    }

    #[tokio::test]
    async fn test_analyze_headers_redirect_without_location_has_no_redirect_target() {
        let port =
            spawn_https_server("HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n".to_string()).await;
        let analyzer = HeaderAnalyzer::new(localhost_target(port));

        let result = analyzer
            .analyze()
            .await
            .expect("redirect should be analyzed");
        assert_eq!(result.http_status_code, Some(302));
        assert_eq!(result.redirect_location, None);
    }

    #[tokio::test]
    async fn test_analyze_headers_reports_invalid_redirect_location_encoding() {
        let response =
            b"HTTP/1.1 302 Found\r\nLocation: \xff\r\nContent-Length: 0\r\n\r\n".to_vec();
        let port = spawn_https_server_bytes(response).await;
        let analyzer = HeaderAnalyzer::new(localhost_target(port));

        let error = analyzer
            .analyze()
            .await
            .expect_err("invalid redirect location should fail decoding");
        assert!(
            error
                .to_string()
                .contains("Invalid HTTP response header location")
        );
    }

    #[tokio::test]
    async fn test_analyze_headers_maps_connection_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();

        let error = HeaderAnalyzer::new(target)
            .analyze()
            .await
            .expect_err("closed local port should fail the request");
        assert!(error.to_string().contains("Failed to fetch headers"));
    }

    #[tokio::test]
    async fn test_analyze_headers_uses_scoped_proxy_configuration() {
        let analyzer = HeaderAnalyzer::new(localhost_target(443));
        let result = network_runtime::scope_proxy(
            Some("http://127.0.0.1:1".to_string()),
            analyzer.analyze(),
        )
        .await;

        let error = result.expect_err("unavailable local proxy should fail the request");
        assert!(error.to_string().contains("Failed to fetch headers"));
    }

    struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_request_host_prefers_the_sni_override_unless_proxied() {
        assert_eq!(request_host(false, Some("sni"), "target"), "sni");
        assert_eq!(request_host(true, Some("sni"), "target"), "target");
        assert_eq!(request_host(false, None, "target"), "target");
        assert_eq!(request_host(true, None, "target"), "target");
    }

    #[tokio::test]
    async fn test_sni_override_is_not_sent_to_the_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });

        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = std::sync::Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);
        let analyzer =
            HeaderAnalyzer::new(localhost_target(443)).with_sni(Some("vhost.sni.test".into()));
        let result = network_runtime::scope_proxy(
            Some(format!("http://127.0.0.1:{proxy_port}")),
            analyzer.analyze(),
        )
        .await;
        std::io::Write::flush(&mut LogWriter(std::sync::Arc::clone(&logs))).unwrap();
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("http_headers.sni_override_ignored"), "{logs}");

        assert!(result.is_err(), "the fake proxy closes without answering");
        let connect = accept.await.unwrap();
        assert!(connect.starts_with("CONNECT localhost:443"), "{connect}");
    }

    #[tokio::test]
    async fn test_analyze_headers_uses_resolved_ip_for_hostname_target() {
        let response =
            "HTTP/1.1 200 OK\r\nServer: ResolvedIP\r\nContent-Length: 0\r\n\r\n".to_string();
        let port = spawn_https_server(response).await;
        let target = Target::with_ips(
            "header-test.invalid".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();

        let analyzer = HeaderAnalyzer::new(target);
        let result = analyzer.analyze().await.unwrap();

        assert_eq!(result.http_status_code, Some(200));
        assert_eq!(result.server_hostname.as_deref(), Some("ResolvedIP"));
    }

    #[tokio::test]
    async fn test_analyze_headers_rejects_invalid_header_encoding() {
        let response = b"HTTP/1.1 200 OK\r\nServer: \xff\r\nContent-Length: 0\r\n\r\n".to_vec();
        let port = spawn_https_server_bytes(response).await;
        let target = localhost_target(port);

        let analyzer = HeaderAnalyzer::new(target);
        let err = analyzer
            .analyze()
            .await
            .expect_err("invalid header should fail");

        assert!(
            err.to_string()
                .contains("Invalid HTTP response header server")
        );
    }

    #[tokio::test]
    async fn test_sni_override_is_sent_as_sni_and_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = std::sync::Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert_der],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(key_der),
                )
                .unwrap(),
        );
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let start =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                    .await
                    .unwrap();
            let sni = start.client_hello().server_name().map(str::to_string);
            let mut tls_stream = start.into_stream(config).await.unwrap();
            let mut request = [0u8; 4096];
            let length = tls_stream.read(&mut request).await.unwrap();
            tls_stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let _ = tls_stream.shutdown().await;
            (
                sni,
                String::from_utf8_lossy(&request[..length]).to_lowercase(),
            )
        });

        // IP-literal target: without the override no SNI would be sent and
        // `Host` would be the IP.
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        HeaderAnalyzer::new(target)
            .with_sni(Some("vhost.sni.test".to_string()))
            .analyze()
            .await
            .expect("loopback header analysis should succeed");

        let (sni, request) = server.await.unwrap();
        assert_eq!(sni.as_deref(), Some("vhost.sni.test"), "{request}");
        assert!(
            request.contains(&format!("host: vhost.sni.test:{port}\r\n")),
            "{request}"
        );
    }

    #[test]
    fn test_resolved_connect_addr_pins_sni_override_for_ip_targets() {
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            8443,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();

        assert_eq!(
            resolved_connect_addr(&target, "vhost.sni.test").unwrap(),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443))
        );
    }

    #[test]
    fn test_target_url_brackets_ipv6() {
        let target = Target::with_ips(
            "2001:db8::1".to_string(),
            443,
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        )
        .unwrap();

        assert_eq!(
            request_url(&target.hostname, target.port),
            "https://[2001:db8::1]:443/"
        );
    }

    #[test]
    fn test_resolved_connect_addr_uses_primary_ip_for_hostname_targets() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();

        assert_eq!(
            resolved_connect_addr(&target, &target.hostname).unwrap(),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443))
        );
    }

    #[test]
    fn test_resolved_connect_addr_skips_ip_literal_targets() {
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            443,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();

        assert_eq!(
            resolved_connect_addr(&target, &target.hostname).unwrap(),
            None
        );
    }

    #[test]
    fn test_resolved_connect_addr_requires_an_address_for_hostnames() {
        let target = Target {
            hostname: "unresolved.invalid".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        assert!(matches!(
            resolved_connect_addr(&target, &target.hostname),
            Err(crate::TlsError::Other(message))
                if message == "No resolved IP address available for target"
        ));
    }

    #[test]
    fn test_security_grade_description() {
        assert!(SecurityGrade::A.description().contains("Excellent"));
        assert!(SecurityGrade::B.description().contains("Good"));
        assert!(SecurityGrade::C.description().contains("Fair"));
        assert!(SecurityGrade::D.description().contains("Poor"));
        assert!(SecurityGrade::F.description().contains("Failing"));
    }
}
