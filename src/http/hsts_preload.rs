// HSTS Preload List Checker - Verify if domain is in browser preload lists

use crate::constants::HTTP_REQUEST_TIMEOUT;
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::validate_hostname;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as TokioMutex;

/// Public hstspreload.org endpoint (the Chromium list, which Edge, Firefox
/// and Safari derive their lists from).
pub const HSTS_PRELOAD_API: &str = "https://hstspreload.org";

/// Label of the unlisted child name whose preload status shows whether a
/// parent entry with includeSubDomains covers a host.
const PRELOAD_COVERAGE_LABEL: &str = "cipherrun-preload-coverage";

/// Where a host stands on the HSTS preload list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreloadState {
    /// On the list, directly or through a parent domain with includeSubDomains.
    Preloaded,
    /// Submitted and waiting for inclusion.
    Pending,
    /// Not on the list (never submitted, rejected or removed).
    NotPreloaded,
    /// The lookup failed or returned a status CipherRun does not know.
    Inconclusive,
}

impl PreloadState {
    /// Human-readable label used by every report format.
    pub fn label(self) -> &'static str {
        match self {
            Self::Preloaded => "preloaded",
            Self::Pending => "pending",
            Self::NotPreloaded => "not preloaded",
            Self::Inconclusive => "inconclusive",
        }
    }

    /// Map an hstspreload.org `status` value.
    fn from_list_status(status: &str) -> Self {
        match status {
            "preloaded" => Self::Preloaded,
            "pending" => Self::Pending,
            "unknown" | "rejected" | "removed" => Self::NotPreloaded,
            _ => Self::Inconclusive,
        }
    }
}

/// HSTS preload list status of one host, as reported by hstspreload.org.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreloadStatus {
    /// Host that was looked up.
    pub domain: String,
    pub state: PreloadState,
    /// Raw hstspreload.org status (`preloaded`, `pending`, `unknown`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_status: Option<String>,
    /// List entry that covers the host (a parent domain for subdomains).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preloaded_domain: Option<String>,
    pub source: PreloadSource,
}

impl PreloadStatus {
    /// One-line status shared by the terminal and HTML reports.
    pub fn summary(&self) -> String {
        let list_status = self.list_status.as_deref().unwrap_or("unknown");
        match (self.state, &self.source) {
            (PreloadState::Preloaded, _) => match self.preloaded_domain.as_deref() {
                Some(entry) if entry != self.domain => format!("preloaded (via {entry})"),
                _ => "preloaded".to_string(),
            },
            (PreloadState::Pending, _) => "pending".to_string(),
            (PreloadState::NotPreloaded, _) => {
                format!("not preloaded (list status: {list_status})")
            }
            (PreloadState::Inconclusive, PreloadSource::Error(error)) => {
                format!("inconclusive ({error})")
            }
            (PreloadState::Inconclusive, _) => {
                format!("inconclusive (list status: {list_status})")
            }
        }
    }

    /// An inconclusive status carrying why the lookup could not answer.
    fn inconclusive(domain: &str, error: String) -> Self {
        Self {
            domain: domain.to_string(),
            state: PreloadState::Inconclusive,
            list_status: None,
            preloaded_domain: None,
            source: PreloadSource::Error(error),
        }
    }
}

/// Source of preload status information
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreloadSource {
    /// Fetched from hstspreload.org API
    Api,
    /// Retrieved from cache
    Cache,
    /// Error occurred during check
    Error(String),
}

/// Response from the hstspreload.org v2 status API, e.g.
/// `{"name":"api.github.com","status":"preloaded","bulk":false,"preloadedDomain":"github.com"}`.
#[derive(Debug, Deserialize)]
struct ApiResponse {
    status: String,
    #[serde(default, rename = "preloadedDomain")]
    preloaded_domain: Option<String>,
}

/// Cache entry for preload status
#[derive(Clone)]
struct CacheEntry {
    status: PreloadStatus,
    timestamp: Instant,
}

/// HSTS Preload Checker with caching and rate limiting
pub struct HstsPreloadChecker {
    cache: Arc<Mutex<HashMap<String, CacheEntry>>>,
    last_request: Arc<TokioMutex<Option<Instant>>>,
    cache_duration: Duration,
    rate_limit_duration: Duration,
}

impl Default for HstsPreloadChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl HstsPreloadChecker {
    /// Create a new HSTS preload checker
    pub fn new() -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            last_request: Arc::new(TokioMutex::new(None)),
            cache_duration: crate::constants::HSTS_CACHE_DURATION,
            rate_limit_duration: crate::constants::HSTS_RATE_LIMIT_INTERVAL,
        }
    }

    /// Process-wide checker, so cache and rate limit span every scanned IP
    /// and target of one run.
    pub fn shared() -> &'static Self {
        static SHARED: std::sync::LazyLock<HstsPreloadChecker> =
            std::sync::LazyLock::new(HstsPreloadChecker::new);
        &SHARED
    }

    /// Check if domain is in HSTS preload lists
    pub async fn check_preload_status(&self, domain: &str) -> Result<PreloadStatus, String> {
        self.check_preload_status_from(domain, HSTS_PRELOAD_API, None)
            .await
    }

    /// Look `domain` up at `api_base_url` (through `proxy` when set). Never
    /// fails: a rejected host name or failed lookup is an inconclusive status.
    pub async fn lookup(
        &self,
        domain: &str,
        api_base_url: &str,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> PreloadStatus {
        match self
            .check_preload_status_from(domain, api_base_url, proxy)
            .await
        {
            Ok(status) => status,
            Err(error) => PreloadStatus::inconclusive(domain, error),
        }
    }

    /// Preload status of `domain` as browsers apply the list: its own entry,
    /// or a parent entry with includeSubDomains (Chromium's
    /// `transport_security_state_static.json` semantics, as Observatory's
    /// `isHstsPreloaded` checks). hstspreload.org answers a host's own
    /// removed, rejected or pending submission even when a parent covers it
    /// (www.cloudflare.com is "removed" under preloaded cloudflare.com), so an
    /// unlisted child name is looked up to see that parent coverage. A
    /// covered host keeps its own list status and names the covering entry.
    pub async fn lookup_with_parent_coverage(
        &self,
        domain: &str,
        api_base_url: &str,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> PreloadStatus {
        let status = self.lookup(domain, api_base_url, proxy).await;
        if !matches!(
            status.state,
            PreloadState::Pending | PreloadState::NotPreloaded
        ) {
            return status;
        }
        let child = format!("{PRELOAD_COVERAGE_LABEL}.{}", status.domain);
        let coverage = self.lookup(&child, api_base_url, proxy).await;
        if coverage.state != PreloadState::Preloaded {
            return status;
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "hsts_preload.parent_coverage", outcome = "covered", "A parent HSTS preload entry with includeSubDomains covers the host");
        PreloadStatus {
            state: PreloadState::Preloaded,
            preloaded_domain: coverage.preloaded_domain,
            ..status
        }
    }

    async fn check_preload_status_from(
        &self,
        domain: &str,
        api_base_url: &str,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> Result<PreloadStatus, String> {
        if domain.contains("://") {
            let url = url::Url::parse(domain)
                .map_err(|error| format!("Invalid HSTS preload lookup target: {error}"))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(format!(
                    "HSTS preload lookup does not accept unsupported URL scheme: {}",
                    url.scheme()
                ));
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err("HSTS preload lookup hostname must not contain credentials".to_string());
            }
        } else if domain.contains('@') {
            return Err(
                "Invalid HSTS preload lookup hostname: credentials are not allowed".to_string(),
            );
        }
        if domain.trim().parse::<IpAddr>().is_ok() {
            return Err("HSTS preload lookup does not accept IP literals".to_string());
        }
        if looks_like_obfuscated_ip(domain.trim()) {
            return Err("HSTS preload lookup does not accept obfuscated IP notation".to_string());
        }
        if looks_like_dotted_ip_literal(domain.trim()) {
            return Err("HSTS preload lookup does not accept dotted IP literals".to_string());
        }

        // Normalize domain (host only, lowercase). `www.` is kept: the API
        // answers for the exact host and reports a covering parent entry.
        let normalized = Self::normalize_domain(domain);
        if normalized.parse::<IpAddr>().is_ok() {
            return Err("HSTS preload lookup does not accept IP literals".to_string());
        }
        if normalized == "localhost"
            || normalized.ends_with(".local")
            || normalized.ends_with(".internal")
        {
            return Err("HSTS preload lookup does not accept private/local hostnames".to_string());
        }
        validate_hostname(&normalized)
            .map_err(|error| format!("Invalid HSTS preload lookup hostname: {error}"))?;

        let started = Instant::now();

        // Check cache first
        if let Some(cached) = self.get_from_cache(&normalized)? {
            #[rustfmt::skip]
            tracing::debug!(event_name = "hsts_preload.cache.hit", outcome = "hit", duration_ms = started.elapsed().as_millis() as u64, "Using cached HSTS preload status");
            return Ok(cached);
        }

        // Apply rate limiting
        self.wait_for_rate_limit().await;

        // Try API query
        match Self::query_api_from(&normalized, api_base_url, proxy).await {
            Ok(status) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "hsts_preload.lookup.completed", outcome = "success", duration_ms = started.elapsed().as_millis() as u64, "HSTS preload lookup completed");
                self.cache_status(&normalized, status.clone())?;
                Ok(status)
            }
            Err(api_error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "hsts_preload.lookup.failed", error_type = "external_api", duration_ms = started.elapsed().as_millis() as u64, "HSTS preload lookup failed; returning inconclusive status");
                Ok(PreloadStatus::inconclusive(&normalized, api_error))
            }
        }
    }

    async fn query_api_from(
        domain: &str,
        api_base_url: &str,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> Result<PreloadStatus, String> {
        let encoded_domain = urlencoding::encode(domain);
        let url = format!("{api_base_url}/api/v2/status?domain={encoded_domain}");

        let client = Self::build_http_client(Self::proxied_builder(proxy)?)?;

        // Make request
        let response = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("API request failed: {}", e))?;

        // Check status code
        if !response.status().is_success() {
            return Err(format!("API returned status: {}", response.status()));
        }

        const MAX_HSTS_PRELOAD_BYTES: u64 = 1024 * 1024;
        let body = crate::utils::http::read_response_body_capped(
            response,
            MAX_HSTS_PRELOAD_BYTES,
            "HSTS preload response",
        )
        .await
        .map_err(|e| e.to_string())?;
        let api_response: ApiResponse = serde_json::from_slice(&body)
            .map_err(|e| format!("Failed to parse API response: {}", e))?;

        // Convert to PreloadStatus
        Ok(Self::convert_api_response(domain, api_response))
    }

    /// Route the lookup through `--proxy`. reqwest is built without SOCKS
    /// support, so a SOCKS proxy fails the lookup instead of silently
    /// bypassing the proxy and contacting hstspreload.org directly.
    fn proxied_builder(
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> Result<reqwest::ClientBuilder, String> {
        let builder = reqwest::Client::builder();
        let Some(proxy) = proxy else {
            return Ok(builder);
        };
        if proxy.is_socks() {
            return Err("HSTS preload lookup does not support SOCKS proxies".to_string());
        }
        let proxy = reqwest::Proxy::all(proxy.url()).map_err(describe_proxy_error)?;
        Ok(builder.proxy(proxy))
    }

    fn build_http_client(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, String> {
        builder
            .connect_timeout(HTTP_REQUEST_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {}", e))
    }

    /// Convert API response to PreloadStatus
    fn convert_api_response(domain: &str, api_response: ApiResponse) -> PreloadStatus {
        PreloadStatus {
            domain: domain.to_string(),
            state: PreloadState::from_list_status(&api_response.status),
            list_status: Some(api_response.status),
            preloaded_domain: api_response
                .preloaded_domain
                .filter(|preloaded| !preloaded.is_empty()),
            source: PreloadSource::Api,
        }
    }

    /// Normalize domain for consistent cache keys
    fn normalize_domain(domain: &str) -> String {
        let domain = domain.trim();
        let mut normalized = if domain.contains("://")
            && let Ok(url) = url::Url::parse(domain)
            && matches!(url.scheme(), "http" | "https")
            && let Some(host) = url.host_str()
        {
            host.to_ascii_lowercase()
        } else {
            let mut normalized = domain.to_ascii_lowercase();
            if let Some(stripped) = normalized.strip_prefix("https://") {
                normalized = stripped.to_string();
            } else if let Some(stripped) = normalized.strip_prefix("http://") {
                normalized = stripped.to_string();
            }
            normalized
        };

        if let Some(stripped) = normalized.strip_prefix('[')
            && let Some(host) = stripped.strip_suffix(']')
        {
            normalized = host.to_string();
        }

        if let Some(idx) = normalized.find(['/', '?', '#']) {
            normalized.truncate(idx);
        }

        // Remove host:port suffix, but do not truncate raw IPv6 literals.
        if normalized.matches(':').count() == 1
            && let Some(idx) = normalized.find(':')
            && idx > 0
        {
            normalized = normalized.get(..idx).unwrap_or_default().to_string();
        }

        // Remove trailing dot
        if normalized.ends_with('.') && normalized.len() > 1 {
            normalized.pop();
        }

        normalized
    }

    /// Get status from cache if available and not expired
    fn get_from_cache(&self, domain: &str) -> Result<Option<PreloadStatus>, String> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| "HSTS preload cache lock poisoned".to_string())?;

        if let Some(entry) = cache.get(domain)
            && entry.timestamp.elapsed() < self.cache_duration
        {
            let mut status = entry.status.clone();
            status.source = PreloadSource::Cache;
            return Ok(Some(status));
        }

        Ok(None)
    }

    /// Cache preload status
    fn cache_status(&self, domain: &str, status: PreloadStatus) -> Result<(), String> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| "HSTS preload cache lock poisoned".to_string())?;
        cache.insert(
            domain.to_string(),
            CacheEntry {
                status,
                timestamp: Instant::now(),
            },
        );

        // Clean expired entries if cache is getting large
        if cache.len() > 1000 {
            let now = Instant::now();
            cache.retain(|_, entry| now.duration_since(entry.timestamp) < self.cache_duration);
        }
        Ok(())
    }

    /// Wait for rate limit before making request
    ///
    /// Holds a tokio::sync::Mutex across the sleep to properly serialize
    /// concurrent callers, preventing multiple requests from firing simultaneously.
    async fn wait_for_rate_limit(&self) {
        let mut last_request = self.last_request.lock().await;

        if let Some(last) = *last_request {
            let elapsed = last.elapsed();
            if elapsed < self.rate_limit_duration {
                tokio::time::sleep(self.rate_limit_duration - elapsed).await;
            }
        }

        *last_request = Some(Instant::now());
    }

    /// Get cache statistics
    pub fn cache_stats(&self) -> Result<(usize, usize), String> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| "HSTS preload cache lock poisoned".to_string())?;
        let now = Instant::now();
        let valid_entries = cache
            .values()
            .filter(|entry| now.duration_since(entry.timestamp) < self.cache_duration)
            .count();
        Ok((cache.len(), valid_entries))
    }
}

fn describe_proxy_error(error: reqwest::Error) -> String {
    format!("Invalid proxy for HSTS preload lookup: {error}")
}

/// Top 100 preloaded domains (fallback list for offline mode)
/// This is a subset of the full list maintained by browsers
const KNOWN_PRELOADED_DOMAINS: &[&str] = &[
    "google.com",
    "google.co.uk",
    "gmail.com",
    "youtube.com",
    "facebook.com",
    "twitter.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "cloudflare.com",
    "mozilla.org",
    "wikipedia.org",
    "yahoo.com",
    "linkedin.com",
    "netflix.com",
    "instagram.com",
    "reddit.com",
    "stackoverflow.com",
    "dropbox.com",
    "paypal.com",
    "live.com",
    "office.com",
    "wordpress.com",
    "tumblr.com",
    "blogger.com",
    "medium.com",
    "slack.com",
    "zoom.us",
    "adobe.com",
    "bing.com",
    "twitch.tv",
    "vimeo.com",
    "snapchat.com",
    "whatsapp.com",
    "telegram.org",
    "discord.com",
    "spotify.com",
    "soundcloud.com",
    "vk.com",
    "baidu.com",
    "yandex.ru",
    "aliexpress.com",
    "ebay.com",
    "booking.com",
    "airbnb.com",
    "uber.com",
    "lyft.com",
    "salesforce.com",
    "oracle.com",
    "ibm.com",
    "intel.com",
    "nvidia.com",
    "amd.com",
    "dell.com",
    "hp.com",
    "cisco.com",
    "vmware.com",
    "redhat.com",
    "canonical.com",
    "docker.com",
    "kubernetes.io",
    "gitlab.com",
    "bitbucket.org",
    "aws.amazon.com",
    "azure.com",
    "cloud.google.com",
    "heroku.com",
    "digitalocean.com",
    "linode.com",
    "vultr.com",
    "namecheap.com",
    "godaddy.com",
    "hover.com",
    "fastmail.com",
    "protonmail.com",
    "tutanota.com",
    "mailchimp.com",
    "sendgrid.com",
    "stripe.com",
    "square.com",
    "venmo.com",
    "cashapp.com",
    "coinbase.com",
    "kraken.com",
    "binance.com",
    "bitfinex.com",
    "bitstamp.net",
    "gdax.com",
    "gemini.com",
    "atlassian.com",
    "jira.com",
    "confluence.com",
    "trello.com",
    "asana.com",
    "monday.com",
    "notion.so",
    "airtable.com",
    "figma.com",
    "canva.com",
];

/// Check if domain is in the static preloaded list
pub fn is_in_static_list(domain: &str) -> bool {
    if domain.contains('@') {
        return false;
    }
    let normalized = HstsPreloadChecker::normalize_domain(domain);
    if validate_hostname(&normalized).is_err() {
        return false;
    }
    // The listed apexes are preloaded with includeSubDomains, so `www.` is
    // covered by its parent entry.
    let apex = normalized.strip_prefix("www.").unwrap_or(&normalized);
    KNOWN_PRELOADED_DOMAINS.contains(&apex)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::get};
    use std::{io::Write, sync::Arc};
    use tokio::net::TcpListener;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn client_builder_configuration_failures_are_reported() {
        let error = HstsPreloadChecker::build_http_client(
            reqwest::Client::builder().use_preconfigured_tls(()),
        )
        .expect_err("invalid TLS configuration should fail client construction");

        assert!(error.contains("Failed to create HTTP client"));
    }

    async fn serve_api_response(
        status: StatusCode,
        body: String,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new().route("/api/v2/status", get(move || async move { (status, body) }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local HSTS API fixture should bind");
        let address = listener
            .local_addr()
            .expect("local HSTS API fixture should have an address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("local HSTS API server should run");
        });
        (format!("http://{address}"), server)
    }

    #[test]
    fn test_domain_normalization() {
        assert_eq!(
            HstsPreloadChecker::normalize_domain("WWW.EXAMPLE.COM"),
            "www.example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("example.com:443"),
            "example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("example.com."),
            "example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("www.example.com:443"),
            "www.example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("https://www.example.com:443/path?q=1"),
            "www.example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("https://user:pass@www.example.com:443/path"),
            "www.example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("https://[2001:db8::1]:443/path"),
            "2001:db8::1"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("https://example.com:invalid"),
            "example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("http://example.com:invalid"),
            "example.com"
        );
        assert_eq!(
            HstsPreloadChecker::normalize_domain("example.com/path?query#fragment"),
            "example.com"
        );
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_obfuscated_ip_notation() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("127.1")
            .await
            .expect_err("obfuscated IP should be rejected");

        assert!(err.contains("obfuscated IP notation"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_dotted_ip_literal() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("127.0.0.1.")
            .await
            .expect_err("dotted IP should be rejected");

        assert!(err.contains("dotted IP literals"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_plain_ip_literal() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("127.0.0.1")
            .await
            .expect_err("plain IP should be rejected");

        assert!(err.contains("IP literals"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_private_hostnames() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("localhost")
            .await
            .expect_err("localhost should be rejected");
        assert!(err.contains("private/local hostnames"));

        let err = checker
            .check_preload_status("https://ct.internal/path")
            .await
            .expect_err("internal host should be rejected");
        assert!(err.contains("private/local hostnames"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_invalid_hostnames() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("bad host")
            .await
            .expect_err("hostnames with spaces should be rejected before API lookup");
        assert!(err.contains("Invalid HSTS preload lookup hostname"));

        let err = checker
            .check_preload_status("user:pass@example.com")
            .await
            .expect_err("userinfo-like input without URL scheme should not be truncated");
        assert!(err.contains("Invalid HSTS preload lookup hostname"));

        let err = checker
            .check_preload_status("https://user:pass@example.com")
            .await
            .expect_err("URL credentials should be rejected before API lookup");
        assert!(err.contains("credentials"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_ip_literal_urls() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("https://[2001:db8::1]/path")
            .await
            .expect_err("IP literal URL should be rejected");
        assert!(err.contains("IP literals"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_unsupported_url_schemes() {
        let checker = HstsPreloadChecker::new();
        let err = checker
            .check_preload_status("ftp://example.com")
            .await
            .expect_err("unsupported URL scheme should be rejected");
        assert!(err.contains("unsupported URL scheme"));
    }

    #[tokio::test]
    async fn test_check_preload_status_rejects_malformed_urls() {
        let err = HstsPreloadChecker::new()
            .check_preload_status("https://[")
            .await
            .expect_err("malformed URL targets should be rejected");
        assert!(err.contains("Invalid HSTS preload lookup target"));
    }

    #[test]
    fn test_static_list() {
        assert!(is_in_static_list("google.com"));
        assert!(is_in_static_list("www.google.com"));
        assert!(is_in_static_list("GOOGLE.COM"));
        assert!(!is_in_static_list("https://user:pass@google.com"));
        assert!(!is_in_static_list("bad host"));
        assert!(!is_in_static_list("example.com"));
    }

    fn preloaded_api_status() -> PreloadStatus {
        PreloadStatus {
            domain: "example.com".to_string(),
            state: PreloadState::Preloaded,
            list_status: Some("preloaded".to_string()),
            preloaded_domain: Some("example.com".to_string()),
            source: PreloadSource::Api,
        }
    }

    #[tokio::test]
    async fn test_cache() {
        let checker = HstsPreloadChecker::new();

        let status = preloaded_api_status();

        checker
            .cache_status("example.com", status)
            .expect("cache should update");

        let cached = checker
            .get_from_cache("example.com")
            .expect("cache should read");
        assert!(cached.is_some());

        let cached_status = cached.expect("test assertion should succeed");
        assert_eq!(cached_status.source, PreloadSource::Cache);
        assert_eq!(cached_status.state, PreloadState::Preloaded);
    }

    #[test]
    fn test_api_conversion_maps_every_list_status() {
        // Live hstspreload.org v2 response for a subdomain covered by its parent.
        let api_response: ApiResponse = serde_json::from_str(
            r#"{"name":"api.github.com","status":"preloaded","bulk":false,"preloadedDomain":"github.com"}"#,
        )
        .expect("v2 status response should parse");
        let status = HstsPreloadChecker::convert_api_response("api.github.com", api_response);
        assert_eq!(status.domain, "api.github.com");
        assert_eq!(status.state, PreloadState::Preloaded);
        assert_eq!(status.list_status.as_deref(), Some("preloaded"));
        assert_eq!(status.preloaded_domain.as_deref(), Some("github.com"));
        assert_eq!(status.source, PreloadSource::Api);

        for (list_status, state) in [
            ("pending", PreloadState::Pending),
            ("unknown", PreloadState::NotPreloaded),
            ("rejected", PreloadState::NotPreloaded),
            ("removed", PreloadState::NotPreloaded),
            ("something-new", PreloadState::Inconclusive),
        ] {
            let api_response: ApiResponse = serde_json::from_str(&format!(
                r#"{{"name":"example.com","status":"{list_status}","bulk":false,"preloadedDomain":""}}"#
            ))
            .expect("v2 status response should parse");
            let status = HstsPreloadChecker::convert_api_response("example.com", api_response);
            assert_eq!(status.state, state, "{list_status}");
            assert_eq!(status.preloaded_domain, None, "empty entry is no entry");
        }
    }

    #[test]
    fn preload_status_summary_names_every_state() {
        let status = |state, list: Option<&str>, entry: Option<&str>, source| PreloadStatus {
            domain: "www.example.com".to_string(),
            state,
            list_status: list.map(str::to_string),
            preloaded_domain: entry.map(str::to_string),
            source,
        };
        let api = || PreloadSource::Api;
        assert_eq!(
            status(
                PreloadState::Preloaded,
                Some("preloaded"),
                Some("example.com"),
                api()
            )
            .summary(),
            "preloaded (via example.com)"
        );
        assert_eq!(
            status(
                PreloadState::Preloaded,
                Some("preloaded"),
                Some("www.example.com"),
                api()
            )
            .summary(),
            "preloaded"
        );
        assert_eq!(
            status(
                PreloadState::Preloaded,
                Some("preloaded"),
                None,
                PreloadSource::Cache
            )
            .summary(),
            "preloaded"
        );
        assert_eq!(
            status(PreloadState::Pending, Some("pending"), None, api()).summary(),
            "pending"
        );
        assert_eq!(
            status(PreloadState::NotPreloaded, Some("rejected"), None, api()).summary(),
            "not preloaded (list status: rejected)"
        );
        assert_eq!(
            status(PreloadState::NotPreloaded, None, None, api()).summary(),
            "not preloaded (list status: unknown)"
        );
        assert_eq!(
            status(
                PreloadState::Inconclusive,
                None,
                None,
                PreloadSource::Error("API returned status: 503".to_string())
            )
            .summary(),
            "inconclusive (API returned status: 503)"
        );
        assert_eq!(
            status(
                PreloadState::Inconclusive,
                Some("pending-removal"),
                None,
                api()
            )
            .summary(),
            "inconclusive (list status: pending-removal)"
        );
    }

    #[test]
    fn preload_state_labels_are_stable() {
        assert_eq!(PreloadState::Preloaded.label(), "preloaded");
        assert_eq!(PreloadState::Pending.label(), "pending");
        assert_eq!(PreloadState::NotPreloaded.label(), "not preloaded");
        assert_eq!(PreloadState::Inconclusive.label(), "inconclusive");
        assert_eq!(
            serde_json::to_value(PreloadState::NotPreloaded).unwrap(),
            "not_preloaded"
        );
    }

    #[tokio::test]
    async fn lookup_maps_rejected_hosts_to_inconclusive_and_never_contacts_the_api() {
        let status = HstsPreloadChecker::new()
            .lookup("192.0.2.1", "http://127.0.0.1:9", None)
            .await;
        assert_eq!(status.state, PreloadState::Inconclusive);
        assert_eq!(status.domain, "192.0.2.1");
        assert!(matches!(status.source, PreloadSource::Error(ref e) if e.contains("IP literals")));
    }

    #[tokio::test]
    async fn lookup_honours_http_proxy_and_refuses_socks() {
        // The "proxy" is the local API fixture itself: a request routed through
        // it reaches the fixture with an absolute-form URI and is answered.
        let (proxy_url, server) = serve_api_response(
            StatusCode::OK,
            r#"{"status":"preloaded","preloadedDomain":"proxied.example"}"#.to_string(),
        )
        .await;
        let proxy = crate::utils::proxy::ProxyConfig::parse(&proxy_url)
            .expect("HTTP proxy URL should parse");
        let mut checker = HstsPreloadChecker::new();
        checker.rate_limit_duration = Duration::ZERO;
        let status = checker
            .lookup(
                "proxied.example",
                "http://hstspreload.invalid",
                Some(&proxy),
            )
            .await;
        assert_eq!(status.state, PreloadState::Preloaded, "{status:?}");
        server.abort();

        let socks = crate::utils::proxy::ProxyConfig::parse("socks5://127.0.0.1:9")
            .expect("SOCKS proxy URL should parse");
        let status = checker
            .lookup("socks.example", HSTS_PRELOAD_API, Some(&socks))
            .await;
        assert_eq!(status.state, PreloadState::Inconclusive);
        assert!(matches!(status.source, PreloadSource::Error(ref e) if e.contains("SOCKS")));
    }

    #[test]
    fn proxy_errors_are_described() {
        let error = reqwest::Proxy::all("http://[").expect_err("malformed proxy URL");
        assert!(describe_proxy_error(error).contains("Invalid proxy for HSTS preload lookup"));
    }

    #[test]
    fn shared_checker_is_a_single_instance() {
        assert!(std::ptr::eq(
            HstsPreloadChecker::shared(),
            HstsPreloadChecker::shared()
        ));
    }

    #[tokio::test]
    async fn test_query_api_uses_local_server_and_handles_failures() {
        let (api, server) =
            serve_api_response(StatusCode::OK, r#"{"status":"pending"}"#.to_string()).await;
        let status = HstsPreloadChecker::query_api_from("example.com", &api, None)
            .await
            .expect("valid HSTS status response should parse");
        assert_eq!(status.list_status.as_deref(), Some("pending"));
        assert_eq!(status.state, PreloadState::Pending);
        assert_eq!(status.source, PreloadSource::Api);
        server.abort();

        let (api, server) =
            serve_api_response(StatusCode::SERVICE_UNAVAILABLE, "unavailable".to_string()).await;
        let error = HstsPreloadChecker::query_api_from("example.com", &api, None)
            .await
            .expect_err("failed HSTS API responses should be returned");
        assert!(error.contains("503"));
        server.abort();

        let (api, server) = serve_api_response(StatusCode::OK, "not json".to_string()).await;
        let error = HstsPreloadChecker::query_api_from("example.com", &api, None)
            .await
            .expect_err("malformed HSTS API responses should be returned");
        assert!(error.contains("parse API response"));
        server.abort();

        let oversized = "x".repeat(1024 * 1024 + 1);
        let (api, server) = serve_api_response(StatusCode::OK, oversized).await;
        let error = HstsPreloadChecker::query_api_from("example.com", &api, None)
            .await
            .expect_err("oversized HSTS API responses should be rejected");
        assert!(error.contains("response too large"));
        server.abort();

        let error = HstsPreloadChecker::query_api_from("example.com", "not a URL", None)
            .await
            .expect_err("invalid HSTS API URLs should become request errors");
        assert!(error.contains("API request failed"));
    }

    #[tokio::test]
    async fn test_check_preload_status_queries_api_caches_success_and_falls_back_on_failure() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);

        let (api, server) =
            serve_api_response(StatusCode::OK, r#"{"status":"preloaded"}"#.to_string()).await;
        let mut checker = HstsPreloadChecker::new();
        checker.rate_limit_duration = Duration::ZERO;
        let status = checker
            .check_preload_status_from("WWW.Example.com", &api, None)
            .with_subscriber(dispatch.clone())
            .await
            .expect("valid domain lookup should succeed");
        assert_eq!(status.source, PreloadSource::Api);
        assert_eq!(status.state, PreloadState::Preloaded);
        assert_eq!(status.domain, "www.example.com");

        let cached = checker
            .check_preload_status_from("www.example.com", &api, None)
            .with_subscriber(dispatch.clone())
            .await
            .expect("repeated lookup should use cache");
        assert_eq!(cached.source, PreloadSource::Cache);
        server.abort();

        let (api, server) =
            serve_api_response(StatusCode::BAD_GATEWAY, "gateway failure".to_string()).await;
        let mut checker = HstsPreloadChecker::new();
        checker.rate_limit_duration = Duration::ZERO;
        let status = checker
            .check_preload_status_from("example.org", &api, None)
            .with_subscriber(dispatch)
            .await
            .expect("API failures should return an inconclusive fallback status");
        assert_eq!(status.state, PreloadState::Inconclusive);
        assert_eq!(status.list_status, None);
        assert!(matches!(status.source, PreloadSource::Error(_)));
        server.abort();

        let output = String::from_utf8(output.lock().unwrap().clone())
            .expect("captured structured HSTS logs should be UTF-8");
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "hsts_preload.lookup.completed"
                && event["level"] == "DEBUG"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "hsts_preload.cache.hit" && event["level"] == "DEBUG"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "hsts_preload.lookup.failed"
                && event["level"] == "WARN"
        }));
    }

    #[test]
    fn test_cache_stats() {
        let checker = HstsPreloadChecker::new();

        let status = preloaded_api_status();

        checker
            .cache_status("example1.com", status.clone())
            .expect("cache should update");
        checker
            .cache_status("example2.com", status)
            .expect("cache should update");

        let (total, valid) = checker.cache_stats().expect("cache stats should read");
        assert_eq!(total, 2);
        assert_eq!(valid, 2);
    }

    #[test]
    fn test_default_checker_starts_with_an_empty_cache() {
        let (total, valid) = HstsPreloadChecker::default()
            .cache_stats()
            .expect("default checker cache should be readable");
        assert_eq!((total, valid), (0, 0));
    }

    #[test]
    fn test_expired_cache_entries_are_missed_and_pruned_when_cache_grows() {
        let mut checker = HstsPreloadChecker::new();
        checker.cache_duration = Duration::from_secs(60);
        checker
            .cache
            .lock()
            .expect("test cache lock should be acquired")
            .insert(
                "expired.example".to_string(),
                CacheEntry {
                    status: preloaded_api_status(),
                    timestamp: Instant::now() - Duration::from_secs(120),
                },
            );
        for index in 0..1000 {
            checker
                .cache_status(&format!("fresh-{index}.example"), preloaded_api_status())
                .expect("fresh cache entries should be stored");
        }
        assert!(
            checker
                .get_from_cache("expired.example")
                .expect("expired cache entry should be readable")
                .is_none()
        );

        checker
            .cache_status("new.example", preloaded_api_status())
            .expect("new cache entry should trigger expired-entry pruning");
        assert_eq!(
            checker.cache_stats().expect("cache stats should read"),
            (1001, 1001)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_rate_limiter_waits_after_a_recent_request() {
        let mut checker = HstsPreloadChecker::new();
        checker.rate_limit_duration = Duration::from_secs(10);
        *checker.last_request.lock().await = Some(Instant::now());

        tokio::time::timeout(Duration::from_secs(11), checker.wait_for_rate_limit())
            .await
            .expect("rate-limited request should complete after its interval");
        assert!(checker.last_request.lock().await.is_some());

        *checker.last_request.lock().await = Some(Instant::now() - Duration::from_secs(11));
        checker.wait_for_rate_limit().await;
        assert!(checker.last_request.lock().await.unwrap().elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn test_poisoned_cache_lock_returns_error() {
        let checker = HstsPreloadChecker::new();
        let cache = checker.cache.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cache.lock().expect("lock should acquire");
            panic!("poison cache lock");
        })
        .join();

        let err = checker
            .check_preload_status("example.com")
            .await
            .expect_err("poisoned cache lock should fail");
        assert!(err.contains("HSTS preload cache lock poisoned"));
    }

    #[test]
    fn test_poisoned_cache_write_and_stats_locks_return_errors() {
        let checker = HstsPreloadChecker::new();
        let cache = checker.cache.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cache.lock().expect("lock should acquire");
            panic!("poison cache lock");
        })
        .join();

        let err = checker
            .cache_status("example.com", preloaded_api_status())
            .expect_err("poisoned cache write lock should fail");
        assert!(err.contains("HSTS preload cache lock poisoned"));

        let err = checker
            .cache_stats()
            .expect_err("poisoned cache stats lock should fail");
        assert!(err.contains("HSTS preload cache lock poisoned"));
    }
}
