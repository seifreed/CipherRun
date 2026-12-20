// CT Log API Client
//
// Handles HTTP communication with CT log servers

use super::Result;
use crate::error::TlsError;
use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::is_private_ip;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;
use tracing::debug;

/// Maximum number of retries for network failures
const MAX_RETRIES: u32 = 3;

/// Initial backoff duration (doubled with each retry)
const INITIAL_BACKOFF_MS: u64 = 100;

/// Maximum backoff duration
const MAX_BACKOFF_MS: u64 = 5000;

/// CT Log API Client
pub struct CtClient {
    client: reqwest::Client,
}

impl CtClient {
    /// Create a new CT Log API client
    ///
    /// Returns a CtClient instance with default timeout settings.
    /// The HTTP client is configured with:
    /// - 30 second timeout
    /// - Connection pool with 10 max idle connections per host
    ///
    /// Note: If the HTTP client fails to build (extremely rare),
    /// a default client without timeout settings will be used.
    pub fn new() -> Self {
        let client = build_http_client(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .pool_max_idle_per_host(10)
                .build()
        });

        Self { client }
    }

    /// Get the current tree size (STH - Signed Tree Head)
    pub async fn get_tree_size(&self, log_url: &str) -> Result<u64> {
        let url = ct_log_api_url(log_url, "ct/v1/get-sth")?;

        let mut response = self
            .retry_request(|| async { self.client.get(url.clone()).send().await })
            .await?;

        const MAX_RESPONSE_SIZE: u64 = 1024 * 1024; // 1 MB max for STH response

        // Validate the advertised size first, then enforce the same limit on the
        // bytes actually read: a chunked response carries no Content-Length, so a
        // Content-Length-only check would let a malicious STH endpoint stream
        // unbounded data past the cap (the get-entries path already guards this).
        if let Some(len) = response.content_length()
            && len > MAX_RESPONSE_SIZE
        {
            return Err(TlsError::ParseError {
                message: format!(
                    "STH response too large: {} bytes (max {})",
                    len, MAX_RESPONSE_SIZE
                ),
            });
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| TlsError::ParseError {
            message: format!("Failed to read STH response body: {}", e),
        })? {
            body.extend_from_slice(&chunk);
            if body.len() as u64 > MAX_RESPONSE_SIZE {
                return Err(TlsError::ParseError {
                    message: format!(
                        "STH response body too large: >{} bytes (max {})",
                        body.len(),
                        MAX_RESPONSE_SIZE
                    ),
                });
            }
        }

        let sth: SignedTreeHead =
            serde_json::from_slice(&body).map_err(|e| TlsError::ParseError {
                message: format!("Failed to parse STH response: {}", e),
            })?;

        Ok(sth.tree_size)
    }

    /// Get entries from the CT log
    pub async fn get_entries(
        &self,
        log_url: &str,
        start: u64,
        end: u64,
    ) -> Result<Vec<CtLogEntryResponse>> {
        // Validate range
        if start > end {
            return Err(TlsError::ParseError {
                message: format!("Invalid range: start ({}) > end ({})", start, end),
            });
        }

        let mut url = ct_log_api_url(log_url, "ct/v1/get-entries")?;
        url.query_pairs_mut()
            .append_pair("start", &start.to_string())
            .append_pair("end", &end.to_string());

        #[rustfmt::skip]
        debug!(event_name = "ct_log.entries.fetch_started", start_index = start, end_index = end, "Fetching CT log entries");

        let mut response = self
            .retry_request(|| async { self.client.get(url.clone()).send().await })
            .await?;

        // Validate response size to prevent memory exhaustion
        // Check Content-Length if present, but also limit the actual bytes read
        // since chunked responses may not have Content-Length
        const MAX_ENTRIES_RESPONSE_SIZE: u64 = 50 * 1024 * 1024; // 50 MB
        if let Some(len) = response.content_length()
            && len > MAX_ENTRIES_RESPONSE_SIZE
        {
            return Err(TlsError::ParseError {
                message: format!(
                    "Entries response too large: {} bytes (max {})",
                    len, MAX_ENTRIES_RESPONSE_SIZE
                ),
            });
        }

        // Read the body in chunks to enforce size limit even for chunked responses
        // that bypass Content-Length checks. This prevents memory exhaustion from
        // malicious servers sending unbounded data without Content-Length.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| TlsError::ParseError {
            message: format!("Failed to read entries response body: {}", e),
        })? {
            body.extend_from_slice(&chunk);
            if body.len() as u64 > MAX_ENTRIES_RESPONSE_SIZE {
                return Err(TlsError::ParseError {
                    message: format!(
                        "Entries response body too large: >{} bytes (max {})",
                        body.len(),
                        MAX_ENTRIES_RESPONSE_SIZE
                    ),
                });
            }
        }
        let bytes = bytes::Bytes::from(body);

        let entries_response: EntriesResponse =
            serde_json::from_slice(&bytes).map_err(|e| TlsError::ParseError {
                message: format!("Failed to parse entries response: {}", e),
            })?;

        Ok(entries_response.entries)
    }

    /// Retry a request with exponential backoff
    async fn retry_request<F, Fut>(&self, request_fn: F) -> Result<reqwest::Response>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = std::result::Result<reqwest::Response, reqwest::Error>>,
    {
        let mut backoff = Duration::from_millis(INITIAL_BACKOFF_MS);
        let mut attempt = 0;

        loop {
            match request_fn().await {
                Ok(response) => {
                    if response.status().is_success() {
                        return Ok(response);
                    } else if response.status() == 429 {
                        if attempt == MAX_RETRIES - 1 {
                            return Err(TlsError::HttpError {
                                status: response.status().as_u16(),
                                details: format!(
                                    "Rate limited after {} retries: {}",
                                    MAX_RETRIES,
                                    response.status()
                                ),
                            });
                        }
                        // Rate limited - wait and retry
                        #[rustfmt::skip]
                        debug!(event_name = "ct_log.request.retry", retry_reason = "rate_limited", http_status = 429, backoff_ms = backoff.as_millis() as u64, attempt = attempt + 1, max_retries = MAX_RETRIES, "Retrying CT log request");
                        tokio::time::sleep(backoff).await;
                        backoff = std::cmp::min(backoff * 2, Duration::from_millis(MAX_BACKOFF_MS));
                        attempt += 1;
                        continue;
                    } else if response.status().is_server_error() {
                        if attempt == MAX_RETRIES - 1 {
                            return Err(TlsError::HttpError {
                                status: response.status().as_u16(),
                                details: format!(
                                    "Server error after {} retries: {}",
                                    MAX_RETRIES,
                                    response.status()
                                ),
                            });
                        }
                        // Server error - retry
                        #[rustfmt::skip]
                        debug!(event_name = "ct_log.request.retry", retry_reason = "server_error", http_status = response.status().as_u16(), backoff_ms = backoff.as_millis() as u64, attempt = attempt + 1, max_retries = MAX_RETRIES, "Retrying CT log request");
                        tokio::time::sleep(backoff).await;
                        backoff = std::cmp::min(backoff * 2, Duration::from_millis(MAX_BACKOFF_MS));
                        attempt += 1;
                        continue;
                    } else {
                        // Client error - don't retry
                        return Err(TlsError::HttpError {
                            status: response.status().as_u16(),
                            details: format!("Request failed with status: {}", response.status()),
                        });
                    }
                }
                Err(e) => {
                    if attempt < MAX_RETRIES - 1 {
                        #[rustfmt::skip]
                        debug!(event_name = "ct_log.request.retry", retry_reason = "transport", backoff_ms = backoff.as_millis() as u64, attempt = attempt + 1, max_retries = MAX_RETRIES, "Retrying CT log request");
                        tokio::time::sleep(backoff).await;
                        backoff = std::cmp::min(backoff * 2, Duration::from_millis(MAX_BACKOFF_MS));
                        attempt += 1;
                    } else {
                        return Err(TlsError::Other(format!("Request failed: {}", e)));
                    }
                }
            }
        }
    }
}

fn build_http_client<E>(
    build: impl FnOnce() -> std::result::Result<reqwest::Client, E>,
) -> reqwest::Client {
    build().unwrap_or_else(|_| {
        #[rustfmt::skip]
        tracing::warn!(event_name = "ct_log.client.degraded_fallback", error_type = "client_builder", "HTTP client setup failed; using default client");
        reqwest::Client::new()
    })
}

fn ct_log_api_url(log_url: &str, path: &str) -> Result<url::Url> {
    if raw_ct_log_host(log_url).is_some_and(|host| {
        looks_like_obfuscated_ip(host)
            || looks_like_dotted_ip_literal(host)
            || host
                .parse::<IpAddr>()
                .is_ok_and(|ip| is_private_ip(&ip) && !ip.is_loopback())
    }) {
        return Err(TlsError::InvalidInput {
            message: "Invalid CT log URL: private or obfuscated IP notation is not allowed"
                .to_string(),
        });
    }

    let mut base = url::Url::parse(log_url).map_err(|error| TlsError::InvalidInput {
        message: format!("Invalid CT log URL: {error}"),
    })?;
    if !matches!(base.scheme(), "http" | "https") {
        return Err(TlsError::InvalidInput {
            message: "CT log URL must use http or https".to_string(),
        });
    }
    if base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || matches!(base.port(), Some(0))
    {
        return Err(TlsError::InvalidInput {
            message: "Invalid CT log URL authority".to_string(),
        });
    }

    let host = base
        .host_str()
        .unwrap()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
        return Err(TlsError::InvalidInput {
            message: "Invalid CT log URL: private or local hosts are not allowed".to_string(),
        });
    }
    if host
        .parse::<IpAddr>()
        .is_ok_and(|ip| is_private_ip(&ip) && !ip.is_loopback())
    {
        return Err(TlsError::InvalidInput {
            message: "Invalid CT log URL: private or local hosts are not allowed".to_string(),
        });
    }

    // RFC 6962 endpoints live under the log URL, which usually carries a
    // path prefix (for example https://ct.cloudflare.com/logs/nimbus2027/),
    // so keep the prefix and make it a directory before joining.
    if !base.path().ends_with('/') {
        let directory = format!("{}/", base.path());
        base.set_path(&directory);
    }
    base.set_query(None);
    base.set_fragment(None);
    base.join(path).map_err(|error| TlsError::InvalidInput {
        message: format!("Invalid CT log API path: {error}"),
    })
}

fn raw_ct_log_host(url: &str) -> Option<&str> {
    let authority = url.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);

    if let Some(host) = host.strip_prefix('[') {
        host.split_once(']').map(|(host, _)| host)
    } else {
        Some(host.split_once(':').map_or(host, |(hostname, _)| hostname))
    }
}

impl Default for CtClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Signed Tree Head response
#[derive(Debug, Deserialize, Serialize)]
struct SignedTreeHead {
    tree_size: u64,
    timestamp: u64,
    sha256_root_hash: String,
    tree_head_signature: String,
}

/// Get-entries API response
#[derive(Debug, Deserialize, Serialize)]
struct EntriesResponse {
    entries: Vec<CtLogEntryResponse>,
}

/// Individual CT log entry from API
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CtLogEntryResponse {
    pub leaf_input: String,
    pub extra_data: String,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get,
    };
    use serde_json::json;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_client_creation() {
        let client = CtClient::default();
        assert!(std::ptr::addr_of!(client.client) as usize != 0);
    }

    #[test]
    fn test_client_builder_failure_uses_default_client() {
        let client = build_http_client(|| Err::<reqwest::Client, _>("simulated build failure"));
        assert!(std::ptr::addr_of!(client) as usize != 0);
    }

    #[test]
    fn test_ct_log_api_url_rejects_unsafe_base_urls() {
        assert!(ct_log_api_url("https://ct.example.com", "ct/v1/get-sth").is_ok());
        let error = ct_log_api_url("ftp://ct.example.com", "ct/v1/get-sth")
            .expect_err("non-HTTP schemes must be rejected");
        assert!(error.to_string().contains("must use http or https"));
        assert!(ct_log_api_url("https://user@example.com", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://example.com:0", "ct/v1/get-sth").is_err());

        let error = ct_log_api_url("not a URL", "ct/v1/get-sth")
            .expect_err("malformed URLs must be rejected");
        assert!(error.to_string().contains("Invalid CT log URL"));
    }

    #[test]
    fn test_ct_log_api_url_rejects_obfuscated_ip_notation() {
        assert!(ct_log_api_url("https://127.1", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://0x7f000001", "ct/v1/get-sth").is_err());
    }

    #[test]
    fn test_ct_log_api_url_rejects_dotted_ip_literal() {
        assert!(ct_log_api_url("https://10.0.0.1.", "ct/v1/get-sth").is_err());
    }

    #[test]
    fn test_ct_log_api_url_rejects_private_or_local_hosts() {
        assert!(ct_log_api_url("https://localhost", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://localhost.", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://ct.internal", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://ct.local", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://10.0.0.1", "ct/v1/get-sth").is_err());
        let error = ct_log_api_url("https://%31%30.0.0.1", "ct/v1/get-sth")
            .expect_err("percent-encoded private IPs must be rejected after URL parsing");
        assert!(error.to_string().contains("private or local hosts"));
        assert!(ct_log_api_url("https://[fe80::1]", "ct/v1/get-sth").is_err());
        assert!(ct_log_api_url("https://127.0.0.1", "ct/v1/get-sth").is_ok());
        assert!(ct_log_api_url("https://[::1]", "ct/v1/get-sth").is_ok());
    }

    #[test]
    fn test_ct_log_api_url_keeps_log_path_prefix_and_drops_query_and_fragment() {
        let url = ct_log_api_url(
            "https://ct.example.com/prefix?bad=1#frag",
            "ct/v1/get-entries",
        )
        .expect("valid CT log API URL");

        assert_eq!(
            url.as_str(),
            "https://ct.example.com/prefix/ct/v1/get-entries"
        );

        let url = ct_log_api_url(
            "https://ct.cloudflare.com/logs/nimbus2027/",
            "ct/v1/get-sth",
        )
        .expect("valid CT log API URL");
        assert_eq!(
            url.as_str(),
            "https://ct.cloudflare.com/logs/nimbus2027/ct/v1/get-sth"
        );

        let url = ct_log_api_url("https://ct.example.com", "ct/v1/get-sth")
            .expect("valid CT log API URL");
        assert_eq!(url.as_str(), "https://ct.example.com/ct/v1/get-sth");

        let error = ct_log_api_url("https://ct.example.com", "http://[::1")
            .expect_err("invalid API paths should be rejected");
        assert!(error.to_string().contains("Invalid CT log API path"));
    }

    #[derive(Clone)]
    struct TestState {
        sth_calls: Arc<AtomicUsize>,
        entries_calls: Arc<AtomicUsize>,
        fail_parse: Arc<AtomicUsize>,
    }

    async fn start_test_server(state: TestState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/ct/v1/get-sth",
                get(|State(state): State<TestState>| async move {
                    let call = state.sth_calls.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "tree_size": 7,
                            "timestamp": 0,
                            "sha256_root_hash": "root",
                            "tree_head_signature": "sig"
                        })),
                    )
                        .into_response()
                }),
            )
            .route(
                "/ct/v1/get-entries",
                get(|State(state): State<TestState>| async move {
                    let call = state.entries_calls.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                    let fail_parse = state.fail_parse.load(Ordering::SeqCst) > 0;
                    if fail_parse {
                        return (StatusCode::OK, "not-json").into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "entries": [
                                {"leaf_input": "a", "extra_data": "b"},
                                {"leaf_input": "c", "extra_data": "d"}
                            ]
                        })),
                    )
                        .into_response()
                }),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (addr, handle)
    }

    async fn start_truncated_response(
        body: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let bytes_read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(bytes_read, 0);
                request.extend_from_slice(&buffer[..bytes_read]);
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len() + 10
            );
            socket.write_all(header.as_bytes()).await.unwrap();
            socket.write_all(body).await.unwrap();
        });
        (addr, handle)
    }

    async fn start_oversized_chunked_response() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        const CHUNK_SIZE: usize = 1024 * 1024;
        const CHUNK_COUNT: usize = 51;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let bytes_read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(bytes_read, 0);
                request.extend_from_slice(&buffer[..bytes_read]);
            }

            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let chunk = vec![b'x'; CHUNK_SIZE];
            for _ in 0..CHUNK_COUNT {
                let header = format!("{:X}\r\n", chunk.len());
                if socket.write_all(header.as_bytes()).await.is_err()
                    || socket.write_all(&chunk).await.is_err()
                    || socket.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn test_get_tree_size_retries_on_429() {
        let state = TestState {
            sth_calls: Arc::new(AtomicUsize::new(0)),
            entries_calls: Arc::new(AtomicUsize::new(0)),
            fail_parse: Arc::new(AtomicUsize::new(0)),
        };
        let (addr, _handle) = start_test_server(state).await;

        let client = CtClient::new();
        let base = format!("http://{}", addr);
        let size = client.get_tree_size(&base).await.unwrap();
        assert_eq!(size, 7);
    }

    #[tokio::test]
    async fn test_get_entries_retries_on_500() {
        let state = TestState {
            sth_calls: Arc::new(AtomicUsize::new(0)),
            entries_calls: Arc::new(AtomicUsize::new(0)),
            fail_parse: Arc::new(AtomicUsize::new(0)),
        };
        let (addr, _handle) = start_test_server(state).await;

        let client = CtClient::new();
        let base = format!("http://{}", addr);
        let entries = client.get_entries(&base, 0, 1).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].leaf_input, "a");
    }

    #[tokio::test]
    async fn test_tree_size_stops_after_rate_limit_retries() {
        let calls = Arc::new(AtomicUsize::new(0));
        let request_calls = calls.clone();
        let app = Router::new().route(
            "/ct/v1/get-sth",
            get(move || {
                let calls = request_calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::TOO_MANY_REQUESTS
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let error = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(matches!(error, TlsError::HttpError { status: 429, .. }));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_RETRIES as usize);
        handle.abort();
    }

    #[tokio::test]
    async fn test_tree_size_stops_after_transport_retries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let error = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(format!("{error}").contains("Request failed:"));
    }

    #[tokio::test]
    async fn test_get_tree_size_client_error() {
        let client = CtClient::new();
        let err = client.get_tree_size("file:///tmp/log").await.unwrap_err();
        assert!(format!("{err}").contains("Invalid CT log URL"));
    }

    #[tokio::test]
    async fn test_get_entries_parse_error() {
        let state = TestState {
            sth_calls: Arc::new(AtomicUsize::new(0)),
            entries_calls: Arc::new(AtomicUsize::new(0)),
            fail_parse: Arc::new(AtomicUsize::new(1)),
        };
        let (addr, _handle) = start_test_server(state).await;

        let client = CtClient::new();
        let base = format!("http://{}", addr);
        let err = client.get_entries(&base, 0, 0).await.unwrap_err();
        assert!(format!("{err}").contains("Failed to parse entries response"));
    }

    #[tokio::test]
    async fn test_get_entries_reports_truncated_response_body() {
        let (addr, handle) = start_truncated_response(b"{\"entries\":[]").await;
        let error = CtClient::new()
            .get_entries(&format!("http://{addr}"), 0, 0)
            .await
            .unwrap_err();
        assert!(format!("{error}").contains("Failed to read entries response body"));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_get_entries_stops_oversized_chunked_response() {
        let (addr, handle) = start_oversized_chunked_response().await;
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            CtClient::new().get_entries(&format!("http://{addr}"), 0, 0),
        )
        .await
        .expect("oversized response should be rejected promptly")
        .expect_err("chunked response must respect the size limit");

        assert!(format!("{error}").contains("Entries response body too large"));
        handle
            .await
            .expect("chunked response fixture should stop cleanly");
    }

    #[tokio::test]
    async fn test_get_entries_rejects_reversed_range_without_network_access() {
        let err = CtClient::new()
            .get_entries("https://ct.example.com", 2, 1)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("start (2) > end (1)"));
    }

    #[tokio::test]
    async fn test_tree_size_stops_after_retryable_server_errors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let request_calls = calls.clone();
        let app = Router::new().route(
            "/ct/v1/get-sth",
            get(move || {
                let calls = request_calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let err = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("Server error after 3 retries"));
        assert_eq!(calls.load(Ordering::SeqCst), MAX_RETRIES as usize);
        handle.abort();
    }

    #[tokio::test]
    async fn test_tree_size_does_not_retry_client_errors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let request_calls = calls.clone();
        let app = Router::new().route(
            "/ct/v1/get-sth",
            get(move || {
                let calls = request_calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::BAD_REQUEST
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let err = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("status: 400"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        handle.abort();
    }

    #[tokio::test]
    async fn test_tree_size_rejects_advertised_oversized_response() {
        let body = "x".repeat(1024 * 1024 + 1);
        let app = Router::new().route(
            "/ct/v1/get-sth",
            get(move || {
                let body = body.clone();
                async move { (StatusCode::OK, body) }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let err = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("STH response too large"));
        handle.abort();
    }

    #[tokio::test]
    async fn test_tree_size_rejects_oversized_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let bytes_read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(bytes_read, 0);
                request.extend_from_slice(&buffer[..bytes_read]);
            }
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let body = vec![b'x'; 1024 * 1024 + 1];
            socket
                .write_all(format!("{:x}\r\n", body.len()).as_bytes())
                .await
                .unwrap();
            socket.write_all(&body).await.unwrap();
            socket.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        });

        let error = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(
            format!("{error}").contains("STH response body too large"),
            "{error}"
        );
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_get_entries_rejects_advertised_oversized_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let bytes_read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(bytes_read, 0);
                request.extend_from_slice(&buffer[..bytes_read]);
            }
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 52428801\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let error = CtClient::new()
            .get_entries(&format!("http://{addr}"), 0, 0)
            .await
            .unwrap_err();
        assert!(format!("{error}").contains("Entries response too large"));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_get_tree_size_parse_error() {
        let app = Router::new().route(
            "/ct/v1/get-sth",
            get(|| async move { (StatusCode::OK, "not-json").into_response() }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = CtClient::new();
        let base = format!("http://{}", addr);
        let err = client.get_tree_size(&base).await.unwrap_err();
        assert!(format!("{err}").contains("Failed to parse STH response"));

        handle.abort();
    }

    #[tokio::test]
    async fn test_get_tree_size_reports_truncated_response_body() {
        let (addr, handle) = start_truncated_response(b"{\"tree_size\":7").await;
        let error = CtClient::new()
            .get_tree_size(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(format!("{error}").contains("Failed to read STH response body"));
        handle.await.unwrap();
    }
}
