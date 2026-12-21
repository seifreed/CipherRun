// Certificate Transparency subdomain source backed by the SSLMate Cert Spotter
// API, queried next to crt.sh so discovery still has CT names when crt.sh
// fails (it often answers 502 for large domains).
//
// The API is used without an account. Unauthenticated clients get a small
// rate limit (the server advertised `x-ratelimit-limit: 10` in December 2026),
// so a lookup reads at most `max_pages` pages, waits for one HTTP 429 only
// when `Retry-After` asks for a short delay (seconds form only) and otherwise
// reports the source as unavailable instead of stalling the scan.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, LINK, RETRY_AFTER};
use serde::Deserialize;

use super::NameSource;
use crate::Result;

/// Public Cert Spotter API endpoint.
pub const CERT_SPOTTER_ENDPOINT: &str = "https://api.certspotter.com";
/// Generic User-Agent: the request carries no user-identifying data.
const CERT_SPOTTER_USER_AGENT: &str = "CipherRun-host-discovery";
/// Upper bound on one page of issuances.
const MAX_PAGE_BODY_BYTES: u64 = 16 * 1024 * 1024;
/// Pages read per lookup (the unauthenticated quota is small).
const DEFAULT_MAX_PAGES: usize = 3;
/// Longest `Retry-After` the source waits for before giving up.
const DEFAULT_MAX_RETRY_WAIT: Duration = Duration::from_secs(10);
const EVENT_RATE_LIMITED: &str = "pqc.host_discovery.ct.certspotter.rate_limited";
const EVENT_PARTIAL: &str = "pqc.host_discovery.ct.certspotter.partial";
const EVENT_PAGE_CAP: &str = "pqc.host_discovery.ct.certspotter.page_cap";

#[derive(Debug, Deserialize)]
struct Issuance {
    id: String,
    #[serde(default)]
    dns_names: Vec<String>,
}

/// Queries `<endpoint>/v1/issuances?domain=<d>&include_subdomains=true&expand=dns_names`
/// (following `after=<id>` pages) and returns every DNS name of the matching
/// unexpired certificates.
pub struct CertSpotterSource {
    endpoint: String,
    timeout: Duration,
    max_pages: usize,
    max_retry_wait: Duration,
}

impl Default for CertSpotterSource {
    fn default() -> Self {
        Self::new(
            CERT_SPOTTER_ENDPOINT,
            Duration::from_secs(30),
            DEFAULT_MAX_PAGES,
            DEFAULT_MAX_RETRY_WAIT,
        )
    }
}

impl CertSpotterSource {
    pub fn new(
        endpoint: &str,
        timeout: Duration,
        max_pages: usize,
        max_retry_wait: Duration,
    ) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            timeout,
            max_pages: max_pages.max(1),
            max_retry_wait,
        }
    }

    fn page_url(&self, domain: &str, after: Option<&str>) -> String {
        let mut url = format!(
            "{}/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
            self.endpoint
        );
        if let Some(after) = after {
            url.push_str("&after=");
            url.push_str(&urlencoding::encode(after));
        }
        url
    }

    /// One page of issuances and whether the server announced another one.
    /// A 429 is retried once when `Retry-After` is short enough.
    async fn fetch_page(
        &self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<(Vec<Issuance>, bool)> {
        let mut waited = false;
        loop {
            let response = client.get(url).send().await?;
            let status = response.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS
                && !waited
                && let Some(wait) =
                    retry_after(response.headers()).filter(|wait| *wait <= self.max_retry_wait)
            {
                let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
                #[rustfmt::skip]
                tracing::debug!(event_name = EVENT_RATE_LIMITED, wait_ms, outcome = "waiting", "Cert Spotter rate limit hit, waiting before one retry");
                tokio::time::sleep(wait).await;
                waited = true;
                continue;
            }
            if !status.is_success() {
                return Err(crate::TlsError::HttpError {
                    status: status.as_u16(),
                    details: "Cert Spotter issuance lookup returned non-success status".to_string(),
                });
            }
            let has_next = announces_next_page(response.headers());
            let body = crate::utils::http::read_response_body_capped(
                response,
                MAX_PAGE_BODY_BYTES,
                "Cert Spotter",
            )
            .await?;
            return Ok((serde_json::from_slice(&body)?, has_next));
        }
    }
}

/// `Retry-After` in its delay-seconds form; HTTP-date values are ignored.
fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?;
    value.trim().parse::<u64>().ok().map(Duration::from_secs)
}

/// Cert Spotter sends `Link: <...after=...>; rel="next"`, marked
/// `results="false"` when the next page would be empty.
fn announces_next_page(headers: &HeaderMap) -> bool {
    headers
        .get_all(LINK)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.contains("rel=\"next\"") && !value.contains("results=\"false\""))
}

#[async_trait]
impl NameSource for CertSpotterSource {
    async fn names(&self, domain: &str) -> Result<Vec<String>> {
        let client = reqwest::Client::builder()
            .timeout(self.timeout)
            .user_agent(CERT_SPOTTER_USER_AGENT)
            .build()?;
        let mut names = Vec::new();
        let mut after: Option<String> = None;
        for page in 0..self.max_pages {
            let url = self.page_url(domain, after.as_deref());
            let (issuances, has_next) = match self.fetch_page(&client, &url).await {
                Ok(page) => page,
                Err(error) if page == 0 => return Err(error),
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = EVENT_PARTIAL, pages = page, error_code = error.observability_code(), outcome = "partial", "Cert Spotter lookup stopped early, keeping the pages already read");
                    return Ok(names);
                }
            };
            after = issuances.last().map(|issuance| issuance.id.clone());
            names.extend(
                issuances
                    .into_iter()
                    .flat_map(|issuance| issuance.dns_names),
            );
            if !has_next || after.is_none() {
                return Ok(names);
            }
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = EVENT_PAGE_CAP, pages = self.max_pages, outcome = "truncated", "Cert Spotter page cap reached");
        Ok(names)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serve each canned `(status, extra headers, body)` once, in order.
    async fn fake_cert_spotter(
        responses: Vec<(u16, &'static str, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (status, headers, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap();
                requests.push(String::from_utf8_lossy(&buffer[..read]).to_string());
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
                socket.shutdown().await.ok();
            }
            requests
        });
        (endpoint, handle)
    }

    const PAGE_ONE: &str = r#"[
        {"id":"100","dns_names":["www.example.com","*.api.example.com"],"not_after":"2027-01-01T00:00:00Z"},
        {"id":"105","dns_names":["mail.example.com"]}
    ]"#;
    const PAGE_TWO: &str = r#"[{"id":"110","dns_names":["cdn.example.com"]}]"#;
    const NEXT: &str = "link: <https://api.certspotter.com/issuances?after=105>; rel=\"next\"\r\n";
    const NEXT_EMPTY: &str = "link: <https://api.certspotter.com/issuances?after=105>; rel=\"next\"; results=\"false\"\r\n";

    fn source(endpoint: &str, pages: usize) -> CertSpotterSource {
        CertSpotterSource::new(
            &format!("{endpoint}/"),
            Duration::from_secs(5),
            pages,
            Duration::from_secs(1),
        )
    }

    #[tokio::test]
    async fn follows_next_pages_with_a_generic_user_agent() {
        let (endpoint, server) =
            fake_cert_spotter(vec![(200, NEXT, PAGE_ONE), (200, "", PAGE_TWO)]).await;

        let names = source(&endpoint, 3).names("example.com").await.unwrap();

        assert_eq!(
            names,
            [
                "www.example.com",
                "*.api.example.com",
                "mail.example.com",
                "cdn.example.com"
            ]
        );
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with(
            "GET /v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names "
        ));
        assert!(requests[1].starts_with(
            "GET /v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names&after=105 "
        ));
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("user-agent: cipherrun-host-discovery")
        );
    }

    #[tokio::test]
    async fn stops_on_empty_next_marker_empty_pages_and_the_page_cap() {
        let (endpoint, server) = fake_cert_spotter(vec![(200, NEXT_EMPTY, PAGE_ONE)]).await;
        assert_eq!(
            source(&endpoint, 3)
                .names("example.com")
                .await
                .unwrap()
                .len(),
            3
        );
        assert_eq!(server.await.unwrap().len(), 1);

        let (endpoint, server) = fake_cert_spotter(vec![(200, NEXT, "[]")]).await;
        assert!(
            source(&endpoint, 3)
                .names("example.com")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(server.await.unwrap().len(), 1);

        let (endpoint, server) = fake_cert_spotter(vec![(200, NEXT, PAGE_ONE)]).await;
        assert_eq!(
            source(&endpoint, 1)
                .names("example.com")
                .await
                .unwrap()
                .len(),
            3
        );
        assert_eq!(server.await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn waits_for_a_short_retry_after_once() {
        let (endpoint, server) = fake_cert_spotter(vec![
            (429, "retry-after: 0\r\n", "slow down"),
            (200, "", PAGE_TWO),
        ])
        .await;

        let names = source(&endpoint, 3).names("example.com").await.unwrap();

        assert_eq!(names, ["cdn.example.com"]);
        assert_eq!(server.await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn gives_up_on_long_missing_or_repeated_rate_limits() {
        for responses in [
            vec![(429, "retry-after: 3600\r\n", "")],
            vec![(429, "retry-after: Wed, 21 Oct 2026 07:28:00 GMT\r\n", "")],
            vec![(429, "", "")],
            vec![
                (429, "retry-after: 0\r\n", ""),
                (429, "retry-after: 0\r\n", ""),
            ],
        ] {
            let expected = responses.len();
            let (endpoint, server) = fake_cert_spotter(responses).await;
            let error = source(&endpoint, 3).names("example.com").await.unwrap_err();
            assert!(
                matches!(error, crate::TlsError::HttpError { status: 429, .. }),
                "{error:?}"
            );
            assert_eq!(server.await.unwrap().len(), expected);
        }
    }

    #[tokio::test]
    async fn server_errors_and_malformed_bodies_fail_the_first_page() {
        let (endpoint, server) = fake_cert_spotter(vec![(503, "", "busy")]).await;
        let error = source(&endpoint, 3).names("example.com").await.unwrap_err();
        assert_eq!(error.observability_code(), "http_error");
        server.await.unwrap();

        let (endpoint, server) = fake_cert_spotter(vec![(200, "", "{\"not\":\"a list\"}")]).await;
        assert!(source(&endpoint, 3).names("example.com").await.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_later_page_failure_keeps_the_names_already_read() {
        let (endpoint, server) =
            fake_cert_spotter(vec![(200, NEXT, PAGE_ONE), (502, "", "bad gateway")]).await;

        let names = source(&endpoint, 3).names("example.com").await.unwrap();

        assert_eq!(names.len(), 3);
        assert_eq!(server.await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn unreachable_endpoint_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        assert!(source(&endpoint, 1).names("example.com").await.is_err());
    }

    #[test]
    fn default_source_targets_the_public_api() {
        let source = CertSpotterSource::default();
        assert_eq!(
            source.page_url("example.org", Some("42")),
            "https://api.certspotter.com/v1/issuances?domain=example.org&include_subdomains=true&expand=dns_names&after=42"
        );
        assert_eq!(source.max_pages, DEFAULT_MAX_PAGES);
        assert_eq!(source.max_retry_wait, DEFAULT_MAX_RETRY_WAIT);
        assert_eq!(source.timeout, Duration::from_secs(30));
        assert_eq!(
            CertSpotterSource::new("x", Duration::ZERO, 0, Duration::ZERO).max_pages,
            1
        );
    }

    #[test]
    fn header_helpers_ignore_non_text_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            RETRY_AFTER,
            reqwest::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        headers.insert(
            LINK,
            reqwest::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_eq!(retry_after(&headers), None);
        assert!(!announces_next_page(&headers));
        assert_eq!(retry_after(&HeaderMap::new()), None);
    }
}
