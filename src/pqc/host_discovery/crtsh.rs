// Certificate Transparency subdomain source backed by the public crt.sh JSON API.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use super::NameSource;
use crate::Result;

/// Public crt.sh endpoint.
pub const CRT_SH_ENDPOINT: &str = "https://crt.sh";
/// Generic User-Agent: the request carries no user-identifying data.
const CRT_SH_USER_AGENT: &str = "CipherRun-host-discovery";
/// Upper bound on the crt.sh response body (large domains return many MB).
const MAX_CRT_SH_BODY_BYTES: u64 = 64 * 1024 * 1024;
const CRT_SH_LOOKUP_FAILED: &str = "pqc.host_discovery.ct.attempt_failed";
const CRT_SH_FALLBACK: &str = "pqc.host_discovery.ct.apex_fallback";

#[derive(Debug, Deserialize)]
struct CrtShEntry {
    #[serde(default)]
    common_name: Option<String>,
    #[serde(default)]
    name_value: Option<String>,
}

/// Queries `<endpoint>/?q=%.<domain>&output=json` and returns every DNS name
/// found in the matching (unexpired, deduplicated) certificates.
pub struct CrtShSource {
    endpoint: String,
    timeout: Duration,
    attempts: u32,
    retry_delay: Duration,
}

impl Default for CrtShSource {
    fn default() -> Self {
        Self::new(
            CRT_SH_ENDPOINT,
            Duration::from_secs(45),
            2,
            Duration::from_secs(2),
        )
    }
}

impl CrtShSource {
    pub fn new(endpoint: &str, timeout: Duration, attempts: u32, retry_delay: Duration) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            timeout,
            attempts: attempts.max(1),
            retry_delay,
        }
    }

    /// Wildcard search over every certificate naming a subdomain.
    fn query_url(&self, domain: &str) -> String {
        format!(
            "{}/?q=%25.{domain}&output=json&exclude=expired&deduplicate=Y",
            self.endpoint
        )
    }

    /// Fallback when the wildcard search fails (crt.sh often answers 502 for
    /// large domains): certificates issued for the apex name, whose SANs
    /// usually list the main subdomains.
    fn apex_query_url(&self, domain: &str) -> String {
        format!("{}/?q={domain}&output=json&exclude=expired", self.endpoint)
    }

    async fn fetch_with_retries(&self, client: &reqwest::Client, url: &str) -> Result<Vec<String>> {
        let mut attempt = 1;
        loop {
            match self.fetch_once(client, url).await {
                Ok(names) => return Ok(names),
                Err(error) if attempt < self.attempts => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = CRT_SH_LOOKUP_FAILED, attempt, error_code = error.observability_code(), outcome = "retrying", "crt.sh lookup attempt failed");
                    tokio::time::sleep(self.retry_delay).await;
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn fetch_once(&self, client: &reqwest::Client, url: &str) -> Result<Vec<String>> {
        let response = client.get(url).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(crate::TlsError::HttpError {
                status: status.as_u16(),
                details: "crt.sh subdomain lookup returned non-success status".to_string(),
            });
        }
        let body = crate::utils::http::read_response_body_capped(
            response,
            MAX_CRT_SH_BODY_BYTES,
            "crt.sh",
        )
        .await?;
        parse_crt_sh_names(&body)
    }
}

#[async_trait]
impl NameSource for CrtShSource {
    async fn names(&self, domain: &str) -> Result<Vec<String>> {
        let client = reqwest::Client::builder()
            .timeout(self.timeout)
            .user_agent(CRT_SH_USER_AGENT)
            .build()?;
        match self
            .fetch_with_retries(&client, &self.query_url(domain))
            .await
        {
            Ok(names) => Ok(names),
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = CRT_SH_FALLBACK, error_code = error.observability_code(), outcome = "fallback", "crt.sh wildcard search failed, trying apex search");
                self.fetch_with_retries(&client, &self.apex_query_url(domain))
                    .await
            }
        }
    }
}

/// Parse a crt.sh JSON array into the DNS names it lists (`common_name` and
/// the newline-separated `name_value`). Normalisation happens later.
pub fn parse_crt_sh_names(body: &[u8]) -> Result<Vec<String>> {
    let entries: Vec<CrtShEntry> = serde_json::from_slice(body)?;
    Ok(entries
        .into_iter()
        .flat_map(|entry| {
            let value = entry.name_value.unwrap_or_default();
            entry
                .common_name
                .into_iter()
                .chain(value.lines().map(str::to_string).collect::<Vec<_>>())
        })
        .filter(|name| !name.trim().is_empty())
        .collect())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serve each canned `(status, body)` response once, in order, on a local
    /// port and return the endpoint URL plus the captured request lines.
    pub(crate) async fn fake_crt_sh(
        responses: Vec<(u16, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (status, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap();
                requests.push(String::from_utf8_lossy(&buffer[..read]).to_string());
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
                socket.shutdown().await.ok();
            }
            requests
        });
        (endpoint, handle)
    }

    const BODY: &str = r#"[
        {"common_name":"www.example.com","name_value":"www.example.com\n*.api.example.com\n"},
        {"common_name":null,"name_value":"mail.example.com"},
        {"name_value":""}
    ]"#;

    #[test]
    fn parses_common_names_and_multiline_name_values() {
        let names = parse_crt_sh_names(BODY.as_bytes()).unwrap();
        assert_eq!(
            names,
            [
                "www.example.com",
                "www.example.com",
                "*.api.example.com",
                "mail.example.com"
            ]
        );
        assert!(parse_crt_sh_names(b"{\"not\":\"an array\"}").is_err());
    }

    #[tokio::test]
    async fn retries_a_failing_lookup_then_returns_names_with_generic_user_agent() {
        let (endpoint, server) = fake_crt_sh(vec![(503, "busy"), (200, BODY)]).await;
        let source = CrtShSource::new(
            &format!("{endpoint}/"),
            Duration::from_secs(5),
            2,
            Duration::ZERO,
        );

        let names = source.names("example.com").await.unwrap();

        assert_eq!(names.len(), 4);
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[1]
                .starts_with("GET /?q=%25.example.com&output=json&exclude=expired&deduplicate=Y ")
        );
        assert!(
            requests[1]
                .to_ascii_lowercase()
                .contains("user-agent: cipherrun-host-discovery")
        );
    }

    #[tokio::test]
    async fn falls_back_to_the_apex_search_when_the_wildcard_search_fails() {
        let (endpoint, server) = fake_crt_sh(vec![(502, "bad gateway"), (200, BODY)]).await;
        let source = CrtShSource::new(&endpoint, Duration::from_secs(5), 1, Duration::ZERO);

        let names = source.names("example.com").await.unwrap();

        assert_eq!(names.len(), 4);
        let requests = server.await.unwrap();
        assert!(requests[1].starts_with("GET /?q=example.com&output=json&exclude=expired "));
    }

    #[tokio::test]
    async fn gives_up_when_both_searches_fail() {
        let (endpoint, server) = fake_crt_sh(vec![(502, "bad gateway"), (503, "busy")]).await;
        let source = CrtShSource::new(&endpoint, Duration::from_secs(5), 1, Duration::ZERO);

        let error = source.names("example.com").await.unwrap_err();

        assert_eq!(error.observability_code(), "http_error");
        assert_eq!(server.await.unwrap().len(), 2);
    }

    #[test]
    fn default_source_targets_public_crt_sh() {
        let source = CrtShSource::default();
        assert_eq!(
            source.query_url("example.org"),
            "https://crt.sh/?q=%25.example.org&output=json&exclude=expired&deduplicate=Y"
        );
        assert_eq!(
            source.apex_query_url("example.org"),
            "https://crt.sh/?q=example.org&output=json&exclude=expired"
        );
        assert_eq!(source.attempts, 2);
        assert_eq!(source.timeout, Duration::from_secs(45));
    }
}
