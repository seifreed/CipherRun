// HTTP Security Headers Analyzer - Fetch and analyze HTTP headers

use super::headers::{HeaderIssue, IssueSeverity, IssueType, SecurityHeaderChecker};
use crate::Result;
use crate::certificates::parser::extraction::escape_control_chars;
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
    /// Mozilla HTTP Observatory v2 score: 100 minus penalties, plus bonuses
    /// when the penalties leave at least 90 (so it can exceed 100).
    pub score: u8,
    pub grade: SecurityGrade,
    /// Observatory test results behind `score` (one result per test).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observatory_tests: Vec<super::observatory::ObservatoryTest>,

    // Advanced analysis fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsts_analysis: Option<super::headers_advanced::HstsAnalysis>,
    /// HSTS preload list status from hstspreload.org; only collected with the
    /// opt-in `--hsts-preload` flag (the lookup sends the hostname to a third
    /// party).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts_preload: Option<super::hsts_preload::PreloadStatus>,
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

    /// Redirects seen before the graded response (status and sanitized
    /// target per hop). Content headers are graded on the final response,
    /// HSTS on the first response of the scanned host.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub redirect_chain: Vec<super::redirects::RedirectHop>,

    /// Server hostname from the Server header or reverse DNS
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_hostname: Option<String>,
}

/// Security-headers grade on Mozilla HTTP Observatory v2's chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityGrade {
    #[serde(rename = "A+")]
    APlus,
    A,
    #[serde(rename = "A-")]
    AMinus,
    #[serde(rename = "B+")]
    BPlus,
    B,
    #[serde(rename = "B-")]
    BMinus,
    #[serde(rename = "C+")]
    CPlus,
    C,
    #[serde(rename = "C-")]
    CMinus,
    #[serde(rename = "D+")]
    DPlus,
    D,
    #[serde(rename = "D-")]
    DMinus,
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
    /// Body as text (lossy UTF-8, at most [`MAX_BODY`] bytes); `None` when it
    /// was not read.
    body: Option<String>,
}

/// Observatory's `Accept` header: some servers vary the page on it (e.g.
/// Cloudflare injects its analytics script only for HTML requests).
const OBSERVATORY_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

/// Cap on the response body read for the Observatory HTML tests.
pub(super) const MAX_BODY: usize = 2 * 1024 * 1024;

/// Header value as text. RFC 9110 §5.5 allows opaque obs-text bytes
/// (0x80-0xFF) in field values and browsers keep such headers, so non-ASCII
/// bytes are decoded lossily (invalid UTF-8 becomes U+FFFD) instead of
/// failing the whole header check. Decoded obs-text can spell C1 control
/// characters (`C2 9B` is CSI, which starts a terminal escape sequence), so
/// those are written as RFC 4514 hex pairs like other server-chosen text;
/// HTAB, the one control a field value may carry, is kept.
fn header_value_to_string(name: &str, value: &reqwest::header::HeaderValue) -> String {
    let bytes = value.as_bytes();
    let text = String::from_utf8_lossy(bytes);
    if bytes.is_ascii() {
        return text.into_owned();
    }
    #[rustfmt::skip]
    tracing::warn!(event_name = "http.headers.value.non_ascii", header = name, "Response header value contains non-ASCII bytes; decoded lossily");
    text.split('\t')
        .map(escape_control_chars)
        .collect::<Vec<_>>()
        .join("\t")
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
    /// `--ip` pinned the scanned address: an HTTP `--proxy` is asked to
    /// CONNECT to it rather than to the hostname.
    pinned_address: bool,
    /// hstspreload.org base URL when the opt-in `--hsts-preload` lookup is on.
    hsts_preload_api: Option<String>,
    /// Follow redirects to private or local addresses (`--allow-private`).
    allow_private: bool,
    /// Follow redirects to private addresses inside these ranges
    /// (`--allow-cidr`, API `worker_allowed_cidrs`).
    allowed_cidrs: Vec<ipnetwork::IpNetwork>,
    /// Port of the plain-HTTP request of Observatory's `redirection` test.
    http_port: u16,
    /// Extra trusted root (PEM) for the `redirection` test's verified https
    /// hops; only tests set it.
    route_root_pem: Option<Vec<u8>>,
}

impl HeaderAnalyzer {
    /// Create new header analyzer
    pub fn new(target: Target) -> Self {
        Self {
            target,
            timeout: Duration::from_secs(10),
            custom_headers: Vec::new(),
            user_agent: crate::utils::sneaky::BROWSER_USER_AGENT.to_string(),
            client_identity_pem: None,
            sni_hostname: None,
            pinned_address: false,
            hsts_preload_api: None,
            allow_private: false,
            allowed_cidrs: Vec::new(),
            http_port: 80,
            route_root_pem: None,
        }
    }

    /// Create new header analyzer with custom headers
    pub fn with_custom_headers(target: Target, custom_headers: Vec<(String, String)>) -> Self {
        Self {
            target,
            timeout: Duration::from_secs(10),
            custom_headers,
            user_agent: crate::utils::sneaky::BROWSER_USER_AGENT.to_string(),
            client_identity_pem: None,
            sni_hostname: None,
            pinned_address: false,
            hsts_preload_api: None,
            allow_private: false,
            allowed_cidrs: Vec::new(),
            http_port: 80,
            route_root_pem: None,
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

    /// The scanned address was pinned with `--ip`: behind an HTTP `--proxy`
    /// the header request tunnels to that address, like the TLS probes.
    pub fn with_pinned_address(mut self, pinned: bool) -> Self {
        self.pinned_address = pinned;
        self
    }

    /// Look the host up on the HSTS preload list (hstspreload.org). Off by
    /// default: the lookup discloses the scanned hostname to a third party.
    pub fn with_hsts_preload(mut self, enabled: bool) -> Self {
        self.hsts_preload_api = enabled.then(|| super::hsts_preload::HSTS_PRELOAD_API.to_string());
        self
    }

    /// Point the preload lookup at a local API fixture (tests only).
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(crate) fn with_hsts_preload_api(mut self, api: &str) -> Self {
        self.hsts_preload_api = Some(api.to_string());
        self
    }

    /// Allow redirects to private or local addresses (`--allow-private`).
    pub fn with_allow_private(mut self, allow_private: bool) -> Self {
        self.allow_private = allow_private;
        self
    }

    /// Allow redirects to private addresses inside `cidrs` (`--allow-cidr`),
    /// the same scope the scanned target is held to.
    pub fn with_allowed_cidrs(mut self, cidrs: Vec<ipnetwork::IpNetwork>) -> Self {
        self.allowed_cidrs = cidrs;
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

    /// Whether the `--hsts-preload` lookup is on (test introspection only).
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(crate) fn hsts_preload_enabled_for_test(&self) -> bool {
        self.hsts_preload_api.is_some()
    }

    /// Configured custom headers (test introspection only).
    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(crate) fn custom_headers_for_test(&self) -> &[(String, String)] {
        &self.custom_headers
    }

    /// Analyze HTTP security headers
    ///
    /// Redirects are followed (see [`super::redirects`]): content headers and
    /// cookies are graded on the final response, HSTS on the first response of
    /// the scanned host (RFC 6797 §8.1).
    pub async fn analyze(&self) -> Result<HeaderAnalysisResult> {
        let request_host = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let start_url = reqwest::Url::parse(&request_url(request_host, self.target.port, "/"))
            .map_err(fetch_error)?;
        let first = self.fetch_scanned("/", false).await?;
        let first_hsts = first.headers.get(HSTS_HEADER).cloned();
        // Only an HSTS header depends on it, so the extra verified request is
        // sent only when there is one.
        let certificate_verified = match &first_hsts {
            Some(_) => self.scanned_certificate_verifies(&start_url).await,
            None => true,
        };
        let (metadata, redirect_chain, final_url) = self.follow_redirects(first, start_url).await;
        let cors_preflight = self.fetch_cors_preflight(&final_url).await;
        let mut graded_headers = metadata.headers.clone();
        graded_headers.remove(HSTS_HEADER);
        if let Some(hsts) = first_hsts {
            graded_headers.insert(HSTS_HEADER.to_string(), hsts);
        }
        let metadata = ResponseMetadata {
            headers: graded_headers,
            ..metadata
        };

        // Opt-in HSTS preload list lookup for the host the request addressed.
        let hsts_preload = match &self.hsts_preload_api {
            Some(api) => Some(self.lookup_hsts_preload(api).await),
            None => None,
        };

        // Advanced analysis - integrate headers_advanced.rs functions
        use super::headers_advanced;

        // Parse HSTS
        let hsts = headers_advanced::parse_hsts(&metadata.headers);

        // Check headers for issues
        let mut issues = SecurityHeaderChecker::check_all_headers_with_preload(
            &metadata.headers,
            hsts_preload.as_ref(),
        );
        let hsts_protects = super::observatory::hsts_passes(
            &metadata.headers,
            hsts_preload.as_ref(),
            certificate_verified,
        );
        if !certificate_verified {
            issues.push(unverified_hsts_issue());
        }
        issues.extend(super::cookie_score::cookie_findings(
            &metadata.set_cookie_values,
            hsts_protects,
        ));

        // Score and grade like Mozilla HTTP Observatory v2; the issues above
        // stay as informational findings.
        let cookies = super::cookie_score::cookie_test(&metadata.set_cookie_values, hsts_protects);
        let cors = super::observatory::cors_result(cors_preflight.as_ref().map(|m| &m.headers));
        let page = super::observatory::Page {
            body: metadata.body.as_deref(),
            site_host: request_host,
            certificate_verified,
        };
        let http_probe = self.probe_http_route().await;
        let all_preloaded = self.route_hosts_preloaded(&http_probe).await;
        let redirection = super::redirection::redirection_result(&http_probe, all_preloaded);
        let observatory = super::observatory::score(
            &metadata.headers,
            cookies,
            cors,
            redirection,
            hsts_preload.as_ref(),
            &page,
        );

        let hsts_analysis = Some(hsts);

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
            score: observatory.score,
            grade: observatory.grade,
            observatory_tests: observatory.tests,
            hsts_analysis,
            hsts_preload,
            hpkp_analysis,
            cookie_analysis,
            datetime_check,
            banner_detection,
            reverse_proxy_detection,
            http_status_code: Some(metadata.status_code),
            redirect_location: metadata.redirect_location,
            redirect_chain,
            server_hostname: metadata.server_hostname,
        })
    }

    /// Whether the scanned host's certificate verifies, checked like
    /// Observatory's first (verifying) request: one verified `GET` of `url`
    /// at the scanned address, over the same route as a redirection hop.
    /// Only a certificate rejection counts as unverified; any other failure
    /// of that request (a server requiring a client certificate, a reset)
    /// leaves the header to be judged as sent.
    async fn scanned_certificate_verifies(&self, url: &reqwest::Url) -> bool {
        let proxy = network_runtime::current_proxy();
        let Some(address) = self.target.socket_addrs().first().copied() else {
            return true;
        };
        match self
            .fetch_route_url(url, self.request_host(), address, proxy.as_ref(), true)
            .await
        {
            Err(crate::error::TlsError::CertificateError(error)) => {
                #[rustfmt::skip]
                tracing::info!(event_name = "http.headers.hsts.unverified_certificate", error = %error, "Scanned host's certificate did not verify; its HSTS header is ignored like browsers do (RFC 6797 §8.1)");
                false
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "http.headers.hsts.verification_inconclusive", error = %error, "Verified request to the scanned host failed for another reason; HSTS judged as sent");
                true
            }
            Ok(_) => true,
        }
    }

    /// Preload status of the `--sni-name` override, else the target hostname,
    /// fetched through `--proxy` when one is set.
    async fn lookup_hsts_preload(&self, api: &str) -> super::hsts_preload::PreloadStatus {
        let domain = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let proxy = network_runtime::current_proxy();
        let status = super::hsts_preload::HstsPreloadChecker::shared()
            .lookup_with_parent_coverage(domain, api, proxy.as_ref())
            .await;
        #[rustfmt::skip]
        tracing::info!(event_name = "hsts_preload.status", outcome = status.state.label(), "HSTS preload list status determined");
        status
    }

    /// Whether the opt-in `--hsts-preload` lookup finds every host of the
    /// plain-HTTP route preloaded (the host itself, or a parent entry with
    /// includeSubDomains). Without the lookup no host counts as preloaded.
    async fn route_hosts_preloaded(&self, probe: &super::redirection::HttpProbe) -> bool {
        let Some(api) = &self.hsts_preload_api else {
            return false;
        };
        let hosts = super::redirection::route_hosts(probe);
        for host in &hosts {
            if !Self::host_preloaded(host, api).await {
                #[rustfmt::skip]
                tracing::debug!(event_name = "http.headers.redirection.route_not_preloaded", "A plain-HTTP route host is not covered by the HSTS preload list");
                return false;
            }
        }
        !hosts.is_empty()
    }

    /// Observatory's `isHstsPreloaded`: `host` has its own preload entry or a
    /// parent entry with includeSubDomains covers it.
    async fn host_preloaded(host: &str, api: &str) -> bool {
        let proxy = network_runtime::current_proxy();
        let status = super::hsts_preload::HstsPreloadChecker::shared()
            .lookup_with_parent_coverage(host, api, proxy.as_ref())
            .await;
        status.state == super::hsts_preload::PreloadState::Preloaded
    }

    /// Observatory's CORS preflight to the graded (final) URL, sent like a
    /// redirect hop (same SSRF checks and `--sni-name`/`--proxy` handling).
    /// `None` when it fails or the status is not 2xx (Observatory's client
    /// rejects other statuses), which Observatory grades as no CORS.
    async fn fetch_cors_preflight(&self, url: &reqwest::Url) -> Option<ResponseMetadata> {
        let response = self.fetch_redirect(url, true).await.ok();
        let status = response.as_ref().map(|meta| meta.status_code);
        #[rustfmt::skip]
        tracing::debug!(event_name = "http.headers.cors.preflight", http_status = ?status, "Observatory CORS preflight sent");
        response.filter(|meta| (200..300).contains(&meta.status_code))
    }

    /// Fetch `path` from the scanned target, through `--proxy` and with the
    /// `--sni-name` override as SNI and `Host` when set; `preflight` sends
    /// the CORS preflight instead of `GET`.
    async fn fetch_scanned(&self, path: &str, preflight: bool) -> Result<ResponseMetadata> {
        let proxy = network_runtime::current_proxy();
        let request_host = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let hop = HopRequest {
            host: request_host,
            port: self.target.port,
            path,
            scanned: true,
            preflight,
        };
        match proxy {
            // reqwest is built without SOCKS support, and it CONNECTs to the URL
            // host: tunnel ourselves to the scanned address instead.
            Some(proxy)
                if self.sni_hostname.is_some() || self.pinned_address || proxy.is_socks() =>
            {
                let connect_host = self
                    .target
                    .socket_addrs()
                    .first()
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_else(|| self.target.hostname.clone());
                self.fetch_through_tunnel(&proxy, &connect_host, &hop).await
            }
            proxy => {
                let connect_addr = resolved_connect_addr(&self.target, request_host)?;
                self.fetch_with_reqwest(proxy, &hop, connect_addr).await
            }
        }
    }

    /// Follow redirects from `first` (see [`super::redirects`]); returns the
    /// response to grade, the hops seen and the graded response's URL.
    async fn follow_redirects(
        &self,
        first: ResponseMetadata,
        mut current_url: reqwest::Url,
    ) -> (
        ResponseMetadata,
        Vec<super::redirects::RedirectHop>,
        reqwest::Url,
    ) {
        use super::redirects::{self, RedirectHop, RedirectStop};
        let mut visited = std::collections::HashSet::from([redirects::visit_key(&current_url)]);
        let mut current = first;
        let mut chain: Vec<RedirectHop> = Vec::new();
        while let (true, Some(location)) = (
            redirects::is_followed_status(current.status_code),
            current.redirect_location.clone(),
        ) {
            let next = redirects::resolve_location(&current_url, &location);
            let stop = match &next {
                None => Some(RedirectStop::InvalidLocation),
                Some(_) if chain.len() >= redirects::MAX_REDIRECTS => {
                    Some(RedirectStop::TooManyRedirects)
                }
                Some(url) if url.scheme() != "https" => Some(RedirectStop::NotHttps),
                Some(url) if !visited.insert(redirects::visit_key(url)) => Some(RedirectStop::Loop),
                Some(_) => None,
            };
            let reported = next.as_ref().map_or_else(
                || redirects::sanitize_text(&location),
                redirects::sanitize_url,
            );
            let mut hop = RedirectHop {
                status: current.status_code,
                location: reported,
                not_followed: stop,
            };
            let fetched = match (stop, next) {
                (None, Some(url)) => self
                    .fetch_redirect(&url, false)
                    .await
                    .map(|meta| (meta, url)),
                _ => Err(hop.not_followed.unwrap_or(RedirectStop::FetchFailed)),
            };
            match fetched {
                Ok((meta, url)) => {
                    chain.push(hop);
                    // A browser keeps the cookies every hop sets, as
                    // Observatory's cookie jar does.
                    let mut set_cookie_values = std::mem::take(&mut current.set_cookie_values);
                    set_cookie_values.extend(meta.set_cookie_values);
                    current = ResponseMetadata {
                        set_cookie_values,
                        ..meta
                    };
                    current_url = url;
                }
                Err(stop) => {
                    #[rustfmt::skip]
                    tracing::info!(event_name = "http.headers.redirect.not_followed", http_status = hop.status, reason = stop.label(), hops = chain.len(), "HTTP redirect not followed; grading the last response");
                    hop.not_followed = Some(stop);
                    chain.push(hop);
                    break;
                }
            }
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "http.headers.redirects.completed", hops = chain.len(), http_status = current.status_code, "HTTP redirect chain resolved");
        (current, chain, current_url)
    }

    /// Observatory's plain-HTTP request: `http://<host>/` on port 80 of the
    /// scanned address, redirects (http and https) followed up to
    /// [`super::redirects::MAX_REDIRECTS`]. Other hosts are resolved and
    /// checked against the SSRF rules like header-check redirects.
    async fn probe_http_route(&self) -> super::redirection::HttpProbe {
        use super::redirection::HttpProbe;
        use super::redirects;
        let proxy = network_runtime::current_proxy();
        let request_host = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let start = format!("http://{}/", canonical_target(request_host, self.http_port));
        let Ok(mut url) = reqwest::Url::parse(&start) else {
            #[rustfmt::skip]
            tracing::info!(event_name = "http.headers.redirection.not_measured", reason = "invalid_host", "Plain-HTTP redirection test skipped: host is not a valid URL host");
            return HttpProbe::NotMeasured;
        };
        let mut urls = Vec::new();
        let mut verified = true;
        loop {
            let (meta, hop_verified) = match self.fetch_route_hop(&url, proxy.as_ref()).await {
                Ok(fetched) => fetched,
                Err(outcome) => return outcome,
            };
            verified &= hop_verified;
            urls.push(url.clone());
            let location = meta.redirect_location.filter(|_| {
                redirects::is_followed_status(meta.status_code)
                    && urls.len() <= redirects::MAX_REDIRECTS
            });
            let Some(location) = location else { break };
            match redirects::resolve_location(&url, &location) {
                Some(next) if matches!(next.scheme(), "http" | "https") => url = next,
                _ => {
                    #[rustfmt::skip]
                    tracing::info!(event_name = "http.headers.redirection.invalid_location", hops = urls.len(), "Plain-HTTP redirect target is not an http(s) URL; counted as no HTTP site like Observatory");
                    return HttpProbe::NoHttp;
                }
            }
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "http.headers.redirection.completed", hops = urls.len(), verified, "Plain-HTTP redirect route resolved");
        HttpProbe::Route { urls, verified }
    }

    /// One hop of the plain-HTTP route: the scanned host at the scanned
    /// address, another host at its checked addresses. Returns the response
    /// and whether its certificate verified (always true over http).
    async fn fetch_route_hop(
        &self,
        url: &reqwest::Url,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> std::result::Result<(ResponseMetadata, bool), super::redirection::HttpProbe> {
        use super::redirection::HttpProbe;
        use super::redirects::RedirectStop;
        let (host, port) = url_authority(url).ok_or(HttpProbe::NoHttp)?;
        let request_host = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let addresses = if host.eq_ignore_ascii_case(request_host) {
            self.target
                .socket_addrs()
                .iter()
                .map(SocketAddr::ip)
                .collect()
        } else {
            match self.checked_redirect_addresses(&host).await {
                Ok(addresses) => addresses,
                Err(RedirectStop::PrivateAddress) => {
                    #[rustfmt::skip]
                    tracing::info!(event_name = "http.headers.redirection.not_measured", reason = "private_address", "Plain-HTTP redirection test skipped: a redirect points to a private address");
                    return Err(HttpProbe::NotMeasured);
                }
                Err(_) => return Err(HttpProbe::NoHttp),
            }
        };
        let mut last_error = fetch_error("no address");
        for ip in addresses {
            let address = SocketAddr::new(ip, port);
            match self.fetch_route_address(url, &host, address, proxy).await {
                Ok(fetched) => return Ok(fetched),
                Err(error) => last_error = error,
            }
        }
        #[rustfmt::skip]
        tracing::info!(event_name = "http.headers.redirection.fetch_failed", scheme = url.scheme(), error = %last_error, "Plain-HTTP route request failed; counted as no HTTP site like Observatory");
        Err(HttpProbe::NoHttp)
    }

    /// Fetch `url` at `address`; an https hop is tried with certificate
    /// verification first and, like Observatory, again without it.
    async fn fetch_route_address(
        &self,
        url: &reqwest::Url,
        host: &str,
        address: SocketAddr,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
    ) -> Result<(ResponseMetadata, bool)> {
        if url.scheme() != "https" {
            let meta = self
                .fetch_route_url(url, host, address, proxy, false)
                .await?;
            return Ok((meta, true));
        }
        // Per hop: only the hop whose certificate failed is retried, which
        // gives the same route as Observatory's whole-route restart.
        match self.fetch_route_url(url, host, address, proxy, true).await {
            Ok(meta) => Ok((meta, true)),
            Err(crate::error::TlsError::CertificateError(error)) => {
                #[rustfmt::skip]
                tracing::info!(event_name = "http.headers.redirection.unverified", error = %error, "HTTPS hop failed certificate verification; retrying it without verification like Observatory");
                let meta = self
                    .fetch_route_url(url, host, address, proxy, false)
                    .await?;
                Ok((meta, false))
            }
            Err(error) => Err(error),
        }
    }

    /// GET `url` pinned to `address` (its host's port), without redirects, custom headers or client
    /// certificate. Behind a proxy see [`Self::route_hop_tunnels`]; otherwise
    /// an HTTP `--proxy` resolves the host itself.
    async fn fetch_route_url(
        &self,
        url: &reqwest::Url,
        host: &str,
        address: SocketAddr,
        proxy: Option<&crate::utils::proxy::ProxyConfig>,
        verify: bool,
    ) -> Result<ResponseMetadata> {
        if let Some(proxy) = proxy.filter(|proxy| self.route_hop_tunnels(proxy, host)) {
            return self
                .fetch_route_through_tunnel(url, host, address, proxy, verify)
                .await;
        }
        let request_started = std::time::Instant::now();
        let mut builder = direct_client_builder(self.timeout, &self.user_agent);
        if !verify {
            builder =
                builder.tls_backend_preconfigured(super::proxy_tunnel::insecure_config(None)?);
        } else if self.route_root_pem.is_some() {
            // Only the test root, as the tunnelled hops verify: reqwest adds
            // a root to the platform verifier, and Windows' verifier does not
            // accept the self-signed test certificate.
            builder = builder.tls_backend_preconfigured(self.route_tls_config(true)?);
        }
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve(host, address);
        }
        if let Some(proxy) = proxy {
            builder = builder.proxy(reqwest::Proxy::all(proxy.url())?);
        }
        let response = match builder.build()?.get(url.clone()).send().await {
            Ok(response) => response,
            Err(error) if url.scheme() == "https" && rustls_could_not_negotiate(&error) => {
                let connect = legacy_connect(proxy, host, address.port(), Some(address))?;
                let error = error.without_url();
                return self
                    .fetch_route_through_openssl(
                        url,
                        host,
                        connect,
                        address.port(),
                        verify,
                        &error.to_string(),
                    )
                    .await;
            }
            Err(error) => return Err(route_fetch_error(error)),
        };
        log_fetch(response.status(), request_started);
        Ok(response_metadata(response.status(), response.headers()))
    }

    /// Repeat an https route hop rustls could not negotiate through OpenSSL
    /// (see [`super::legacy_tls`]), verifying the certificate as the rustls
    /// request would when `verify` is set.
    async fn fetch_route_through_openssl(
        &self,
        url: &reqwest::Url,
        host: &str,
        connect: super::legacy_tls::Connect<'_>,
        port: u16,
        verify: bool,
        rustls_error: &str,
    ) -> Result<ResponseMetadata> {
        let verifier = if verify {
            Some(self.route_verifier()?)
        } else {
            None
        };
        let request = super::legacy_tls::LegacyRequest {
            connect,
            port,
            server_name: host,
            method: &reqwest::Method::GET,
            path: &request_path(url),
            headers: self.route_headers(url)?,
            identity_pem: None,
            verifier,
            read_body: false,
            timeout: self.timeout,
        };
        self.fetch_through_openssl(rustls_error, request).await
    }

    /// Repeat a request rustls could not negotiate through OpenSSL with the
    /// suites current browsers offer (see [`super::legacy_tls`]). A
    /// certificate rejection stays a certificate error; any other failure
    /// names both attempts.
    async fn fetch_through_openssl(
        &self,
        rustls_error: &str,
        request: super::legacy_tls::LegacyRequest<'_>,
    ) -> Result<ResponseMetadata> {
        #[rustfmt::skip]
        tracing::info!(event_name = "http.headers.openssl_fallback", error = %rustls_error, "rustls could not negotiate TLS with the server; repeating the HTTP request through OpenSSL with browser cipher suites");
        let request_started = std::time::Instant::now();
        let response = super::legacy_tls::fetch(request)
            .await
            .map_err(|error| match error {
                crate::error::TlsError::CertificateError(_) => error,
                error => fetch_error(format!("{rustls_error}; through OpenSSL: {error}")),
            })?;
        log_fetch(response.status, request_started);
        let mut metadata = response_metadata(response.status, &response.headers);
        metadata.body = response.body;
        Ok(metadata)
    }

    /// Headers of a route request, as reqwest sends them: `Host`,
    /// `User-Agent` and `Accept: */*`.
    fn route_headers(&self, url: &reqwest::Url) -> Result<reqwest::header::HeaderMap> {
        use reqwest::header::{ACCEPT, HOST, HeaderMap, HeaderValue, USER_AGENT};
        Ok(HeaderMap::from_iter([
            (
                HOST,
                HeaderValue::from_str(route_host_header(url)).map_err(fetch_error)?,
            ),
            (
                USER_AGENT,
                HeaderValue::from_str(&self.user_agent).map_err(fetch_error)?,
            ),
            (ACCEPT, HeaderValue::from_static("*/*")),
        ]))
    }

    /// The verifier a verified route hop uses: the platform verifier
    /// reqwest uses, or only the test root when one is set.
    fn route_verifier(
        &self,
    ) -> Result<std::sync::Arc<dyn rustls::client::danger::ServerCertVerifier>> {
        let provider = std::sync::Arc::new(crate::utils::rustls_provider::default_provider());
        Ok(match &self.route_root_pem {
            None => std::sync::Arc::new(
                rustls_platform_verifier::Verifier::new(provider).map_err(fetch_error)?,
            ),
            Some(pem) => rustls::client::WebPkiServerVerifier::builder_with_provider(
                std::sync::Arc::new(route_roots(pem)?),
                provider,
            )
            .build()
            .map_err(fetch_error)?,
        })
    }

    /// Whether a route hop to `host` goes through our own tunnel to its
    /// address: every hop behind SOCKS5 (reqwest has no SOCKS support), and
    /// the scanned host behind an HTTP proxy when `--ip` or `--sni-name` names
    /// the address to reach, as the header request does (reqwest would ask
    /// the proxy for the hostname, which the proxy resolves itself). Plain
    /// http then rides a CONNECT tunnel to port 80, like curl's
    /// `--proxytunnel --connect-to`: an absolute-form `GET http://<ip>/`
    /// would make the proxy replace `Host` with the address (RFC 9112
    /// §3.2.2) and miss the virtual host.
    fn route_hop_tunnels(&self, proxy: &crate::utils::proxy::ProxyConfig, host: &str) -> bool {
        proxy.is_socks()
            || ((self.pinned_address || self.sni_hostname.is_some())
                && host.eq_ignore_ascii_case(self.request_host()))
    }

    /// The `--sni-name` override, else the target hostname: the name the
    /// requests to the scanned address carry as SNI and `Host`.
    fn request_host(&self) -> &str {
        self.sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname)
    }

    /// A route hop through the proxy tunnel to `address` (the scanned address for
    /// the scanned host, the checked address of another host, which
    /// `socks5h://` is asked for by name), plain HTTP or TLS with `host` as
    /// SNI; `verify` checks the certificate like reqwest's platform verifier.
    async fn fetch_route_through_tunnel(
        &self,
        url: &reqwest::Url,
        host: &str,
        address: SocketAddr,
        proxy: &crate::utils::proxy::ProxyConfig,
        verify: bool,
    ) -> Result<ResponseMetadata> {
        let request_started = std::time::Instant::now();
        let proxy = if host.eq_ignore_ascii_case(self.request_host()) {
            proxy.clone()
        } else {
            proxy.clone().with_target_name(host)
        };
        let tls = match url.scheme() {
            "https" => Some(self.route_tls_config(verify)?),
            _ => None,
        };
        let https = tls.is_some();
        let connect_host = address.ip().to_string();
        let request = super::proxy_tunnel::TunnelRequest {
            proxy: &proxy,
            connect_host: &connect_host,
            port: address.port(),
            server_name: host,
            method: &reqwest::Method::GET,
            path: &request_path(url),
            headers: self.route_headers(url)?,
            tls,
            connect_timeout: self.timeout,
        };
        let fetched = tokio::time::timeout(self.timeout, super::proxy_tunnel::fetch(request))
            .await
            .map_err(|_| fetch_error(format!("timed out after {:?}", self.timeout)))?;
        let (status, headers) = match fetched {
            Ok(response) => response,
            Err(error) if https && rustls_could_not_negotiate(&error) => {
                let connect = super::legacy_tls::Connect::Proxy {
                    proxy: &proxy,
                    host: &connect_host,
                };
                return self
                    .fetch_route_through_openssl(
                        url,
                        host,
                        connect,
                        address.port(),
                        verify,
                        &error.to_string(),
                    )
                    .await;
            }
            Err(error) => return Err(route_tunnel_error(error)),
        };
        log_fetch(status, request_started);
        Ok(response_metadata(status, &headers))
    }

    /// TLS config of a tunnelled https route hop: no verification for
    /// Observatory's retry, else the platform verifier reqwest uses (only the
    /// test root when one is set).
    fn route_tls_config(&self, verify: bool) -> Result<rustls::ClientConfig> {
        use rustls_platform_verifier::ConfigVerifierExt;
        crate::utils::insecure_tls::ensure_ring_provider();
        let mut config = match (verify, &self.route_root_pem) {
            (false, _) => super::proxy_tunnel::insecure_config(None)?,
            (true, None) => rustls::ClientConfig::with_platform_verifier().map_err(fetch_error)?,
            (true, Some(pem)) => rustls::ClientConfig::builder()
                .with_root_certificates(route_roots(pem)?)
                .with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }

    /// Fetch one redirect target. The scanned host is fetched as the first
    /// request was; another host is resolved, checked against the SSRF rules
    /// and pinned to the checked address, without the `--reqheader`,
    /// `--basicauth` or `--mtls` credentials (as browsers drop them across
    /// origins). `preflight` sends the CORS preflight instead of `GET`.
    async fn fetch_redirect(
        &self,
        url: &reqwest::Url,
        preflight: bool,
    ) -> std::result::Result<ResponseMetadata, super::redirects::RedirectStop> {
        use super::redirects::RedirectStop;
        let path = request_path(url);
        let (host, port) = url_authority(url).ok_or(RedirectStop::InvalidLocation)?;
        let request_host = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let result = if host.eq_ignore_ascii_case(request_host) && port == self.target.port {
            self.fetch_scanned(&path, preflight).await
        } else {
            let hop = HopRequest {
                host: &host,
                port,
                path: &path,
                scanned: false,
                preflight,
            };
            let mut result = Err(fetch_error("no address"));
            // Addresses in the scanned target's family first: the other family
            // may have no route from here.
            for ip in self.checked_redirect_addresses(&host).await? {
                result = self.fetch_redirect_address(&hop, ip).await;
                if result.is_ok() {
                    break;
                }
            }
            result
        };
        result.map_err(|error| {
            if preflight {
                // Observatory grades a failed preflight as no CORS.
                #[rustfmt::skip]
                tracing::debug!(event_name = "http.headers.cors.preflight_failed", error = %error, "CORS preflight could not be fetched");
            } else {
                #[rustfmt::skip]
                tracing::warn!(event_name = "http.headers.redirect.fetch_failed", error = %error, "Redirect target could not be fetched");
            }
            RedirectStop::FetchFailed
        })
    }

    /// Fetch a redirect target on another host at the checked address `ip`.
    async fn fetch_redirect_address(
        &self,
        hop: &HopRequest<'_>,
        ip: IpAddr,
    ) -> Result<ResponseMetadata> {
        match network_runtime::current_proxy() {
            Some(proxy) => {
                let proxy = proxy.with_target_name(hop.host);
                self.fetch_through_tunnel(&proxy, &ip.to_string(), hop)
                    .await
            }
            None => {
                let pin = hop
                    .host
                    .parse::<IpAddr>()
                    .is_err()
                    .then_some(SocketAddr::new(ip, hop.port));
                self.fetch_with_reqwest(None, hop, pin).await
            }
        }
    }

    /// Addresses of `host`, those in the scanned target's family first;
    /// refused when the scan does not allow private targets and any address
    /// is private or local.
    async fn checked_redirect_addresses(
        &self,
        host: &str,
    ) -> std::result::Result<Vec<IpAddr>, super::redirects::RedirectStop> {
        use super::redirects::RedirectStop;
        let ips = crate::utils::network::resolve_hostname_unsafe(host)
            .await
            .map_err(|error| {
                #[rustfmt::skip]
                tracing::warn!(event_name = "http.headers.redirect.resolve_failed", error = %error, "Redirect target could not be resolved");
                RedirectStop::FetchFailed
            })?;
        let outside_scope: Vec<IpAddr> = ips
            .iter()
            .copied()
            .filter(|ip| !self.allowed_cidrs.iter().any(|cidr| cidr.contains(*ip)))
            .collect();
        crate::security::input_validation::ssrf::validate_resolved_ips(
            &outside_scope,
            self.allow_private,
        )
        .map_err(|_| RedirectStop::PrivateAddress)?;
        let scanned_ipv4 = self.target.ip_addresses.first().is_none_or(IpAddr::is_ipv4);
        Ok(scanned_family_first(ips, scanned_ipv4))
    }

    /// Fetch through reqwest, pinned to `connect_addr` when set so the request
    /// reaches the checked address while `hop.host` is sent as SNI and `Host`.
    async fn fetch_with_reqwest(
        &self,
        proxy: Option<crate::utils::proxy::ProxyConfig>,
        hop: &HopRequest<'_>,
        connect_addr: Option<SocketAddr>,
    ) -> Result<ResponseMetadata> {
        let request_started = std::time::Instant::now();
        let url = request_url(hop.host, hop.port, hop.path);

        // Accept any certificate (only headers are checked) and offer ML-DSA,
        // which reqwest's own no-verify config lacks, so ML-DSA-only servers
        // answer too.
        let mut tls = super::proxy_tunnel::insecure_config(self.identity_for(hop))?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut client_builder = direct_client_builder(self.timeout, &self.user_agent)
            .tls_backend_preconfigured(tls)
            .default_headers(reqwest::header::HeaderMap::from_iter([(
                reqwest::header::ACCEPT,
                reqwest::header::HeaderValue::from_static(OBSERVATORY_ACCEPT),
            )]));

        if let Some(connect_addr) = connect_addr {
            client_builder = client_builder.resolve(hop.host, connect_addr);
        }

        if let Some(proxy) = &proxy {
            client_builder = client_builder.proxy(reqwest::Proxy::all(proxy.url())?);
        }

        let client = client_builder.build()?;

        let mut request = client.request(hop.method(), &url);
        for (name, value) in hop.preflight_headers() {
            request = request.header(*name, *value);
        }

        // Custom headers go to the scanned host only.
        for (name, value) in self.custom_headers_for(hop) {
            request = request.header(name, value);
        }

        let mut response = match request.send().await {
            Ok(response) => response,
            Err(error) if rustls_could_not_negotiate(&error) => {
                let connect = legacy_connect(proxy.as_ref(), hop.host, hop.port, connect_addr)?;
                return self
                    .fetch_hop_through_openssl(hop, connect, true, &error.to_string())
                    .await;
            }
            Err(error) => return Err(fetch_error(error)),
        };
        log_fetch(response.status(), request_started);
        let mut metadata = response_metadata(response.status(), response.headers());
        metadata.body = Some(read_body(&mut response).await);
        Ok(metadata)
    }

    /// Behind a proxy: CONNECT to `connect_host` (the scanned or checked
    /// address) and send `hop.host` as SNI and `Host` inside the tunnel, which
    /// reqwest cannot do (it CONNECTs to the URL host).
    async fn fetch_through_tunnel(
        &self,
        proxy: &crate::utils::proxy::ProxyConfig,
        connect_host: &str,
        hop: &HopRequest<'_>,
    ) -> Result<ResponseMetadata> {
        let request_started = std::time::Instant::now();
        let request = super::proxy_tunnel::TunnelRequest {
            proxy,
            connect_host,
            port: hop.port,
            server_name: hop.host,
            method: &hop.method(),
            path: hop.path,
            headers: self.tunnel_request_headers(hop)?,
            tls: Some(super::proxy_tunnel::client_config(self.identity_for(hop))?),
            connect_timeout: self.timeout,
        };
        let fetched = tokio::time::timeout(self.timeout, super::proxy_tunnel::fetch(request))
            .await
            .map_err(|_| fetch_error(format!("timed out after {:?}", self.timeout)))?;
        let (status, headers) = match fetched {
            Ok(response) => response,
            Err(error) if rustls_could_not_negotiate(&error) => {
                let connect = super::legacy_tls::Connect::Proxy {
                    proxy,
                    host: connect_host,
                };
                return self
                    .fetch_hop_through_openssl(hop, connect, false, &error.to_string())
                    .await;
            }
            Err(error) => return Err(fetch_error(error)),
        };
        log_fetch(status, request_started);
        #[rustfmt::skip]
        tracing::debug!(event_name = "http.headers.body.not_read", reason = "proxy_tunnel", "Response body not read through the proxy tunnel; Observatory HTML tests see an empty page");
        Ok(response_metadata(status, &headers))
    }

    /// Repeat a header-check request rustls could not negotiate through
    /// OpenSSL (see [`super::legacy_tls`]) with the same request head and
    /// client identity; `read_body` as the rustls request did.
    async fn fetch_hop_through_openssl(
        &self,
        hop: &HopRequest<'_>,
        connect: super::legacy_tls::Connect<'_>,
        read_body: bool,
        rustls_error: &str,
    ) -> Result<ResponseMetadata> {
        let request = super::legacy_tls::LegacyRequest {
            connect,
            port: hop.port,
            server_name: hop.host,
            method: &hop.method(),
            path: hop.path,
            headers: self.tunnel_request_headers(hop)?,
            identity_pem: self.identity_for(hop),
            verifier: None,
            read_body,
            timeout: self.timeout,
        };
        self.fetch_through_openssl(rustls_error, request).await
    }

    /// The `--mtls` identity, presented to the scanned host only.
    fn identity_for(&self, hop: &HopRequest<'_>) -> Option<&[u8]> {
        self.client_identity_pem.as_deref().filter(|_| hop.scanned)
    }

    /// `--reqheader`/`--basicauth` headers, sent to the scanned host only.
    fn custom_headers_for(&self, hop: &HopRequest<'_>) -> &[(String, String)] {
        if hop.scanned {
            &self.custom_headers
        } else {
            &[]
        }
    }

    /// Headers reqwest would send: `--reqheader` values (appended, so they win
    /// over the defaults), then `User-Agent`, Observatory's `Accept` and `Host` if unset.
    fn tunnel_request_headers(&self, hop: &HopRequest<'_>) -> Result<reqwest::header::HeaderMap> {
        use reqwest::header::{ACCEPT, HOST, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
        let invalid = |name: &str| {
            crate::error::TlsError::Other(format!("Invalid HTTP request header {name}"))
        };
        let mut headers = HeaderMap::new();
        for (name, value) in self.custom_headers_for(hop) {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid(name))?;
            let header_value = HeaderValue::from_str(value).map_err(|_| invalid(name))?;
            headers.append(header_name, header_value);
        }
        for (name, value) in hop.preflight_headers() {
            headers.insert(*name, HeaderValue::from_static(value));
        }
        let user_agent =
            HeaderValue::from_str(&self.user_agent).map_err(|_| invalid("user-agent"))?;
        let host =
            HeaderValue::from_str(&host_header(hop.host, hop.port)).map_err(|_| invalid("host"))?;
        headers.entry(USER_AGENT).or_insert(user_agent);
        headers
            .entry(ACCEPT)
            .or_insert(HeaderValue::from_static(OBSERVATORY_ACCEPT));
        headers.entry(HOST).or_insert(host);
        Ok(headers)
    }
}

const HSTS_HEADER: &str = "strict-transport-security";

/// Finding for an HSTS header sent over a certificate that does not verify.
fn unverified_hsts_issue() -> HeaderIssue {
    HeaderIssue {
        header_name: "Strict-Transport-Security".to_string(),
        severity: IssueSeverity::High,
        issue_type: IssueType::Invalid,
        description: "HSTS header ignored by browsers: the certificate does not verify (RFC 6797 §8.1)".to_string(),
        recommendation: "Serve a certificate that verifies for this host; browsers apply HSTS only over a connection without certificate errors".to_string(),
        preload_status: None,
    }
}

/// One request of the header check.
struct HopRequest<'a> {
    /// Sent as TLS SNI and HTTP `Host`.
    host: &'a str,
    port: u16,
    /// Path and query of the request line.
    path: &'a str,
    /// The scanned host (gets the custom headers and client identity).
    scanned: bool,
    /// Observatory's CORS preflight instead of `GET`.
    preflight: bool,
}

impl HopRequest<'_> {
    fn method(&self) -> reqwest::Method {
        if self.preflight {
            reqwest::Method::OPTIONS
        } else {
            reqwest::Method::GET
        }
    }

    /// `Origin` and `Access-Control-Request-Method` of the CORS preflight.
    fn preflight_headers(&self) -> &'static [(&'static str, &'static str)] {
        if self.preflight {
            &[
                ("origin", super::observatory::CORS_ORIGIN),
                ("access-control-request-method", "GET"),
            ]
        } else {
            &[]
        }
    }
}

/// URL whose host reqwest sends as both the TLS SNI and the HTTP `Host`.
fn request_url(request_host: &str, port: u16, path: &str) -> String {
    format!("https://{}{}", canonical_target(request_host, port), path)
}

/// Path and query of `url` for the request line (already percent-encoded).
fn request_path(url: &reqwest::Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    }
}

/// Host (IPv6 without brackets) and port of an `https` URL.
fn url_authority(url: &reqwest::Url) -> Option<(String, u16)> {
    let host = match url.host()? {
        url::Host::Domain(domain) => domain.to_string(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Ipv6(address) => address.to_string(),
    };
    Some((host, url.port_or_known_default()?))
}

fn log_fetch(status: reqwest::StatusCode, started: std::time::Instant) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "http.headers.fetch.completed", http_status = status.as_u16(), duration_ms = started.elapsed().as_millis() as u64, "HTTP header request completed");
}

/// `Host` value as reqwest renders it: the port is omitted when it is 443.
fn host_header(host: &str, port: u16) -> String {
    let authority = canonical_target(host, port);
    match authority.strip_suffix(":443") {
        Some(without_default_port) => without_default_port.to_string(),
        None => authority,
    }
}

/// A failed plain-HTTP route request: a certificate rejection (which
/// Observatory retries without verification) or any other failure. The URL
/// (and so the hostname) stays out of the message.
fn route_fetch_error(error: reqwest::Error) -> crate::error::TlsError {
    let certificate = is_certificate_error(&error);
    let error = error.without_url();
    if certificate {
        let reason = error.to_string();
        return crate::error::CertificateValidationError::InvalidChain { reason }.into();
    }
    fetch_error(error)
}

/// A failed tunnelled route request: a certificate rejection (retried without
/// verification, like [`route_fetch_error`]) or any other failure.
fn route_tunnel_error(error: crate::error::TlsError) -> crate::error::TlsError {
    if is_certificate_error(&error) {
        let reason = error.to_string();
        return crate::error::CertificateValidationError::InvalidChain { reason }.into();
    }
    fetch_error(error)
}

/// `Host` of a route request as reqwest sends it: the URL authority, whose
/// port is there only when it is not the scheme's default.
fn route_host_header(url: &reqwest::Url) -> &str {
    &url[url::Position::BeforeHost..url::Position::AfterPort]
}

/// The test root store of the `redirection` route (`route_root_pem`).
fn route_roots(pem: &[u8]) -> Result<rustls::RootCertStore> {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem) {
        roots.add(cert.map_err(fetch_error)?).map_err(fetch_error)?;
    }
    Ok(roots)
}

/// Where the OpenSSL fallback of a reqwest request connects: through the
/// HTTP `--proxy` to `host` (reqwest CONNECTs to the URL host), else to the
/// address the request was pinned to, else to `host` itself, an IP literal.
fn legacy_connect<'a>(
    proxy: Option<&'a crate::utils::proxy::ProxyConfig>,
    host: &'a str,
    port: u16,
    pinned: Option<SocketAddr>,
) -> Result<super::legacy_tls::Connect<'a>> {
    use super::legacy_tls::Connect;
    if let Some(proxy) = proxy {
        return Ok(Connect::Proxy { proxy, host });
    }
    match (pinned, host.parse::<IpAddr>()) {
        (Some(address), _) => Ok(Connect::Direct(address)),
        (None, Ok(ip)) => Ok(Connect::Direct(SocketAddr::new(ip, port))),
        (None, Err(_)) => Err(fetch_error(format!("no address to connect to for {host}"))),
    }
}

/// Whether a failed rustls request may succeed through OpenSSL: the
/// handshake failed (an alert, no common suite or version) or the server
/// dropped the connection during it. A certificate rejection, a refused
/// connection or a timeout is not retried.
fn rustls_could_not_negotiate(error: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind;
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            match io.get_ref() {
                Some(inner) => {
                    current = Some(inner);
                    continue;
                }
                None => {
                    return matches!(
                        io.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                    );
                }
            }
        }
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return !matches!(tls, rustls::Error::InvalidCertificate(_));
        }
        current = error.source();
    }
    false
}

/// Whether `error` or one of its causes is a rustls certificate rejection.
/// An `io::Error` hides its inner error from `source()`, so it is unwrapped.
fn is_certificate_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(inner) = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            current = Some(inner);
            continue;
        }
        if let Some(rustls::Error::InvalidCertificate(_)) = error.downcast_ref::<rustls::Error>() {
            return true;
        }
        current = error.source();
    }
    false
}

fn fetch_error(error: impl std::fmt::Display) -> crate::error::TlsError {
    crate::error::TlsError::Other(format!("Failed to fetch headers: {error}"))
}

/// Status, redirect target, `Server` and headers of a header-phase response.
fn response_metadata(
    status: reqwest::StatusCode,
    response_headers: &reqwest::header::HeaderMap,
) -> ResponseMetadata {
    let status_code = status.as_u16();

    // Capture redirect location if this is a redirect (3xx status code)
    let redirect_location = if status.is_redirection() {
        #[rustfmt::skip]
        tracing::info!(event_name = "http.headers.redirect.detected", http_status = status_code, reason = status.canonical_reason().unwrap_or("Unknown"), "HTTP redirect detected");

        response_headers
            .get("location")
            .map(|value| header_value_to_string("location", value))
    } else {
        None
    };

    // Extract server hostname from Server header
    let server_hostname = response_headers
        .get("server")
        .map(|value| header_value_to_string("server", value));

    // Collect Set-Cookie headers separately (RFC 7230 prohibits comma-joining them)
    let mut set_cookie_values: Vec<String> = Vec::new();
    // Collect all other headers, preserving duplicates by joining with comma
    // (RFC 7230 Section 3.2.2: multiple values can be combined with commas)
    let mut headers = HashMap::new();
    for (name, value) in response_headers.iter() {
        let value_str = header_value_to_string(name.as_str(), value);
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

    ResponseMetadata {
        headers,
        set_cookie_values,
        status_code,
        redirect_location,
        server_hostname,
        body: None,
    }
}

/// A header-request client: the given timeout and User-Agent, redirects
/// followed by hand, and no HTTP(S)_PROXY proxy. Requests are pinned to an
/// address the SSRF checks accepted, and an environment proxy would resolve
/// the name again itself (DNS rebinding to a private address); `--proxy` is
/// added explicitly by the callers.
fn direct_client_builder(timeout: Duration, user_agent: &str) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(user_agent)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
}

/// Up to [`MAX_BODY`] bytes of the body as text; a body cut at the cap or by
/// a read error is kept as far as it was read, and the cut is logged.
async fn read_body(response: &mut reqwest::Response) -> String {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() > MAX_BODY => {
                body.extend_from_slice(&chunk[..MAX_BODY - body.len()]);
                #[rustfmt::skip]
                tracing::warn!(event_name = "http.headers.body.truncated", max_bytes = MAX_BODY, "Response body exceeds the cap; Observatory HTML tests read only its start");
                break;
            }
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "http.headers.body.read_failed", error = %error, bytes = body.len(), "Response body read failed; Observatory HTML tests read what arrived");
                break;
            }
        }
    }
    String::from_utf8_lossy(&body).into_owned()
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

/// `ips` with the scanned target's address family first, keeping the
/// resolver's order within each family.
fn scanned_family_first(mut ips: Vec<IpAddr>, scanned_ipv4: bool) -> Vec<IpAddr> {
    ips.sort_by_key(|ip| ip.is_ipv4() != scanned_ipv4);
    ips
}

impl HeaderAnalysisResult {
    /// Get summary text
    pub fn summary(&self) -> String {
        format!(
            "Security Headers Grade: {} (Observatory score: {}, {} issues)",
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
    /// Grade letter without its +/- modifier.
    pub fn letter(&self) -> char {
        match self {
            SecurityGrade::APlus | SecurityGrade::A | SecurityGrade::AMinus => 'A',
            SecurityGrade::BPlus | SecurityGrade::B | SecurityGrade::BMinus => 'B',
            SecurityGrade::CPlus | SecurityGrade::C | SecurityGrade::CMinus => 'C',
            SecurityGrade::DPlus | SecurityGrade::D | SecurityGrade::DMinus => 'D',
            SecurityGrade::F => 'F',
        }
    }

    /// Get color for grade
    pub fn color(&self) -> &'static str {
        match self.letter() {
            'A' => "green",
            'B' => "blue",
            'C' => "yellow",
            'D' => "orange",
            _ => "red",
        }
    }

    /// Get description
    pub fn description(&self) -> &'static str {
        match self.letter() {
            'A' => "Excellent security headers",
            'B' => "Good security headers",
            'C' => "Fair security headers",
            'D' => "Poor security headers",
            _ => "Failing security headers",
        }
    }
}

impl std::fmt::Display for SecurityGrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let modifier = match self {
            SecurityGrade::APlus
            | SecurityGrade::BPlus
            | SecurityGrade::CPlus
            | SecurityGrade::DPlus => "+",
            SecurityGrade::AMinus
            | SecurityGrade::BMinus
            | SecurityGrade::CMinus
            | SecurityGrade::DMinus => "-",
            _ => "",
        };
        write!(f, "{}{modifier}", self.letter())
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

    /// Header requests are pinned to checked addresses, so they never go
    /// through an HTTP(S)_PROXY proxy, which would resolve the name again.
    /// reqwest's Debug output lists `proxies` only when there are any.
    #[test]
    fn header_clients_ignore_environment_proxies() {
        let client = direct_client_builder(Duration::from_secs(1), "ua")
            .build()
            .expect("client");
        assert!(!format!("{client:?}").contains("proxies"), "{client:?}");
    }

    #[test]
    fn analyzers_send_the_shared_browser_user_agent() {
        let browser = crate::utils::sneaky::BROWSER_USER_AGENT;
        assert_eq!(test_analyzer(localhost_target(443)).user_agent, browser);
        assert_eq!(
            HeaderAnalyzer::with_custom_headers(localhost_target(443), Vec::new()).user_agent,
            browser
        );
    }

    #[test]
    fn redirect_addresses_put_the_scanned_family_first() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v6b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
        assert_eq!(
            scanned_family_first(vec![v6, v4, v6b], true),
            vec![v4, v6, v6b]
        );
        assert_eq!(
            scanned_family_first(vec![v6, v4, v6b], false),
            vec![v6, v6b, v4]
        );
    }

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

        let config = crate::utils::rustls_provider::test_config::server_builder()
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
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            crate::utils::rustls_provider::test_config::provider(),
        )
        .build()
        .unwrap();
        let config = crate::utils::rustls_provider::test_config::server_builder()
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

        let without_identity = test_analyzer(localhost_target(port)).analyze().await;
        assert!(without_identity.is_err());

        let mtls = crate::utils::mtls::MtlsConfig {
            cert_chain: vec![client_cert.der().clone()],
            private_key: rustls_pki_types::PrivateKeyDer::Pkcs8(
                rustls_pki_types::PrivatePkcs8KeyDer::from(client_key.serialize_der()),
            ),
        };
        let with_identity = test_analyzer(localhost_target(port))
            .with_client_identity(Some(&mtls))
            .analyze()
            .await
            .expect("header analysis should succeed with the client certificate");
        assert_eq!(with_identity.http_status_code, Some(200));
    }

    #[tokio::test]
    async fn headers_are_fetched_from_an_ml_dsa_only_server() {
        use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
        use std::io::{Read, Write};

        let (key, cert) = crate::utils::test_support::ml_dsa_65_self_signed();
        let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(stream)) = listener.incoming().next()
                && let Ok(mut tls) = acceptor.accept(stream)
            {
                let mut buffer = [0u8; 4096];
                let _ = tls.read(&mut buffer);
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = tls.shutdown();
            }
        });

        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .expect("an ML-DSA-only server must serve its headers");

        assert_eq!(result.http_status_code, Some(200));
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
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        };

        assert_eq!(
            result.summary(),
            "Security Headers Grade: C (Observatory score: 60, 3 issues)"
        );
        assert_eq!(result.critical_issues().len(), 2);
    }

    #[tokio::test]
    async fn test_analyze_headers_ok_response() {
        let response =
            "HTTP/1.1 200 OK\r\nServer: TestServer\r\nContent-Length: 0\r\n\r\n".to_string();
        let port = spawn_https_server(response).await;
        let target = localhost_target(port);

        let analyzer = test_analyzer(target);
        let result = analyzer.analyze().await.unwrap();
        assert_eq!(result.http_status_code, Some(200));
        assert_eq!(result.redirect_location, None);
        assert_eq!(result.server_hostname.as_deref(), Some("TestServer"));
        assert!(result.headers.contains_key("server"));
    }

    fn observatory_result(result: &HeaderAnalysisResult, test: &str) -> (String, i16) {
        let found = result.observatory_tests.iter().find(|t| t.test == test);
        found.map_or_else(Default::default, |t| (t.result.clone(), t.modifier))
    }

    async fn analyze_html(head: &str, body: &[u8]) -> HeaderAnalysisResult {
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{head}\r\n").into_bytes();
        response.extend_from_slice(body);
        let port = spawn_https_server_bytes(response).await;
        test_analyzer(localhost_target(port))
            .analyze()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn html_body_feeds_sri_and_meta_tests() {
        let body =
            "<meta name=referrer content=no-referrer><script src=http://cdn.test/a.js></script>";
        let head = format!("Content-Length: {}\r\n", body.len());
        let result = analyze_html(&head, body.as_bytes()).await;
        assert_eq!(
            observatory_result(&result, "subresource-integrity"),
            (
                "sri-not-implemented-and-external-scripts-not-loaded-securely".to_string(),
                -50
            )
        );
        assert_eq!(
            observatory_result(&result, "referrer-policy"),
            ("referrer-policy-private".to_string(), 5)
        );
    }

    #[tokio::test]
    async fn body_is_read_up_to_the_cap() {
        let mut body = vec![b' '; MAX_BODY];
        body.extend_from_slice(b"<script src=http://cdn.test/a.js></script>");
        let head = format!("Content-Length: {}\r\n", body.len());
        let result = analyze_html(&head, &body).await;
        assert_eq!(
            observatory_result(&result, "subresource-integrity").0,
            "sri-not-implemented-but-no-scripts-loaded"
        );
    }

    #[tokio::test]
    async fn body_cut_short_is_read_as_far_as_it_arrived() {
        let body = b"<script src=http://cdn.test/a.js></script>";
        let result = analyze_html("Content-Length: 5000\r\n", body).await;
        assert_eq!(observatory_result(&result, "subresource-integrity").1, -50);
    }

    struct CapturedLogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// hstspreload.org stand-in that answers "preloaded" and reports the
    /// `domain` query it was asked about.
    /// Mock hstspreload.org answer: `removed.` hosts are covered by their
    /// parent (their unlisted children are preloaded), `unlisted.` hosts and
    /// their children are not, every other host is preloaded.
    fn preload_api_answer(domain: &str) -> &'static str {
        let child = domain.strip_prefix("cipherrun-preload-coverage.");
        match (child, domain.split('.').next()) {
            (Some(parent), _) if parent.starts_with("unlisted.") => r#"{"status":"unknown"}"#,
            (None, Some("removed")) => r#"{"status":"removed"}"#,
            (None, Some("unlisted")) => r#"{"status":"unknown"}"#,
            _ => r#"{"status":"preloaded","preloadedDomain":"preload.example"}"#,
        }
    }

    async fn spawn_preload_api() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        use axum::{Router, extract::Query, routing::get};
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().route(
            "/api/v2/status",
            get(move |Query(query): Query<HashMap<String, String>>| {
                let sender = sender.clone();
                async move {
                    let domain = query.get("domain").cloned().unwrap_or_default();
                    sender.send(domain.clone()).unwrap();
                    preload_api_answer(&domain)
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{address}"), receiver)
    }

    #[tokio::test]
    async fn hsts_preload_lookup_is_opt_in_and_uses_the_sni_override() {
        let response = "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\nContent-Length: 0\r\n\r\n".to_string();

        // Off by default: nothing is looked up or reported.
        let port = spawn_https_server(response.clone()).await;
        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .unwrap();
        assert!(result.hsts_preload.is_none());
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("hsts_preload")
        );
        assert_eq!(
            test_analyzer(localhost_target(port))
                .with_hsts_preload(true)
                .hsts_preload_api
                .as_deref(),
            Some(crate::http::hsts_preload::HSTS_PRELOAD_API)
        );
        assert!(
            test_analyzer(localhost_target(port))
                .with_hsts_preload(false)
                .hsts_preload_api
                .is_none()
        );

        let (api, mut queried) = spawn_preload_api().await;
        let port = spawn_https_server(response.clone()).await;
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || CapturedLogWriter(writer_logs.clone()))
            .finish();
        let result = {
            use tracing::instrument::WithSubscriber;
            test_analyzer(target)
                .with_sni(Some("www.preload.example".to_string()))
                .with_hsts_preload_api(&api)
                .analyze()
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await
                .unwrap()
        };
        assert_eq!(queried.recv().await.as_deref(), Some("www.preload.example"));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "hsts_preload.status")
            .expect("the preload outcome should be logged");
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["outcome"], "preloaded");
        assert!(
            !logs.contains("www.preload.example"),
            "hostname stays out of logs"
        );
        let status = result.hsts_preload.expect("lookup should be reported");
        assert_eq!(
            status.state,
            crate::http::hsts_preload::PreloadState::Preloaded
        );
        assert_eq!(status.preloaded_domain.as_deref(), Some("preload.example"));
        assert!(
            result
                .issues
                .iter()
                .all(|issue| issue.preload_status.is_none())
        );

        // A host the list cannot contain is inconclusive, never sent out.
        let port = spawn_https_server(response).await;
        let result = test_analyzer(localhost_target(port))
            .with_hsts_preload_api(&api)
            .analyze()
            .await
            .unwrap();
        let status = result.hsts_preload.expect("lookup should be reported");
        assert_eq!(
            status.state,
            crate::http::hsts_preload::PreloadState::Inconclusive
        );
        assert!(
            queried.try_recv().is_err(),
            "localhost must not be looked up"
        );
        assert!(result.issues.iter().any(|issue| {
            issue.preload_status.is_some() && issue.description.contains("inconclusive")
        }));
    }

    #[tokio::test]
    async fn test_analyze_headers_redirect() {
        let response =
            "HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\nContent-Length: 0\r\n\r\n"
                .to_string();
        let port = spawn_https_server(response).await;
        let target = localhost_target(port);

        let analyzer = test_analyzer(target);
        let result = analyzer.analyze().await.unwrap();
        assert_eq!(result.http_status_code, Some(302));
        assert_eq!(
            result.redirect_location.as_deref(),
            Some("http://example.com/")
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
        let analyzer = test_analyzer(localhost_target(port));

        let result = analyzer
            .analyze()
            .await
            .expect("redirect should be analyzed");
        assert_eq!(result.http_status_code, Some(302));
        assert_eq!(result.redirect_location, None);
    }

    #[tokio::test]
    async fn test_analyze_headers_keeps_non_ascii_redirect_location() {
        let response =
            b"HTTP/1.1 302 Found\r\nLocation: /caf\xc3\xa9\r\nContent-Length: 0\r\n\r\n".to_vec();
        let port = spawn_https_server_bytes(response).await;
        let analyzer = test_analyzer(localhost_target(port));

        let result = analyzer
            .analyze()
            .await
            .expect("a non-ASCII Location must not fail the header check");
        assert_eq!(result.http_status_code, Some(302));
        assert_eq!(result.redirect_location.as_deref(), Some("/caf\u{e9}"));
        assert!(result.redirect_chain[0].location.ends_with("/caf%C3%A9"));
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

        let error = test_analyzer(target)
            .analyze()
            .await
            .expect_err("closed local port should fail the request");
        assert!(error.to_string().contains("Failed to fetch headers"));
    }

    #[tokio::test]
    async fn test_analyze_headers_uses_scoped_proxy_configuration() {
        let analyzer = test_analyzer(localhost_target(443));
        let result = network_runtime::scope_proxy(
            Some("http://127.0.0.1:1".to_string()),
            analyzer.analyze(),
        )
        .await;

        let error = result.expect_err("unavailable local proxy should fail the request");
        assert!(error.to_string().contains("Failed to fetch headers"));
    }

    #[tokio::test]
    async fn socks5_proxy_header_fetch_tunnels_with_the_target_hostname() {
        use crate::utils::socks5::tests::{FakeProxy, fake_proxy};

        let (server_port, server) = spawn_sni_recording_server(
            b"HTTP/1.1 200 OK\r\nServer: socks-fixture\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let (proxy_port, proxy) = fake_proxy(FakeProxy::relaying(0)).await;
        let target = Target::with_ips(
            "header-test.invalid".to_string(),
            server_port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let result = network_runtime::scope_proxy(
            Some(format!("socks5://127.0.0.1:{proxy_port}")),
            test_analyzer(target).analyze(),
        )
        .await
        .expect("header analysis through the SOCKS5 tunnel should succeed");
        assert_eq!(result.http_status_code, Some(200));
        let seen = proxy.await.unwrap();
        assert_eq!(seen.destination, format!("127.0.0.1:{server_port}"));
        let (sni, request) = server.await.unwrap();
        assert_eq!(sni.as_deref(), Some("header-test.invalid"));
        assert!(request.contains("host: header-test.invalid"), "{request}");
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

    /// Local TLS server that records the SNI and the request it receives.
    async fn spawn_sni_recording_server(
        response: &'static [u8],
    ) -> (u16, tokio::task::JoinHandle<(Option<String>, String)>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = std::sync::Arc::new(
            crate::utils::rustls_provider::test_config::server_builder()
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
            tls_stream.write_all(response).await.unwrap();
            let _ = tls_stream.shutdown().await;
            (
                sni,
                String::from_utf8_lossy(&request[..length]).to_lowercase(),
            )
        });
        (port, server)
    }

    /// Local HTTP CONNECT proxy: records the CONNECT request head and, when
    /// `tunnel` is set, tunnels to `127.0.0.1:<CONNECT port>`.
    async fn spawn_connect_proxy(tunnel: bool) -> (u16, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).await.unwrap() == 1 {
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            if tunnel {
                let authority = head.split(' ').nth(1).unwrap();
                let target_port = authority.rsplit(':').next().unwrap();
                let mut upstream =
                    tokio::net::TcpStream::connect(format!("127.0.0.1:{target_port}"))
                        .await
                        .unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            } else {
                // Hold the connection open without answering.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            head
        });
        (port, proxy)
    }

    #[tokio::test]
    async fn test_sni_override_behind_proxy_tunnels_to_the_target_with_override_sni_and_host() {
        let (server_port, server) = spawn_sni_recording_server(
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://vhost.sni.test/\r\nSet-Cookie: a=1; Secure\r\nStrict-Transport-Security: max-age=31536000\r\nServer: tunnel-fixture\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let (proxy_port, proxy) = spawn_connect_proxy(true).await;
        let target = Target::with_ips(
            "header-test.invalid".to_string(),
            server_port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let analyzer =
            HeaderAnalyzer::with_custom_headers(target, vec![("X-Live".into(), "1".into())])
                .with_user_agent("cr-ua".into())
                .with_sni(Some("vhost.sni.test".into()));

        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = std::sync::Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);
        let result = network_runtime::scope_proxy(
            Some(format!("http://127.0.0.1:{proxy_port}")),
            analyzer.analyze(),
        )
        .await
        .expect("header analysis through the tunnel should succeed");
        std::io::Write::flush(&mut LogWriter(std::sync::Arc::clone(&logs))).unwrap();
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("http.headers.proxy_tunnel.opened"), "{logs}");
        assert!(logs.contains("\"sni\":\"vhost.sni.test\""), "{logs}");

        assert_eq!(result.http_status_code, Some(301));
        assert_eq!(
            result.redirect_location.as_deref(),
            Some("https://vhost.sni.test/")
        );
        assert_eq!(result.server_hostname.as_deref(), Some("tunnel-fixture"));
        assert!(result.cookie_analysis.is_some());
        assert!(result.headers.contains_key("strict-transport-security"));

        let connect = proxy.await.unwrap();
        assert!(
            connect.starts_with(&format!("CONNECT 127.0.0.1:{server_port} HTTP/1.1\r\n")),
            "{connect}"
        );
        let (sni, request) = server.await.unwrap();
        assert_eq!(sni.as_deref(), Some("vhost.sni.test"), "{request}");
        assert!(request.starts_with("get / http/1.1\r\n"), "{request}");
        for expected in [
            format!("host: vhost.sni.test:{server_port}\r\n"),
            "user-agent: cr-ua\r\n".to_string(),
            "x-live: 1\r\n".to_string(),
            format!("accept: {OBSERVATORY_ACCEPT}\r\n"),
            "connection: close\r\n".to_string(),
        ] {
            assert!(request.contains(&expected), "{expected} missing: {request}");
        }
    }

    /// `--ip` pins the address: behind an HTTP proxy the header request
    /// CONNECTs to it (not to the hostname, which the proxy would resolve)
    /// and still sends the hostname as SNI and `Host`.
    #[tokio::test]
    async fn test_pinned_address_behind_http_proxy_tunnels_to_the_address() {
        let (server_port, server) = spawn_sni_recording_server(
            b"HTTP/1.1 200 OK\r\nServer: pinned-fixture\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let (proxy_port, proxy) = spawn_connect_proxy(true).await;
        let target = Target::with_ips(
            "pinned.example".to_string(),
            server_port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let analyzer = test_analyzer(target).with_pinned_address(true);

        let result = network_runtime::scope_proxy(
            Some(format!("http://127.0.0.1:{proxy_port}")),
            analyzer.analyze(),
        )
        .await
        .expect("header analysis through the tunnel should succeed");

        assert_eq!(result.server_hostname.as_deref(), Some("pinned-fixture"));
        let connect = proxy.await.unwrap();
        assert!(
            connect.starts_with(&format!("CONNECT 127.0.0.1:{server_port} HTTP/1.1\r\n")),
            "{connect}"
        );
        let (sni, request) = server.await.unwrap();
        assert_eq!(sni.as_deref(), Some("pinned.example"), "{request}");
        assert!(
            request.contains(&format!("host: pinned.example:{server_port}\r\n")),
            "{request}"
        );
    }

    #[tokio::test]
    async fn test_tunnel_connects_to_the_hostname_when_no_address_is_resolved() {
        let (proxy_port, proxy) = spawn_connect_proxy(false).await;
        let mut target = localhost_target(443);
        target.ip_addresses.clear();
        let mut analyzer = test_analyzer(target).with_sni(Some("vhost.sni.test".into()));
        analyzer.timeout = Duration::from_millis(300);

        let error = network_runtime::scope_proxy(
            Some(format!("http://127.0.0.1:{proxy_port}")),
            analyzer.analyze(),
        )
        .await
        .expect_err("the silent proxy never answers the CONNECT");
        // The request timeout and the CONNECT reply wait (bounded by the same
        // connect timeout) expire together; either one reports the failure.
        let message = error.to_string();
        assert!(
            message.contains("Failed to fetch headers: timed out")
                || message.contains("Proxy response timeout"),
            "{error}"
        );
        let connect = proxy.await.unwrap();
        assert!(connect.starts_with("CONNECT localhost:443 "), "{connect}");
    }

    #[tokio::test]
    async fn test_tunnel_to_a_silent_server_hits_the_request_deadline() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        // Accepts the tunnelled connection and never answers the ClientHello.
        let silent = tokio::spawn(async move {
            let accepted = upstream.accept().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(accepted);
        });
        let (proxy_port, proxy) = spawn_connect_proxy(true).await;
        let mut analyzer =
            test_analyzer(localhost_target(upstream_port)).with_sni(Some("vhost.sni.test".into()));
        analyzer.timeout = Duration::from_millis(300);

        let started = std::time::Instant::now();
        let error = network_runtime::scope_proxy(
            Some(format!("http://127.0.0.1:{proxy_port}")),
            analyzer.analyze(),
        )
        .await
        .expect_err("the tunnelled server never answers the handshake");
        assert!(
            error
                .to_string()
                .contains("Failed to fetch headers: timed out after 300ms"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        silent.abort();
        proxy.abort();
    }

    #[tokio::test]
    async fn test_tunnel_reports_connect_failures_as_fetch_errors() {
        let analyzer = test_analyzer(localhost_target(443)).with_sni(Some("vhost.sni.test".into()));
        let error = network_runtime::scope_proxy(
            Some("http://127.0.0.1:1".to_string()),
            analyzer.analyze(),
        )
        .await
        .expect_err("an unavailable proxy should fail the request");
        assert!(
            error.to_string().contains("Failed to fetch headers"),
            "{error}"
        );
    }

    fn scanned_hop(host: &str) -> HopRequest<'_> {
        HopRequest {
            host,
            port: 443,
            path: "/",
            scanned: true,
            preflight: false,
        }
    }

    #[test]
    fn test_tunnel_request_headers_match_reqwest_precedence() {
        let analyzer = HeaderAnalyzer::with_custom_headers(
            localhost_target(443),
            vec![
                ("Host".into(), "custom.host".into()),
                ("User-Agent".into(), "custom-ua".into()),
            ],
        );
        let headers = analyzer
            .tunnel_request_headers(&scanned_hop("vhost.sni.test"))
            .unwrap();
        assert_eq!(headers["host"], "custom.host");
        assert_eq!(headers["user-agent"], "custom-ua");
        assert_eq!(headers["accept"], OBSERVATORY_ACCEPT);

        let headers = test_analyzer(localhost_target(443))
            .tunnel_request_headers(&scanned_hop("vhost.sni.test"))
            .unwrap();
        assert_eq!(headers["host"], "vhost.sni.test");
        assert!(!headers.contains_key("origin"));
        let preflight = HopRequest {
            preflight: true,
            ..scanned_hop("vhost.sni.test")
        };
        assert_eq!(preflight.method(), reqwest::Method::OPTIONS);
        let headers = test_analyzer(localhost_target(443))
            .tunnel_request_headers(&preflight)
            .unwrap();
        assert_eq!(headers["origin"], super::super::observatory::CORS_ORIGIN);
        assert_eq!(headers["access-control-request-method"], "GET");

        let invalid_name = HeaderAnalyzer::with_custom_headers(
            localhost_target(443),
            vec![("bad name".into(), "x".into())],
        );
        let invalid_value = HeaderAnalyzer::with_custom_headers(
            localhost_target(443),
            vec![("X-A".into(), "a\nb".into())],
        );
        let invalid_agent = test_analyzer(localhost_target(443)).with_user_agent("\n".into());
        for (analyzer, sni, expected) in [
            (invalid_name, "vhost", "bad name"),
            (invalid_value, "vhost", "X-A"),
            (invalid_agent, "vhost", "user-agent"),
            (test_analyzer(localhost_target(443)), "bad\nhost", "host"),
        ] {
            let error = analyzer
                .tunnel_request_headers(&scanned_hop(sni))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("Invalid HTTP request header {expected}")),
                "{error}"
            );
        }
    }

    #[test]
    fn test_host_header_omits_only_the_default_port() {
        assert_eq!(host_header("vhost.test", 443), "vhost.test");
        assert_eq!(host_header("vhost.test", 8443), "vhost.test:8443");
        assert_eq!(host_header("::1", 443), "[::1]");
        assert_eq!(host_header("::1", 8443), "[::1]:8443");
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

        let analyzer = test_analyzer(target);
        let result = analyzer.analyze().await.unwrap();

        assert_eq!(result.http_status_code, Some(200));
        assert_eq!(result.server_hostname.as_deref(), Some("ResolvedIP"));
    }

    #[tokio::test]
    async fn test_analyze_headers_decodes_obs_text_lossily_and_logs_it() {
        let response = b"HTTP/1.1 200 OK\r\nServer: caf\xe9\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 0\r\n\r\n".to_vec();
        let port = spawn_https_server_bytes(response).await;
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || CapturedLogWriter(writer_logs.clone()))
            .finish();
        let result = {
            use tracing::instrument::WithSubscriber;
            test_analyzer(localhost_target(port))
                .analyze()
                .with_subscriber(crate::test_tracing::dispatch(subscriber))
                .await
                .expect("obs-text in a header value must not fail the header check")
        };

        assert_eq!(result.http_status_code, Some(200));
        assert_eq!(result.server_hostname.as_deref(), Some("caf\u{fffd}"));
        assert_eq!(result.headers["server"], "caf\u{fffd}");
        assert!(result.headers.contains_key("strict-transport-security"));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "http.headers.value.non_ascii")
            .expect("non-ASCII header bytes should be logged");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["header"], "server");
    }

    #[tokio::test]
    async fn test_analyze_headers_escapes_c1_controls_in_obs_text() {
        // `C2 9B` decodes to U+009B (CSI): printed raw it would start a
        // terminal escape sequence from the Server banner.
        let response =
            b"HTTP/1.1 200 OK\r\nServer: a\xc2\x9b2Jb\tc\r\nContent-Length: 0\r\n\r\n".to_vec();
        let port = spawn_https_server_bytes(response).await;

        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .expect("obs-text in a header value must not fail the header check");

        assert_eq!(result.server_hostname.as_deref(), Some("a\\C2\\9B2Jb\tc"));
        assert_eq!(result.headers["server"], "a\\C2\\9B2Jb\tc");
    }

    #[tokio::test]
    async fn test_sni_override_is_sent_as_sni_and_host() {
        let (port, server) =
            spawn_sni_recording_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;

        // IP-literal target: without the override no SNI would be sent and
        // `Host` would be the IP.
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        test_analyzer(target)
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
            request_url(&target.hostname, target.port, "/"),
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

    /// HTTPS server answering every connection by request path:
    /// `route(path, port)` returns the raw response.
    trait RouteStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
    impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> RouteStream for T {}

    #[tokio::test]
    async fn redirection_is_not_measured_for_a_host_that_is_no_url_host() {
        let analyzer = test_analyzer(localhost_target(1)).with_sni(Some("bad host".into()));
        let probe = analyzer.probe_http_route().await;
        assert_eq!(probe, super::super::redirection::HttpProbe::NotMeasured);
    }

    /// Plain-HTTP (`tls` false) or HTTPS server answering every request
    /// with `route(path, port)`; returns its port and certificate PEM.
    async fn spawn_route_server(route: fn(&str, u16) -> String, tls: bool) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let installed = crate::utils::rustls_provider::install_default();
        assert!(installed.is_ok() || rustls::crypto::CryptoProvider::get_default().is_some());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "pinned.invalid".to_string(),
        ])
        .unwrap();
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut stream: Box<dyn RouteStream> = if tls {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        Box::new(tls)
                    } else {
                        Box::new(stream)
                    };
                    let mut buffer = [0u8; 4096];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let path = request.split(' ').nth(1).unwrap_or("/").to_string();
                    let response = route(&path, port);
                    stream.write_all(response.as_bytes()).await.expect("write");
                    stream.flush().await.expect("flush");
                });
            }
        });
        (port, cert.cert.pem())
    }

    fn ok_response() -> String {
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
    }

    /// `redirection` result of a scan of an HTTPS server on `https_port`
    /// whose port 80 is `http_port`.
    async fn redirection_of(
        https_port: u16,
        http_port: u16,
        root: Option<String>,
    ) -> Option<String> {
        let mut analyzer = test_analyzer(localhost_target(https_port));
        analyzer.http_port = http_port;
        analyzer.route_root_pem = root.map(String::into_bytes);
        observatory_redirection(analyzer).await
    }

    /// `redirection` result of `analyzer`'s scan.
    async fn observatory_redirection(analyzer: HeaderAnalyzer) -> Option<String> {
        let result = analyzer.analyze().await.expect("headers");
        result
            .observatory_tests
            .iter()
            .find(|t| t.test == "redirection")
            .map(|t| t.result.clone())
    }

    #[tokio::test]
    async fn redirection_follows_the_plain_http_route_like_observatory() {
        let (https, root) = spawn_route_server(|_, _| ok_response(), true).await;
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let no_http = redirection_of(https, closed_port, None).await;
        assert_eq!(no_http.as_deref(), Some("redirection-not-needed-no-http"));

        let (plain, _) = spawn_route_server(|_, _| ok_response(), false).await;
        let missing = redirection_of(https, plain, None).await;
        assert_eq!(missing.as_deref(), Some("redirection-missing"));

        // The https hop is on the scanned host: pinned to the scanned address.
        static HTTPS_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
        HTTPS_PORT.store(https, std::sync::atomic::Ordering::SeqCst);
        let (to_https, _) = spawn_route_server(
            |_, _| {
                let port = HTTPS_PORT.load(std::sync::atomic::Ordering::SeqCst);
                redirect_to("301 Moved", &format!("https://localhost:{port}/"))
            },
            false,
        )
        .await;
        let verified = redirection_of(https, to_https, Some(root)).await;
        assert_eq!(verified.as_deref(), Some("redirection-to-https"));
        let untrusted = redirection_of(https, to_https, None).await;
        assert_eq!(untrusted.as_deref(), Some("redirection-invalid-cert"));
    }

    /// Browsers ignore HSTS sent over a certificate that does not verify
    /// (RFC 6797 §8.1): Observatory's `hsts-invalid-cert`, no cookie
    /// protection and a finding; a trusted certificate keeps the header.
    #[tokio::test]
    async fn hsts_counts_only_over_a_verified_certificate() {
        let (port, root) = spawn_route_server(
            |_, _| {
                "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n\
                 Set-Cookie: theme=dark\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            },
            true,
        )
        .await;
        let tests = |result: &HeaderAnalysisResult| -> Vec<String> {
            result
                .observatory_tests
                .iter()
                .map(|test| format!("{}={}", test.test, test.result))
                .collect()
        };
        let ignored = |result: &HeaderAnalysisResult| {
            result
                .issues
                .iter()
                .any(|issue| issue.description.contains("certificate does not verify"))
        };
        let untrusted = test_analyzer(crate::utils::test_support::localhost_target(port))
            .analyze()
            .await
            .unwrap();
        let untrusted_tests = tests(&untrusted);
        assert!(
            untrusted_tests.contains(&"strict-transport-security=hsts-invalid-cert".to_string()),
            "{untrusted_tests:?}"
        );
        assert!(untrusted_tests.contains(&"cookies=cookies-without-secure-flag".to_string()));
        assert!(ignored(&untrusted));

        let mut analyzer = test_analyzer(crate::utils::test_support::localhost_target(port));
        analyzer.route_root_pem = Some(root.into_bytes());
        let trusted = analyzer.analyze().await.unwrap();
        let trusted_tests = tests(&trusted);
        assert!(
            trusted_tests.contains(
                &"strict-transport-security=hsts-implemented-max-age-at-least-six-months"
                    .to_string()
            ),
            "{trusted_tests:?}"
        );
        assert!(
            trusted_tests
                .contains(&"cookies=cookies-without-secure-flag-but-protected-by-hsts".to_string())
        );
        assert!(!ignored(&trusted));
    }

    /// Only a certificate rejection makes the HSTS header unverified.
    #[tokio::test]
    async fn hsts_verification_failing_otherwise_keeps_the_header() {
        let url = reqwest::Url::parse("https://localhost/").unwrap();
        let refused = test_analyzer(crate::utils::test_support::localhost_target(closed_port()));
        assert!(refused.scanned_certificate_verifies(&url).await);
        let mut no_address = crate::utils::test_support::localhost_target(443);
        no_address.ip_addresses.clear();
        assert!(
            test_analyzer(no_address)
                .scanned_certificate_verifies(&url)
                .await
        );
    }

    #[tokio::test]
    async fn redirection_route_failures_and_refused_hops() {
        let (https, _) = spawn_route_server(|_, _| ok_response(), true).await;
        let (bad_location, _) =
            spawn_route_server(|_, _| redirect_to("301 Moved", "ftp://localhost/"), false).await;
        let ftp = redirection_of(https, bad_location, None).await;
        assert_eq!(ftp.as_deref(), Some("redirection-not-needed-no-http"));

        let (unresolvable, _) = spawn_route_server(
            |_, _| redirect_to("301 Moved", "http://cipherrun-route.invalid/"),
            false,
        )
        .await;
        let gone = redirection_of(https, unresolvable, None).await;
        assert_eq!(gone.as_deref(), Some("redirection-not-needed-no-http"));

        // Another host on a private address: refused, the test is left out.
        let (private, _) =
            spawn_route_server(|_, _| redirect_to("301 Moved", "http://127.0.0.2/"), false).await;
        assert_eq!(redirection_of(https, private, None).await, None);

        let (failing_hop, _) = spawn_route_server(
            |path, port| match path {
                "/" => redirect_to("301 Moved", &format!("http://localhost:{port}/next")),
                _ => String::new(),
            },
            false,
        )
        .await;
        let empty = redirection_of(https, failing_hop, None).await;
        assert_eq!(empty.as_deref(), Some("redirection-not-needed-no-http"));
    }

    #[tokio::test]
    async fn redirection_follows_exactly_ten_redirects_like_observatory() {
        let (endless, _) = spawn_route_server(
            |path, port| {
                let next = path
                    .trim_start_matches('/')
                    .parse::<u32>()
                    .map_or(1, |n| n + 1);
                redirect_to("302 Found", &format!("http://localhost:{port}/{next}"))
            },
            false,
        )
        .await;
        let mut analyzer = test_analyzer(localhost_target(1));
        analyzer.http_port = endless;
        // Ten redirects are followed: the route has 11 URLs and the 11th
        // response, itself a redirect, ends it.
        let mut urls = vec![format!("http://localhost:{endless}/")];
        urls.extend((1..=10).map(|n| format!("http://localhost:{endless}/{n}")));
        let expected = super::super::redirection::HttpProbe::Route {
            urls: urls
                .iter()
                .map(|u| reqwest::Url::parse(u).expect("url"))
                .collect(),
            verified: true,
        };
        assert_eq!(analyzer.probe_http_route().await, expected);
    }

    /// Proxy for many connections: HTTP CONNECT, or SOCKS5 without
    /// authentication when `socks`. Records each requested destination (and
    /// the first request line sent inside a tunnel when it is plain HTTP),
    /// then relays to `127.0.0.1:<port>`, or refuses when nothing listens.
    async fn spawn_recording_proxy(
        socks: bool,
    ) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let destination = if socks {
                        let mut greeting = [0u8; 3];
                        client.read_exact(&mut greeting).await.unwrap();
                        client.write_all(&[5, 0]).await.unwrap();
                        let mut request = [0u8; 4];
                        client.read_exact(&mut request).await.unwrap();
                        let host = match request[3] {
                            1 => {
                                let mut ip = [0u8; 4];
                                client.read_exact(&mut ip).await.unwrap();
                                Ipv4Addr::from(ip).to_string()
                            }
                            _ => {
                                let mut name =
                                    vec![0u8; usize::from(client.read_u8().await.unwrap())];
                                client.read_exact(&mut name).await.unwrap();
                                String::from_utf8(name).unwrap()
                            }
                        };
                        format!("SOCKS {host}:{}", client.read_u16().await.unwrap())
                    } else {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n")
                            && client.read(&mut byte).await.unwrap() == 1
                        {
                            head.push(byte[0]);
                        }
                        String::from_utf8_lossy(&head)
                            .lines()
                            .next()
                            .unwrap_or_default()
                            .to_string()
                    };
                    log.lock().unwrap().push(destination.clone());
                    let authority = destination.rsplit(':').next().unwrap();
                    let target_port = authority.split(' ').next().unwrap();
                    let (established, refused): (&[u8], &[u8]) = if socks {
                        (
                            &[5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
                            &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
                        )
                    } else {
                        (
                            b"HTTP/1.1 200 Connection established\r\n\r\n",
                            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                        )
                    };
                    let upstream =
                        tokio::net::TcpStream::connect(format!("127.0.0.1:{target_port}")).await;
                    let Ok(mut upstream) = upstream else {
                        client.write_all(refused).await.unwrap();
                        return;
                    };
                    client.write_all(established).await.unwrap();
                    let mut first = [0u8; 4096];
                    let read = client.read(&mut first).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&first[..read]).to_lowercase();
                    if request.starts_with("get ") {
                        log.lock()
                            .unwrap()
                            .push(request.lines().take(2).collect::<Vec<_>>().join(" | "));
                    }
                    upstream.write_all(&first[..read]).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (port, seen)
    }

    static PINNED_HTTPS_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    fn pinned_route(urls: &[String], verified: bool) -> super::super::redirection::HttpProbe {
        super::super::redirection::HttpProbe::Route {
            urls: urls
                .iter()
                .map(|u| reqwest::Url::parse(u).expect("url"))
                .collect(),
            verified,
        }
    }

    /// `--ip` pins the plain-HTTP route of the scanned host: without a proxy
    /// it connects to the address, and behind an HTTP proxy it CONNECTs to
    /// the address (port 80, then the https hop) instead of asking the proxy
    /// for the hostname, with the hostname as `Host` and SNI.
    #[tokio::test]
    async fn pinned_route_reaches_the_address_behind_an_http_proxy() {
        let (https, root) = spawn_route_server(|_, _| ok_response(), true).await;
        PINNED_HTTPS_PORT.store(https, std::sync::atomic::Ordering::SeqCst);
        let (plain, _) = spawn_route_server(
            |_, _| {
                let port = PINNED_HTTPS_PORT.load(std::sync::atomic::Ordering::SeqCst);
                redirect_to("301 Moved", &format!("https://pinned.invalid:{port}/"))
            },
            false,
        )
        .await;
        let analyzer = |root: Option<&str>| {
            let target = Target::with_ips(
                "pinned.invalid".to_string(),
                https,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )
            .unwrap();
            let mut analyzer = test_analyzer(target).with_pinned_address(true);
            analyzer.http_port = plain;
            analyzer.route_root_pem = root.map(|root| root.as_bytes().to_vec());
            analyzer
        };
        let urls = [
            format!("http://pinned.invalid:{plain}/"),
            format!("https://pinned.invalid:{https}/"),
        ];
        let direct = analyzer(Some(&root)).probe_http_route().await;
        assert_eq!(direct, pinned_route(&urls, true));

        let (proxy_port, seen) = spawn_recording_proxy(false).await;
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let verified = network_runtime::scope_proxy(Some(proxy.clone()), async {
            Ok(analyzer(Some(&root)).probe_http_route().await)
        })
        .await
        .unwrap();
        assert_eq!(verified, pinned_route(&urls, true));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                format!("CONNECT 127.0.0.1:{plain} HTTP/1.1"),
                format!("get / http/1.1 | host: pinned.invalid:{plain}"),
                format!("CONNECT 127.0.0.1:{https} HTTP/1.1"),
            ]
        );

        // Not trusted by the platform verifier: retried without verification.
        let untrusted = network_runtime::scope_proxy(Some(proxy.clone()), async {
            Ok(analyzer(None).probe_http_route().await)
        })
        .await
        .unwrap();
        assert_eq!(untrusted, pinned_route(&urls, false));
        assert_eq!(seen.lock().unwrap().len(), 7);

        // Nothing on port 80 of the address: no HTTP site.
        let mut closed = analyzer(None);
        closed.http_port = closed_port();
        let refused = network_runtime::scope_proxy(Some(proxy), async {
            Ok(closed.probe_http_route().await)
        })
        .await
        .unwrap();
        assert_eq!(refused, super::super::redirection::HttpProbe::NoHttp);
    }

    /// A tunnelled route hop whose server accepts but never answers fails
    /// after the scan timeout, logged with the timeout as the reason, and the
    /// route counts as no HTTP site.
    #[tokio::test]
    async fn tunnelled_route_hop_times_out_on_a_silent_server() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        let (proxy_port, seen) = spawn_recording_proxy(false).await;
        let target = Target::with_ips(
            "pinned.invalid".to_string(),
            443,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let mut analyzer = test_analyzer(target).with_pinned_address(true);
        analyzer.http_port = silent_port;
        analyzer.timeout = Duration::from_millis(300);
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || CapturedLogWriter(writer_logs.clone()))
            .finish();
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let probe = {
            use tracing::instrument::WithSubscriber;
            network_runtime::scope_proxy(Some(proxy), async {
                Ok(analyzer.probe_http_route().await)
            })
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .unwrap()
        };

        assert_eq!(probe, super::super::redirection::HttpProbe::NoHttp);
        assert_eq!(
            seen.lock().unwrap()[0],
            format!("CONNECT 127.0.0.1:{silent_port} HTTP/1.1")
        );
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "http.headers.redirection.fetch_failed")
            .expect("the timed-out hop is logged");
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["scheme"], "http");
        assert!(
            event["fields"]["error"]
                .as_str()
                .unwrap()
                .contains("timed out after 300ms"),
            "{event}"
        );
    }

    /// An analyzer whose `redirection` test reaches no plain-HTTP service:
    /// `HeaderAnalyzer::new` targets port 80, which a local service (a VM,
    /// a container) may hold, and would make every score depend on it.
    /// Tests of the `redirection` test set `http_port` themselves.
    pub(super) fn test_analyzer(target: Target) -> HeaderAnalyzer {
        let mut analyzer = HeaderAnalyzer::new(target);
        analyzer.http_port = closed_port();
        analyzer
    }

    pub(super) fn closed_port() -> u16 {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        closed.local_addr().unwrap().port()
    }

    static SOCKS_OTHER_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    /// Behind SOCKS5 the route is measured: the scanned host through the
    /// tunnel to its (`--ip`) address, another host by name under socks5h.
    #[tokio::test]
    async fn route_is_measured_through_a_socks5_proxy() {
        let (other, _) = spawn_route_server(|_, _| ok_response(), false).await;
        SOCKS_OTHER_PORT.store(other, std::sync::atomic::Ordering::SeqCst);
        let (plain, _) = spawn_route_server(
            |_, _| {
                let port = SOCKS_OTHER_PORT.load(std::sync::atomic::Ordering::SeqCst);
                redirect_to("302 Found", &format!("http://localhost:{port}/"))
            },
            false,
        )
        .await;
        let target = Target::with_ips(
            "pinned.invalid".to_string(),
            1,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let mut analyzer = test_analyzer(target)
            .with_pinned_address(true)
            .with_allow_private(true);
        analyzer.http_port = plain;
        let (proxy_port, seen) = spawn_recording_proxy(true).await;
        let probe = network_runtime::scope_proxy(
            Some(format!("socks5h://127.0.0.1:{proxy_port}")),
            async { Ok(analyzer.probe_http_route().await) },
        )
        .await
        .unwrap();
        let urls = [
            format!("http://pinned.invalid:{plain}/"),
            format!("http://localhost:{other}/"),
        ];
        assert_eq!(probe, pinned_route(&urls, true));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                format!("SOCKS 127.0.0.1:{plain}"),
                format!("get / http/1.1 | host: pinned.invalid:{plain}"),
                format!("SOCKS localhost:{other}"),
                format!("get / http/1.1 | host: localhost:{other}"),
            ]
        );

        analyzer.http_port = closed_port();
        let refused = network_runtime::scope_proxy(
            Some(format!("socks5h://127.0.0.1:{proxy_port}")),
            async { Ok(analyzer.probe_http_route().await) },
        )
        .await
        .unwrap();
        assert_eq!(refused, super::super::redirection::HttpProbe::NoHttp);
    }

    static OFF_HOST_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    #[tokio::test]
    async fn redirection_from_http_to_another_https_host_costs_five() {
        let (https, root) = spawn_route_server(|_, _| ok_response(), true).await;
        OFF_HOST_PORT.store(https, std::sync::atomic::Ordering::SeqCst);
        let (off_host, _) = spawn_route_server(
            |_, _| {
                let port = OFF_HOST_PORT.load(std::sync::atomic::Ordering::SeqCst);
                redirect_to("301 Moved", &format!("https://127.0.0.1:{port}/"))
            },
            false,
        )
        .await;
        let mut analyzer = test_analyzer(localhost_target(https)).with_allow_private(true);
        analyzer.http_port = off_host;
        analyzer.route_root_pem = Some(root.into_bytes());
        let result = observatory_redirection(analyzer).await;
        assert_eq!(result.as_deref(), Some("redirection-off-host-from-http"));
    }

    static CLOSED_HTTPS_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

    #[tokio::test]
    async fn an_https_hop_that_fails_without_a_certificate_error_is_no_http_site() {
        let (https, _) = spawn_route_server(|_, _| ok_response(), true).await;
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let closed_port = closed.local_addr().expect("address").port();
        drop(closed);
        CLOSED_HTTPS_PORT.store(closed_port, std::sync::atomic::Ordering::SeqCst);
        let (to_closed, _) = spawn_route_server(
            |_, _| {
                let port = CLOSED_HTTPS_PORT.load(std::sync::atomic::Ordering::SeqCst);
                redirect_to("301 Moved", &format!("https://localhost:{port}/"))
            },
            false,
        )
        .await;
        let result = redirection_of(https, to_closed, None).await;
        assert_eq!(result.as_deref(), Some("redirection-not-needed-no-http"));
    }

    #[tokio::test]
    async fn redirection_checks_every_route_host_against_the_preload_list() {
        let (api, _queried) = spawn_preload_api().await;
        let (https, _) = spawn_route_server(|_, _| ok_response(), true).await;
        let analyzer = |http_port: u16| {
            let target = Target::with_ips(
                "127.0.0.1".to_string(),
                https,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )
            .expect("target");
            let mut analyzer = test_analyzer(target)
                .with_sni(Some("preload.example".to_string()))
                .with_hsts_preload_api(&api)
                .with_allow_private(true);
            analyzer.http_port = http_port;
            analyzer
        };
        // Only the preloaded scanned host: no redirect is needed.
        let (plain, _) = spawn_route_server(|_, _| ok_response(), false).await;
        let preloaded = observatory_redirection(analyzer(plain)).await;
        assert_eq!(
            preloaded.as_deref(),
            Some("redirection-all-redirects-preloaded")
        );
        // A hop to a host off the list (an IP literal is never on it).
        let (leaves, _) = spawn_route_server(
            |path, port| match path {
                "/" => redirect_to("301 Moved", &format!("http://127.0.0.1:{port}/next")),
                _ => ok_response(),
            },
            false,
        )
        .await;
        let left = observatory_redirection(analyzer(leaves)).await;
        assert_eq!(left.as_deref(), Some("redirection-not-to-https"));
    }

    #[tokio::test]
    async fn scanned_host_counts_as_preloaded_through_a_covering_parent() {
        use crate::http::hsts_preload::PreloadState;
        let (api, _queried) = spawn_preload_api().await;
        let status_of = |host: &str| {
            test_analyzer(localhost_target(1))
                .with_sni(Some(host.to_string()))
                .with_hsts_preload_api(&api)
        };
        // www.cloudflare.com: its own entry was removed, cloudflare.com
        // (includeSubDomains) still covers it.
        let covered = status_of("removed.preload.example")
            .lookup_hsts_preload(&api)
            .await;
        assert_eq!(covered.state, PreloadState::Preloaded);
        assert_eq!(covered.list_status.as_deref(), Some("removed"));
        assert_eq!(covered.preloaded_domain.as_deref(), Some("preload.example"));
        assert_eq!(covered.summary(), "preloaded (via preload.example)");
        assert!(crate::http::observatory::hsts_passes(
            &HashMap::new(),
            Some(&covered),
            true
        ));
        let direct = status_of("preload.example").lookup_hsts_preload(&api).await;
        assert_eq!(direct.state, PreloadState::Preloaded);
        let uncovered = status_of("unlisted.preload.example")
            .lookup_hsts_preload(&api)
            .await;
        assert_eq!(uncovered.state, PreloadState::NotPreloaded);
        assert_eq!(uncovered.preloaded_domain, None);
    }

    #[tokio::test]
    async fn route_hosts_count_as_preloaded_through_a_covering_parent() {
        let (api, _queried) = spawn_preload_api().await;
        let analyzer = test_analyzer(localhost_target(1)).with_hsts_preload_api(&api);
        let route = |hosts: &[&str]| super::super::redirection::HttpProbe::Route {
            urls: hosts
                .iter()
                .map(|host| reqwest::Url::parse(&format!("http://{host}/")).expect("url"))
                .collect(),
            verified: true,
        };
        let covered = route(&["preload.example", "removed.preload.example"]);
        assert!(analyzer.route_hosts_preloaded(&covered).await);
        let uncovered = route(&["preload.example", "unlisted.preload.example"]);
        assert!(!analyzer.route_hosts_preloaded(&uncovered).await);
        assert!(!analyzer.route_hosts_preloaded(&route(&["127.0.0.1"])).await);
        let no_http = super::super::redirection::HttpProbe::NoHttp;
        assert!(!analyzer.route_hosts_preloaded(&no_http).await);
        let without_lookup = test_analyzer(localhost_target(1));
        assert!(!without_lookup.route_hosts_preloaded(&covered).await);
    }

    #[test]
    fn certificate_errors_are_found_inside_io_errors() {
        let certificate = rustls::Error::InvalidCertificate(rustls::CertificateError::Expired);
        let wrapped = std::io::Error::other(certificate);
        assert!(is_certificate_error(&wrapped));
        let other = std::io::Error::other(rustls::Error::DecryptError);
        assert!(!is_certificate_error(&other));
        assert!(!is_certificate_error(&std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        )));
    }

    async fn spawn_routing_server(route: fn(&str, u16) -> String) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    cert.signing_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buffer = [0u8; 4096];
                    let read = tls.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let path = request.split(' ').nth(1).unwrap_or("/").to_string();
                    let _ = tls.write_all(route(&path, port).as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        port
    }

    /// HTTPS server that redirects `/` to `/final` and answers the CORS
    /// preflight by echoing `Origin` with credentials allowed; sends every
    /// request head it receives.
    async fn spawn_origin_reflecting_server() -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>)
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    cert.signing_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, sender) = (acceptor.clone(), sender.clone());
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(stream).await.unwrap();
                    let mut buffer = [0u8; 4096];
                    let read = tls.read(&mut buffer).await.unwrap();
                    let request = String::from_utf8_lossy(&buffer[..read]).to_lowercase();
                    let origin = request
                        .lines()
                        .find_map(|line| line.strip_prefix("origin: "))
                        .unwrap_or("none")
                        .to_string();
                    let response = if request.starts_with("get / ") {
                        redirect_to("301 Moved", "/final")
                    } else if request.starts_with("get ") {
                        FINAL_PAGE.to_string()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    };
                    sender.send(request).unwrap();
                    tls.write_all(response.as_bytes()).await.unwrap();
                    tls.shutdown().await.unwrap();
                });
            }
        });
        (port, receiver)
    }

    #[tokio::test]
    async fn cors_preflight_to_the_final_url_detects_credentialed_origin_reflection() {
        let (port, mut requests) = spawn_origin_reflecting_server().await;

        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .unwrap();

        let cors = result
            .observatory_tests
            .iter()
            .find(|test| test.test == "cross-origin-resource-sharing")
            .unwrap();
        assert_eq!(
            cors.result,
            "cross-origin-resource-sharing-implemented-with-universal-access"
        );
        assert_eq!(cors.modifier, -50);
        // The GET responses carry no CORS headers: only the preflight is graded.
        assert!(!result.headers.contains_key("access-control-allow-origin"));
        let mut seen = Vec::new();
        while let Ok(request) = requests.try_recv() {
            seen.push(request);
        }
        let preflight = seen
            .iter()
            .find(|request| request.starts_with("options /final http/1.1"))
            .unwrap_or_else(|| panic!("no preflight in {seen:?}"));
        assert!(preflight.contains(&format!(
            "origin: {}",
            super::super::observatory::CORS_ORIGIN
        )));
        assert!(preflight.contains("access-control-request-method: get"));
        assert!(
            seen.iter()
                .filter(|request| request.starts_with("get "))
                .all(|request| !request.contains("origin:"))
        );
    }

    #[tokio::test]
    async fn failed_cors_preflight_grades_as_not_implemented() {
        // Another port on a loopback host is refused by the SSRF guard.
        let port = spawn_routing_server(|_, _| FINAL_PAGE.to_string()).await;
        let analyzer = test_analyzer(localhost_target(port));
        let url = reqwest::Url::parse(&format!("https://localhost:{}/", port + 1)).unwrap();
        assert!(analyzer.fetch_cors_preflight(&url).await.is_none());
        let url = reqwest::Url::parse(&format!("https://localhost:{port}/")).unwrap();
        assert!(analyzer.fetch_cors_preflight(&url).await.is_some());

        // Observatory's client rejects a non-2xx preflight, CORS headers or not.
        let port = spawn_routing_server(|_, _| {
            "HTTP/1.1 405 Method Not Allowed\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        })
        .await;
        let analyzer = test_analyzer(localhost_target(port));
        let url = reqwest::Url::parse(&format!("https://localhost:{port}/")).unwrap();
        assert!(analyzer.fetch_cors_preflight(&url).await.is_none());
    }

    fn redirect_to(status: &str, location: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    const FINAL_PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\nX-Frame-Options: DENY\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    #[tokio::test]
    async fn content_headers_are_graded_on_the_final_response_and_hsts_on_the_first() {
        let port = spawn_routing_server(|path, port| match path {
            "/" => "HTTP/1.1 301 Moved\r\nLocation: /a\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            "/a" => redirect_to("302 Found", &format!("https://user:pw@localhost:{port}/b?token=secret#x")),
            "/b?token=secret" => FINAL_PAGE.to_string(),
            other => panic!("unexpected path {other}"),
        })
        .await;

        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .unwrap();

        assert_eq!(result.http_status_code, Some(200));
        assert_eq!(result.redirect_location, None);
        let hops: Vec<_> = result
            .redirect_chain
            .iter()
            .map(|hop| (hop.status, hop.location.clone(), hop.not_followed))
            .collect();
        assert_eq!(
            hops,
            vec![
                (301, format!("https://localhost:{port}/a"), None),
                (302, format!("https://localhost:{port}/b"), None),
            ]
        );
        assert!(result.headers.contains_key("content-security-policy"));
        assert_eq!(result.headers[HSTS_HEADER], "max-age=31536000");
        assert!(result.hsts_analysis.as_ref().unwrap().enabled);
        assert!(
            !result
                .issues
                .iter()
                .any(|issue| matches!(issue.issue_type, IssueType::Missing)
                    && (issue.header_name.contains("Content-Security-Policy")
                        || issue.header_name.contains("Strict-Transport-Security"))),
            "{:?}",
            result.issues
        );
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["redirect_chain"][0]["status"], 301);
        assert!(json["redirect_chain"][0].get("not_followed").is_none());
    }

    #[tokio::test]
    async fn hsts_set_only_after_a_redirect_does_not_count() {
        let port = spawn_routing_server(|path, _| match path {
            "/" => redirect_to("308 Permanent Redirect", "/home"),
            _ => "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        })
        .await;

        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .unwrap();

        assert!(!result.headers.contains_key(HSTS_HEADER));
        assert!(!result.hsts_analysis.as_ref().unwrap().enabled);
    }

    #[tokio::test]
    async fn cookies_from_every_hop_are_scored_with_the_hsts_of_the_first_response() {
        use crate::http::headers::IssueSeverity;
        let port = spawn_routing_server(|path, _| match path {
            "/" => "HTTP/1.1 302 Found\r\nLocation: /home\r\nStrict-Transport-Security: max-age=31536000\r\nSet-Cookie: sessionid=1; Secure\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            _ => "HTTP/1.1 200 OK\r\nSet-Cookie: pref=1; SameSite=Lax\r\nCross-Origin-Resource-Policy: Same-Origin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        })
        .await;

        let result = test_analyzer(localhost_target(port))
            .analyze()
            .await
            .unwrap();

        let cookie_names: Vec<_> = result
            .cookie_analysis
            .as_ref()
            .unwrap()
            .cookies
            .iter()
            .map(|cookie| cookie.name.as_str())
            .collect();
        assert_eq!(cookie_names, ["sessionid", "pref"]);
        let cookie_issue = result
            .issues
            .iter()
            .find(|issue| issue.header_name == "Set-Cookie")
            .expect("the session cookie without HttpOnly is scored");
        assert_eq!(cookie_issue.severity, IssueSeverity::Critical);
        assert!(cookie_issue.description.contains("'sessionid'"));
        let corp = result
            .issues
            .iter()
            .find(|issue| issue.header_name == "Cross-Origin-Resource-Policy")
            .expect("CORP tokens are case-sensitive");
        assert_eq!(corp.severity, IssueSeverity::Low);
        // Observatory: CSP -25, XCTO -5, XFO -20, session cookie without
        // HttpOnly -30, HSTS over the self-signed certificate -20
        // (hsts-invalid-cert); it lowercases CORP, so Same-Origin is +10
        // but bonuses need 90 points after penalties.
        let observatory: Vec<_> = result
            .observatory_tests
            .iter()
            .map(|test| (test.test.as_str(), test.result.as_str(), test.modifier))
            .collect();
        assert!(observatory.contains(&("cookies", "cookies-session-without-httponly-flag", -30)));
        assert!(observatory.contains(&(
            "cross-origin-resource-policy",
            "corp-implemented-with-same-origin",
            10
        )));
        assert_eq!(result.score, 0);
        assert_eq!(result.grade, SecurityGrade::F);
    }

    async fn single_stop(
        route: fn(&str, u16) -> String,
        allow_private: bool,
    ) -> (HeaderAnalysisResult, u16) {
        let port = spawn_routing_server(route).await;
        let result = test_analyzer(localhost_target(port))
            .with_allow_private(allow_private)
            .analyze()
            .await
            .unwrap();
        (result, port)
    }

    #[tokio::test]
    async fn redirect_loops_stop_at_the_repeated_url() {
        let (result, _) = single_stop(
            |path, _| match path {
                "/" => redirect_to("302 Found", "/x"),
                _ => redirect_to("302 Found", "/#again"),
            },
            false,
        )
        .await;
        assert_eq!(result.redirect_chain.len(), 2);
        assert_eq!(
            result.redirect_chain[1].not_followed,
            Some(super::super::redirects::RedirectStop::Loop)
        );
        assert_eq!(result.http_status_code, Some(302));
    }

    #[tokio::test]
    async fn redirects_stop_after_the_maximum_number_of_hops() {
        let (result, _) = single_stop(
            |path, _| {
                let next: u32 = path.trim_start_matches('/').parse().unwrap_or(0) + 1;
                redirect_to("307 Temporary Redirect", &format!("/{next}"))
            },
            false,
        )
        .await;
        let max = super::super::redirects::MAX_REDIRECTS;
        assert_eq!(result.redirect_chain.len(), max + 1);
        assert!(
            result.redirect_chain[..max]
                .iter()
                .all(|hop| hop.not_followed.is_none())
        );
        assert_eq!(
            result.redirect_chain[max].not_followed,
            Some(super::super::redirects::RedirectStop::TooManyRedirects)
        );
    }

    #[tokio::test]
    async fn redirects_to_plain_http_or_invalid_urls_are_not_followed() {
        use super::super::redirects::RedirectStop;
        let (result, _) =
            single_stop(|_, _| redirect_to("301 Moved", "http://localhost/"), false).await;
        assert_eq!(
            result.redirect_chain[0].not_followed,
            Some(RedirectStop::NotHttps)
        );
        assert_eq!(result.redirect_chain[0].location, "http://localhost/");

        let (result, _) = single_stop(|_, _| redirect_to("301 Moved", "https://[::1"), false).await;
        assert_eq!(
            result.redirect_chain[0].not_followed,
            Some(RedirectStop::InvalidLocation)
        );
        assert_eq!(result.redirect_chain[0].location, "https://[::1");
        assert_eq!(result.redirect_location.as_deref(), Some("https://[::1"));

        // A 300 Multiple Choices is not followed automatically.
        let (result, _) =
            single_stop(|_, _| redirect_to("300 Multiple Choices", "/x"), false).await;
        assert!(result.redirect_chain.is_empty());
    }

    #[tokio::test]
    async fn redirects_to_private_addresses_need_allow_private() {
        use super::super::redirects::RedirectStop;
        let route = |path: &str, port: u16| match path {
            "/" => redirect_to("302 Found", &format!("https://127.0.0.1:{port}/final")),
            _ => FINAL_PAGE.to_string(),
        };
        let (refused, _) = single_stop(route, false).await;
        assert_eq!(refused.redirect_chain.len(), 1);
        assert_eq!(
            refused.redirect_chain[0].not_followed,
            Some(RedirectStop::PrivateAddress)
        );
        assert_eq!(refused.http_status_code, Some(302));

        let (followed, _) = single_stop(route, true).await;
        assert_eq!(followed.redirect_chain[0].not_followed, None);
        assert_eq!(followed.http_status_code, Some(200));
        assert!(followed.headers.contains_key("x-frame-options"));
    }

    #[tokio::test]
    async fn redirects_inside_allowed_cidrs_are_followed() {
        use super::super::redirects::RedirectStop;
        let route = |path: &str, port: u16| match path {
            "/" => redirect_to("302 Found", &format!("https://127.0.0.1:{port}/final")),
            _ => FINAL_PAGE.to_string(),
        };
        let analyze = |cidr: &str| {
            let cidrs = vec![cidr.parse().unwrap()];
            async move {
                let port = spawn_routing_server(route).await;
                test_analyzer(localhost_target(port))
                    .with_allowed_cidrs(cidrs)
                    .analyze()
                    .await
                    .unwrap()
            }
        };

        let followed = analyze("127.0.0.0/8").await;
        assert_eq!(followed.redirect_chain[0].not_followed, None);
        assert_eq!(followed.http_status_code, Some(200));

        let refused = analyze("10.0.0.0/8").await;
        assert_eq!(
            refused.redirect_chain[0].not_followed,
            Some(RedirectStop::PrivateAddress)
        );
    }

    #[tokio::test]
    async fn unreachable_or_unresolvable_redirect_targets_are_reported() {
        use super::super::redirects::RedirectStop;
        let (result, _) = single_stop(
            |_, _| redirect_to("302 Found", "https://127.0.0.1:1/"),
            true,
        )
        .await;
        assert_eq!(
            result.redirect_chain[0].not_followed,
            Some(RedirectStop::FetchFailed)
        );

        let (result, _) =
            single_stop(|_, _| redirect_to("302 Found", "https://0x7f.0.0.1/"), true).await;
        assert_eq!(
            result.redirect_chain[0].not_followed,
            Some(RedirectStop::FetchFailed)
        );
    }

    #[tokio::test]
    async fn cross_host_redirects_tunnel_through_the_proxy_without_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let port = spawn_routing_server(|path, port| match path {
            "/" => redirect_to("302 Found", &format!("https://127.0.0.1:{port}/final")),
            _ => FINAL_PAGE.to_string(),
        })
        .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let (sender, mut connects) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let sender = sender.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).await.unwrap() == 1
                    {
                        head.push(byte[0]);
                    }
                    let line = String::from_utf8(head)
                        .unwrap()
                        .lines()
                        .next()
                        .unwrap()
                        .to_string();
                    sender.send(line).unwrap();
                    let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .unwrap();
                    client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });

        let result = network_runtime::scope_proxy(
            Some(format!("http://127.0.0.1:{proxy_port}")),
            HeaderAnalyzer::with_custom_headers(
                localhost_target(port),
                vec![("Authorization".into(), "Basic x".into())],
            )
            .with_allow_private(true)
            .analyze(),
        )
        .await
        .unwrap();

        assert_eq!(result.http_status_code, Some(200));
        assert!(
            connects
                .recv()
                .await
                .unwrap()
                .starts_with(&format!("CONNECT localhost:{port}"))
        );
        assert!(
            connects
                .recv()
                .await
                .unwrap()
                .contains(&format!("127.0.0.1:{port}"))
        );
        let hop = HopRequest {
            host: "other.example",
            port: 443,
            path: "/",
            scanned: false,
            preflight: false,
        };
        let analyzer = HeaderAnalyzer::with_custom_headers(
            localhost_target(port),
            vec![("Authorization".into(), "Basic x".into())],
        );
        assert!(
            !analyzer
                .tunnel_request_headers(&hop)
                .unwrap()
                .contains_key("authorization")
        );
        assert!(analyzer.identity_for(&hop).is_none());
    }

    #[test]
    fn redirect_targets_keep_path_query_and_unbracketed_hosts() {
        let url = reqwest::Url::parse("https://[2001:db8::1]:8443/a%20b?q=1").unwrap();
        assert_eq!(request_path(&url), "/a%20b?q=1");
        assert_eq!(url_authority(&url), Some(("2001:db8::1".to_string(), 8443)));
        let url = reqwest::Url::parse("https://1.2.3.4/").unwrap();
        assert_eq!(url_authority(&url), Some(("1.2.3.4".to_string(), 443)));
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "tester_openssl_tests.rs"]
mod openssl_fallback_tests;
