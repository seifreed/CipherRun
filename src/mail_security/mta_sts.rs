// MTA-STS (RFC 8461) and SMTP TLS Reporting (RFC 8460) checks.

use super::dns::MailDnsSource;
use crate::application::scan_request::ScanRequestNetwork;
use crate::certificates::parser::extraction::escape_control_chars;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// RFC 8461 §3.2: max_age is at most 31557600 seconds (about one year).
pub const MAX_MAX_AGE: u64 = 31_557_600;
/// Upper bound on the policy body; real policies are a few hundred bytes.
const MAX_POLICY_BYTES: u64 = 64 * 1024;
const POLICY_TIMEOUT: Duration = Duration::from_secs(15);
/// Generic User-Agent: the request carries no user-identifying data.
const POLICY_USER_AGENT: &str = "CipherRun-mta-sts";
const POLICY_FETCH_FAILED: &str = "mail_security.mta_sts.fetch_failed";
const MTA_STS_ASSESSED: &str = "mail_security.mta_sts.assessed";

/// Overall MTA-STS verdict for the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtaStsStatus {
    /// No `v=STSv1` TXT record at `_mta-sts.<domain>`.
    NotPublished,
    /// TXT record and policy are valid and every MX host is covered.
    Valid,
    /// The TXT record or the policy is malformed, or MX hosts are not
    /// covered by the policy.
    Invalid,
    /// The TXT record exists but the policy could not be fetched.
    PolicyUnavailable,
    /// The TXT lookup failed.
    DnsError,
}

impl MtaStsStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotPublished => "not published",
            Self::Valid => "valid",
            Self::Invalid => "INVALID",
            Self::PolicyUnavailable => "policy unavailable",
            Self::DnsError => "DNS lookup failed",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::NotPublished => "not_published",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::DnsError => "dns_error",
        }
    }
}

/// Parsed `mta-sts.txt` policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaStsPolicy {
    pub version: Option<String>,
    /// `enforce`, `testing` or `none`.
    pub mode: Option<String>,
    pub mx: Vec<String>,
    pub max_age: Option<u64>,
}

/// Whether one MX host is covered by the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MxPolicyMatch {
    pub hostname: String,
    /// The policy `mx` pattern that matches, if any.
    pub matched_pattern: Option<String>,
    /// The certificate presented on port 25 validated (trusted chain, name
    /// match, not expired), as RFC 8461 §4.2 requires; `None` when the
    /// scan did not retrieve it or scanned another port.
    pub certificate_valid: Option<bool>,
}

/// MTA-STS assessment of a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaStsReport {
    pub status: MtaStsStatus,
    pub txt_record: Option<String>,
    pub id: Option<String>,
    pub policy_url: String,
    pub policy: Option<MtaStsPolicy>,
    pub mx_coverage: Vec<MxPolicyMatch>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// TLS-RPT (RFC 8460) record of a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsRptReport {
    pub published: bool,
    pub record: Option<String>,
    /// Report destinations (`mailto:` / `https:` URIs) from `rua=`.
    pub rua: Vec<String>,
    pub errors: Vec<String>,
}

/// The fetched policy body and its Content-Type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedPolicy {
    pub body: String,
    pub content_type: Option<String>,
}

/// Fetches `https://<host>/.well-known/mta-sts.txt` from pre-resolved
/// (SSRF-checked) addresses. Errors are stable error codes.
#[async_trait]
pub trait PolicyFetcher: Send + Sync {
    async fn fetch(&self, host: &str, addresses: &[IpAddr]) -> Result<FetchedPolicy, String>;
}

/// HTTPS fetcher: strict certificate validation (system roots), no
/// redirects and only HTTP 200 accepted (RFC 8461 §3.3), no proxy, size cap and timeout. Connects only
/// to the given addresses so a DNS answer cannot change after the SSRF check.
pub struct HttpsPolicyFetcher {
    port: u16,
    timeout: Duration,
    roots: Option<Vec<reqwest::Certificate>>,
}

impl Default for HttpsPolicyFetcher {
    fn default() -> Self {
        Self {
            port: 443,
            timeout: POLICY_TIMEOUT,
            roots: None,
        }
    }
}

impl HttpsPolicyFetcher {
    fn client(&self, host: &str, addresses: &[IpAddr]) -> reqwest::Result<reqwest::Client> {
        let pinned: Vec<SocketAddr> = addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect();
        let mut builder = reqwest::Client::builder()
            .timeout(self.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(POLICY_USER_AGENT)
            .resolve_to_addrs(host, &pinned);
        if let Some(roots) = &self.roots {
            builder = builder.tls_certs_only(roots.iter().cloned());
        }
        builder.build()
    }

    async fn send(
        &self,
        host: &str,
        addresses: &[IpAddr],
        url: String,
    ) -> reqwest::Result<reqwest::Response> {
        self.client(host, addresses)?.get(url).send().await
    }
}

#[async_trait]
impl PolicyFetcher for HttpsPolicyFetcher {
    async fn fetch(&self, host: &str, addresses: &[IpAddr]) -> Result<FetchedPolicy, String> {
        let url = format!("https://{host}:{}/.well-known/mta-sts.txt", self.port);
        let response = self
            .send(host, addresses, url)
            .await
            .map_err(|error| request_error_code(&error))?;
        let status = response.status();
        // RFC 8461 §3.3: only HTTP 200 is a successful policy fetch.
        if status != reqwest::StatusCode::OK {
            return Err(format!("http_status_{}", status.as_u16()));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body =
            crate::utils::http::read_response_body_capped(response, MAX_POLICY_BYTES, "MTA-STS")
                .await
                .map_err(|_| "policy_too_large_or_unreadable".to_string())?;
        Ok(FetchedPolicy {
            body: String::from_utf8_lossy(&body).into_owned(),
            content_type,
        })
    }
}

fn request_error_code(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        return "timeout".to_string();
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let text = cause.to_string().to_ascii_lowercase();
        if text.contains("certificate") || text.contains("unknownissuer") {
            return "tls_certificate_invalid".to_string();
        }
        source = cause.source();
    }
    "request_failed".to_string()
}

/// Split `k=v; k=v` TXT fields (RFC 8461 §3.1, RFC 8460 §3).
fn txt_fields(record: &str) -> Vec<(String, String)> {
    record
        .split(';')
        .filter_map(|field| {
            let (key, value) = field.split_once('=')?;
            Some((key.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

/// Records starting with `v=<version>` (after optional whitespace).
fn versioned<'a>(records: &'a [String], version: &str) -> Vec<&'a String> {
    records
        .iter()
        .filter(|record| {
            txt_fields(record)
                .first()
                .is_some_and(|(key, value)| key == "v" && value == version)
        })
        .collect()
}

fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Parse a policy body (RFC 8461 §3.2): `key: value` lines, CRLF or LF.
pub fn parse_policy(body: &str) -> (MtaStsPolicy, Vec<String>) {
    let mut policy = MtaStsPolicy::default();
    let mut errors = Vec::new();
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        // The policy host chooses these values and every output format
        // reports them: control characters become hex pairs here once.
        let value = escape_control_chars(value.trim());
        match key.trim() {
            "version" => policy.version = Some(value),
            "mode" => policy.mode = Some(value),
            "mx" => policy.mx.push(value),
            // ABNF `1*10DIGIT`: no sign, no spaces.
            "max_age" => match value.parse::<u64>() {
                Ok(age) if age <= MAX_MAX_AGE && value.bytes().all(|b| b.is_ascii_digit()) => {
                    policy.max_age = Some(age)
                }
                _ => errors.push(format!("invalid_max_age: {value}")),
            },
            _ => {}
        }
    }
    if policy.version.as_deref() != Some("STSv1") {
        errors.push("missing_or_invalid_version".to_string());
    }
    match policy.mode.as_deref() {
        Some("enforce" | "testing") if policy.mx.is_empty() => {
            errors.push("missing_mx".to_string())
        }
        Some("enforce" | "testing" | "none") => {}
        _ => errors.push("missing_or_invalid_mode".to_string()),
    }
    if policy.max_age.is_none() && !errors.iter().any(|e| e.starts_with("invalid_max_age")) {
        errors.push("missing_max_age".to_string());
    }
    (policy, errors)
}

/// Lowercase without the root dot: `Example.COM.` -> `example.com`.
pub(crate) fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// RFC 8461 §4.1: exact match, or `*.` matching exactly one left-most label.
pub fn mx_matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (normalize(pattern), normalize(host));
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => pattern == host,
    }
}

/// Assess MTA-STS for `domain` given its MX hosts and, per host, whether its
/// port 25 certificate validated. MTA-STS certificate validation (RFC 8461
/// §4.2) governs MX delivery, which is SMTP on port 25, so when the MX hosts
/// were scanned on another `port` their
/// certificates are not checked against the policy and a warning says so.
pub async fn assess_mta_sts(
    dns: &dyn MailDnsSource,
    fetcher: &dyn PolicyFetcher,
    domain: &str,
    port: u16,
    mx_hosts: &[(String, Option<bool>)],
    network: &ScanRequestNetwork,
) -> MtaStsReport {
    let policy_host = format!("mta-sts.{domain}");
    let mut report = MtaStsReport {
        status: MtaStsStatus::NotPublished,
        txt_record: None,
        id: None,
        policy_url: format!("https://{policy_host}/.well-known/mta-sts.txt"),
        policy: None,
        mx_coverage: Vec::new(),
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    evaluate(
        dns,
        fetcher,
        domain,
        &policy_host,
        mx_hosts,
        network,
        &mut report,
    )
    .await;
    let policy_applies = report
        .policy
        .as_ref()
        .is_some_and(|policy| matches!(policy.mode.as_deref(), Some("enforce" | "testing")));
    if policy_applies && port != super::SMTP_RELAY_PORT {
        report
            .warnings
            .push(format!("mx_certificates_not_checked: port {port}"));
    }
    let status = report.status.code();
    #[rustfmt::skip]
    tracing::info!(event_name = MTA_STS_ASSESSED, status, errors = report.errors.len(), "MTA-STS assessed");
    report
}

async fn evaluate(
    dns: &dyn MailDnsSource,
    fetcher: &dyn PolicyFetcher,
    domain: &str,
    policy_host: &str,
    mx_hosts: &[(String, Option<bool>)],
    network: &ScanRequestNetwork,
    report: &mut MtaStsReport,
) {
    let records = match dns.txt(&format!("_mta-sts.{domain}")).await {
        Ok(records) => records,
        Err(code) => {
            report.status = MtaStsStatus::DnsError;
            report.errors.push(format!("txt_lookup_failed: {code}"));
            return;
        }
    };
    let sts = versioned(&records, "STSv1");
    match sts.as_slice() {
        [] => return,
        [record] => {
            report.txt_record = Some(record.to_string());
            let id = txt_fields(record)
                .into_iter()
                .find(|(key, _)| key == "id")
                .map(|(_, value)| value);
            if !id.as_deref().is_some_and(valid_id) {
                report.errors.push("invalid_or_missing_id".to_string());
            }
            report.id = id;
        }
        _ => {
            // RFC 8461 §3.1: several records mean no policy is in effect.
            report.status = MtaStsStatus::Invalid;
            report.errors.push("multiple_sts_txt_records".to_string());
            return;
        }
    }
    let fetched = match fetch_policy(dns, fetcher, policy_host, network).await {
        Ok(fetched) => fetched,
        Err(code) => {
            report.status = MtaStsStatus::PolicyUnavailable;
            report.errors.push(format!("policy_fetch_failed: {code}"));
            return;
        }
    };
    if !fetched
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.trim().to_ascii_lowercase().starts_with("text/plain"))
    {
        report
            .warnings
            .push("policy_content_type_not_text_plain".to_string());
    }
    let (policy, errors) = parse_policy(&fetched.body);
    report.errors.extend(errors);
    // RFC 8461 sections 3.1-3.2: with an invalid TXT record or policy the
    // domain has no usable policy, so senders deliver as without one.
    let in_effect = report.errors.is_empty();
    check_coverage(&policy, mx_hosts, in_effect, report);
    report.policy = Some(policy);
    report.status = if report.errors.is_empty() {
        MtaStsStatus::Valid
    } else {
        MtaStsStatus::Invalid
    };
}

async fn fetch_policy(
    dns: &dyn MailDnsSource,
    fetcher: &dyn PolicyFetcher,
    policy_host: &str,
    network: &ScanRequestNetwork,
) -> Result<FetchedPolicy, String> {
    let addresses = dns.addresses(policy_host).await?;
    if addresses.is_empty() {
        return Err("policy_host_not_resolved".to_string());
    }
    // The scan's private-address scope: `--allow-private`, or an
    // `--allow-cidr` range covering every private address.
    if network.validate_resolved_ips(&addresses).is_err() {
        return Err("policy_host_private_address".to_string());
    }
    let result = fetcher.fetch(policy_host, &addresses).await;
    if let Err(error_code) = &result {
        #[rustfmt::skip]
        tracing::warn!(event_name = POLICY_FETCH_FAILED, error_code = error_code.as_str(), "MTA-STS policy fetch failed");
    }
    result
}

fn check_coverage(
    policy: &MtaStsPolicy,
    mx_hosts: &[(String, Option<bool>)],
    in_effect: bool,
    report: &mut MtaStsReport,
) {
    let enforce = in_effect && policy.mode.as_deref() == Some("enforce");
    let applies = matches!(policy.mode.as_deref(), Some("enforce" | "testing"));
    for (hostname, certificate_valid) in mx_hosts {
        let matched_pattern = policy
            .mx
            .iter()
            .find(|pattern| mx_matches(pattern, hostname))
            .cloned();
        if applies {
            let mut problems = Vec::new();
            if matched_pattern.is_none() {
                problems.push(format!("mx_not_in_policy: {hostname}"));
            }
            if *certificate_valid == Some(false) {
                problems.push(format!("mx_certificate_invalid: {hostname}"));
            }
            // In testing mode, or under a policy not in effect, failures
            // are only reported, not enforced.
            if enforce {
                report.errors.extend(problems);
            } else {
                report.warnings.extend(problems);
            }
        }
        report.mx_coverage.push(MxPolicyMatch {
            hostname: hostname.clone(),
            matched_pattern,
            certificate_valid: *certificate_valid,
        });
    }
}

/// RFC 8460 §3: report destinations are `mailto:` or `https:` URIs.
fn supported_rua(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    ["mailto:", "https://"]
        .iter()
        .any(|scheme| lower.len() > scheme.len() && lower.starts_with(scheme))
}

/// Look up the TLS-RPT record at `_smtp._tls.<domain>`.
pub async fn assess_tls_rpt(dns: &dyn MailDnsSource, domain: &str) -> TlsRptReport {
    let mut report = TlsRptReport {
        published: false,
        record: None,
        rua: Vec::new(),
        errors: Vec::new(),
    };
    let records = match dns.txt(&format!("_smtp._tls.{domain}")).await {
        Ok(records) => records,
        Err(code) => {
            report.errors.push(format!("txt_lookup_failed: {code}"));
            return report;
        }
    };
    let rpt = versioned(&records, "TLSRPTv1");
    match rpt.as_slice() {
        [] => {}
        [record] => {
            report.published = true;
            report.record = Some(record.to_string());
            report.rua = txt_fields(record)
                .into_iter()
                .find(|(key, _)| key == "rua")
                .map(|(_, value)| value.split(',').map(|uri| uri.trim().to_string()).collect())
                .unwrap_or_default();
            if report.rua.is_empty() {
                report.errors.push("missing_rua".to_string());
            }
            for uri in report.rua.iter().filter(|uri| !supported_rua(uri)) {
                report.errors.push(format!("unsupported_rua_uri: {uri}"));
            }
        }
        _ => report.errors.push("multiple_tlsrpt_records".to_string()),
    }
    report
}

#[cfg(test)]
impl HttpsPolicyFetcher {
    pub(crate) fn for_test(port: u16, timeout: Duration, roots: Vec<reqwest::Certificate>) -> Self {
        Self {
            port,
            timeout,
            roots: Some(roots),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "mta_sts_tests.rs"]
pub(crate) mod tests;
