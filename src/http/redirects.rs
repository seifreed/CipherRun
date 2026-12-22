//! Redirect following for the HTTP security header check.
//!
//! Content headers (CSP, X-Frame-Options, Referrer-Policy, ...) are graded on
//! the page a browser finally renders, as securityheaders.com and Mozilla
//! Observatory do, so the header check follows up to [`MAX_REDIRECTS`]
//! redirects. Every hop is reported. A hop that is not followed carries the
//! reason, and grading falls back to the last response fetched.

use serde::{Deserialize, Serialize};

/// Most redirects followed (browsers allow about 20; curl and Observatory 10).
pub const MAX_REDIRECTS: usize = 10;

/// Longest `Location` kept in the report.
const MAX_REPORTED_LOCATION: usize = 512;

/// One redirect response seen while fetching the headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    /// Status of the redirect response (301, 302, 303, 307 or 308).
    pub status: u16,
    /// Redirect target, resolved against the request URL, without userinfo,
    /// query or fragment (they can carry tokens).
    pub location: String,
    /// Why this redirect was not followed; absent when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_followed: Option<RedirectStop>,
}

/// Why a redirect was not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectStop {
    /// More than [`MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// The target was already visited.
    Loop,
    /// The target is not `https` (headers are only checked over TLS).
    NotHttps,
    /// `Location` is not a valid URL.
    InvalidLocation,
    /// The target resolves to a private or local address and the scan does
    /// not allow private targets (`--allow-private`).
    PrivateAddress,
    /// The target could not be resolved or fetched.
    FetchFailed,
}

impl RedirectStop {
    /// Short human-readable reason.
    pub fn label(self) -> &'static str {
        match self {
            Self::TooManyRedirects => "too many redirects",
            Self::Loop => "redirect loop",
            Self::NotHttps => "not https",
            Self::InvalidLocation => "invalid Location",
            Self::PrivateAddress => "private address refused",
            Self::FetchFailed => "fetch failed",
        }
    }
}

impl RedirectHop {
    /// `302 -> https://www.example.com/` with the stop reason, if any.
    pub fn summary(&self) -> String {
        match self.not_followed {
            Some(stop) => format!(
                "{} -> {} (not followed: {})",
                self.status,
                self.location,
                stop.label()
            ),
            None => format!("{} -> {}", self.status, self.location),
        }
    }
}

/// Statuses a browser follows automatically.
pub fn is_followed_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// `location` resolved against `base` (RFC 9110 §10.2.2 allows relative
/// references), or `None` when it is not a valid URL.
pub fn resolve_location(base: &reqwest::Url, location: &str) -> Option<reqwest::Url> {
    base.join(location.trim()).ok()
}

/// `url` without userinfo, query and fragment, control characters removed,
/// capped in length: safe to print and store.
pub fn sanitize_url(url: &reqwest::Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    // Only fails for URLs that cannot carry credentials, which then have none.
    let _no_credentials = (clean.set_username(""), clean.set_password(None));
    sanitize_text(clean.as_str())
}

/// Raw `Location` text made safe to report (used when it is not a URL).
pub fn sanitize_text(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(MAX_REPORTED_LOCATION)
        .collect()
}

/// Key identifying a visited URL for loop detection (fragment ignored).
pub fn visit_key(url: &reqwest::Url) -> String {
    let mut key = url.clone();
    key.set_fragment(None);
    key.to_string()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> reqwest::Url {
        reqwest::Url::parse(text).unwrap()
    }

    #[test]
    fn followed_statuses_are_the_browser_ones() {
        for status in [301, 302, 303, 307, 308] {
            assert!(is_followed_status(status));
        }
        for status in [200, 300, 304, 305, 306] {
            assert!(!is_followed_status(status));
        }
    }

    #[test]
    fn relative_locations_resolve_against_the_request_url() {
        let base = url("https://example.com/a/b");
        assert_eq!(
            resolve_location(&base, "/login").unwrap().as_str(),
            "https://example.com/login"
        );
        assert_eq!(
            resolve_location(&base, " https://www.example.com/ ")
                .unwrap()
                .as_str(),
            "https://www.example.com/"
        );
        assert!(resolve_location(&base, "https://[::1").is_none());
    }

    #[test]
    fn reported_urls_drop_credentials_query_fragment_and_controls() {
        assert_eq!(
            sanitize_url(&url("https://user:pw@example.com/cb?token=secret#frag")),
            "https://example.com/cb"
        );
        assert_eq!(sanitize_text("bad\r\ninjected"), "badinjected");
        assert_eq!(sanitize_text(&"a".repeat(2000)).len(), 512);
    }

    #[test]
    fn loop_keys_ignore_the_fragment() {
        assert_eq!(
            visit_key(&url("https://example.com/#a")),
            visit_key(&url("https://example.com/#b"))
        );
    }

    #[test]
    fn hop_summaries_name_the_stop_reason() {
        let mut hop = RedirectHop {
            status: 301,
            location: "https://www.example.com/".to_string(),
            not_followed: None,
        };
        assert_eq!(hop.summary(), "301 -> https://www.example.com/");
        for (stop, label) in [
            (RedirectStop::TooManyRedirects, "too many redirects"),
            (RedirectStop::Loop, "redirect loop"),
            (RedirectStop::NotHttps, "not https"),
            (RedirectStop::InvalidLocation, "invalid Location"),
            (RedirectStop::PrivateAddress, "private address refused"),
            (RedirectStop::FetchFailed, "fetch failed"),
        ] {
            hop.not_followed = Some(stop);
            assert!(hop.summary().ends_with(&format!("(not followed: {label})")));
        }
        assert_eq!(
            serde_json::to_value(RedirectStop::PrivateAddress).unwrap(),
            "private_address"
        );
    }
}
