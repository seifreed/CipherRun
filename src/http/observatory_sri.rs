//! Observatory v2 `subresource-integrity` test
//! (mdn/mdn-http-observatory `src/analyzer/tests/subresource-integrity.js`).
//!
//! Every `<script src>` of the graded page is classed as same-origin (a
//! relative URL, or an `http(s)://` URL on the scanned host's registrable
//! domain) or external (another domain, or a protocol-relative `//host`
//! URL), and as loaded securely (`https://`, or relative on the HTTPS page)
//! or not. The worst finding wins, in Observatory's goodness order.

use super::html::PageTags;

const ALL_SECURE: (&str, i16) = ("sri-implemented-and-all-scripts-loaded-securely", 5);
const EXTERNAL_SECURE: (&str, i16) = ("sri-implemented-and-external-scripts-loaded-securely", 5);
const SRI_BUT_INSECURE: (&str, i16) = (
    "sri-implemented-but-external-scripts-not-loaded-securely",
    -20,
);
const NO_SRI_SECURE: (&str, i16) = (
    "sri-not-implemented-but-external-scripts-loaded-securely",
    -5,
);
const NO_SRI_INSECURE: (&str, i16) = (
    "sri-not-implemented-and-external-scripts-not-loaded-securely",
    -50,
);
const NOT_HTML: (&str, i16) = ("sri-not-implemented-response-not-html", 0);
const NO_SCRIPTS: (&str, i16) = ("sri-not-implemented-but-no-scripts-loaded", 0);
const SAME_ORIGIN_ONLY: (&str, i16) = (
    "sri-not-implemented-but-all-scripts-loaded-from-secure-origin",
    0,
);
/// Observatory's `goodness` list: a later entry is worse.
const GOODNESS: [(&str, i16); 6] = [
    ALL_SECURE,
    EXTERNAL_SECURE,
    SRI_BUT_INSECURE,
    NO_SRI_SECURE,
    NO_SRI_INSECURE,
    NOT_HTML,
];

/// Media types Observatory parses as HTML (`HTML_TYPES`).
pub(super) fn is_html_type(mime: &str) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml")
}

/// Media type of a `Content-Type` value as Observatory reads it: the text
/// before the first `;`, neither trimmed nor lowercased.
pub(super) fn media_type(content_type: Option<&str>) -> &str {
    content_type
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
}

/// `tldts`' registrable domain of a host (`None` for IP addresses).
fn registrable_domain(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    psl::domain_str(&host).map(str::to_string)
}

fn url_domain(src: &str) -> Option<String> {
    let url = url::Url::parse(src).ok()?;
    registrable_domain(url.host_str()?.trim_matches(['[', ']']))
}

fn rank(result: (&str, i16)) -> Option<usize> {
    GOODNESS.iter().position(|candidate| *candidate == result)
}

/// Observatory's `onlyIfWorse`.
fn only_if_worse(
    new: (&'static str, i16),
    current: Option<(&'static str, i16)>,
) -> (&'static str, i16) {
    match current {
        Some(current) if rank(new) <= rank(current) => current,
        _ => new,
    }
}

/// Result and modifier for the page `tags` of a response with
/// `content_type`, scanned as `site_host`.
pub(super) fn sri_result(
    content_type: Option<&str>,
    tags: &PageTags,
    site_host: &str,
) -> (&'static str, i16) {
    let mime = media_type(content_type);
    if !mime.is_empty() && !is_html_type(mime) {
        return NOT_HTML;
    }
    let site_domain = registrable_domain(site_host);
    let mut result: Option<(&'static str, i16)> = None;
    let mut foreign = false;
    for script in &tags.scripts {
        let Some(src) = script.get("src").filter(|src| !src.is_empty()) else {
            continue;
        };
        let integrity = script.get("integrity").is_some_and(|v| !v.is_empty());
        let relative_protocol =
            src.len() > 2 && src.starts_with("//") && !src[2..].starts_with('/');
        let full_url = src.starts_with("http://") || src.starts_with("https://");
        let relative_origin = !relative_protocol && !full_url;
        let same_domain = !full_url || url_domain(src) == site_domain;
        let secure_origin = relative_origin || (same_domain && !relative_protocol);
        let secure_scheme = relative_origin || src.starts_with("https://");
        if !secure_origin {
            foreign = true;
            let finding = match (integrity, secure_scheme) {
                (true, false) => Some(SRI_BUT_INSECURE),
                (false, true) => Some(NO_SRI_SECURE),
                (false, false) => Some(NO_SRI_INSECURE),
                (true, true) => None,
            };
            if let Some(finding) = finding {
                result = Some(only_if_worse(finding, result));
            }
        } else if integrity && secure_scheme && result.is_none() {
            result = Some(ALL_SECURE);
        }
    }
    match result {
        _ if tags.scripts.is_empty() => NO_SCRIPTS,
        Some(result) => result,
        None if foreign => EXTERNAL_SECURE,
        None => SAME_ORIGIN_ONLY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::html::collect_tags;

    fn sri(content_type: Option<&str>, html: &str) -> &'static str {
        sri_result(content_type, &collect_tags(html), "www.example.com").0
    }

    #[test]
    fn content_type_and_script_presence() {
        assert_eq!(
            sri(Some("application/json"), "<script src=//x.org/a.js>"),
            NOT_HTML.0
        );
        assert_eq!(sri(Some("Text/HTML"), ""), NOT_HTML.0);
        assert_eq!(sri(Some("text/html; charset=utf-8"), "<p>hi"), NO_SCRIPTS.0);
        assert_eq!(sri(None, "<script>inline()</script>"), SAME_ORIGIN_ONLY.0);
        assert_eq!(
            sri(Some(""), "<script src=''></script>"),
            SAME_ORIGIN_ONLY.0
        );
        assert_eq!(media_type(None), "");
        assert!(is_html_type("application/xhtml+xml"));
    }

    #[test]
    fn same_origin_scripts() {
        let html = "<script src=/a.js></script><script src=https://cdn.example.com/b.js>";
        assert_eq!(sri(None, html), SAME_ORIGIN_ONLY.0);
        let with_sri = "<script src=/a.js integrity=sha384-x></script><script src=/b.js>";
        assert_eq!(sri(None, with_sri), ALL_SECURE.0);
        // Observatory's regex is case-sensitive: an upper-case scheme is relative.
        assert_eq!(
            sri(None, "<script src=HTTPS://evil.test/a.js>"),
            SAME_ORIGIN_ONLY.0
        );
        // A same-domain http:// script is a secure origin (no finding).
        assert_eq!(
            sri(None, "<script src=http://static.example.com/a.js>"),
            SAME_ORIGIN_ONLY.0
        );
    }

    #[test]
    fn external_scripts_worst_wins() {
        let secure_sri = "<script src=https://cdn.test/a.js integrity=sha384-x></script>";
        assert_eq!(sri(None, secure_sri), EXTERNAL_SECURE.0);
        assert_eq!(
            sri(
                None,
                &format!("<script src=/a.js integrity=sha384-y>{secure_sri}")
            ),
            ALL_SECURE.0
        );
        let no_sri = "<script src=https://cdn.test/b.js></script>";
        assert_eq!(sri(None, &format!("{secure_sri}{no_sri}")), NO_SRI_SECURE.0);
        let protocol_relative_sri = "<script src=//cdn.test/c.js integrity=sha384-z></script>";
        assert_eq!(sri(None, protocol_relative_sri), SRI_BUT_INSECURE.0);
        // -20 ranks better than -5 in Observatory's goodness order.
        assert_eq!(
            sri(None, &format!("{no_sri}{protocol_relative_sri}")),
            NO_SRI_SECURE.0
        );
        let insecure = "<script src=http://cdn.test/d.js></script>";
        assert_eq!(sri(None, &format!("{insecure}{no_sri}")), NO_SRI_INSECURE.0);
        assert_eq!(sri(None, "<script src=//cdn.test/e.js>"), NO_SRI_INSECURE.0);
        // `///path` is relative, not protocol-relative.
        assert_eq!(sri(None, "<script src=///a.js>"), SAME_ORIGIN_ONLY.0);
        assert_eq!(sri(None, "<script src=//>"), SAME_ORIGIN_ONLY.0);
    }

    #[test]
    fn registrable_domains_of_hosts_and_urls() {
        assert_eq!(
            registrable_domain("WWW.Example.co.uk."),
            Some("example.co.uk".to_string())
        );
        assert_eq!(registrable_domain("192.0.2.1"), None);
        assert_eq!(url_domain("https://[2001:db8::1]/a.js"), None);
        assert_eq!(url_domain("https://"), None);
        assert_eq!(
            url_domain("https://a.example.org/x"),
            Some("example.org".to_string())
        );
        // An IP site and an IP script compare equal (both have no domain).
        assert_eq!(
            sri_result(
                None,
                &collect_tags("<script src=https://192.0.2.9/a.js>"),
                "192.0.2.1"
            ),
            SAME_ORIGIN_ONLY
        );
    }
}
