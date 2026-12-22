//! Cookie findings scored like Mozilla HTTP Observatory v2's `cookies` test
//! (mdn/mdn-http-observatory `src/analyzer/tests/cookies.js`).
//!
//! Observatory reports one result for all cookies, the most serious one, and
//! deducts its modifier. Each result maps to the severity whose deduction is
//! closest to that modifier: -5 LOW, -10 MEDIUM, -20 HIGH, -30/-40 CRITICAL.
//! [`cookie_test`] gives the result and its exact modifier, bonus included,
//! for the Observatory score in [`super::observatory`].

use super::headers::{HeaderIssue, IssueSeverity, IssueType};
use super::headers_advanced::{CookieInfo, parse_single_cookie};

/// Observatory v2 cookie results in its own `goodness` order, from least to
/// most serious; the most serious result seen is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CookieResult {
    /// `cookies-without-secure-flag-but-protected-by-hsts` (-5)
    WithoutSecureButHsts,
    /// `cookies-without-secure-flag` (-20)
    WithoutSecure,
    /// `cookies-session-without-secure-flag-but-protected-by-hsts` (-10)
    SessionWithoutSecureButHsts,
    /// `cookies-samesite-flag-invalid` (-20)
    SameSiteInvalid,
    /// `cookies-anticsrf-without-samesite-flag` (-20)
    AntiCsrfWithoutSameSite,
    /// `cookies-session-without-httponly-flag` (-30)
    SessionWithoutHttpOnly,
    /// `cookies-session-without-secure-flag` (-40)
    SessionWithoutSecure,
}

impl CookieResult {
    fn severity(self) -> IssueSeverity {
        match self {
            Self::WithoutSecureButHsts => IssueSeverity::Low,
            Self::SessionWithoutSecureButHsts => IssueSeverity::Medium,
            Self::WithoutSecure | Self::SameSiteInvalid | Self::AntiCsrfWithoutSameSite => {
                IssueSeverity::High
            }
            Self::SessionWithoutHttpOnly | Self::SessionWithoutSecure => IssueSeverity::Critical,
        }
    }

    fn modifier(self) -> i16 {
        match self {
            Self::WithoutSecureButHsts => -5,
            Self::SessionWithoutSecureButHsts => -10,
            Self::WithoutSecure | Self::SameSiteInvalid | Self::AntiCsrfWithoutSameSite => -20,
            Self::SessionWithoutHttpOnly => -30,
            Self::SessionWithoutSecure => -40,
        }
    }

    fn observatory_id(self) -> &'static str {
        match self {
            Self::WithoutSecureButHsts => "cookies-without-secure-flag-but-protected-by-hsts",
            Self::WithoutSecure => "cookies-without-secure-flag",
            Self::SessionWithoutSecureButHsts => {
                "cookies-session-without-secure-flag-but-protected-by-hsts"
            }
            Self::SameSiteInvalid => "cookies-samesite-flag-invalid",
            Self::AntiCsrfWithoutSameSite => "cookies-anticsrf-without-samesite-flag",
            Self::SessionWithoutHttpOnly => "cookies-session-without-httponly-flag",
            Self::SessionWithoutSecure => "cookies-session-without-secure-flag",
        }
    }

    fn description(self, cookie: &str) -> String {
        let what = match self {
            Self::WithoutSecureButHsts => {
                "is set without the Secure flag (HSTS keeps it off plain HTTP)"
            }
            Self::WithoutSecure => "is set without the Secure flag and no HSTS protects it",
            Self::SessionWithoutSecureButHsts => {
                "is a session cookie set without the Secure flag (HSTS keeps it off plain HTTP)"
            }
            Self::SameSiteInvalid => {
                "has an invalid SameSite value, or SameSite=None without Secure"
            }
            Self::AntiCsrfWithoutSameSite => "is an anti-CSRF token set without SameSite",
            Self::SessionWithoutHttpOnly => "is a session cookie set without HttpOnly",
            Self::SessionWithoutSecure => {
                "is a session cookie set without the Secure flag and no HSTS protects it"
            }
        };
        format!(
            "Cookie '{cookie}' {what} (Observatory: {})",
            self.observatory_id()
        )
    }

    fn recommendation(self) -> &'static str {
        match self {
            Self::SameSiteInvalid => {
                "Use SameSite=Strict or Lax, and add Secure to any SameSite=None cookie"
            }
            Self::AntiCsrfWithoutSameSite => "Set SameSite=Strict or Lax on anti-CSRF cookies",
            Self::SessionWithoutHttpOnly => "Set HttpOnly on session cookies",
            _ => "Set the Secure flag on every cookie",
        }
    }
}

/// Header findings for the `Set-Cookie` values a browser would store.
/// `hsts_protects` is Observatory's HSTS pass: a max-age of at least six
/// months, or a preloaded host.
pub fn cookie_findings(set_cookies: &[String], hsts_protects: bool) -> Vec<HeaderIssue> {
    let (mut findings, worst, jar) = evaluate(set_cookies, hsts_protects);
    let outcome = worst
        .as_ref()
        .map_or("pass", |(result, _)| result.observatory_id());
    #[rustfmt::skip]
    tracing::debug!(event_name = "http.headers.cookies.scored", cookies = jar.len(), outcome, "Cookie flags scored");

    match worst {
        Some((result, name)) => findings.push(HeaderIssue {
            header_name: "Set-Cookie".to_string(),
            severity: result.severity(),
            issue_type: if result == CookieResult::SameSiteInvalid {
                IssueType::Invalid
            } else {
                IssueType::Insecure
            },
            description: result.description(&name),
            recommendation: result.recommendation().to_string(),
            preload_status: None,
        }),
        None if jar.iter().any(|cookie| cookie.samesite.is_none()) => findings.push(HeaderIssue {
            header_name: "Set-Cookie".to_string(),
            severity: IssueSeverity::Info,
            issue_type: IssueType::Weak,
            description: "Some cookies are set without SameSite".to_string(),
            recommendation: "Set SameSite=Strict or Lax on every cookie".to_string(),
            preload_status: None,
        }),
        None => {}
    }
    findings
}

/// Observatory `cookies` test result id and score modifier, including the
/// +5 for Secure, HttpOnly-session and SameSite cookies.
pub fn cookie_test(set_cookies: &[String], hsts_protects: bool) -> (&'static str, i16) {
    let (_, worst, jar) = evaluate(set_cookies, hsts_protects);
    match worst {
        Some((result, _)) => (result.observatory_id(), result.modifier()),
        None if jar.is_empty() => ("cookies-not-found", 0),
        None if jar.iter().all(|cookie| cookie.samesite.is_some()) => {
            ("cookies-secure-with-httponly-sessions-and-samesite", 5)
        }
        None => ("cookies-secure-with-httponly-sessions", 0),
    }
}

/// Prefix findings, the most serious Observatory result (with the cookie
/// it came from) and the cookie jar a browser would keep.
type Evaluation = (
    Vec<HeaderIssue>,
    Option<(CookieResult, String)>,
    Vec<CookieInfo>,
);

fn evaluate(set_cookies: &[String], hsts_protects: bool) -> Evaluation {
    let mut findings = Vec::new();
    let mut worst: Option<(CookieResult, String)> = None;
    let mut raise = |result: CookieResult, name: &str| {
        if worst.as_ref().is_none_or(|(current, _)| result > *current) {
            worst = Some((result, name.to_string()));
        }
    };

    let mut jar: Vec<CookieInfo> = Vec::new();
    for raw in set_cookies {
        let cookie = parse_single_cookie(raw);
        if has_invalid_samesite(raw) {
            raise(CookieResult::SameSiteInvalid, &cookie.name);
        }
        if let Some(rule) = prefix_violation(&cookie) {
            findings.push(prefix_issue(&cookie.name, rule));
            continue;
        }
        // Observatory drops nameless cookies and Heroku's affinity cookie;
        // a later cookie with the same name replaces the stored one.
        if cookie.name.is_empty() || cookie.name == "heroku-session-affinity" {
            continue;
        }
        jar.retain(|stored| stored.name != cookie.name);
        jar.push(cookie);
    }

    for cookie in &jar {
        let lower = cookie.name.to_ascii_lowercase();
        let session = lower.contains("login") || lower.contains("sess");
        let anti_csrf = lower.contains("csrf");
        let samesite_none = cookie
            .samesite
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("None"));
        if !cookie.secure && samesite_none {
            raise(CookieResult::SameSiteInvalid, &cookie.name);
        }
        if !cookie.secure {
            raise(
                match (session, hsts_protects) {
                    (true, true) => CookieResult::SessionWithoutSecureButHsts,
                    (true, false) => CookieResult::SessionWithoutSecure,
                    (false, true) => CookieResult::WithoutSecureButHsts,
                    (false, false) => CookieResult::WithoutSecure,
                },
                &cookie.name,
            );
        }
        if anti_csrf && cookie.samesite.is_none() {
            raise(CookieResult::AntiCsrfWithoutSameSite, &cookie.name);
        }
        if session && !cookie.httponly {
            raise(CookieResult::SessionWithoutHttpOnly, &cookie.name);
        }
    }

    (findings, worst, jar)
}

/// Observatory's raw-header check: a `SameSite` attribute whose value is
/// missing or not `Strict`, `Lax` or `None` (case-insensitive).
fn has_invalid_samesite(raw: &str) -> bool {
    raw.split(';').skip(1).any(|part| {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        name.trim().eq_ignore_ascii_case("SameSite")
            && !["lax", "strict", "none"]
                .iter()
                .any(|known| value.trim().eq_ignore_ascii_case(known))
    })
}

/// The cookie-prefix rule a cookie breaks (RFC 6265bis §4.1.3); browsers
/// refuse to store such a cookie.
fn prefix_violation(cookie: &CookieInfo) -> Option<&'static str> {
    if cookie.name.starts_with("__Host-")
        && (!cookie.secure || cookie.domain.is_some() || cookie.path.as_deref() != Some("/"))
    {
        Some("__Host- cookies need Secure, Path=/ and no Domain")
    } else if cookie.name.starts_with("__Secure-") && !cookie.secure {
        Some("__Secure- cookies need Secure")
    } else {
        None
    }
}

fn prefix_issue(name: &str, rule: &str) -> HeaderIssue {
    HeaderIssue {
        header_name: "Set-Cookie".to_string(),
        severity: IssueSeverity::Info,
        issue_type: IssueType::Invalid,
        description: format!("Cookie '{name}' breaks its prefix rule ({rule}); browsers reject it"),
        recommendation: "Fix the cookie attributes or drop the prefix".to_string(),
        preload_status: None,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn findings(cookies: &[&str], hsts: bool) -> Vec<HeaderIssue> {
        let cookies: Vec<String> = cookies.iter().map(|c| c.to_string()).collect();
        cookie_findings(&cookies, hsts)
    }

    fn single(cookies: &[&str], hsts: bool) -> HeaderIssue {
        let mut issues = findings(cookies, hsts);
        assert_eq!(issues.len(), 1, "{issues:?}");
        issues.remove(0)
    }

    #[test]
    fn no_cookies_and_fully_flagged_cookies_have_no_findings() {
        assert!(findings(&[], false).is_empty());
        assert!(
            findings(
                &[
                    "sessionid=1; Secure; HttpOnly; SameSite=Lax",
                    "pref=x; Secure; SameSite=Strict"
                ],
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn missing_samesite_alone_is_informational() {
        let issue = single(&["pref=x; Secure"], false);
        assert_eq!(issue.severity, IssueSeverity::Info);
        assert_eq!(issue.issue_type, IssueType::Weak);
    }

    #[test]
    fn each_observatory_result_maps_to_its_severity() {
        let cases: [(&[&str], bool, IssueSeverity, &str); 8] = [
            (
                &["pref=x; SameSite=Lax"],
                true,
                IssueSeverity::Low,
                "cookies-without-secure-flag-but-protected-by-hsts",
            ),
            (
                &["pref=x; SameSite=Lax"],
                false,
                IssueSeverity::High,
                "cookies-without-secure-flag",
            ),
            (
                &["sess=x; HttpOnly"],
                true,
                IssueSeverity::Medium,
                "cookies-session-without-secure-flag-but-protected-by-hsts",
            ),
            (
                &["pref=x; Secure; SameSite=Banana"],
                false,
                IssueSeverity::High,
                "cookies-samesite-flag-invalid",
            ),
            (
                &["pref=x; SameSite=None"],
                true,
                IssueSeverity::High,
                "cookies-samesite-flag-invalid",
            ),
            (
                &["csrftoken=x; Secure"],
                false,
                IssueSeverity::High,
                "cookies-anticsrf-without-samesite-flag",
            ),
            (
                &["LoginState=x; Secure; SameSite=Lax"],
                false,
                IssueSeverity::Critical,
                "cookies-session-without-httponly-flag",
            ),
            (
                &["PHPSESSID=x; HttpOnly"],
                false,
                IssueSeverity::Critical,
                "cookies-session-without-secure-flag",
            ),
        ];
        for (cookies, hsts, severity, id) in cases {
            let issue = single(cookies, hsts);
            assert_eq!(issue.severity, severity, "{cookies:?}");
            assert!(
                issue.description.contains(id),
                "{cookies:?}: {}",
                issue.description
            );
            assert_eq!(issue.header_name, "Set-Cookie");
        }
    }

    #[test]
    fn the_most_serious_result_wins_and_names_its_cookie() {
        let issue = single(
            &[
                "pref=x; SameSite=Lax",
                "sid_sess=x; Secure",
                "other=x; SameSite=Lax",
            ],
            false,
        );
        assert_eq!(issue.severity, IssueSeverity::Critical);
        assert!(issue.description.contains("'sid_sess'"));
        assert_eq!(issue.issue_type, IssueType::Insecure);
        assert!(issue.recommendation.contains("HttpOnly"));
    }

    #[test]
    fn samesite_invalid_is_reported_as_invalid() {
        let issue = single(&["pref=x; Secure; SameSite"], false);
        assert_eq!(issue.issue_type, IssueType::Invalid);
        assert!(issue.recommendation.contains("SameSite=None"));
        let issue = single(&["csrf=x; Secure"], false);
        assert!(issue.recommendation.contains("anti-CSRF"));
        let issue = single(&["pref=x"], false);
        assert!(issue.recommendation.contains("Secure flag"));
    }

    #[test]
    fn later_cookie_replaces_earlier_and_ignored_names_are_skipped() {
        assert!(
            findings(
                &[
                    "sessionid=1",
                    "sessionid=2; Secure; HttpOnly; SameSite=Lax",
                    "heroku-session-affinity=x",
                    "nameless",
                ],
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn prefix_violations_are_rejected_cookies() {
        let issues = findings(
            &[
                "__Host-a=1; Secure; Path=/; Domain=example.com",
                "__Host-b=1; Path=/",
                "__Host-c=1; Secure; Path=/app",
                "__Secure-d=1; HttpOnly",
                "__Host-ok=1; Secure; Path=/; SameSite=Lax",
                "__Secure-ok=1; Secure; SameSite=Lax",
            ],
            false,
        );
        assert_eq!(issues.len(), 4, "{issues:?}");
        assert!(
            issues
                .iter()
                .all(|issue| issue.severity == IssueSeverity::Info
                    && issue.issue_type == IssueType::Invalid
                    && issue.description.contains("browsers reject it"))
        );
        assert!(
            issues[3]
                .description
                .contains("__Secure- cookies need Secure")
        );
    }
}
