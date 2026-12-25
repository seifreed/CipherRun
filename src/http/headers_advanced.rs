// Advanced HTTP Security Headers Analysis
// HSTS, HPKP, Cookie flags, Date/Time, Banners, Reverse Proxy detection

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// HSTS (HTTP Strict Transport Security) detailed analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HstsAnalysis {
    pub enabled: bool,
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
    pub details: String,
    pub grade: Grade,
}

/// HPKP (HTTP Public Key Pinning) analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HpkpAnalysis {
    pub enabled: bool,
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub report_uri: Option<String>,
    pub pins: Vec<String>,
    pub backup_pins: Vec<String>,
    pub details: String,
}

/// Cookie security flags analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieAnalysis {
    pub cookies: Vec<CookieInfo>,
    pub secure_count: usize,
    pub httponly_count: usize,
    pub samesite_count: usize,
    pub insecure_count: usize,
    pub details: String,
    pub grade: Grade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieInfo {
    pub name: String,
    pub secure: bool,
    pub httponly: bool,
    pub samesite: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub expires: Option<String>,
}

/// HTTP Date/Time check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DateTimeCheck {
    pub server_date: Option<String>,
    pub skew_seconds: Option<i64>,
    /// `None` when the clock could not be compared (no or unparseable
    /// `Date` header): not measured, not "out of sync".
    pub synchronized: Option<bool>,
    pub details: String,
}

/// Application banner detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BannerDetection {
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub application: Option<String>,
    pub framework: Option<String>,
    pub version_exposed: bool,
    pub details: String,
    pub grade: Grade,
}

/// Reverse proxy detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverseProxyDetection {
    pub detected: bool,
    pub via_header: Option<String>,
    pub x_forwarded_for: bool,
    pub x_real_ip: bool,
    pub x_forwarded_proto: bool,
    pub proxy_type: Option<String>,
    pub details: String,
}

/// Security grade
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    pub fn as_str(&self) -> &'static str {
        match self {
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
        }
    }
}

/// Parse HSTS header
pub fn parse_hsts(headers: &HashMap<String, String>) -> HstsAnalysis {
    let hsts = header_value(headers, "strict-transport-security").map(first_field_value);
    if let Some(directive) = hsts.and_then(repeated_hsts_directive) {
        return HstsAnalysis {
            enabled: false,
            max_age: None,
            include_subdomains: false,
            preload: false,
            details: format!(
                "HSTS header ignored by browsers: the '{directive}' directive appears more than once (RFC 6797 §6.1)"
            ),
            grade: Grade::F,
        };
    }
    if let Some(hsts) = hsts {
        let mut max_age = None;
        let mut include_subdomains = false;
        let mut preload = false;

        // Parse directives
        for part in hsts.split(';') {
            let part = part.trim();
            if let Some(value) = directive_value(part, "max-age") {
                if let Ok(age) = value.parse::<u64>() {
                    max_age = Some(age);
                }
            } else if part.eq_ignore_ascii_case("includesubdomains") {
                include_subdomains = true;
            } else if part.eq_ignore_ascii_case("preload") {
                preload = true;
            }
        }

        let grade = grade_hsts(max_age, include_subdomains, preload);
        let details = format_hsts_details(max_age, include_subdomains, preload);

        HstsAnalysis {
            enabled: true,
            max_age,
            include_subdomains,
            preload,
            details,
            grade,
        }
    } else {
        HstsAnalysis {
            enabled: false,
            max_age: None,
            include_subdomains: false,
            preload: false,
            details: "HSTS not enabled - connections can be downgraded to HTTP".to_string(),
            grade: Grade::F,
        }
    }
}

/// First directive an HSTS value repeats, lowercased. RFC 6797 §6.1 lets
/// each directive appear only once, and a header that breaks this is not
/// valid STS syntax, so browsers (Chromium's `ParseHSTSHeader`) ignore the
/// whole header.
pub(crate) fn repeated_hsts_directive(value: &str) -> Option<String> {
    let mut seen = std::collections::HashSet::new();
    value
        .split(';')
        .map(|part| {
            part.split_once('=')
                .map_or(part, |(name, _)| name)
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|name| !name.is_empty())
        .find(|name| !seen.insert(name.clone()))
}

fn grade_hsts(max_age: Option<u64>, include_subdomains: bool, preload: bool) -> Grade {
    match max_age {
        // max-age=0 signals the browser to delete the HSTS policy (RFC 6797
        // §6.1.1): the host is no longer protected, so it must grade the same as
        // no HSTS at all rather than as a weak-but-present policy.
        None | Some(0) => Grade::F,
        Some(age) if age >= 31536000 && include_subdomains && preload => Grade::A,
        Some(age) if age >= 31536000 && include_subdomains => Grade::B,
        Some(age) if age >= 15768000 => Grade::C,
        Some(_) => Grade::D,
    }
}

fn format_hsts_details(max_age: Option<u64>, include_subdomains: bool, preload: bool) -> String {
    let mut parts = Vec::new();

    if let Some(age) = max_age {
        let days = age / 86400;
        parts.push(format!("max-age={} ({} days)", age, days));
    }

    if include_subdomains {
        parts.push("includeSubDomains".to_string());
    }

    if preload {
        parts.push("preload".to_string());
    }

    if parts.is_empty() {
        "HSTS enabled but misconfigured".to_string()
    } else {
        format!("HSTS: {}", parts.join("; "))
    }
}

/// Parse HPKP header (deprecated but still checked)
pub fn parse_hpkp(headers: &HashMap<String, String>) -> HpkpAnalysis {
    if let Some(hpkp) = header_value(headers, "public-key-pins")
        .or_else(|| header_value(headers, "public-key-pins-report-only"))
    {
        let mut max_age = None;
        let mut include_subdomains = false;
        let mut report_uri = None;
        let mut pins = Vec::new();
        let mut backup_pins = Vec::new();

        for part in hpkp.split(';') {
            let part = part.trim();
            if let Some(value) = directive_value(part, "max-age") {
                if let Ok(age) = value.parse::<u64>() {
                    max_age = Some(age);
                }
            } else if part.eq_ignore_ascii_case("includesubdomains") {
                include_subdomains = true;
            } else if let Some(value) = directive_value(part, "report-uri") {
                report_uri = Some(value.to_string());
            } else if let Some(value) = directive_value(part, "pin-sha256") {
                pins.push(value.to_string());
            }
        }

        // Separate backup pins (just informational)
        if pins.len() > 1 {
            backup_pins = pins.iter().skip(1).cloned().collect();
        }

        let details =
            "HPKP enabled (DEPRECATED - use Certificate Transparency instead)".to_string();

        HpkpAnalysis {
            enabled: true,
            max_age,
            include_subdomains,
            report_uri,
            pins: if pins.is_empty() {
                Vec::new()
            } else {
                pins.first().cloned().into_iter().collect()
            },
            backup_pins,
            details,
        }
    } else {
        HpkpAnalysis {
            enabled: false,
            max_age: None,
            include_subdomains: false,
            report_uri: None,
            pins: Vec::new(),
            backup_pins: Vec::new(),
            details: "HPKP not enabled (good - it's deprecated)".to_string(),
        }
    }
}

/// Parse Set-Cookie headers for security flags
pub fn parse_cookies(set_cookie_headers: &[String]) -> CookieAnalysis {
    let mut cookies = Vec::new();
    let mut secure_count = 0;
    let mut httponly_count = 0;
    let mut samesite_count = 0;
    let mut insecure_count = 0;

    for cookie_str in set_cookie_headers {
        let cookie = parse_single_cookie(cookie_str);

        if cookie.secure {
            secure_count += 1;
        }
        if cookie.httponly {
            httponly_count += 1;
        }
        if cookie.samesite.is_some() {
            samesite_count += 1;
        }
        if !cookie.secure || !cookie.httponly || cookie.samesite.is_none() {
            insecure_count += 1;
        }

        cookies.push(cookie);
    }

    let grade = if insecure_count == 0 && !cookies.is_empty() {
        Grade::A
    } else if insecure_count < cookies.len() / 2 {
        Grade::B
    } else if insecure_count < cookies.len() {
        Grade::C
    } else {
        Grade::F
    };

    let details = format!(
        "{} cookie(s): {} Secure, {} HttpOnly, {} SameSite, {} insecure",
        cookies.len(),
        secure_count,
        httponly_count,
        samesite_count,
        insecure_count
    );

    CookieAnalysis {
        cookies,
        secure_count,
        httponly_count,
        samesite_count,
        insecure_count,
        details,
        grade,
    }
}

/// Parse one `Set-Cookie` value the way browsers do (RFC 6265 §5.2 and
/// RFC 6265bis §5.6): each attribute name is the text before its first `=`,
/// matched case-insensitively; `Secure` and `HttpOnly` ignore any value
/// (`Secure=true` is Secure); a repeated attribute takes its last value.
pub(crate) fn parse_single_cookie(cookie_str: &str) -> CookieInfo {
    let mut parts = cookie_str.split(';');
    let name_value = parts.next().unwrap_or_default();
    // RFC 6265bis §5.6 step 3: without `=` the whole pair is the value and
    // the name is empty.
    let name = name_value
        .split_once('=')
        .map_or("", |(name, _)| name)
        .trim()
        .to_string();

    let mut cookie = CookieInfo {
        name,
        secure: false,
        httponly: false,
        samesite: None,
        domain: None,
        path: None,
        expires: None,
    };

    for part in parts {
        let (attribute, value) = part.split_once('=').unwrap_or((part, ""));
        let attribute = attribute.trim();
        let value = value.trim();
        if attribute.eq_ignore_ascii_case("Secure") {
            cookie.secure = true;
        } else if attribute.eq_ignore_ascii_case("HttpOnly") {
            cookie.httponly = true;
        } else if attribute.eq_ignore_ascii_case("SameSite") {
            // RFC 6265bis §5.6.7: an unrecognised value means the default
            // enforcement, and the last SameSite attribute wins.
            cookie.samesite = samesite_enforcement(value).map(str::to_string);
        } else if attribute.eq_ignore_ascii_case("Domain") {
            // RFC 6265 §5.2.3: an empty Domain is ignored, a leading dot dropped.
            let domain = value.strip_prefix('.').unwrap_or(value);
            if !domain.is_empty() {
                cookie.domain = Some(domain.to_ascii_lowercase());
            }
        } else if attribute.eq_ignore_ascii_case("Path") {
            // RFC 6265 §5.2.4: a Path not starting with `/` means the default path.
            cookie.path = value.starts_with('/').then(|| value.to_string());
        } else if attribute.eq_ignore_ascii_case("Expires") {
            cookie.expires = Some(value.to_string());
        }
    }

    cookie
}

/// RFC 6265bis §5.6.7 SameSite enforcement for a recognised value
/// (case-insensitive), as its canonical spelling.
fn samesite_enforcement(value: &str) -> Option<&'static str> {
    ["Strict", "Lax", "None"]
        .into_iter()
        .find(|known| value.eq_ignore_ascii_case(known))
}

/// Check HTTP Date/Time
///
/// A response served from a cache carries the origin's `Date` (when the
/// origin generated it) plus an `Age` header saying how long it has been
/// cached (RFC 9111 §5.1, §4.2.3), so the server clock is compared as
/// `Date + Age`: a CDN hit with `Age: 2600` is not a 43-minute clock skew.
pub fn check_datetime(headers: &HashMap<String, String>) -> DateTimeCheck {
    if let Some(date_str) = header_value(headers, "date") {
        // Parse HTTP date format
        if let Ok(server_time) = chrono::DateTime::parse_from_rfc2822(date_str) {
            let now = chrono::Utc::now();
            let age = header_value(headers, "age").and_then(parse_age);
            let skew = (server_time.timestamp() + age.unwrap_or(0) - now.timestamp()).abs();

            let synchronized = skew < 300; // Within 5 minutes

            let age_note = age.map_or_else(String::new, |age| {
                format!(", cached response Age: {age} seconds")
            });
            let details = if synchronized {
                format!("Server time synchronized (skew: {skew} seconds{age_note})")
            } else {
                format!(
                    "Server time NOT synchronized (skew: {} seconds, {} minutes{age_note})",
                    skew,
                    skew / 60
                )
            };

            return DateTimeCheck {
                server_date: Some(date_str.to_string()),
                skew_seconds: Some(skew),
                synchronized: Some(synchronized),
                details,
            };
        }
    }

    DateTimeCheck {
        server_date: None,
        skew_seconds: None,
        synchronized: None,
        details: "No Date header found".to_string(),
    }
}

/// Parse an `Age` header (RFC 9111 §5.1: delta-seconds, a non-negative
/// integer). Repeated fields joined with commas use the first value, as the
/// RFC directs; an invalid value is ignored and reported as `None`. Values
/// too large to represent are capped at 2^31, per RFC 9111 §1.2.2.
fn parse_age(value: &str) -> Option<i64> {
    let first = value
        .split_once(',')
        .map_or(value, |(first, _)| first)
        .trim();
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        tracing::debug!(event = "http.age_invalid", "invalid Age header ignored");
        return None;
    }
    Some(
        first
            .parse::<i64>()
            .map_or(MAX_DELTA_SECONDS, |age| age.min(MAX_DELTA_SECONDS)),
    )
}

/// RFC 9111 §1.2.2: delta-seconds that overflow are treated as 2^31.
const MAX_DELTA_SECONDS: i64 = 1 << 31;

/// Detect application banners
pub fn detect_banners(headers: &HashMap<String, String>) -> BannerDetection {
    let server = header_value(headers, "server").map(ToString::to_string);
    let powered_by = header_value(headers, "x-powered-by").map(ToString::to_string);
    let application = header_value(headers, "x-aspnet-version")
        .or_else(|| header_value(headers, "x-aspnetmvc-version"))
        .map(ToString::to_string);
    let framework = header_value(headers, "x-framework").map(ToString::to_string);

    let version_exposed = server.as_ref().is_some_and(|s| s.contains('/'))
        || powered_by.as_ref().is_some_and(|p| p.contains('/'))
        || application.is_some();

    let grade = if !version_exposed && server.is_none() && powered_by.is_none() {
        Grade::A
    } else if !version_exposed {
        Grade::B
    } else {
        Grade::F
    };

    let details = format!(
        "Server: {}, X-Powered-By: {}, Version exposed: {}",
        server.as_deref().unwrap_or("not disclosed"),
        powered_by.as_deref().unwrap_or("not disclosed"),
        version_exposed
    );

    BannerDetection {
        server,
        powered_by,
        application,
        framework,
        version_exposed,
        details,
        grade,
    }
}

/// Detect reverse proxy
pub fn detect_reverse_proxy(headers: &HashMap<String, String>) -> ReverseProxyDetection {
    let via_header = header_value(headers, "via").map(ToString::to_string);
    let x_forwarded_for = has_header(headers, "x-forwarded-for");
    let x_real_ip = has_header(headers, "x-real-ip");
    let x_forwarded_proto = has_header(headers, "x-forwarded-proto");

    let detected = via_header.is_some() || x_forwarded_for || x_real_ip || x_forwarded_proto;

    let proxy_type = if let Some(ref via) = via_header {
        let via_lower = via.to_ascii_lowercase();
        if via_lower.contains("nginx") {
            Some("nginx".to_string())
        } else if via_lower.contains("apache") {
            Some("Apache".to_string())
        } else if via_lower.contains("haproxy") {
            Some("HAProxy".to_string())
        } else if via_lower.contains("varnish") {
            Some("Varnish".to_string())
        } else {
            Some("Unknown".to_string())
        }
    } else if x_forwarded_for {
        Some("Generic reverse proxy".to_string())
    } else {
        None
    };

    let details = if detected {
        let mut parts = Vec::new();
        if let Some(ref via) = via_header {
            parts.push(format!("Via: {}", via));
        }
        if x_forwarded_for {
            parts.push("X-Forwarded-For".to_string());
        }
        if x_real_ip {
            parts.push("X-Real-IP".to_string());
        }
        if x_forwarded_proto {
            parts.push("X-Forwarded-Proto".to_string());
        }
        format!("Reverse proxy detected: {}", parts.join(", "))
    } else {
        "No reverse proxy detected".to_string()
    };

    ReverseProxyDetection {
        detected,
        via_header,
        x_forwarded_for,
        x_real_ip,
        x_forwarded_proto,
        proxy_type,
        details,
    }
}

fn header_value<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The first field value of a header whose repeated instances were joined
/// with commas. RFC 6797 §8.1: a UA processes only the first
/// Strict-Transport-Security header, so a duplicated header (an application
/// and its proxy both adding one) must be read as its first instance rather
/// than as one comma-mangled directive list.
pub(super) fn first_field_value(value: &str) -> &str {
    let mut quoted = false;
    for (index, ch) in value.char_indices() {
        match ch {
            '"' => quoted = !quoted,
            ',' if !quoted => return &value[..index],
            _ => {}
        }
    }
    value
}

fn has_header(headers: &HashMap<String, String>, name: &str) -> bool {
    header_value(headers, name).is_some()
}

pub(super) fn directive_value<'a>(part: &'a str, name: &str) -> Option<&'a str> {
    let (key, value) = part.split_once('=')?;
    if key.trim().eq_ignore_ascii_case(name) {
        // RFC 6797 (HSTS) and RFC 7469 (HPKP) permit quoted-string directive
        // values, e.g. `max-age="31536000"` or `pin-sha256="..."`. Strip the
        // surrounding quotes centrally so numeric and token values parse
        // regardless of quoting — previously only report-uri/pin-sha256 did this
        // ad hoc, leaving a quoted max-age unparsed and mis-graded.
        Some(value.trim().trim_matches('"'))
    } else {
        None
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn hsts_header(name: &str, value: &str) -> HashMap<String, String> {
        HashMap::from([(name.to_string(), value.to_string())])
    }

    #[test]
    fn test_parse_hsts_full() {
        let headers = hsts_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains; preload",
        );

        let hsts = parse_hsts(&headers);
        assert!(hsts.enabled);
        assert_eq!(hsts.max_age, Some(31536000));
        assert!(hsts.include_subdomains);
        assert!(hsts.preload);
        assert_eq!(hsts.grade, Grade::A);
    }

    #[test]
    fn test_parse_hsts_accepts_quoted_max_age() {
        // RFC 6797 permits a quoted-string directive value. A quoted max-age must
        // parse and grade like its unquoted equivalent, not be treated as missing.
        let headers = hsts_header(
            "strict-transport-security",
            "max-age=\"31536000\"; includeSubDomains; preload",
        );

        let hsts = parse_hsts(&headers);
        assert_eq!(hsts.max_age, Some(31536000));
        assert_eq!(hsts.grade, Grade::A);
    }

    #[test]
    fn hsts_with_a_repeated_directive_is_ignored_like_browsers_do() {
        let mut headers = HashMap::new();
        headers.insert(
            "strict-transport-security".to_string(),
            "max-age=31536000; includeSubDomains; MAX-AGE=600; ;".to_string(),
        );

        let hsts = parse_hsts(&headers);

        assert!(!hsts.enabled);
        assert_eq!(hsts.max_age, None);
        assert_eq!(hsts.grade, Grade::F);
        assert!(
            hsts.details
                .contains("'max-age' directive appears more than once")
        );
        assert_eq!(
            repeated_hsts_directive("preload; ; Preload"),
            Some("preload".to_string())
        );
        assert_eq!(
            repeated_hsts_directive("max-age=1; ; includeSubDomains"),
            None
        );
    }

    #[test]
    fn test_parse_hsts_max_age_zero_grades_f() {
        // max-age=0 deletes the HSTS policy (RFC 6797 §6.1.1): the host is not
        // protected and must not grade better than one with no HSTS at all.
        let headers = hsts_header("strict-transport-security", "max-age=0; includeSubDomains");

        let hsts = parse_hsts(&headers);
        assert_eq!(hsts.max_age, Some(0));
        assert_eq!(
            hsts.grade,
            Grade::F,
            "max-age=0 (HSTS disabled) must grade F, not D"
        );
    }

    #[test]
    fn test_parse_hsts_is_case_insensitive() {
        let headers = hsts_header(
            "Strict-Transport-Security",
            "Max-Age=31536000; IncludeSubDomains; Preload",
        );

        let hsts = parse_hsts(&headers);
        assert!(hsts.enabled);
        assert_eq!(hsts.max_age, Some(31536000));
        assert!(hsts.include_subdomains);
        assert!(hsts.preload);
        assert_eq!(hsts.grade, Grade::A);
    }

    #[test]
    fn test_parse_cookie_secure() {
        let cookies = vec!["session=abc123; Secure; HttpOnly; SameSite=Strict".to_string()];

        let analysis = parse_cookies(&cookies);
        assert_eq!(analysis.secure_count, 1);
        assert_eq!(analysis.httponly_count, 1);
        assert_eq!(analysis.samesite_count, 1);
        assert_eq!(analysis.insecure_count, 0);
    }

    #[test]
    fn test_parse_cookie_attributes_are_case_insensitive() {
        let cookies = vec![
            "session=abc123; secure; httponly; samesite=Lax; domain=example.com; path=/"
                .to_string(),
        ];

        let analysis = parse_cookies(&cookies);
        assert_eq!(analysis.secure_count, 1);
        assert_eq!(analysis.httponly_count, 1);
        assert_eq!(analysis.samesite_count, 1);
        assert_eq!(analysis.insecure_count, 0);
        assert_eq!(analysis.cookies[0].domain.as_deref(), Some("example.com"));
        assert_eq!(analysis.cookies[0].path.as_deref(), Some("/"));
    }

    #[test]
    fn cookie_attributes_follow_browser_parsing() {
        let cookies = vec![
            "id=1; Secure=true; HTTPONLY=yes; samesite=lax; SameSite=STRICT; Domain=.Example.COM; Path=/app; Path=/a; Expires=Wed, 21 Oct 2037 07:28:00 GMT".to_string(),
            "lonevalue; SameSite=Strict; samesite=Banana; Domain=; Path=relative; Max-Age=60; Partitioned; Priority=High".to_string(),
        ];

        let analysis = parse_cookies(&cookies);

        let first = &analysis.cookies[0];
        assert_eq!(first.name, "id");
        assert!(first.secure, "Secure ignores its value (RFC 6265 §5.2.5)");
        assert!(
            first.httponly,
            "HttpOnly ignores its value (RFC 6265 §5.2.6)"
        );
        assert_eq!(
            first.samesite.as_deref(),
            Some("Strict"),
            "last SameSite wins"
        );
        assert_eq!(first.domain.as_deref(), Some("example.com"));
        assert_eq!(first.path.as_deref(), Some("/a"));
        assert_eq!(
            first.expires.as_deref(),
            Some("Wed, 21 Oct 2037 07:28:00 GMT")
        );

        let second = &analysis.cookies[1];
        assert_eq!(second.name, "", "a pair without '=' has an empty name");
        assert_eq!(
            second.samesite, None,
            "a later unknown SameSite means the default"
        );
        assert_eq!(second.domain, None);
        assert_eq!(second.path, None);
        // Attributes CipherRun does not grade (Max-Age, Partitioned,
        // Priority) are ignored and set nothing.
        assert_eq!(second.expires, None);
        assert!(!second.secure && !second.httponly);
        assert_eq!(analysis.secure_count, 1);
        assert_eq!(analysis.samesite_count, 1);
    }

    #[test]
    fn test_parse_cookie_invalid_samesite_counts_as_insecure() {
        let cookies = vec!["session=abc123; Secure; HttpOnly; SameSite=Banana".to_string()];

        let analysis = parse_cookies(&cookies);

        assert_eq!(analysis.samesite_count, 0);
        assert_eq!(analysis.insecure_count, 1);
        assert_eq!(analysis.grade, Grade::F);
        assert_eq!(analysis.cookies[0].samesite, None);
    }

    #[test]
    fn test_detect_reverse_proxy() {
        let mut headers = HashMap::new();
        headers.insert("via".to_string(), "1.1 nginx".to_string());
        headers.insert("x-forwarded-for".to_string(), "192.168.1.1".to_string());

        let detection = detect_reverse_proxy(&headers);
        assert!(detection.detected);
        assert_eq!(detection.proxy_type, Some("nginx".to_string()));
    }

    #[test]
    fn test_detect_reverse_proxy_is_case_insensitive() {
        let mut headers = HashMap::new();
        headers.insert("Via".to_string(), "1.1 VARNISH".to_string());
        headers.insert("X-Forwarded-Proto".to_string(), "https".to_string());

        let detection = detect_reverse_proxy(&headers);
        assert!(detection.detected);
        assert!(detection.x_forwarded_proto);
        assert_eq!(detection.proxy_type, Some("Varnish".to_string()));
    }

    #[test]
    fn test_grade_labels_and_hsts_boundaries() {
        assert_eq!(Grade::A.as_str(), "A");
        assert_eq!(Grade::B.as_str(), "B");
        assert_eq!(Grade::C.as_str(), "C");
        assert_eq!(Grade::D.as_str(), "D");
        assert_eq!(Grade::F.as_str(), "F");

        for (header, expected) in [
            ("max-age=31536000; includeSubDomains", Grade::B),
            ("max-age=15768000", Grade::C),
            ("max-age=1", Grade::D),
            ("max-age=invalid", Grade::F),
        ] {
            assert_eq!(
                parse_hsts(&hsts_header("strict-transport-security", header)).grade,
                expected
            );
        }

        let preload = parse_hsts(&hsts_header(
            "strict-transport-security",
            "max-age=31536000; preload; ignored=directive",
        ));
        assert!(preload.preload);
    }

    #[test]
    fn test_parse_hpkp_report_only_with_backup_pins_and_missing_header() {
        let headers = hsts_header(
            "public-key-pins-report-only",
            "max-age=86400; includeSubDomains; pin-sha256=first; pin-sha256=backup; report-uri=\"https://example.test/report\"",
        );
        let analysis = parse_hpkp(&headers);
        assert!(analysis.enabled);
        assert_eq!(analysis.max_age, Some(86400));
        assert!(analysis.include_subdomains);
        assert_eq!(
            analysis.report_uri.as_deref(),
            Some("https://example.test/report")
        );
        assert_eq!(analysis.pins, ["first"]);
        assert_eq!(analysis.backup_pins, ["backup"]);

        let missing = parse_hpkp(&HashMap::new());
        assert!(!missing.enabled);
        assert!(missing.pins.is_empty());
        assert!(missing.details.contains("deprecated"));

        let no_pins = parse_hpkp(&hsts_header(
            "public-key-pins",
            "max-age=86400; includeSubDomains; ignored=directive",
        ));
        assert_eq!(no_pins.max_age, Some(86400));
        assert!(no_pins.pins.is_empty());

        let invalid_age = parse_hpkp(&hsts_header(
            "public-key-pins",
            "max-age=invalid; ignored=directive",
        ));
        assert!(invalid_age.max_age.is_none());
        assert!(invalid_age.pins.is_empty());
    }

    #[test]
    fn test_cookie_analysis_grades_mixed_and_empty_sets() {
        let mostly_secure = parse_cookies(&[
            "a=1; Secure; HttpOnly; SameSite=Lax".to_string(),
            "b=2; Secure; HttpOnly; SameSite=Strict".to_string(),
            "c=3".to_string(),
            "d=4; Secure; HttpOnly; SameSite=None".to_string(),
        ]);
        assert_eq!(mostly_secure.grade, Grade::B);
        assert_eq!(mostly_secure.insecure_count, 1);

        let half_secure = parse_cookies(&[
            "a=1; Secure; HttpOnly; SameSite=Lax".to_string(),
            "b=2".to_string(),
        ]);
        assert_eq!(half_secure.grade, Grade::C);

        let attributes = parse_single_cookie(
            "session=redacted; Domain=example.test; Path=/private; Expires=Wed, 21 Oct 2030 07:28:00 GMT",
        );
        assert_eq!(attributes.domain.as_deref(), Some("example.test"));
        assert_eq!(attributes.path.as_deref(), Some("/private"));
        assert!(attributes.expires.is_some());

        assert_eq!(parse_single_cookie("").name, "");

        let empty = parse_cookies(&[]);
        assert_eq!(empty.grade, Grade::F);
        assert!(empty.cookies.is_empty());
    }

    #[test]
    fn test_datetime_checks_valid_stale_invalid_and_missing_dates() {
        let recent = HashMap::from([("Date".to_string(), chrono::Utc::now().to_rfc2822())]);
        let synchronized = check_datetime(&recent);
        assert_eq!(synchronized.synchronized, Some(true));
        assert!(synchronized.skew_seconds.is_some_and(|skew| skew < 300));

        let stale = HashMap::from([(
            "date".to_string(),
            "Mon, 01 Jan 2001 00:00:00 +0000".to_string(),
        )]);
        let unsynchronized = check_datetime(&stale);
        assert_eq!(unsynchronized.synchronized, Some(false));
        assert!(unsynchronized.details.contains("NOT synchronized"));

        // A CDN cache hit: Date is the origin's generation time, Age how long
        // it has sat in the cache; together they match the local clock.
        let cached_at = chrono::Utc::now() - chrono::Duration::seconds(2604);
        let cached = HashMap::from([
            ("Date".to_string(), cached_at.to_rfc2822()),
            ("Age".to_string(), "2604".to_string()),
        ]);
        let cached_check = check_datetime(&cached);
        assert_eq!(
            cached_check.synchronized,
            Some(true),
            "{}",
            cached_check.details
        );
        assert!(cached_check.skew_seconds.is_some_and(|skew| skew < 300));
        assert!(cached_check.details.contains("Age: 2604"));

        // A stale Date with an Age too small to explain it is still skew.
        let stale_cached = HashMap::from([
            ("Date".to_string(), cached_at.to_rfc2822()),
            ("age".to_string(), "10".to_string()),
        ]);
        let stale_check = check_datetime(&stale_cached);
        assert_eq!(stale_check.synchronized, Some(false));
        assert!(stale_check.details.contains("NOT synchronized"));
        assert!(stale_check.details.contains("Age: 10"));

        // An invalid Age is ignored rather than trusted.
        let bogus_age = HashMap::from([
            ("Date".to_string(), cached_at.to_rfc2822()),
            ("Age".to_string(), "-2604".to_string()),
        ]);
        let bogus_check = check_datetime(&bogus_age);
        assert_eq!(bogus_check.synchronized, Some(false));
        assert!(!bogus_check.details.contains("Age"));

        let invalid = HashMap::from([("date".to_string(), "not a date".to_string())]);
        assert!(check_datetime(&invalid).server_date.is_none());
        assert_eq!(check_datetime(&invalid).synchronized, None);
        assert!(
            check_datetime(&HashMap::new())
                .details
                .contains("No Date header")
        );
    }

    #[test]
    fn test_parse_age_follows_rfc9111_delta_seconds() {
        assert_eq!(parse_age("2604"), Some(2604));
        assert_eq!(parse_age(" 60 , 120"), Some(60));
        assert_eq!(parse_age("0"), Some(0));
        assert_eq!(
            parse_age("99999999999999999999999"),
            Some(MAX_DELTA_SECONDS)
        );
        assert_eq!(parse_age("4294967296"), Some(MAX_DELTA_SECONDS));
        assert_eq!(parse_age("-5"), None);
        assert_eq!(parse_age("1.5"), None);
        assert_eq!(parse_age(""), None);
        assert_eq!(parse_age(", 60"), None);
    }

    #[test]
    fn test_banner_grades_disclosure_levels() {
        let hidden = detect_banners(&HashMap::new());
        assert_eq!(hidden.grade, Grade::A);
        assert!(!hidden.version_exposed);

        let generic = detect_banners(&HashMap::from([(
            "server".to_string(),
            "nginx".to_string(),
        )]));
        assert_eq!(generic.grade, Grade::B);

        let exposed = detect_banners(&HashMap::from([
            ("server".to_string(), "nginx/1.2".to_string()),
            ("x-aspnet-version".to_string(), "4.0".to_string()),
            ("x-framework".to_string(), "ASP.NET".to_string()),
        ]));
        assert_eq!(exposed.grade, Grade::F);
        assert!(exposed.version_exposed);
        assert_eq!(exposed.framework.as_deref(), Some("ASP.NET"));
    }

    #[test]
    fn test_banner_detects_versioned_powered_by_header() {
        let detection = detect_banners(&HashMap::from([(
            "x-powered-by".to_string(),
            "Express/4.18".to_string(),
        )]));

        assert_eq!(detection.grade, Grade::F);
        assert!(detection.version_exposed);
        assert_eq!(detection.powered_by.as_deref(), Some("Express/4.18"));
    }

    #[test]
    fn test_reverse_proxy_classification_handles_known_and_generic_headers() {
        for (via, expected) in [
            ("1.1 apache", "Apache"),
            ("1.1 haproxy", "HAProxy"),
            ("1.1 mystery", "Unknown"),
        ] {
            let detection =
                detect_reverse_proxy(&HashMap::from([("via".to_string(), via.to_string())]));
            assert_eq!(detection.proxy_type.as_deref(), Some(expected));
        }

        let forwarded = detect_reverse_proxy(&HashMap::from([(
            "x-forwarded-for".to_string(),
            "192.0.2.1".to_string(),
        )]));
        assert_eq!(
            forwarded.proxy_type.as_deref(),
            Some("Generic reverse proxy")
        );
        assert!(forwarded.details.contains("X-Forwarded-For"));
        assert!(!detect_reverse_proxy(&HashMap::new()).detected);

        let forwarded = detect_reverse_proxy(&HashMap::from([
            ("x-real-ip".to_string(), "192.0.2.1".to_string()),
            ("x-forwarded-proto".to_string(), "https".to_string()),
        ]));
        assert!(forwarded.details.contains("X-Real-IP"));
        assert!(forwarded.details.contains("X-Forwarded-Proto"));
    }

    #[test]
    fn test_parse_hsts_duplicated_header_uses_first_instance() {
        // Two Strict-Transport-Security headers arrive joined with ", ". The
        // browser applies only the first (RFC 6797 §8.1), which is valid here.
        let headers = hsts_header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains; preload, max-age=31536000",
        );

        let hsts = parse_hsts(&headers);
        assert_eq!(hsts.max_age, Some(31536000));
        assert!(hsts.include_subdomains);
        assert!(hsts.preload);
        assert_eq!(hsts.grade, Grade::A);

        let only_max_age = parse_hsts(&hsts_header(
            "strict-transport-security",
            "max-age=31536000, max-age=31536000",
        ));
        assert_eq!(only_max_age.max_age, Some(31536000));
    }

    #[test]
    fn test_first_field_value_ignores_commas_inside_quotes() {
        assert_eq!(first_field_value("a=\"x,y\"; b, c"), "a=\"x,y\"; b");
        assert_eq!(first_field_value("max-age=1"), "max-age=1");
    }

    #[test]
    fn test_parse_hsts_missing_header() {
        let headers = HashMap::new();
        let hsts = parse_hsts(&headers);
        assert!(!hsts.enabled);
        assert!(!hsts.include_subdomains);
        assert!(!hsts.preload);
        assert_eq!(hsts.grade, Grade::F);
        assert!(hsts.details.contains("HSTS not enabled"));
    }
}
