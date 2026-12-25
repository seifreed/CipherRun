//! HTTP security-header score and grade computed like Mozilla HTTP
//! Observatory v2 (mdn/mdn-http-observatory `src/grader/charts.js`,
//! `src/scanner/index.js` and `src/analyzer/tests/*.js`).
//!
//! Each Observatory test reports one result with a fixed modifier. The score
//! starts at 100 and takes every penalty; bonuses count only when the
//! penalty-only score is at least 90. The grade comes from Observatory's
//! chart (A+ at 100 or more, A from 90, A- from 85 ... D- from 25, F below).
//!
//! The graded response's HTML body (read up to a size cap) feeds the
//! `subresource-integrity` test and, when it is served as HTML, the page's
//! `<meta http-equiv="Content-Security-Policy">` policies (combined with the
//! header's; a policy made only of directives a `<meta>` cannot set counts as
//! no policy) and its last `<meta name="referrer">` (which wins over the
//! `Referrer-Policy` header), as Observatory's retriever does. The body is not
//! read through a `--proxy` tunnel (`--sni-name` or SOCKS), where the page
//! counts as empty, and registrable domains come from the full Public Suffix
//! List (Observatory's `tldts` skips its private section).
//!
//! The `redirection` test comes from the plain-HTTP request to port 80 (see
//! [`super::redirection`]); it is left out when that request was not made.
//!
//! The CORS test grades a separate preflight, as Observatory's retriever
//! sends it: `OPTIONS` to the final URL with `Origin:` [`CORS_ORIGIN`] and
//! `Access-Control-Request-Method: GET`. Echoing that origin together with
//! `Access-Control-Allow-Credentials: true` is universal access (-50); a
//! failed or non-2xx preflight is no CORS. The live Observatory never reports
//! universal access: `cors.js` reads the `Origin` it sent from
//! `response.request.headers`, which axios's Node request object lacks, so
//! reflecting sites get restricted access there. CipherRun follows the test
//! as written (and as Observatory's own unit test expects).
//! Observatory v2 no longer reads `crossdomain.xml` or
//! `clientaccesspolicy.xml`, so neither is fetched.

use super::hsts_preload::{PreloadState, PreloadStatus};
use super::html::{PageTags, collect_tags};
use super::observatory_sri::{is_html_type, media_type, sri_result};
use super::tester::SecurityGrade;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// One Observatory test and the result it reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservatoryTest {
    /// Observatory test name, e.g. `content-security-policy`.
    pub test: String,
    /// Observatory result id, e.g. `csp-not-implemented`.
    pub result: String,
    /// Score modifier Observatory gives that result.
    pub modifier: i16,
}

/// Observatory score (can exceed 100 with bonuses), grade and per-test results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservatoryScore {
    pub score: u8,
    pub grade: SecurityGrade,
    pub tests: Vec<ObservatoryTest>,
}

/// Observatory's `MINIMUM_SCORE_FOR_EXTRA_CREDIT`.
const MINIMUM_SCORE_FOR_EXTRA_CREDIT: i16 = 90;
/// Observatory's HSTS `SIX_MONTHS` (180 days).
const SIX_MONTHS: u64 = 15_552_000;

const DANGEROUSLY_BROAD: [&str; 8] = [
    "ftp:",
    "http:",
    "https:",
    "*",
    "http://*",
    "http://*.*",
    "https://*",
    "https://*.*",
];
const NONCES_HASHES: [&str; 4] = ["'sha256-", "'sha384-", "'sha512-", "'nonce-"];
/// Observatory's `DUPLICATE_WARNINGS_KEY`: the parser adds it to a policy
/// that repeats `report-uri` or `report-to`.
const DUPLICATE_WARNINGS_KEY: &str = "_observatory_duplicate_key_warnings";

/// Observatory's `retriever.corsOrigin`, sent as `Origin` in the preflight.
pub const CORS_ORIGIN: &str = "https://http-observatory.security.mozilla.org";

/// The graded page: its body as text (`None` when it was not read), the
/// host name the scan addressed (Observatory's `site.hostname`) and whether
/// the scanned host's certificate verified (Observatory's `response.verified`).
pub struct Page<'a> {
    pub body: Option<&'a str>,
    pub site_host: &'a str,
    pub certificate_verified: bool,
}

/// Score the graded response headers and `page`. `cookies` and `cors`
/// are the `cookies` and [`cors_result`] test results and modifiers,
/// `redirection` the `redirection` one (`None` when not measured); `preload`
/// the opt-in `--hsts-preload` lookup.
pub fn score(
    headers: &HashMap<String, String>,
    cookies: (&'static str, i16),
    cors: (&'static str, i16),
    redirection: Option<(&'static str, i16)>,
    preload: Option<&PreloadStatus>,
    page: &Page<'_>,
) -> ObservatoryScore {
    let content_type = header(headers, "content-type");
    let tags = collect_tags(page.body.unwrap_or_default());
    // Observatory reads `<meta>` policies only from a non-empty HTML page.
    let html = is_html_type(media_type(content_type)) && page.body.is_some_and(|b| !b.is_empty());
    let empty = PageTags::default();
    let metas = if html { &tags } else { &empty };
    let csp = parse_csp(headers, metas);
    let mut results: Vec<(&str, (&'static str, i16))> = vec![
        ("content-security-policy", csp_result(headers, &csp)),
        ("cookies", cookies),
        ("cross-origin-resource-sharing", cors),
        ("referrer-policy", referrer_result(headers, metas)),
        (
            "strict-transport-security",
            hsts_result(headers, preload, page.certificate_verified),
        ),
        ("x-content-type-options", xcto_result(headers)),
        (
            "subresource-integrity",
            sri_result(content_type, &tags, page.site_host),
        ),
        ("x-frame-options", xfo_result(headers, &csp)),
        ("cross-origin-resource-policy", corp_result(headers)),
        ("cross-origin-opener-policy", coop_result(headers)),
        ("cross-origin-embedder-policy", coep_result(headers)),
    ];
    results.extend(redirection.map(|result| ("redirection", result)));
    let penalties: i16 = results.iter().map(|(_, (_, m))| (*m).min(0)).sum();
    let all: i16 = results.iter().map(|(_, (_, m))| *m).sum();
    let raw = if 100 + penalties >= MINIMUM_SCORE_FOR_EXTRA_CREDIT {
        100 + all
    } else {
        100 + penalties
    };
    let score = u8::try_from(raw.max(0)).unwrap_or(u8::MAX);
    let tests = results
        .iter()
        .map(|(test, (result, modifier))| ObservatoryTest {
            test: (*test).to_string(),
            result: (*result).to_string(),
            modifier: *modifier,
        })
        .collect();
    #[rustfmt::skip]
    tracing::debug!(event_name = "http.headers.observatory.scored", score, "HTTP headers scored like Mozilla Observatory v2");
    ObservatoryScore {
        score,
        grade: grade_for_score(score),
        tests,
    }
}

/// Observatory's `GRADE_CHART`: the score rounded down to a multiple of 5.
pub fn grade_for_score(score: u8) -> SecurityGrade {
    match score {
        100.. => SecurityGrade::APlus,
        90..=99 => SecurityGrade::A,
        85..=89 => SecurityGrade::AMinus,
        80..=84 => SecurityGrade::BPlus,
        70..=79 => SecurityGrade::B,
        65..=69 => SecurityGrade::BMinus,
        60..=64 => SecurityGrade::CPlus,
        50..=59 => SecurityGrade::C,
        45..=49 => SecurityGrade::CMinus,
        40..=44 => SecurityGrade::DPlus,
        30..=39 => SecurityGrade::D,
        25..=29 => SecurityGrade::DMinus,
        _ => SecurityGrade::F,
    }
}

fn header<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// The header value, trimmed and lowercased. A repeated header arrives
/// comma-joined (`DENY, DENY`), as Node joins it for Observatory, whose
/// `getFirstHttpHeader` therefore sees the joined value and calls it invalid.
fn trimmed_value(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    header(headers, name).map(|value| value.trim().to_ascii_lowercase())
}

type Csp = BTreeMap<String, BTreeSet<String>>;

/// Observatory's view of the page's policies.
enum ParsedCsp {
    /// The header and `<meta>` policies together fail Observatory's parser.
    Invalid,
    /// Neither the header nor the `<meta>` tags set a usable directive.
    None,
    /// The header and `<meta>` policies combined.
    Policy(Csp),
}

/// Split policy lists on `,` (RFC 9110 §5.3, CSP3 §2.2).
fn split_policies<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    values
        .flat_map(|value| value.split(',').map(str::trim))
        .collect()
}

/// The `Content-Security-Policy` header and `<meta http-equiv>` policies,
/// combined as Observatory does. `<meta>` cannot set `frame-ancestors`,
/// `report-uri` or `sandbox`, so a page whose only policy sets those has no
/// policy (yet the combined policy still holds them).
fn parse_csp(headers: &HashMap<String, String>, tags: &PageTags) -> ParsedCsp {
    let http = split_policies(header(headers, "content-security-policy").into_iter());
    let meta = split_policies(tags.metas.iter().filter_map(|meta| {
        let equiv = meta.get("http-equiv")?.trim().to_ascii_lowercase();
        let content = meta.get("content").filter(|c| !c.is_empty())?;
        (equiv == "content-security-policy").then_some(content.as_str())
    }));
    let all: Vec<&str> = http.iter().chain(&meta).copied().collect();
    let Ok(combined) = parse_policies(&all) else {
        return ParsedCsp::Invalid;
    };
    let http_only = parse_policies(&http).unwrap_or_default();
    let mut meta_only = parse_policies(&meta).unwrap_or_default();
    for directive in ["frame-ancestors", "report-uri", "sandbox"] {
        meta_only.remove(directive);
    }
    if http_only.is_empty() && meta_only.is_empty() {
        ParsedCsp::None
    } else {
        ParsedCsp::Policy(combined)
    }
}

/// Several policies combine by keeping, per directive, the sources every
/// policy allows; a directive the first policy lacks allows `'none'`.
fn parse_policies(policies: &[&str]) -> Result<Csp, ()> {
    let mut combined: Csp = BTreeMap::new();
    for (index, policy) in policies.iter().enumerate() {
        for (directive, sources) in parse_policy(policy)? {
            let merged = match combined.remove(&directive) {
                Some(existing) => intersect_or_none(&existing, &sources),
                None if index == 0 => sources,
                None => BTreeSet::from(["'none'".to_string()]),
            };
            combined.insert(directive, merged);
        }
    }
    Ok(combined)
}

fn intersect_or_none(left: &BTreeSet<String>, right: &BTreeSet<String>) -> BTreeSet<String> {
    let both: BTreeSet<String> = left.intersection(right).cloned().collect();
    if both.is_empty() {
        BTreeSet::from(["'none'".to_string()])
    } else {
        both
    }
}

/// One policy: shorter than `img-src` or a repeated directive (other than
/// `report-uri`/`report-to`, which only add [`DUPLICATE_WARNINGS_KEY`]) is
/// invalid.
fn parse_policy(policy: &str) -> Result<Csp, ()> {
    if policy.len() < "img-src".len() - 1 {
        return Err(());
    }
    let mut csp = BTreeMap::new();
    for entry in policy.split(';') {
        let mut tokens = entry.split_whitespace();
        let Some(directive) = tokens.next() else {
            continue;
        };
        let directive = directive.to_ascii_lowercase();
        let mut sources: BTreeSet<String> = tokens.map(str::to_lowercase).collect();
        if sources.is_empty() && directive.ends_with("-src") {
            sources.insert("'none'".to_string());
        }
        if csp.contains_key(&directive) {
            if !matches!(directive.as_str(), "report-uri" | "report-to") {
                return Err(());
            }
            csp.insert(DUPLICATE_WARNINGS_KEY.to_string(), BTreeSet::new());
            continue;
        }
        csp.insert(directive, sources);
    }
    Ok(csp)
}

fn any_broad(sources: &BTreeSet<String>) -> bool {
    sources
        .iter()
        .any(|s| DANGEROUSLY_BROAD.contains(&s.as_str()))
}

fn any_broad_or_inline(sources: &BTreeSet<String>) -> bool {
    any_broad(sources) || sources.contains("'unsafe-inline'") || sources.contains("data:")
}

fn has_nonce_or_hash(sources: &BTreeSet<String>) -> bool {
    sources
        .iter()
        .any(|s| NONCES_HASHES.iter().any(|prefix| s.starts_with(prefix)))
}

fn is_insecure_scheme(source: &str) -> bool {
    source.starts_with("http:") || source.starts_with("ftp:")
}

fn effective(csp: &Csp, directive: &str) -> BTreeSet<String> {
    csp.get(directive)
        .or_else(|| csp.get("default-src"))
        .cloned()
        .unwrap_or_else(|| BTreeSet::from(["*".to_string()]))
}

fn csp_result(headers: &HashMap<String, String>, csp: &ParsedCsp) -> (&'static str, i16) {
    let csp = match csp {
        ParsedCsp::Invalid => return ("csp-header-invalid", -25),
        ParsedCsp::Policy(csp) => csp,
        ParsedCsp::None if header(headers, "content-security-policy-report-only").is_some() => {
            return ("csp-not-implemented-but-reporting-enabled", -25);
        }
        _ => return ("csp-not-implemented", -25),
    };
    let mut script_src = effective(csp, "script-src");
    let mut style_src = effective(csp, "style-src");
    let object_src = effective(csp, "object-src");
    for sources in [&mut script_src, &mut style_src] {
        if has_nonce_or_hash(sources) {
            sources.remove("'unsafe-inline'");
        }
    }
    let mut invalid = false;
    if has_nonce_or_hash(&script_src) && script_src.contains("'strict-dynamic'") {
        script_src.retain(|s| {
            !(DANGEROUSLY_BROAD.iter().any(|b| s.starts_with(b))
                || s == "'self'"
                || s == "'unsafe-inline'")
        });
    } else if script_src.contains("'strict-dynamic'") {
        invalid = true;
    }
    let active_insecure = csp
        .iter()
        .filter(|(d, _)| !matches!(d.as_str(), "img-src" | "media-src" | "script-src"))
        .flat_map(|(_, sources)| sources)
        .chain(&script_src)
        .any(|s| is_insecure_scheme(s));
    let passive_insecure = ["img-src", "media-src"].iter().any(|d| {
        csp.get(*d)
            .or_else(|| csp.get("default-src"))
            .is_some_and(|sources| sources.iter().any(|s| is_insecure_scheme(s)))
    });
    let default_none = csp
        .get("default-src")
        .is_some_and(|d| d.len() == 1 && d.contains("'none'"));
    let result = if invalid {
        ("csp-header-invalid", -25)
    } else if any_broad_or_inline(&script_src) || any_broad(&object_src) {
        ("csp-implemented-with-unsafe-inline", -20)
    } else if active_insecure {
        ("csp-implemented-with-insecure-scheme", -20)
    } else if script_src.contains("'unsafe-eval'") || style_src.contains("'unsafe-eval'") {
        ("csp-implemented-with-unsafe-eval", -10)
    } else if passive_insecure {
        (
            "csp-implemented-with-insecure-scheme-in-passive-content-only",
            -10,
        )
    } else if any_broad_or_inline(&style_src) {
        ("csp-implemented-with-unsafe-inline-in-style-src-only", 0)
    } else if default_none {
        ("csp-implemented-with-no-unsafe-default-src-none", 10)
    } else {
        ("csp-implemented-with-no-unsafe", 5)
    };
    // A passing policy that repeats `report-uri`/`report-to` loses its
    // result (and bonus), as in Observatory's `csp.js`.
    let passes = matches!(
        result.0,
        "csp-implemented-with-no-unsafe"
            | "csp-implemented-with-no-unsafe-default-src-none"
            | "csp-implemented-with-unsafe-inline-in-style-src-only"
            | "csp-implemented-with-insecure-scheme-in-passive-content-only"
    );
    if passes && csp.contains_key(DUPLICATE_WARNINGS_KEY) {
        ("csp-implemented-but-duplicate-directives", 0)
    } else {
        result
    }
}

/// Without an `Origin` request only public (`*`) and restricted access can
/// be told apart; both score 0.
/// Observatory's `cross-origin-resource-sharing` test on the preflight
/// response headers (`None` when the preflight failed): `*` is public
/// access; the exact [`CORS_ORIGIN`] echoed with credentials allowed is
/// universal access; any other value is restricted access.
pub fn cors_result(preflight: Option<&HashMap<String, String>>) -> (&'static str, i16) {
    let Some(acao) = preflight.and_then(|headers| header(headers, "access-control-allow-origin"))
    else {
        return ("cross-origin-resource-sharing-not-implemented", 0);
    };
    let credentials = preflight
        .and_then(|headers| header(headers, "access-control-allow-credentials"))
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
    if acao.trim() == "*" {
        (
            "cross-origin-resource-sharing-implemented-with-public-access",
            0,
        )
    } else if acao == CORS_ORIGIN && credentials {
        (
            "cross-origin-resource-sharing-implemented-with-universal-access",
            -50,
        )
    } else {
        (
            "cross-origin-resource-sharing-implemented-with-restricted-access",
            0,
        )
    }
}

/// The last valid token of the comma-separated policy list wins; the last
/// `<meta name="referrer">` comes after the header, so it wins.
fn referrer_result(headers: &HashMap<String, String>, tags: &PageTags) -> (&'static str, i16) {
    let meta = tags
        .metas
        .iter()
        .filter(|meta| !meta.contains_key("http-equiv") || !meta.contains_key("content"))
        .filter(|meta| {
            meta.get("name")
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("referrer"))
        })
        .filter_map(|meta| meta.get("content").filter(|c| !c.is_empty()))
        .next_back();
    let value = match (header(headers, "referrer-policy"), meta) {
        (None, None) => return ("referrer-policy-not-implemented", 0),
        (Some(http), Some(meta)) => format!("{http}, {meta}"),
        (http, meta) => http
            .or(meta.map(String::as_str))
            .unwrap_or_default()
            .to_string(),
    };
    let policy = value
        .split(',')
        .map(|token| token.trim().to_ascii_lowercase())
        .rfind(|token| {
            matches!(
                token.as_str(),
                "no-referrer"
                    | "same-origin"
                    | "strict-origin"
                    | "strict-origin-when-cross-origin"
                    | "origin"
                    | "origin-when-cross-origin"
                    | "unsafe-url"
                    | "no-referrer-when-downgrade"
            )
        });
    match policy.as_deref() {
        Some(
            "no-referrer" | "same-origin" | "strict-origin" | "strict-origin-when-cross-origin",
        ) => ("referrer-policy-private", 5),
        Some(_) => ("referrer-policy-unsafe", -5),
        None => ("referrer-policy-header-invalid", -5),
    }
}

/// Observatory's HSTS test passes (at least six months, or preloaded), which
/// softens its cookie penalties for cookies without `Secure` (`cookies.js`
/// reads `strictTransportSecurityTest(requests).pass`).
pub fn hsts_passes(
    headers: &HashMap<String, String>,
    preload: Option<&PreloadStatus>,
    certificate_verified: bool,
) -> bool {
    matches!(
        hsts_result(headers, preload, certificate_verified).0,
        "hsts-implemented-max-age-at-least-six-months" | "hsts-preloaded"
    )
}

/// Judged on the header CipherRun grades HSTS from (the scanned host's first
/// HTTPS response); a preloaded host (known with `--hsts-preload`) wins.
/// Browsers ignore a header received over a connection with certificate
/// errors (RFC 6797 §8.1), which Observatory reports as `hsts-invalid-cert`.
fn hsts_result(
    headers: &HashMap<String, String>,
    preload: Option<&PreloadStatus>,
    certificate_verified: bool,
) -> (&'static str, i16) {
    if preload.is_some_and(|status| status.state == PreloadState::Preloaded) {
        return ("hsts-preloaded", 5);
    }
    let Some(value) = header(headers, "strict-transport-security") else {
        return ("hsts-not-implemented", -20);
    };
    if !certificate_verified {
        return ("hsts-invalid-cert", -20);
    }
    if value.contains(',') {
        return ("hsts-header-invalid", -20);
    }
    // RFC 6797 §6.1 allows a quoted-string value (`max-age="31536000"`),
    // which browsers honour; Observatory's parseInt reads it as NaN, which
    // its six-month comparison also passes. A repeated max-age is scored by
    // its last value, as Observatory's directive loop overwrites `maxAge`
    // (browsers ignore such a header; the HSTS findings report that).
    let max_age = value
        .split(';')
        .filter_map(|p| super::headers_advanced::directive_value(p.trim(), "max-age"))
        .next_back();
    let digits = max_age.map(|v| {
        v.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
    });
    match digits.and_then(|d| d.parse::<u64>().ok()) {
        Some(age) if age < SIX_MONTHS => ("hsts-implemented-max-age-less-than-six-months", -10),
        Some(_) => ("hsts-implemented-max-age-at-least-six-months", 0),
        None => ("hsts-header-invalid", -20),
    }
}

fn xcto_result(headers: &HashMap<String, String>) -> (&'static str, i16) {
    match trimmed_value(headers, "x-content-type-options").as_deref() {
        None => ("x-content-type-options-not-implemented", -5),
        Some("nosniff") => ("x-content-type-options-nosniff", 0),
        Some(_) => ("x-content-type-options-header-invalid", -5),
    }
}

/// CSP `frame-ancestors` (any value) wins over the header, as in Observatory,
/// which reads it from the header and `<meta>` policies combined.
fn xfo_result(headers: &HashMap<String, String>, csp: &ParsedCsp) -> (&'static str, i16) {
    if matches!(csp, ParsedCsp::Policy(c) if c.contains_key("frame-ancestors")) {
        return ("x-frame-options-implemented-via-csp", 5);
    }
    match trimmed_value(headers, "x-frame-options").as_deref() {
        None => ("x-frame-options-not-implemented", -20),
        Some("deny" | "sameorigin") => ("x-frame-options-sameorigin-or-deny", 5),
        Some(value) if value.starts_with("allow-from") => ("x-frame-options-allow-from-origin", 0),
        Some(_) => ("x-frame-options-header-invalid", -20),
    }
}

fn corp_result(headers: &HashMap<String, String>) -> (&'static str, i16) {
    let value = header(headers, "cross-origin-resource-policy").map(|v| v.trim().to_lowercase());
    match value.as_deref() {
        None | Some("") => ("corp-not-implemented", 0),
        Some("same-site") => ("corp-implemented-with-same-site", 10),
        Some("same-origin") => ("corp-implemented-with-same-origin", 10),
        Some("cross-origin") => ("corp-implemented-with-cross-origin", 0),
        Some(_) => ("corp-header-invalid", -5),
    }
}

/// Structured-field token of a COOP/COEP value (parameters after `;` are
/// ignored); repeated headers (comma-joined) are invalid.
fn policy_token(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    header(headers, name).map(|value| {
        let token = value.split(';').next().unwrap_or_default().trim();
        if token.contains(',') {
            String::new()
        } else {
            token.to_string()
        }
    })
}

fn coop_result(headers: &HashMap<String, String>) -> (&'static str, i16) {
    match policy_token(headers, "cross-origin-opener-policy").as_deref() {
        None => ("coop-not-implemented", 0),
        Some("same-origin") => ("coop-implemented-with-same-origin", 10),
        Some("same-origin-allow-popups") => ("coop-implemented-with-same-origin-allow-popups", 10),
        Some("noopener-allow-popups") => ("coop-implemented-with-noopener-allow-popups", 10),
        Some("unsafe-none") => ("coop-implemented-with-unsafe-none", 0),
        Some(_) => ("coop-header-invalid", -5),
    }
}

fn coep_result(headers: &HashMap<String, String>) -> (&'static str, i16) {
    match policy_token(headers, "cross-origin-embedder-policy").as_deref() {
        None => ("coep-not-implemented", 0),
        Some("require-corp") => ("coep-implemented-with-require-corp", 10),
        Some("credentialless") => ("coep-implemented-with-credentialless", 10),
        Some("unsafe-none") => ("coep-implemented-with-unsafe-none", 0),
        Some(_) => ("coep-header-invalid", -5),
    }
}

#[cfg(test)]
#[path = "observatory_tests.rs"]
mod tests;
