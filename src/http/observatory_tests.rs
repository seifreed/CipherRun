use super::*;

const NO_PAGE: Page<'static> = Page {
    body: None,
    site_host: "example.com",
    certificate_verified: true,
};
use crate::http::cookie_score::cookie_test;
use crate::http::hsts_preload::{PreloadSource, PreloadState, PreloadStatus};

const NO_CORS: (&str, i16) = ("cross-origin-resource-sharing-not-implemented", 0);

fn h(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn csp(value: &str) -> &'static str {
    let headers = h(&[("content-security-policy", value)]);
    csp_result(&headers, &parse_csp(&headers, &PageTags::default())).0
}

fn result_of(score: &ObservatoryScore, test: &str) -> String {
    score
        .tests
        .iter()
        .find(|t| t.test == test)
        .map(|t| t.result.clone())
        .unwrap_or_default()
}

fn preload(state: PreloadState) -> PreloadStatus {
    PreloadStatus {
        domain: "example.com".to_string(),
        state,
        list_status: None,
        preloaded_domain: None,
        source: PreloadSource::Api,
    }
}

#[test]
fn bare_response_scores_like_observatory_example_com() {
    // example.com on Observatory: CSP -25, HSTS -20, XCTO -5, XFO -20.
    let result = score(
        &h(&[]),
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(result.score, 30);
    assert_eq!(result.grade, SecurityGrade::D);
    assert_eq!(result.tests.len(), 11);
    // Plus redirection -20 (port 80 answers without redirecting).
    let missing = Some(("redirection-missing", -20));
    let result = score(
        &h(&[]),
        ("cookies-not-found", 0),
        NO_CORS,
        missing,
        None,
        &NO_PAGE,
    );
    assert_eq!(result.score, 10);
    assert_eq!(result.grade, SecurityGrade::F);
    assert_eq!(result_of(&result, "redirection"), "redirection-missing");
}

#[test]
fn bonuses_count_only_when_penalties_leave_ninety() {
    let strong = h(&[
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        ("strict-transport-security", "max-age=63072000"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
    ]);
    // 100 + 10 (CSP) + 5 (XFO via CSP) + 5 (referrer) + 10 (COOP) + 5 (cookies)
    let result = score(
        &strong,
        ("cookies-secure-with-httponly-sessions-and-samesite", 5),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(result.score, 135);
    assert_eq!(result.grade, SecurityGrade::APlus);

    let mut weak = strong.clone();
    weak.remove("content-security-policy");
    weak.remove("strict-transport-security");
    // Penalties leave 55 (< 90): the +5/+10 bonuses are dropped.
    let result = score(
        &weak,
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(result.score, 35);
    assert_eq!(
        result_of(&result, "referrer-policy"),
        "referrer-policy-private"
    );
}

#[test]
fn heavy_penalties_floor_the_score_at_zero() {
    let headers = h(&[
        ("x-frame-options", "bogus"),
        ("x-content-type-options", "bogus"),
        ("strict-transport-security", "max-age=1, max-age=2"),
        ("referrer-policy", "bogus"),
        ("cross-origin-resource-policy", "bogus"),
    ]);
    let result = score(
        &headers,
        ("cookies-session-without-secure-flag", -40),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(result.score, 0);
    assert_eq!(result.grade, SecurityGrade::F);
}

#[test]
fn grade_chart_matches_observatory() {
    let cases = [
        (135, SecurityGrade::APlus, "A+"),
        (100, SecurityGrade::APlus, "A+"),
        (99, SecurityGrade::A, "A"),
        (90, SecurityGrade::A, "A"),
        (85, SecurityGrade::AMinus, "A-"),
        (80, SecurityGrade::BPlus, "B+"),
        (70, SecurityGrade::B, "B"),
        (65, SecurityGrade::BMinus, "B-"),
        (60, SecurityGrade::CPlus, "C+"),
        (50, SecurityGrade::C, "C"),
        (45, SecurityGrade::CMinus, "C-"),
        (40, SecurityGrade::DPlus, "D+"),
        (30, SecurityGrade::D, "D"),
        (25, SecurityGrade::DMinus, "D-"),
        (24, SecurityGrade::F, "F"),
        (0, SecurityGrade::F, "F"),
    ];
    for (points, grade, label) in cases {
        assert_eq!(grade_for_score(points), grade, "{points}");
        assert_eq!(grade.to_string(), label);
        assert_eq!(
            serde_json::to_value(grade).unwrap(),
            serde_json::json!(label)
        );
    }
    let colors: Vec<_> = ["A-", "B+", "C-", "D+", "F"]
        .iter()
        .map(|g| serde_json::from_value::<SecurityGrade>(serde_json::json!(g)).unwrap())
        .map(|g| (g.color(), g.description()))
        .collect();
    assert_eq!(colors[0], ("green", "Excellent security headers"));
    assert_eq!(colors[1], ("blue", "Good security headers"));
    assert_eq!(colors[2], ("yellow", "Fair security headers"));
    assert_eq!(colors[3], ("orange", "Poor security headers"));
    assert_eq!(colors[4], ("red", "Failing security headers"));
}

#[test]
fn csp_results_follow_observatory_order() {
    assert_eq!(
        csp("default-src"),
        "csp-implemented-with-no-unsafe-default-src-none"
    );
    assert_eq!(
        csp("default-src 'none'"),
        "csp-implemented-with-no-unsafe-default-src-none"
    );
    assert_eq!(csp("default-src 'self'"), "csp-implemented-with-no-unsafe");
    assert_eq!(csp("abc"), "csp-header-invalid");
    assert_eq!(
        csp("default-src 'self'; default-src 'none'"),
        "csp-header-invalid"
    );
    // A repeated report-uri/report-to turns a passing result into
    // Observatory's duplicate-directives result (0, no bonus).
    assert_eq!(
        csp("default-src 'self'; report-uri /a; report-uri /b;; "),
        "csp-implemented-but-duplicate-directives"
    );
    assert_eq!(
        csp("default-src 'none'; report-to a; report-to b"),
        "csp-implemented-but-duplicate-directives"
    );
    assert_eq!(
        csp("default-src 'self'; img-src http://a; report-uri /a; report-uri /b"),
        "csp-implemented-but-duplicate-directives"
    );
    // A failing result is kept.
    assert_eq!(
        csp("default-src *; report-uri /a; report-uri /b"),
        "csp-implemented-with-unsafe-inline"
    );
    // Repeated in a second policy (here a meta-like combination) counts too.
    assert_eq!(
        csp("default-src 'none', default-src 'none'; report-uri /a; report-uri /b"),
        "csp-implemented-but-duplicate-directives"
    );
    assert_eq!(csp("img-src 'self'"), "csp-implemented-with-unsafe-inline");
    assert_eq!(
        csp("default-src 'self'; script-src 'unsafe-inline'"),
        "csp-implemented-with-unsafe-inline"
    );
    assert_eq!(
        csp("default-src 'self'; object-src https:"),
        "csp-implemented-with-unsafe-inline"
    );
    assert_eq!(
        csp("default-src 'self'; script-src 'nonce-abc' 'unsafe-inline'"),
        "csp-implemented-with-no-unsafe"
    );
    assert_eq!(
        csp(
            "default-src 'self'; script-src 'nonce-a' 'strict-dynamic' https: 'self' 'unsafe-inline'"
        ),
        "csp-implemented-with-no-unsafe"
    );
    assert_eq!(
        csp("default-src 'self'; script-src 'strict-dynamic'"),
        "csp-header-invalid"
    );
    assert_eq!(
        csp("default-src 'self'; connect-src http://api.example"),
        "csp-implemented-with-insecure-scheme"
    );
    assert_eq!(
        csp("default-src 'self'; script-src 'self' 'unsafe-eval'"),
        "csp-implemented-with-unsafe-eval"
    );
    assert_eq!(
        csp("default-src 'self'; img-src http://cdn.example"),
        "csp-implemented-with-insecure-scheme-in-passive-content-only"
    );
    assert_eq!(
        csp("default-src 'self'; style-src 'self' 'unsafe-inline'"),
        "csp-implemented-with-unsafe-inline-in-style-src-only"
    );
}

#[test]
fn csp_absent_or_report_only_or_combined() {
    let none = score(
        &h(&[]),
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(
        result_of(&none, "content-security-policy"),
        "csp-not-implemented"
    );
    let report_only = h(&[("content-security-policy-report-only", "default-src 'self'")]);
    let result = score(
        &report_only,
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(
        result_of(&result, "content-security-policy"),
        "csp-not-implemented-but-reporting-enabled"
    );
    // Two policies: the second restricts script-src to what both allow.
    assert_eq!(
        csp("script-src 'self' 'unsafe-inline', script-src 'self'; default-src 'none'"),
        "csp-implemented-with-no-unsafe-default-src-none"
    );
    // Nothing in common: 'none'.
    assert_eq!(
        csp("default-src 'self', default-src https://a.example"),
        "csp-implemented-with-no-unsafe-default-src-none"
    );
}

#[test]
fn single_header_tests() {
    let run = |pairs: &[(&str, &str)], test: &str| {
        result_of(
            &score(
                &h(pairs),
                ("cookies-not-found", 0),
                NO_CORS,
                None,
                None,
                &NO_PAGE,
            ),
            test,
        )
    };
    let rp = "referrer-policy";
    assert_eq!(run(&[], rp), "referrer-policy-not-implemented");
    assert_eq!(
        run(&[(rp, "unsafe-url, bogus, strict-origin")], rp),
        "referrer-policy-private"
    );
    assert_eq!(
        run(&[(rp, "no-referrer, origin")], rp),
        "referrer-policy-unsafe"
    );
    assert_eq!(run(&[(rp, "bogus")], rp), "referrer-policy-header-invalid");

    let sts = "strict-transport-security";
    assert_eq!(run(&[], sts), "hsts-not-implemented");
    assert_eq!(
        run(&[(sts, "max-age=1, max-age=2")], sts),
        "hsts-header-invalid"
    );
    assert_eq!(
        run(&[(sts, "includeSubDomains")], sts),
        "hsts-header-invalid"
    );
    assert_eq!(run(&[(sts, "max-age=\"x\"")], sts), "hsts-header-invalid");
    // A quoted-string max-age is valid HSTS syntax (RFC 6797 §6.1).
    assert_eq!(
        run(&[(sts, "max-age=\"31536000\"; includeSubDomains")], sts),
        "hsts-implemented-max-age-at-least-six-months"
    );
    assert_eq!(
        run(&[(sts, "max-age=\"600\"")], sts),
        "hsts-implemented-max-age-less-than-six-months"
    );
    assert_eq!(
        run(&[(sts, "max-age=15551999")], sts),
        "hsts-implemented-max-age-less-than-six-months"
    );
    // Observatory keeps the last of repeated max-age directives.
    assert_eq!(
        run(&[(sts, "max-age=0; max-age=31536000")], sts),
        "hsts-implemented-max-age-at-least-six-months"
    );
    assert_eq!(
        run(&[(sts, "max-age=31536000; max-age=600")], sts),
        "hsts-implemented-max-age-less-than-six-months"
    );
    assert_eq!(
        run(&[(sts, "Max-Age=15552000; preload")], sts),
        "hsts-implemented-max-age-at-least-six-months"
    );

    let xcto = "x-content-type-options";
    assert_eq!(run(&[], xcto), "x-content-type-options-not-implemented");
    assert_eq!(
        run(&[(xcto, " NoSniff ")], xcto),
        "x-content-type-options-nosniff"
    );
    assert_eq!(
        run(&[(xcto, "sniff")], xcto),
        "x-content-type-options-header-invalid"
    );
    // A repeated header is comma-joined, which Observatory calls invalid.
    assert_eq!(
        run(&[(xcto, "nosniff, nosniff")], xcto),
        "x-content-type-options-header-invalid"
    );

    let xfo = "x-frame-options";
    assert_eq!(
        run(&[(xfo, "DENY")], xfo),
        "x-frame-options-sameorigin-or-deny"
    );
    assert_eq!(
        run(&[(xfo, "ALLOW-FROM https://a")], xfo),
        "x-frame-options-allow-from-origin"
    );
    assert_eq!(
        run(&[(xfo, "bogus")], xfo),
        "x-frame-options-header-invalid"
    );
    assert_eq!(
        run(&[(xfo, "DENY, DENY")], xfo),
        "x-frame-options-header-invalid"
    );
    assert_eq!(
        run(
            &[
                (xfo, "bogus"),
                ("content-security-policy", "frame-ancestors *")
            ],
            xfo
        ),
        "x-frame-options-implemented-via-csp"
    );
    assert_eq!(
        run(
            &[(
                "content-security-policy",
                "frame-ancestors *; frame-ancestors 'none'"
            )],
            xfo
        ),
        "x-frame-options-not-implemented"
    );

    let corp = "cross-origin-resource-policy";
    assert_eq!(run(&[], corp), "corp-not-implemented");
    assert_eq!(run(&[(corp, " ")], corp), "corp-not-implemented");
    assert_eq!(
        run(&[(corp, "same-site")], corp),
        "corp-implemented-with-same-site"
    );
    assert_eq!(
        run(&[(corp, "Same-Origin")], corp),
        "corp-implemented-with-same-origin"
    );
    assert_eq!(
        run(&[(corp, "cross-origin")], corp),
        "corp-implemented-with-cross-origin"
    );
    assert_eq!(run(&[(corp, "bogus")], corp), "corp-header-invalid");

    let coop = "cross-origin-opener-policy";
    assert_eq!(run(&[], coop), "coop-not-implemented");
    assert_eq!(
        run(&[(coop, "same-origin; report-to=\"a\"")], coop),
        "coop-implemented-with-same-origin"
    );
    assert_eq!(
        run(&[(coop, "same-origin-allow-popups")], coop),
        "coop-implemented-with-same-origin-allow-popups"
    );
    assert_eq!(
        run(&[(coop, "noopener-allow-popups")], coop),
        "coop-implemented-with-noopener-allow-popups"
    );
    assert_eq!(
        run(&[(coop, "unsafe-none")], coop),
        "coop-implemented-with-unsafe-none"
    );
    assert_eq!(
        run(&[(coop, "same-origin, same-origin")], coop),
        "coop-header-invalid"
    );

    let coep = "cross-origin-embedder-policy";
    assert_eq!(run(&[], coep), "coep-not-implemented");
    assert_eq!(
        run(&[(coep, "require-corp")], coep),
        "coep-implemented-with-require-corp"
    );
    assert_eq!(
        run(&[(coep, "credentialless")], coep),
        "coep-implemented-with-credentialless"
    );
    assert_eq!(
        run(&[(coep, "unsafe-none")], coep),
        "coep-implemented-with-unsafe-none"
    );
    assert_eq!(run(&[(coep, "bogus")], coep), "coep-header-invalid");
}

#[test]
fn hsts_passes_like_observatory_for_the_cookie_test() {
    let sts = |value: &str| h(&[("strict-transport-security", value)]);
    // Observatory's SIX_MONTHS (15552000), not the 15768000 of the old
    // Python Observatory.
    assert!(hsts_passes(&sts("max-age=15552000"), None, true));
    assert!(!hsts_passes(&sts("max-age=15551999"), None, true));
    assert!(!hsts_passes(
        &sts("max-age=31536000, max-age=31536000"),
        None,
        true
    ));
    assert!(!hsts_passes(&h(&[]), None, true));
    assert!(hsts_passes(
        &h(&[]),
        Some(&preload(PreloadState::Preloaded)),
        true
    ));
    assert!(!hsts_passes(
        &h(&[]),
        Some(&preload(PreloadState::Pending)),
        true
    ));
}

#[test]
fn hsts_over_an_unverified_certificate_is_ignored() {
    let headers = h(&[("strict-transport-security", "max-age=31536000")]);
    let page = Page {
        certificate_verified: false,
        ..NO_PAGE
    };
    let result = score(
        &headers,
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &page,
    );
    let hsts = result
        .tests
        .iter()
        .find(|t| t.test == "strict-transport-security")
        .expect("hsts test");
    assert_eq!(
        (hsts.result.as_str(), hsts.modifier),
        ("hsts-invalid-cert", -20)
    );
    // It no longer protects cookies; a preloaded host still wins.
    assert!(!hsts_passes(&headers, None, false));
    assert!(hsts_passes(
        &headers,
        Some(&preload(PreloadState::Preloaded)),
        false
    ));
    // Without a header the result stays not-implemented (same -20).
    assert!(!hsts_passes(&h(&[]), None, false));
    let bare = score(
        &h(&[]),
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &page,
    );
    assert_eq!(
        result_of(&bare, "strict-transport-security"),
        "hsts-not-implemented"
    );
}

#[test]
fn preloaded_host_gets_the_hsts_bonus() {
    let headers = h(&[]);
    let preloaded = preload(PreloadState::Preloaded);
    let result = score(
        &headers,
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        Some(&preloaded),
        &NO_PAGE,
    );
    assert_eq!(
        result_of(&result, "strict-transport-security"),
        "hsts-preloaded"
    );
    let pending = preload(PreloadState::Pending);
    let result = score(
        &headers,
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        Some(&pending),
        &NO_PAGE,
    );
    assert_eq!(
        result_of(&result, "strict-transport-security"),
        "hsts-not-implemented"
    );
}

#[test]
fn cookie_test_reports_observatory_results_and_bonus() {
    assert_eq!(cookie_test(&[], false), ("cookies-not-found", 0));
    let good = ["a=1; Secure; SameSite=Lax".to_string()];
    assert_eq!(
        cookie_test(&good, false),
        ("cookies-secure-with-httponly-sessions-and-samesite", 5)
    );
    let no_samesite = ["a=1; Secure".to_string()];
    assert_eq!(
        cookie_test(&no_samesite, false),
        ("cookies-secure-with-httponly-sessions", 0)
    );
    let cases = [
        ("a=1", true, -5),
        ("a=1", false, -20),
        ("sessid=1; HttpOnly", true, -10),
        ("a=1; Secure; SameSite=Bogus", false, -20),
        ("csrf=1; Secure", false, -20),
        ("sessid=1; Secure", false, -30),
        ("sessid=1; HttpOnly", false, -40),
    ];
    for (cookie, hsts, modifier) in cases {
        assert_eq!(
            cookie_test(&[cookie.to_string()], hsts).1,
            modifier,
            "{cookie}"
        );
    }
}

#[test]
fn cors_follows_observatory_preflight_results() {
    let run = |pairs: &[(&str, &str)]| cors_result(Some(&h(pairs)));
    assert_eq!(cors_result(None), NO_CORS);
    assert_eq!(run(&[]), NO_CORS);
    assert_eq!(
        run(&[("access-control-allow-origin", " * ")]),
        (
            "cross-origin-resource-sharing-implemented-with-public-access",
            0
        )
    );
    let restricted = (
        "cross-origin-resource-sharing-implemented-with-restricted-access",
        0,
    );
    assert_eq!(
        run(&[("Access-Control-Allow-Origin", "https://a.example")]),
        restricted
    );
    // Reflection without credentials, or credentials for another origin,
    // stay restricted.
    assert_eq!(
        run(&[("access-control-allow-origin", CORS_ORIGIN)]),
        restricted
    );
    assert_eq!(
        run(&[
            ("access-control-allow-origin", "https://a.example"),
            ("access-control-allow-credentials", "true"),
        ]),
        restricted
    );
    assert_eq!(
        run(&[
            ("access-control-allow-origin", CORS_ORIGIN),
            ("access-control-allow-credentials", "false"),
        ]),
        restricted
    );
    assert_eq!(
        run(&[
            ("Access-Control-Allow-Origin", CORS_ORIGIN),
            ("Access-Control-Allow-Credentials", " TRUE "),
        ]),
        (
            "cross-origin-resource-sharing-implemented-with-universal-access",
            -50
        )
    );
}

#[test]
fn cors_universal_access_takes_fifty_points() {
    let universal = (
        "cross-origin-resource-sharing-implemented-with-universal-access",
        -50,
    );
    let headers = h(&[
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        ("strict-transport-security", "max-age=31536000"),
        ("x-content-type-options", "nosniff"),
    ]);
    let clean = score(
        &headers,
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert!(clean.score >= 100, "{}", clean.score);
    // The penalty drops the score below 90, so the bonuses are lost too.
    let result = score(
        &headers,
        ("cookies-not-found", 0),
        universal,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(result.score, 50);
    assert_eq!(result.grade, SecurityGrade::C);
    assert_eq!(
        result_of(&result, "cross-origin-resource-sharing"),
        universal.0
    );
}

fn page_score(pairs: &[(&str, &str)], body: &str) -> ObservatoryScore {
    let page = Page {
        body: Some(body),
        site_host: "www.example.com",
        certificate_verified: true,
    };
    score(
        &h(pairs),
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &page,
    )
}

const HTML: (&str, &str) = ("content-type", "text/html; charset=utf-8");

#[test]
fn meta_csp_combines_with_the_header() {
    let csp = "content-security-policy";
    let meta = |content: &str| {
        format!("<meta http-equiv=' Content-Security-Policy ' content=\"{content}\">")
    };
    // A <meta> policy alone counts.
    let only_meta = page_score(&[HTML], &meta("default-src 'none'"));
    assert_eq!(
        result_of(&only_meta, csp),
        "csp-implemented-with-no-unsafe-default-src-none"
    );
    // Not read from a page that is not served as HTML, or without content.
    let json = page_score(
        &[("content-type", "application/json")],
        &meta("default-src 'none'"),
    );
    assert_eq!(result_of(&json, csp), "csp-not-implemented");
    let empty_content = page_score(
        &[HTML],
        "<meta http-equiv=content-security-policy content=''>",
    );
    assert_eq!(result_of(&empty_content, csp), "csp-not-implemented");
    // A <meta> with only header-only directives is no policy, so it cannot
    // stand in for X-Frame-Options either.
    let header_only = page_score(&[HTML], &meta("frame-ancestors 'none'; sandbox"));
    assert_eq!(result_of(&header_only, csp), "csp-not-implemented");
    assert_eq!(
        result_of(&header_only, "x-frame-options"),
        "x-frame-options-not-implemented"
    );
    // With a usable policy, the combined policy's frame-ancestors counts.
    let with_fa = page_score(&[HTML], &meta("default-src 'self'; frame-ancestors 'none'"));
    assert_eq!(
        result_of(&with_fa, "x-frame-options"),
        "x-frame-options-implemented-via-csp"
    );
    // Header and <meta> combine: the sources both allow; a directive only the
    // later policy sets allows 'none'.
    let combined = page_score(
        &[HTML, (csp, "script-src 'self' 'unsafe-inline'")],
        &meta("script-src 'self'; object-src *; default-src *"),
    );
    assert_eq!(
        result_of(&combined, csp),
        "csp-implemented-with-no-unsafe-default-src-none"
    );
    // An invalid <meta> policy makes the combination invalid.
    let invalid = page_score(&[HTML, (csp, "default-src 'none'")], &meta("a"));
    assert_eq!(result_of(&invalid, csp), "csp-header-invalid");
    // An invalid header invalidates the combination too.
    let bad_header = page_score(&[HTML, (csp, "x")], &meta("default-src 'none'"));
    assert_eq!(result_of(&bad_header, csp), "csp-header-invalid");
}

#[test]
fn meta_referrer_wins_over_the_header() {
    let rp = "referrer-policy";
    let meta = |content: &str| format!("<meta name=' Referrer ' content='{content}'>");
    let meta_only = page_score(&[HTML], &meta("no-referrer"));
    assert_eq!(result_of(&meta_only, rp), "referrer-policy-private");
    let overrides = page_score(&[HTML, (rp, "no-referrer")], &meta("unsafe-url"));
    assert_eq!(result_of(&overrides, rp), "referrer-policy-unsafe");
    // The last tag wins; an invalid meta value leaves the header's.
    let last = format!("{}{}", meta("unsafe-url"), meta("same-origin"));
    assert_eq!(
        result_of(&page_score(&[HTML], &last), rp),
        "referrer-policy-private"
    );
    let invalid = page_score(&[HTML, (rp, "origin")], &meta("bogus"));
    assert_eq!(result_of(&invalid, rp), "referrer-policy-unsafe");
    // A tag with both http-equiv and content, or an empty content, is ignored.
    let skipped =
        "<meta name=referrer http-equiv=x content=no-referrer><meta name=referrer content=''>";
    assert_eq!(
        result_of(&page_score(&[HTML], skipped), rp),
        "referrer-policy-not-implemented"
    );
    let json = page_score(
        &[("content-type", "application/json")],
        &meta("no-referrer"),
    );
    assert_eq!(result_of(&json, rp), "referrer-policy-not-implemented");
}

#[test]
fn subresource_integrity_is_scored() {
    let sri = "subresource-integrity";
    let insecure = page_score(&[HTML], "<script src=http://cdn.test/a.js></script>");
    assert_eq!(
        result_of(&insecure, sri),
        "sri-not-implemented-and-external-scripts-not-loaded-securely"
    );
    assert!(
        insecure
            .tests
            .iter()
            .any(|t| t.test == sri && t.modifier == -50)
    );
    let no_body = score(
        &h(&[HTML]),
        ("cookies-not-found", 0),
        NO_CORS,
        None,
        None,
        &NO_PAGE,
    );
    assert_eq!(
        result_of(&no_body, sri),
        "sri-not-implemented-but-no-scripts-loaded"
    );
}
