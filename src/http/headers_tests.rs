use super::*;

fn headers(entries: &[(&str, &str)]) -> HashMap<String, String> {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

#[test]
fn test_missing_hsts() {
    let headers = HashMap::new();
    let issues = SecurityHeaderChecker::check_all_headers(&headers);

    assert!(
        issues
            .iter()
            .any(|i| i.header_name == "Strict-Transport-Security")
    );
}

#[test]
fn test_weak_hsts() {
    let headers = headers(&[("Strict-Transport-Security", "max-age=3600")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    let hsts_issues: Vec<_> = issues
        .iter()
        .filter(|i| i.header_name == "Strict-Transport-Security")
        .collect();

    assert!(
        hsts_issues
            .iter()
            .any(|i| matches!(i.issue_type, IssueType::Weak))
    );
}

#[test]
fn test_unsafe_csp() {
    let headers = headers(&[(
        "Content-Security-Policy",
        "default-src 'self' 'unsafe-inline'",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    let csp_issues: Vec<_> = issues
        .iter()
        .filter(|i| i.header_name == "Content-Security-Policy")
        .collect();

    assert!(
        csp_issues
            .iter()
            .any(|i| matches!(i.issue_type, IssueType::Insecure))
    );
}

#[test]
fn test_extract_directive_case_insensitive() {
    let value = "max-age=63072000; IncludeSubDomains";
    let directive = SecurityHeaderChecker::extract_directive(value, "Max-Age");
    assert_eq!(directive, Some("63072000"));
}

#[test]
fn test_extract_directive_missing() {
    let value = "includeSubDomains; preload";
    let directive = SecurityHeaderChecker::extract_directive(value, "max-age");
    assert_eq!(directive, None);
}

#[test]
fn test_csp_missing_directives() {
    let headers = headers(&[("Content-Security-Policy", "img-src 'self'")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Content-Security-Policy" && matches!(i.issue_type, IssueType::Weak)
    }));
}

#[test]
fn test_invalid_x_frame_options() {
    let headers = headers(&[("X-Frame-Options", "ALLOWALL")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "X-Frame-Options" && matches!(i.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_x_frame_options_allow_from_is_invalid() {
    let headers = headers(&[("X-Frame-Options", "ALLOW-FROM https://example.com")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "X-Frame-Options" && matches!(i.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_x_content_type_options_invalid() {
    let headers = headers(&[("X-Content-Type-Options", "sniff")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "X-Content-Type-Options" && matches!(i.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_x_xss_protection_zero_is_not_flagged_insecure() {
    // X-XSS-Protection: 0 is the OWASP-recommended value (disable the removed,
    // XS-Leak-prone legacy auditor and rely on CSP); it must not be flagged.
    let headers = headers(&[("X-XSS-Protection", "0")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(!issues.iter().any(|i| {
        i.header_name == "X-XSS-Protection" && matches!(i.issue_type, IssueType::Insecure)
    }));
}

#[test]
fn test_x_xss_protection_enabling_value_is_flagged_without_cost() {
    // Enabling the legacy auditor (1; mode=block) is the weak setting under
    // current guidance, but Observatory v2 no longer scores the header: the
    // finding is informational (Info costs no points).
    let headers = headers(&[("X-XSS-Protection", "1; mode=block")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    let xss: Vec<_> = issues
        .iter()
        .filter(|i| i.header_name == "X-XSS-Protection")
        .collect();
    assert_eq!(xss.len(), 1);
    assert_eq!(xss[0].issue_type, IssueType::Insecure);
    assert_eq!(xss[0].severity, IssueSeverity::Info);
    assert!(xss[0].recommendation.contains("X-XSS-Protection: 0"));
}

#[test]
fn test_x_xss_protection_zero_with_options_disables_the_auditor() {
    let headers = headers(&[("X-XSS-Protection", "0; mode=block")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(!issues.iter().any(|i| i.header_name == "X-XSS-Protection"));
}

#[test]
fn test_referrer_policy_weak() {
    let headers = headers(&[("Referrer-Policy", "unsafe-url")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Referrer-Policy" && matches!(i.issue_type, IssueType::Weak)
    }));
}

#[test]
fn test_permissions_policy_missing() {
    let headers = HashMap::new();
    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Permissions-Policy" && matches!(i.issue_type, IssueType::Missing)
    }));
}

#[test]
fn valid_security_headers_and_complete_hsts_preload_status_are_accepted() {
    use crate::http::hsts_preload::{PreloadSource, PreloadState};

    let headers = headers(&[
        (
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains; preload",
        ),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "geolocation=()"),
    ]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    for header in [
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ] {
        assert!(
            !issues.iter().any(|issue| issue.header_name == header),
            "valid {header} should not produce an issue"
        );
    }

    let preload = list_status(
        PreloadState::Preloaded,
        Some("preloaded"),
        PreloadSource::Api,
    );
    let mut hsts_issues = Vec::new();
    SecurityHeaderChecker::check_hsts(&headers, &mut hsts_issues, Some(&preload));
    assert!(hsts_issues.is_empty());
}

#[test]
fn test_expect_ct_and_expect_staple_deprecated() {
    let headers = headers(&[("Expect-CT", "max-age=0"), ("Expect-Staple", "max-age=0")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Expect-CT" && matches!(i.issue_type, IssueType::Deprecated)
    }));
    assert!(issues.iter().any(|i| {
        i.header_name == "Expect-Staple" && matches!(i.issue_type, IssueType::Deprecated)
    }));
}

#[test]
fn test_cors_wildcard_with_credentials() {
    let headers = headers(&[
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Credentials", "true"),
    ]);

    // Browsers refuse credentialed responses with a wildcard origin, and a
    // public resource is neutral on Mozilla Observatory: no points lost.
    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    let cors: Vec<_> = issues
        .iter()
        .filter(|i| i.header_name == "Access-Control-Allow-Origin")
        .collect();
    assert!(
        cors.iter()
            .any(|i| matches!(i.issue_type, IssueType::Invalid)
                && i.description.contains("browsers refuse"))
    );
    assert!(cors.iter().all(|i| i.severity == IssueSeverity::Info));
}

#[test]
fn test_find_header_case_insensitive() {
    let headers = headers(&[("x-content-type-options", "nosniff")]);

    let found =
        SecurityHeaderChecker::find_header_case_insensitive(&headers, "X-Content-Type-Options");
    assert!(found.is_some());
}

#[test]
fn test_extract_directive_parses_value() {
    let value = "max-age=31536000; includeSubDomains; preload";
    let directive = SecurityHeaderChecker::extract_directive(value, "max-age");
    assert_eq!(directive, Some("31536000"));
}

#[test]
fn test_extract_directive_strips_quotes() {
    let value = "max-age=\"31536000\"; includeSubDomains";
    let directive = SecurityHeaderChecker::extract_directive(value, "max-age");
    assert_eq!(directive, Some("31536000"));
}

#[test]
fn test_hsts_quoted_max_age_is_not_invalid() {
    // A spec-valid quoted max-age must not be reported as invalid.
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=\"31536000\"; includeSubDomains; preload",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(!issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security" && matches!(i.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_hsts_max_age_zero_is_high_severity_disabled() {
    // max-age=0 disables HSTS (RFC 6797 §6.1.1) and must be flagged as serious,
    // not as a merely-weak short max-age.
    let headers = headers(&[("Strict-Transport-Security", "max-age=0")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security"
            && matches!(i.severity, IssueSeverity::High)
            && i.description.contains("disables HSTS")
    }));
}

#[test]
fn test_hsts_with_a_repeated_directive_is_invalid() {
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; max-age=0; includeSubDomains",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    let hsts: Vec<_> = issues
        .iter()
        .filter(|i| i.header_name == "Strict-Transport-Security")
        .collect();
    assert_eq!(hsts.len(), 1, "only the invalid-header finding: {hsts:?}");
    assert_eq!(hsts[0].severity, IssueSeverity::High);
    assert_eq!(hsts[0].issue_type, IssueType::Invalid);
    assert!(
        hsts[0]
            .description
            .contains("repeats the 'max-age' directive")
    );
}

#[test]
fn test_hsts_invalid_max_age() {
    let headers = headers(&[("Strict-Transport-Security", "max-age=abc")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security" && matches!(i.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_hsts_missing_max_age() {
    let headers = headers(&[("Strict-Transport-Security", "includeSubDomains")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security" && matches!(i.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_hsts_missing_include_subdomains() {
    let headers = headers(&[("Strict-Transport-Security", "max-age=31536000")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security"
            && matches!(i.issue_type, IssueType::Weak)
            && i.description.contains("include subdomains")
    }));
}

#[test]
fn test_hsts_missing_preload() {
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security"
            && matches!(i.issue_type, IssueType::Weak)
            && i.description.contains("preload")
    }));
}

#[test]
fn test_hsts_directives_match_exact_tokens() {
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains=false; preload=false",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    let hsts_issues: Vec<_> = issues
        .iter()
        .filter(|issue| issue.header_name == "Strict-Transport-Security")
        .collect();

    assert!(hsts_issues.iter().any(|issue| {
        matches!(issue.issue_type, IssueType::Weak)
            && issue.description.contains("include subdomains")
    }));
    assert!(hsts_issues.iter().any(|issue| {
        matches!(issue.issue_type, IssueType::Weak) && issue.description.contains("preload")
    }));
}

#[test]
fn test_hsts_directives_are_case_insensitive() {
    let headers = headers(&[(
        "Strict-Transport-Security",
        "Max-Age=31536000; IncludeSubDomains; Preload",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(
        !issues
            .iter()
            .any(|issue| issue.header_name == "Strict-Transport-Security")
    );
}

#[test]
fn test_cors_wildcard_without_credentials_is_weak() {
    let headers = headers(&[("Access-Control-Allow-Origin", "*")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Access-Control-Allow-Origin"
            && matches!(i.issue_type, IssueType::Weak)
            && i.severity == IssueSeverity::Info
    }));
}

#[test]
fn test_cors_wildcard_with_credentials_trims_values() {
    let headers = headers(&[
        ("Access-Control-Allow-Origin", " * "),
        ("Access-Control-Allow-Credentials", " TRUE "),
    ]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|issue| {
        issue.header_name == "Access-Control-Allow-Origin"
            && matches!(issue.issue_type, IssueType::Invalid)
    }));
}

#[test]
fn test_csp_directive_names_are_case_insensitive() {
    let headers = headers(&[("Content-Security-Policy", "Default-Src 'self'")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(!issues.iter().any(|issue| {
        issue.header_name == "Content-Security-Policy"
            && issue
                .description
                .contains("missing default-src or script-src")
    }));
}

#[test]
fn test_csp_unsafe_eval_is_flagged() {
    let headers = headers(&[(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'unsafe-eval'",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);

    assert!(issues.iter().any(|issue| {
        issue.header_name == "Content-Security-Policy"
            && matches!(issue.issue_type, IssueType::Insecure)
            && issue.description.contains("unsafe-eval")
    }));
}

#[test]
fn issue_severity_colored_display_covers_each_level() {
    for (severity, expected) in [
        (IssueSeverity::Critical, "CRITICAL"),
        (IssueSeverity::High, "HIGH"),
        (IssueSeverity::Medium, "MEDIUM"),
        (IssueSeverity::Low, "LOW"),
        (IssueSeverity::Info, "INFO"),
    ] {
        assert!(severity.colored_display().to_string().contains(expected));
    }
}

fn list_status(
    state: crate::http::hsts_preload::PreloadState,
    list: Option<&str>,
    source: crate::http::hsts_preload::PreloadSource,
) -> crate::http::hsts_preload::PreloadStatus {
    crate::http::hsts_preload::PreloadStatus {
        domain: "example.com".to_string(),
        state,
        list_status: list.map(str::to_string),
        preloaded_domain: None,
        source,
    }
}

fn hsts_preload_issues(
    hsts: &str,
    status: &crate::http::hsts_preload::PreloadStatus,
) -> Vec<HeaderIssue> {
    SecurityHeaderChecker::check_all_headers_with_preload(
        &headers(&[("Strict-Transport-Security", hsts)]),
        Some(status),
    )
    .into_iter()
    .filter(|issue| issue.preload_status.is_some())
    .collect()
}

#[test]
fn preload_list_findings_are_informational_and_name_the_state() {
    use crate::http::hsts_preload::{PreloadSource, PreloadState};
    let full = "max-age=31536000; includeSubDomains; preload";

    let pending = hsts_preload_issues(
        full,
        &list_status(PreloadState::Pending, Some("pending"), PreloadSource::Api),
    );
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].severity, IssueSeverity::Info);
    assert!(pending[0].description.contains("pending"));

    let missing = hsts_preload_issues(
        full,
        &list_status(
            PreloadState::NotPreloaded,
            Some("unknown"),
            PreloadSource::Api,
        ),
    );
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].severity, IssueSeverity::Info);
    assert!(
        missing[0]
            .description
            .contains("not on the preload list (list status: unknown)")
    );
    assert!(
        missing[0]
            .recommendation
            .contains("meets the list's requirements")
    );

    let inconclusive = hsts_preload_issues(
        full,
        &list_status(
            PreloadState::Inconclusive,
            None,
            PreloadSource::Error("API returned status: 503".to_string()),
        ),
    );
    assert_eq!(inconclusive.len(), 1);
    assert_eq!(inconclusive[0].severity, IssueSeverity::Info);
    assert!(matches!(inconclusive[0].issue_type, IssueType::Invalid));
    assert!(inconclusive[0].description.contains("inconclusive"));

    assert!(
        hsts_preload_issues(
            full,
            &list_status(
                PreloadState::Preloaded,
                Some("preloaded"),
                PreloadSource::Api
            )
        )
        .is_empty()
    );
}

#[test]
fn preload_list_recommendation_checks_the_header_requirements() {
    use crate::http::hsts_preload::{PreloadSource, PreloadState};
    let status = list_status(PreloadState::NotPreloaded, None, PreloadSource::Api);

    for hsts in [
        // Too short.
        "max-age=15768000; includeSubDomains; preload",
        // No includeSubDomains.
        "max-age=31536000; preload",
        // Unparseable max-age.
        "max-age=abc; includeSubDomains; preload",
    ] {
        let issues = hsts_preload_issues(hsts, &status);
        assert_eq!(issues.len(), 1, "{hsts}");
        assert!(issues[0].recommendation.contains("does not meet"), "{hsts}");
        assert!(
            issues[0].description.contains("list status: unknown"),
            "{hsts}"
        );
    }
    let issues = hsts_preload_issues("max-age=\"63072000\"; includeSubDomains; preload", &status);
    assert!(
        issues[0]
            .recommendation
            .contains("meets the list's requirements")
    );
}

#[test]
fn preload_list_status_never_changes_the_header_score_inputs() {
    use crate::http::hsts_preload::{PreloadSource, PreloadState};
    let headers = headers(&[("Strict-Transport-Security", "max-age=31536000; preload")]);
    let without = SecurityHeaderChecker::check_all_headers(&headers);
    let with = SecurityHeaderChecker::check_all_headers_with_preload(
        &headers,
        Some(&list_status(
            PreloadState::NotPreloaded,
            None,
            PreloadSource::Api,
        )),
    );
    let non_info = |issues: &[HeaderIssue]| {
        issues
            .iter()
            .filter(|issue| issue.severity != IssueSeverity::Info)
            .count()
    };
    assert_eq!(non_info(&without), non_info(&with));
    assert_eq!(with.len(), without.len() + 1);

    // Without the preload directive no preload-list finding is added.
    let headers = headers_without_preload();
    assert!(
        SecurityHeaderChecker::check_all_headers_with_preload(
            &headers,
            Some(&list_status(
                PreloadState::NotPreloaded,
                None,
                PreloadSource::Api
            )),
        )
        .iter()
        .all(|issue| issue.preload_status.is_none())
    );
}

fn headers_without_preload() -> HashMap<String, String> {
    headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    )])
}

#[test]
fn test_duplicated_hsts_header_uses_first_instance() {
    // An application and its proxy both sending the same HSTS header reach the
    // checker joined with ", ". Browsers apply the first instance (RFC 6797
    // §8.1), so this is a valid one-year policy, not an invalid max-age.
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains; preload, max-age=31536000",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(
        !issues
            .iter()
            .any(|i| i.header_name == "Strict-Transport-Security"),
        "duplicated valid HSTS must not be flagged: {issues:?}"
    );

    let headers = headers_dup_only_max_age();
    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(
        !issues
            .iter()
            .any(|i| i.header_name == "Strict-Transport-Security"
                && matches!(i.issue_type, IssueType::Invalid)),
        "duplicated valid HSTS must not be flagged: {issues:?}"
    );
}

fn headers_dup_only_max_age() -> HashMap<String, String> {
    headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000, max-age=31536000",
    )])
}

#[test]
fn test_repeated_x_frame_options_values_follow_html_processing() {
    // Repeated headers arrive joined with ", ". The HTML Standard turns the
    // values into a set: identical DENY/SAMEORIGIN values are that policy, and
    // conflicting values block all framing. Neither leaves the page frameable.
    for value in [
        "DENY, DENY",
        "SAMEORIGIN, sameorigin",
        "DENY, SAMEORIGIN",
        "ALLOWALL, foo",
    ] {
        let issues =
            SecurityHeaderChecker::check_all_headers(&headers(&[("X-Frame-Options", value)]));
        assert!(
            !issues.iter().any(|i| i.header_name == "X-Frame-Options"),
            "{value} blocks framing: {issues:?}"
        );
    }
}

#[test]
fn test_csp_frame_ancestors_supersedes_x_frame_options() {
    // Browsers ignore X-Frame-Options when an enforced CSP has frame-ancestors,
    // including in the second of two joined CSP headers.
    for csp in [
        "default-src 'self'; frame-ancestors 'none'",
        "default-src 'self', frame-ancestors 'self'",
    ] {
        let issues =
            SecurityHeaderChecker::check_all_headers(&headers(&[("Content-Security-Policy", csp)]));
        assert!(
            !issues.iter().any(|i| i.header_name == "X-Frame-Options"),
            "{csp} protects against framing: {issues:?}"
        );
    }

    // A report-only policy is not enforced and does not replace the header.
    let issues = SecurityHeaderChecker::check_all_headers(&headers(&[(
        "Content-Security-Policy-Report-Only",
        "frame-ancestors 'none'",
    )]));
    assert!(issues.iter().any(|i| {
        i.header_name == "X-Frame-Options" && matches!(i.issue_type, IssueType::Missing)
    }));
}

#[test]
fn test_csp_unsafe_inline_neutralized_by_nonce_hash_or_strict_dynamic_is_not_flagged() {
    // CSP3 ignores 'unsafe-inline' in a source list that also has a nonce, a
    // hash or 'strict-dynamic' (the backwards-compatible strict CSP pattern).
    for csp in [
        "object-src 'none'; script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:",
        "default-src 'self'; script-src 'self' 'sha256-AbC=' 'unsafe-inline'",
        "default-src 'self'; style-src 'self' 'NONCE-xyz' 'unsafe-inline'",
        "default-src 'self'; script-src 'strict-dynamic' 'unsafe-inline'",
    ] {
        let issues =
            SecurityHeaderChecker::check_all_headers(&headers(&[("Content-Security-Policy", csp)]));
        assert!(
            !issues
                .iter()
                .any(|i| i.description.contains("'unsafe-inline'")),
            "{csp}: {issues:?}"
        );
    }

    // Without a nonce or hash in that directive it still applies, also in a
    // second comma-joined policy or through the default-src fallback.
    for csp in [
        "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "default-src 'self' 'unsafe-inline'; style-src 'self'",
        "object-src 'none', default-src 'self' 'unsafe-inline'",
        "script-src-attr 'unsafe-inline'; script-src 'nonce-abc'",
        // Empty directives (leading, doubled or trailing `;`) are skipped.
        "; default-src 'self';; script-src 'self' 'unsafe-inline'; ",
    ] {
        let issues =
            SecurityHeaderChecker::check_all_headers(&headers(&[("Content-Security-Policy", csp)]));
        assert!(
            issues
                .iter()
                .any(|i| i.description.contains("'unsafe-inline'")),
            "{csp}: {issues:?}"
        );
    }
}

#[test]
fn test_csp_unsafe_inline_for_styles_only_is_informational() {
    let script_issue = |csp: &str| {
        let issues =
            SecurityHeaderChecker::check_all_headers(&headers(&[("Content-Security-Policy", csp)]));
        let inline: Vec<_> = issues
            .into_iter()
            .filter(|i| i.description.contains("'unsafe-inline'"))
            .map(|i| i.severity)
            .collect();
        inline
    };
    // Inline style only: Observatory's neutral
    // "csp-implemented-with-unsafe-inline-in-style-src-only".
    for csp in [
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'nonce-abc'",
        "default-src 'none'; style-src-attr 'unsafe-inline'",
        // Every policy is enforced: the first blocks inline script.
        "script-src 'nonce-abc', default-src 'self' 'unsafe-inline'",
        // A repeated directive is ignored; the first one decides.
        "default-src 'self' 'unsafe-inline'; script-src 'self'; script-src 'unsafe-inline'",
    ] {
        assert_eq!(script_issue(csp), vec![IssueSeverity::Info], "{csp}");
    }
    // No 'unsafe-inline' for either kind: nothing reported.
    assert!(script_issue("default-src 'self'; img-src 'unsafe-inline'").is_empty());
    assert!(script_issue("object-src 'none'").is_empty());
}

#[test]
fn test_referrer_policy_uses_last_recognised_token() {
    let weak = |value: &str| {
        SecurityHeaderChecker::check_all_headers(&headers(&[("Referrer-Policy", value)]))
            .iter()
            .any(|i| i.header_name == "Referrer-Policy")
    };
    // A weak fallback listed before the policy browsers apply is not weak.
    assert!(!weak("unsafe-url, strict-origin-when-cross-origin"));
    assert!(!weak("no-referrer-when-downgrade, no-referrer"));
    // Unknown tokens are skipped, so a weak policy before them still applies.
    assert!(weak("strict-origin, unsafe-url, future-policy"));
    assert!(weak("Strict-Origin, No-Referrer-When-Downgrade"));
    // Nothing recognised: the browser default (strict-origin-when-cross-origin).
    assert!(!weak("not-a-policy"));
}

#[test]
fn test_x_content_type_options_uses_first_value() {
    let flagged = |value: &str| {
        SecurityHeaderChecker::check_all_headers(&headers(&[("X-Content-Type-Options", value)]))
            .iter()
            .any(|i| i.header_name == "X-Content-Type-Options")
    };
    // Fetch's "determine nosniff" reads only the first of the repeated values.
    assert!(!flagged("nosniff, nosniff"));
    assert!(!flagged("NoSniff"));
    assert!(flagged("sniff, nosniff"));
}

#[test]
fn cross_origin_policies_score_only_unrecognised_values() {
    let valid = headers(&[
        ("Cross-Origin-Resource-Policy", " same-site "),
        (
            "Cross-Origin-Opener-Policy",
            "same-origin; report-to=\"coop\"",
        ),
        ("Cross-Origin-Embedder-Policy", "credentialless"),
    ]);
    let issues = SecurityHeaderChecker::check_all_headers(&valid);
    assert!(
        !issues
            .iter()
            .any(|i| i.header_name.starts_with("Cross-Origin")),
        "{issues:?}"
    );

    let invalid = headers(&[
        ("Cross-Origin-Resource-Policy", "same-origin; x=1"),
        ("Cross-Origin-Opener-Policy", "same-origin, same-origin"),
        ("Cross-Origin-Embedder-Policy", "Require-Corp"),
    ]);
    let issues = SecurityHeaderChecker::check_all_headers(&invalid);
    let cross_origin: Vec<_> = issues
        .iter()
        .filter(|i| i.header_name.starts_with("Cross-Origin"))
        .collect();
    assert_eq!(cross_origin.len(), 3, "{cross_origin:?}");
    assert!(cross_origin.iter().all(|i| i.severity == IssueSeverity::Low
        && i.issue_type == IssueType::Invalid
        && i.description.contains("browsers ignore it")));
    assert!(
        cross_origin
            .iter()
            .any(|i| i.recommendation == "Use one of: require-corp, credentialless, unsafe-none")
    );
}
