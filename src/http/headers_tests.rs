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
fn test_x_xss_protection_enabling_value_is_flagged() {
    // Enabling the legacy auditor (1; mode=block) is the weak setting under
    // current guidance.
    let headers = headers(&[("X-XSS-Protection", "1; mode=block")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "X-XSS-Protection" && matches!(i.issue_type, IssueType::Insecure)
    }));
}

#[test]
fn test_x_xss_protection_zero_with_options_is_flagged() {
    let headers = headers(&[("X-XSS-Protection", "0; mode=block")]);

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "X-XSS-Protection" && matches!(i.issue_type, IssueType::Insecure)
    }));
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
    use crate::http::hsts_preload::{PreloadSource, PreloadStatus};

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

    let preload = PreloadStatus {
        in_chrome: true,
        in_firefox: true,
        in_edge: true,
        in_safari: true,
        chromium_status: Some("preloaded".to_string()),
        source: PreloadSource::Api,
    };
    let mut hsts_issues = Vec::new();
    SecurityHeaderChecker::check_hsts(&headers, &mut hsts_issues, Some(preload));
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

    let issues = SecurityHeaderChecker::check_all_headers(&headers);
    assert!(issues.iter().any(|i| {
        i.header_name == "Access-Control-Allow-Origin"
            && matches!(i.issue_type, IssueType::Insecure)
    }));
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
fn test_hsts_preload_missing_only_from_safari_is_reported() {
    use crate::http::hsts_preload::{PreloadSource, PreloadStatus};

    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains; preload",
    )]);

    // Present in Chrome/Firefox/Edge, absent only from Safari: must still produce
    // a preload-list issue naming Safari (the trigger used to ignore Safari).
    let status = PreloadStatus {
        in_chrome: true,
        in_firefox: true,
        in_edge: true,
        in_safari: false,
        chromium_status: Some("preloaded".to_string()),
        source: PreloadSource::Api,
    };

    let mut issues = Vec::new();
    SecurityHeaderChecker::check_hsts(&headers, &mut issues, Some(status));

    assert!(issues.iter().any(|i| {
        i.header_name == "Strict-Transport-Security"
            && matches!(i.issue_type, IssueType::Weak)
            && i.description.contains("Safari")
    }));
}

#[test]
fn test_hsts_preload_missing_from_three_browsers_has_medium_severity() {
    use crate::http::hsts_preload::{PreloadSource, PreloadStatus};

    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains; preload",
    )]);
    let status = PreloadStatus {
        in_chrome: false,
        in_firefox: false,
        in_edge: false,
        in_safari: true,
        chromium_status: None,
        source: PreloadSource::Api,
    };
    let mut issues = Vec::new();

    SecurityHeaderChecker::check_hsts(&headers, &mut issues, Some(status));

    let issue = issues
        .iter()
        .find(|issue| issue.header_name == "Strict-Transport-Security")
        .expect("missing browser preload entries should be reported");
    assert_eq!(issue.severity, IssueSeverity::Medium);
    assert!(issue.description.contains("Chrome, Firefox, Edge"));
}

#[test]
fn test_hsts_preload_check_error_is_reported() {
    use crate::http::hsts_preload::{PreloadSource, PreloadStatus};

    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains; preload",
    )]);

    let status = PreloadStatus {
        in_chrome: false,
        in_firefox: false,
        in_edge: false,
        in_safari: false,
        chromium_status: Some("unknown".to_string()),
        source: PreloadSource::Error("cache lock failed".to_string()),
    };

    let mut issues = Vec::new();
    SecurityHeaderChecker::check_hsts(&headers, &mut issues, Some(status));

    assert!(issues.iter().any(|issue| {
        issue.header_name == "Strict-Transport-Security"
            && matches!(issue.issue_type, IssueType::Invalid)
            && issue
                .description
                .contains("HSTS preload status check failed")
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
        i.header_name == "Access-Control-Allow-Origin" && matches!(i.issue_type, IssueType::Weak)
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
            && matches!(issue.issue_type, IssueType::Insecure)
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

#[tokio::test]
async fn async_header_check_skips_preload_lookup_without_preload_directive() {
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    )]);

    let issues =
        SecurityHeaderChecker::check_all_headers_with_preload(&headers, "example.invalid").await;
    let hsts_issues = issues
        .iter()
        .filter(|issue| issue.header_name == "Strict-Transport-Security")
        .collect::<Vec<_>>();

    assert!(hsts_issues.iter().any(|issue| {
        issue.description.contains("HSTS preload not enabled") && issue.preload_status.is_none()
    }));
    assert!(
        issues
            .iter()
            .any(|issue| issue.header_name == "Content-Security-Policy")
    );

    let issues =
        SecurityHeaderChecker::check_all_headers_with_preload(&HashMap::new(), "bad host").await;
    assert!(issues.iter().any(|issue| {
        issue.header_name == "Strict-Transport-Security"
            && matches!(issue.issue_type, IssueType::Missing)
    }));
}

#[test]
fn preload_status_conversion_preserves_successful_api_result() {
    use crate::http::hsts_preload::{PreloadSource, PreloadStatus};

    let status = preload_status_from_result(Ok(PreloadStatus {
        in_chrome: true,
        in_firefox: true,
        in_edge: true,
        in_safari: true,
        chromium_status: Some("preloaded".to_string()),
        source: PreloadSource::Api,
    }));

    assert!(status.in_chrome && status.in_firefox && status.in_edge && status.in_safari);
    assert_eq!(status.chromium_status.as_deref(), Some("preloaded"));
    assert_eq!(status.source, PreloadSource::Api);
}

#[tokio::test]
async fn async_header_check_reports_preload_validation_errors_and_keeps_other_findings() {
    let headers = headers(&[(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains; preload",
    )]);

    let issues = SecurityHeaderChecker::check_all_headers_with_preload(&headers, "bad host").await;
    let hsts_issue = issues
        .iter()
        .find(|issue| issue.header_name == "Strict-Transport-Security")
        .expect("invalid preload lookup should still report the HSTS issue");

    assert!(matches!(hsts_issue.issue_type, IssueType::Invalid));
    assert!(
        hsts_issue
            .description
            .contains("preload status check failed")
    );
    assert!(matches!(
        hsts_issue
            .preload_status
            .as_ref()
            .map(|status| &status.source),
        Some(PreloadSource::Error(_))
    ));
    assert!(
        issues
            .iter()
            .any(|issue| issue.header_name == "Content-Security-Policy")
    );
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
