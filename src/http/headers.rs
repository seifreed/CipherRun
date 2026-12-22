// HTTP Security Headers Checker - Validate security headers

use super::hsts_preload::{PreloadState, PreloadStatus};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Security header issue severity
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IssueSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl IssueSeverity {
    /// Returns a colored string representation for terminal display
    pub fn colored_display(&self) -> colored::ColoredString {
        use colored::Colorize;
        match self {
            Self::Critical => "CRITICAL".red().bold(),
            Self::High => "HIGH".red(),
            Self::Medium => "MEDIUM".yellow(),
            Self::Low => "LOW".normal(),
            Self::Info => "INFO".cyan(),
        }
    }
}

/// Security header issue
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderIssue {
    pub header_name: String,
    pub severity: IssueSeverity,
    pub issue_type: IssueType,
    pub description: String,
    pub recommendation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preload_status: Option<PreloadStatus>,
}

/// Type of header issue
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssueType {
    Missing,
    Insecure,
    Weak,
    Deprecated,
    Invalid,
}

/// HTTP security header checker
pub struct SecurityHeaderChecker;

impl SecurityHeaderChecker {
    /// Check all security headers (without an HSTS preload list status)
    pub fn check_all_headers(headers: &HashMap<String, String>) -> Vec<HeaderIssue> {
        Self::check_all_headers_with_preload(headers, None)
    }

    /// Check all security headers; `preload_status` (from the opt-in
    /// `--hsts-preload` lookup) adds an informational preload-list finding
    /// when the HSTS header carries the `preload` directive. Those findings
    /// are `Info`, so the header score does not depend on the lookup.
    pub fn check_all_headers_with_preload(
        headers: &HashMap<String, String>,
        preload_status: Option<&PreloadStatus>,
    ) -> Vec<HeaderIssue> {
        let mut issues = Vec::new();

        Self::check_hsts(headers, &mut issues, preload_status);
        Self::check_csp(headers, &mut issues);
        Self::check_x_frame_options(headers, &mut issues);
        Self::check_x_content_type_options(headers, &mut issues);
        Self::check_x_xss_protection(headers, &mut issues);
        Self::check_referrer_policy(headers, &mut issues);
        Self::check_permissions_policy(headers, &mut issues);
        Self::check_expect_ct(headers, &mut issues);
        Self::check_expect_staple(headers, &mut issues);
        Self::check_cors(headers, &mut issues);
        Self::check_cross_origin_policies(headers, &mut issues);

        issues
    }

    /// Check HTTP Strict Transport Security (HSTS)
    fn check_hsts(
        headers: &HashMap<String, String>,
        issues: &mut Vec<HeaderIssue>,
        preload_status: Option<&PreloadStatus>,
    ) {
        let key = Self::find_header_case_insensitive(headers, "strict-transport-security");

        if let Some((_, value)) = key {
            // Only the first of duplicated HSTS headers applies (RFC 6797 §8.1).
            let value = super::headers_advanced::first_field_value(value);
            if let Some(directive) = super::headers_advanced::repeated_hsts_directive(value) {
                issues.push(HeaderIssue {
                    header_name: "Strict-Transport-Security".to_string(),
                    severity: IssueSeverity::High,
                    issue_type: IssueType::Invalid,
                    description: format!(
                        "HSTS header repeats the '{directive}' directive; RFC 6797 §6.1 allows each directive once, so browsers ignore the whole header"
                    ),
                    recommendation:
                        "Send each directive once: 'max-age=31536000; includeSubDomains; preload'"
                            .to_string(),
                    preload_status: None,
                });
                return;
            }
            let max_age = Self::extract_directive(value, "max-age");
            let includes_subdomains = Self::has_semicolon_directive(value, "includeSubDomains");
            let preload = Self::has_semicolon_directive(value, "preload");

            // Check max-age value
            if let Some(age_str) = max_age {
                if let Ok(age) = age_str.parse::<u64>() {
                    if age == 0 {
                        // max-age=0 tells the browser to delete the HSTS policy
                        // (RFC 6797 §6.1.1): the host is not protected, so this is
                        // as serious as a missing header, not a merely-weak one.
                        issues.push(HeaderIssue {
                            header_name: "Strict-Transport-Security".to_string(),
                            severity: IssueSeverity::High,
                            issue_type: IssueType::Invalid,
                            description: "HSTS max-age is 0 — this disables HSTS (policy deleted)"
                                .to_string(),
                            recommendation: "Set max-age to at least 31536000 (1 year)".to_string(),
                            preload_status: None,
                        });
                    } else if age < 31536000 {
                        // Less than 1 year
                        issues.push(HeaderIssue {
                            header_name: "Strict-Transport-Security".to_string(),
                            severity: IssueSeverity::Medium,
                            issue_type: IssueType::Weak,
                            description: format!(
                                "HSTS max-age is {} seconds (less than 1 year)",
                                age
                            ),
                            recommendation: "Set max-age to at least 31536000 (1 year)".to_string(),
                            preload_status: None,
                        });
                    }
                } else {
                    issues.push(HeaderIssue {
                        header_name: "Strict-Transport-Security".to_string(),
                        severity: IssueSeverity::High,
                        issue_type: IssueType::Invalid,
                        description: "HSTS max-age value is invalid".to_string(),
                        recommendation: "Set a valid max-age directive".to_string(),
                        preload_status: None,
                    });
                }
            } else {
                issues.push(HeaderIssue {
                    header_name: "Strict-Transport-Security".to_string(),
                    severity: IssueSeverity::High,
                    issue_type: IssueType::Invalid,
                    description: "HSTS header missing max-age directive".to_string(),
                    recommendation: "Add max-age directive".to_string(),
                    preload_status: None,
                });
            }

            if !includes_subdomains {
                issues.push(HeaderIssue {
                    header_name: "Strict-Transport-Security".to_string(),
                    severity: IssueSeverity::Low,
                    issue_type: IssueType::Weak,
                    description: "HSTS does not include subdomains".to_string(),
                    recommendation: "Consider adding 'includeSubDomains' directive".to_string(),
                    preload_status: None,
                });
            }

            if !preload {
                issues.push(HeaderIssue {
                    header_name: "Strict-Transport-Security".to_string(),
                    severity: IssueSeverity::Info,
                    issue_type: IssueType::Weak,
                    description: "HSTS preload not enabled".to_string(),
                    recommendation: "Consider adding 'preload' directive for browser preload lists"
                        .to_string(),
                    preload_status: None,
                });
            } else if let Some(status) = preload_status {
                // hstspreload.org's header requirements: max-age of at least
                // one year, includeSubDomains and preload (present here).
                let meets_requirements = includes_subdomains
                    && max_age
                        .and_then(|age| age.parse::<u64>().ok())
                        .is_some_and(|age| age >= 31_536_000);
                issues.extend(preload_list_issue(status, meets_requirements));
            }
        } else {
            issues.push(HeaderIssue {
                header_name: "Strict-Transport-Security".to_string(),
                severity: IssueSeverity::High,
                issue_type: IssueType::Missing,
                description: "HSTS header is missing".to_string(),
                recommendation:
                    "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'"
                        .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check Content Security Policy (CSP)
    fn check_csp(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let key = Self::find_header_case_insensitive(headers, "content-security-policy");

        if let Some((_, value)) = key {
            let value_lower = value.to_ascii_lowercase();
            // Check for unsafe directives: inline script defeats the XSS
            // protection; inline style alone does not (Observatory scores
            // 'unsafe-inline' in style-src only as neutral).
            if csp_allows_all_inline(&value_lower, SCRIPT_DIRECTIVES) {
                issues.push(HeaderIssue {
                    header_name: "Content-Security-Policy".to_string(),
                    severity: IssueSeverity::Medium,
                    issue_type: IssueType::Insecure,
                    description: "CSP allows 'unsafe-inline' which reduces XSS protection"
                        .to_string(),
                    recommendation: "Remove 'unsafe-inline' and use nonces or hashes".to_string(),
                    preload_status: None,
                });
            } else if csp_allows_all_inline(&value_lower, STYLE_DIRECTIVES) {
                issues.push(HeaderIssue {
                    header_name: "Content-Security-Policy".to_string(),
                    severity: IssueSeverity::Info,
                    issue_type: IssueType::Weak,
                    description:
                        "CSP allows 'unsafe-inline' for styles only (inline scripts stay blocked)"
                            .to_string(),
                    recommendation: "Use nonces or hashes for inline styles".to_string(),
                    preload_status: None,
                });
            }

            if value_lower.contains("'unsafe-eval'") {
                issues.push(HeaderIssue {
                    header_name: "Content-Security-Policy".to_string(),
                    severity: IssueSeverity::Medium,
                    issue_type: IssueType::Insecure,
                    description: "CSP allows 'unsafe-eval' which can enable code injection"
                        .to_string(),
                    recommendation: "Remove 'unsafe-eval' directive".to_string(),
                    preload_status: None,
                });
            }

            if !Self::has_csp_directive(value, "default-src")
                && !Self::has_csp_directive(value, "script-src")
            {
                issues.push(HeaderIssue {
                    header_name: "Content-Security-Policy".to_string(),
                    severity: IssueSeverity::Medium,
                    issue_type: IssueType::Weak,
                    description: "CSP missing default-src or script-src directive".to_string(),
                    recommendation: "Add default-src or script-src directive".to_string(),
                    preload_status: None,
                });
            }
        } else {
            issues.push(HeaderIssue {
                header_name: "Content-Security-Policy".to_string(),
                severity: IssueSeverity::Medium,
                issue_type: IssueType::Missing,
                description: "CSP header is missing".to_string(),
                recommendation: "Add Content-Security-Policy header to prevent XSS attacks"
                    .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check X-Frame-Options
    fn check_x_frame_options(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        // An enforced CSP `frame-ancestors` directive makes browsers ignore
        // X-Frame-Options entirely (HTML "check a navigation response's
        // adherence to X-Frame-Options", step 2), so framing is governed there.
        if Self::find_header_case_insensitive(headers, "content-security-policy")
            .is_some_and(|(_, csp)| Self::has_csp_directive(csp, "frame-ancestors"))
        {
            return;
        }

        let key = Self::find_header_case_insensitive(headers, "x-frame-options");

        if let Some((_, value)) = key {
            if !x_frame_options_blocks_framing(value) {
                issues.push(HeaderIssue {
                    header_name: "X-Frame-Options".to_string(),
                    severity: IssueSeverity::Medium,
                    issue_type: IssueType::Invalid,
                    description: format!("Invalid X-Frame-Options value: {}", value),
                    recommendation: "Use 'DENY' or 'SAMEORIGIN'".to_string(),
                    preload_status: None,
                });
            }
        } else {
            issues.push(HeaderIssue {
                header_name: "X-Frame-Options".to_string(),
                severity: IssueSeverity::Medium,
                issue_type: IssueType::Missing,
                description: "X-Frame-Options header is missing".to_string(),
                recommendation:
                    "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking"
                        .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check X-Content-Type-Options
    fn check_x_content_type_options(
        headers: &HashMap<String, String>,
        issues: &mut Vec<HeaderIssue>,
    ) {
        let key = Self::find_header_case_insensitive(headers, "x-content-type-options");

        if let Some((_, value)) = key {
            // Fetch "determine nosniff": only the first value counts, so a
            // repeated header (joined as "nosniff, nosniff") still applies.
            if !super::headers_advanced::first_field_value(value)
                .trim()
                .eq_ignore_ascii_case("nosniff")
            {
                issues.push(HeaderIssue {
                    header_name: "X-Content-Type-Options".to_string(),
                    severity: IssueSeverity::Low,
                    issue_type: IssueType::Invalid,
                    description: format!("Invalid X-Content-Type-Options value: {}", value),
                    recommendation: "Set to 'nosniff'".to_string(),
                    preload_status: None,
                });
            }
        } else {
            issues.push(HeaderIssue {
                header_name: "X-Content-Type-Options".to_string(),
                severity: IssueSeverity::Low,
                issue_type: IssueType::Missing,
                description: "X-Content-Type-Options header is missing".to_string(),
                recommendation: "Add 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing"
                    .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check X-XSS-Protection (deprecated; informational only). Mozilla
    /// Observatory v2 no longer scores this header and securityheaders.com
    /// does not grade it, so no finding here costs points.
    fn check_x_xss_protection(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let key = Self::find_header_case_insensitive(headers, "x-xss-protection");

        if let Some((_, value)) = key {
            // Current guidance (OWASP Secure Headers, browser vendors) is the
            // OPPOSITE of the old advice: the legacy XSS auditor was removed from
            // Chrome/Edge and never existed in Firefox, and enabling it
            // (`1; mode=block`) can introduce XS-Leaks. `X-XSS-Protection: 0`
            // (disable, rely on CSP) is the recommended value. Browsers read
            // the first token, so `0; mode=block` still disables the auditor.
            let mode = super::headers_advanced::first_field_value(value)
                .split(';')
                .next()
                .unwrap_or_default()
                .trim();
            if mode != "0" {
                issues.push(HeaderIssue {
                    header_name: "X-XSS-Protection".to_string(),
                    severity: IssueSeverity::Info,
                    issue_type: IssueType::Insecure,
                    description:
                        "X-XSS-Protection enables the legacy XSS auditor (removed from modern \
                         browsers; can introduce XS-Leaks)"
                            .to_string(),
                    recommendation:
                        "Set 'X-XSS-Protection: 0' and rely on Content-Security-Policy instead"
                            .to_string(),
                    preload_status: None,
                });
            }
        } else {
            issues.push(HeaderIssue {
                header_name: "X-XSS-Protection".to_string(),
                severity: IssueSeverity::Info,
                issue_type: IssueType::Missing,
                description: "X-XSS-Protection header is missing (deprecated)".to_string(),
                recommendation: "Header is deprecated. Use Content-Security-Policy instead"
                    .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check Referrer-Policy
    fn check_referrer_policy(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let key = Self::find_header_case_insensitive(headers, "referrer-policy");

        if let Some((_, value)) = key {
            if matches!(
                effective_referrer_policy(value).as_deref(),
                Some("unsafe-url" | "no-referrer-when-downgrade")
            ) {
                issues.push(HeaderIssue {
                    header_name: "Referrer-Policy".to_string(),
                    severity: IssueSeverity::Low,
                    issue_type: IssueType::Weak,
                    description: "Referrer-Policy uses a weak setting".to_string(),
                    recommendation:
                        "Use 'no-referrer', 'strict-origin', or 'strict-origin-when-cross-origin'"
                            .to_string(),
                    preload_status: None,
                });
            }
        } else {
            issues.push(HeaderIssue {
                header_name: "Referrer-Policy".to_string(),
                severity: IssueSeverity::Low,
                issue_type: IssueType::Missing,
                description: "Referrer-Policy header is missing".to_string(),
                recommendation: "Add 'Referrer-Policy: strict-origin-when-cross-origin'"
                    .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check Permissions-Policy (formerly Feature-Policy)
    fn check_permissions_policy(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let has_permissions =
            Self::find_header_case_insensitive(headers, "permissions-policy").is_some();
        let has_feature = Self::find_header_case_insensitive(headers, "feature-policy").is_some();

        if !has_permissions && !has_feature {
            issues.push(HeaderIssue {
                header_name: "Permissions-Policy".to_string(),
                severity: IssueSeverity::Info,
                issue_type: IssueType::Missing,
                description: "Permissions-Policy header is missing".to_string(),
                recommendation: "Consider adding Permissions-Policy to control browser features"
                    .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check Expect-CT (deprecated)
    fn check_expect_ct(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let key = Self::find_header_case_insensitive(headers, "expect-ct");

        if key.is_some() {
            issues.push(HeaderIssue {
                header_name: "Expect-CT".to_string(),
                severity: IssueSeverity::Info,
                issue_type: IssueType::Deprecated,
                description: "Expect-CT header is deprecated".to_string(),
                recommendation: "Header is no longer needed as CT is now mandatory".to_string(),
                preload_status: None,
            });
        }
    }

    /// Check Expect-Staple (never standardized)
    fn check_expect_staple(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let key = Self::find_header_case_insensitive(headers, "expect-staple");

        if key.is_some() {
            issues.push(HeaderIssue {
                header_name: "Expect-Staple".to_string(),
                severity: IssueSeverity::Info,
                issue_type: IssueType::Deprecated,
                description: "Expect-Staple header was never standardized".to_string(),
                recommendation: "Remove this header".to_string(),
                preload_status: None,
            });
        }
    }

    /// Check CORS headers. `Access-Control-Allow-Origin: *` makes a resource
    /// public, which Mozilla Observatory scores as neutral
    /// ("cross-origin-resource-sharing-implemented-with-public-access"), and
    /// browsers refuse credentialed responses with a wildcard origin (Fetch
    /// "CORS check"), so neither costs points.
    fn check_cors(headers: &HashMap<String, String>, issues: &mut Vec<HeaderIssue>) {
        let key = Self::find_header_case_insensitive(headers, "access-control-allow-origin");

        if let Some((_, value)) = key
            && value.trim() == "*"
        {
            if let Some((_, creds)) =
                Self::find_header_case_insensitive(headers, "access-control-allow-credentials")
                && creds.trim().eq_ignore_ascii_case("true")
            {
                issues.push(HeaderIssue {
                    header_name: "Access-Control-Allow-Origin".to_string(),
                    severity: IssueSeverity::Info,
                    issue_type: IssueType::Invalid,
                    description: "CORS combines a wildcard origin with credentials, which \
                                  browsers refuse (credentials are not exposed)"
                        .to_string(),
                    recommendation: "Drop Access-Control-Allow-Credentials or list the allowed \
                                     origins explicitly"
                        .to_string(),
                    preload_status: None,
                });
            }

            issues.push(HeaderIssue {
                header_name: "Access-Control-Allow-Origin".to_string(),
                severity: IssueSeverity::Info,
                issue_type: IssueType::Weak,
                description: "CORS allows all origins with '*' (public resource)".to_string(),
                recommendation: "Specify allowed origins explicitly unless the resource is public"
                    .to_string(),
                preload_status: None,
            });
        }
    }

    /// Check CORP, COOP and COEP values. Mozilla Observatory v2 deducts 5
    /// points for a value browsers do not recognise (`corp-header-invalid`,
    /// `coop-header-invalid`, `coep-header-invalid`) and nothing when the
    /// header is absent. Browsers compare the token case-sensitively (Fetch
    /// CORP check, HTML COOP/COEP structured-field token), and a repeated
    /// header, joined with a comma, is not a single token.
    fn check_cross_origin_policies(
        headers: &HashMap<String, String>,
        issues: &mut Vec<HeaderIssue>,
    ) {
        const POLICIES: [(&str, bool, &[&str]); 3] = [
            (
                "Cross-Origin-Resource-Policy",
                false,
                &["same-origin", "same-site", "cross-origin"],
            ),
            (
                "Cross-Origin-Opener-Policy",
                true,
                &[
                    "same-origin",
                    "same-origin-allow-popups",
                    "noopener-allow-popups",
                    "unsafe-none",
                ],
            ),
            (
                "Cross-Origin-Embedder-Policy",
                true,
                &["require-corp", "credentialless", "unsafe-none"],
            ),
        ];
        for (name, has_parameters, allowed) in POLICIES {
            let Some((_, value)) = Self::find_header_case_insensitive(headers, name) else {
                continue;
            };
            // COOP/COEP are structured-field tokens that may carry
            // parameters (`same-origin; report-to="x"`); CORP has none.
            let token = if has_parameters {
                value.split(';').next().unwrap_or_default()
            } else {
                value.as_str()
            }
            .trim();
            if !allowed.contains(&token) {
                issues.push(HeaderIssue {
                    header_name: name.to_string(),
                    severity: IssueSeverity::Low,
                    issue_type: IssueType::Invalid,
                    description: format!(
                        "{name} value '{value}' is not recognised, so browsers ignore it"
                    ),
                    recommendation: format!("Use one of: {}", allowed.join(", ")),
                    preload_status: None,
                });
            }
        }
    }

    /// Helper: Find header case-insensitively
    fn find_header_case_insensitive<'a>(
        headers: &'a HashMap<String, String>,
        name: &str,
    ) -> Option<(&'a String, &'a String)> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
    }

    /// Helper: Extract directive value from header
    fn extract_directive<'a>(value: &'a str, directive: &str) -> Option<&'a str> {
        let directive_lower = directive.to_lowercase();
        for part in value.split(';') {
            let part = part.trim();
            if let Some((key, val)) = part.split_once('=')
                && key.trim().to_lowercase() == directive_lower
            {
                // RFC 6797/7469 permit quoted-string directive values
                // (e.g. max-age="31536000"); strip surrounding quotes so a
                // spec-valid quoted value is not misread as invalid.
                return Some(val.trim().trim_matches('"'));
            }
        }
        None
    }

    /// Helper: Check an exact semicolon-separated directive by name.
    fn has_semicolon_directive(value: &str, directive: &str) -> bool {
        value.split(';').any(|part| {
            let trimmed = part.trim();
            !trimmed.contains('=') && trimmed.eq_ignore_ascii_case(directive)
        })
    }

    /// Helper: Check whether a CSP directive exists by exact directive name.
    /// Repeated CSP headers arrive joined with commas, which separate whole
    /// policies (CSP3 §2.2.1), so both `;` and `,` end a directive.
    fn has_csp_directive(value: &str, directive: &str) -> bool {
        value.split([';', ',']).any(|part| {
            let name = part.split_whitespace().next().unwrap_or("");
            name.eq_ignore_ascii_case(directive)
        })
    }
}

/// Directives governing inline script: `script-src-elem` and
/// `script-src-attr`, each falling back to `script-src`, then `default-src`
/// (CSP3 "effective directive" fallback lists).
const SCRIPT_DIRECTIVES: [[&str; 3]; 2] = [
    ["script-src-elem", "script-src", "default-src"],
    ["script-src-attr", "script-src", "default-src"],
];

/// The same fallback lists for inline style.
const STYLE_DIRECTIVES: [[&str; 3]; 2] = [
    ["style-src-elem", "style-src", "default-src"],
    ["style-src-attr", "style-src", "default-src"],
];

/// Whether a (lowercased) CSP really allows all inline content of the kind
/// `fallbacks` governs (elements or attributes, each judged on its own). Each
/// comma-separated policy is enforced on its own, so inline content runs only
/// if no policy blocks it, and at least one policy must explicitly allow it to
/// be reported. Within a policy the first directive in a fallback list that
/// is present decides, and a repeated directive is ignored (CSP3 §2.2.1).
/// CSP3 "Does a source list allow all inline behavior?": `'unsafe-inline'` is
/// ignored when the same source list carries a nonce, a hash or
/// `'strict-dynamic'`, which strict nonce-based policies add only as a
/// fallback for CSP1 browsers.
fn csp_allows_all_inline(csp_lower: &str, fallbacks: [[&str; 3]; 2]) -> bool {
    let policies: Vec<_> = csp_lower.split(',').map(csp_directives).collect();
    fallbacks.iter().any(|list| {
        let verdicts: Vec<Option<bool>> = policies
            .iter()
            .map(|directives| {
                list.iter()
                    .find_map(|name| directives.get(name))
                    .map(|sources| source_list_allows_all_inline(sources))
            })
            .collect();
        verdicts.contains(&Some(true)) && !verdicts.contains(&Some(false))
    })
}

/// Directive name -> source list of one policy; the first instance wins.
fn csp_directives(policy: &str) -> HashMap<&str, Vec<&str>> {
    let mut directives = HashMap::new();
    for directive in policy.split(';') {
        let mut tokens = directive.split_whitespace();
        if let Some(name) = tokens.next() {
            directives.entry(name).or_insert_with(|| tokens.collect());
        }
    }
    directives
}

fn source_list_allows_all_inline(sources: &[&str]) -> bool {
    sources.contains(&"'unsafe-inline'")
        && !sources.iter().any(|source| {
            *source == "'strict-dynamic'"
                || ["'nonce-", "'sha256-", "'sha384-", "'sha512-"]
                    .iter()
                    .any(|prefix| source.starts_with(prefix))
        })
}

/// The referrer policy a browser applies from a Referrer-Policy value
/// (repeated headers joined with commas): the last recognised token wins and
/// unknown tokens are skipped (Referrer Policy §8.1), which is what lets sites
/// list a fallback before the policy they want.
fn effective_referrer_policy(value: &str) -> Option<String> {
    const POLICIES: [&str; 8] = [
        "no-referrer",
        "no-referrer-when-downgrade",
        "same-origin",
        "origin",
        "strict-origin",
        "origin-when-cross-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    ];
    value
        .split(',')
        .map(|token| token.trim().to_ascii_lowercase())
        .rfind(|token| POLICIES.contains(&token.as_str()))
}

/// Whether an X-Frame-Options value (repeated headers joined with commas)
/// blocks cross-origin framing, per the HTML Standard's processing model: the
/// lowercased values form a set; one `deny` or `sameorigin` value blocks, and
/// several distinct values block when any is `deny`, `sameorigin` or
/// `allowall`. So `DENY, DENY` is a valid DENY policy, not an invalid value.
fn x_frame_options_blocks_framing(value: &str) -> bool {
    let values: std::collections::BTreeSet<String> = value
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .collect();
    values.contains("deny")
        || values.contains("sameorigin")
        || (values.len() > 1 && values.contains("allowall"))
}

/// Informational finding for a host whose HSTS header asks for preloading.
fn preload_list_issue(status: &PreloadStatus, meets_requirements: bool) -> Option<HeaderIssue> {
    let (issue_type, description, recommendation) = match status.state {
        PreloadState::Preloaded => return None,
        PreloadState::Pending => (
            IssueType::Weak,
            format!("HSTS preload submission for {} is pending", status.domain),
            "No action needed; browsers include the entry in a later release".to_string(),
        ),
        PreloadState::NotPreloaded => (
            IssueType::Weak,
            format!(
                "HSTS preload directive present but {} is not on the preload list (list status: {})",
                status.domain,
                status.list_status.as_deref().unwrap_or("unknown")
            ),
            if meets_requirements {
                "The header meets the list's requirements (max-age >= 31536000, includeSubDomains, preload); submit the registrable domain at https://hstspreload.org/".to_string()
            } else {
                "The header does not meet the list's requirements yet (max-age >= 31536000 and includeSubDomains); fix it before submitting at https://hstspreload.org/".to_string()
            },
        ),
        PreloadState::Inconclusive => (
            IssueType::Invalid,
            format!(
                "HSTS preload list lookup for {} was inconclusive",
                status.domain
            ),
            "Retry the --hsts-preload lookup later".to_string(),
        ),
    };
    Some(HeaderIssue {
        header_name: "Strict-Transport-Security".to_string(),
        severity: IssueSeverity::Info,
        issue_type,
        description,
        recommendation,
        preload_status: Some(status.clone()),
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "headers_tests.rs"]
mod tests;
