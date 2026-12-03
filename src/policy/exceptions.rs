// Policy exception matching and handling

use crate::policy::PolicyException;
use crate::utils::network::normalize_dns_hostname;
use crate::utils::network::split_target_host_port;
use chrono::{NaiveDate, Utc};

/// Exception matcher for policy rules
pub struct ExceptionMatcher {
    exceptions: Vec<PolicyException>,
}

impl ExceptionMatcher {
    pub fn new(exceptions: Vec<PolicyException>) -> Self {
        Self { exceptions }
    }

    /// Check if a specific target and rule combination has an exception
    pub fn is_exception(&self, target: &str, rule_path: &str) -> Option<&PolicyException> {
        for exception in &self.exceptions {
            // Check if exception is expired
            if let Some(ref expires) = exception.expires
                && self.is_expired(expires)
            {
                continue;
            }

            // Check if target matches (with wildcard support)
            if let Some(ref domain_pattern) = exception.domain
                && !self.matches_domain(target, domain_pattern)
            {
                continue;
            }

            // Check if rule matches
            if exception
                .rules
                .iter()
                .any(|rule| Self::matches_rule_path(rule, rule_path))
            {
                return Some(exception);
            }
        }

        None
    }

    /// Check if target matches domain pattern (supports wildcards)
    fn matches_domain(&self, target: &str, pattern: &str) -> bool {
        let Ok((hostname, _)) = split_target_host_port(target) else {
            return false;
        };
        let hostname_lower =
            normalize_dns_hostname(hostname.trim().to_string()).to_ascii_lowercase();
        let pattern_lower = normalize_dns_hostname(pattern.trim().to_string()).to_ascii_lowercase();
        let hostname = hostname_lower.as_str();
        let pattern = pattern_lower.as_str();

        // Exact match
        if pattern == hostname {
            return true;
        }

        // Wildcard pattern - matches single level subdomains AND base domain
        // *.example.com matches:
        // - sub.example.com (single level subdomain)
        // - example.com (base domain) - useful for many CDN/load balancer scenarios
        // Does NOT match:
        // - sub.sub.example.com (multi-level subdomain)
        if let Some(suffix) = pattern.strip_prefix("*.") {
            // Match base domain directly
            if hostname == suffix {
                return true;
            }

            // Match single-level subdomain
            let suffix_with_dot = format!(".{}", suffix);
            if let Some(prefix) = hostname.strip_suffix(&suffix_with_dot) {
                // Extract the prefix (what comes before .suffix)
                // Prefix should not contain dots (single level subdomain only)
                if !prefix.contains('.') {
                    return true;
                }
            }
        }

        false
    }

    fn matches_rule_path(configured_rule: &str, rule_path: &str) -> bool {
        configured_rule
            .trim()
            .eq_ignore_ascii_case(rule_path.trim())
    }

    /// Check if an exception has expired
    fn is_expired(&self, expires_str: &str) -> bool {
        if let Ok(expires_date) = NaiveDate::parse_from_str(expires_str, "%Y-%m-%d") {
            let today = Utc::now().date_naive();
            return today > expires_date;
        }
        // If we can't parse the date, consider it expired for safety
        true
    }

    /// Get all active exceptions for a target
    pub fn get_exceptions_for_target(&self, target: &str) -> Vec<&PolicyException> {
        let mut result = Vec::new();

        for exception in &self.exceptions {
            // Skip expired exceptions
            if let Some(ref expires) = exception.expires
                && self.is_expired(expires)
            {
                continue;
            }

            // Check if target matches
            if exception
                .domain
                .as_deref()
                .is_none_or(|domain_pattern| self.matches_domain(target, domain_pattern))
            {
                result.push(exception);
            }
        }

        result
    }

    /// Format exception for display
    pub fn format_exception(exception: &PolicyException) -> String {
        let mut parts = Vec::new();

        if let Some(ref domain) = exception.domain {
            parts.push(format!("Domain: {}", domain));
        }

        parts.push(format!("Rules: {}", exception.rules.join(", ")));
        parts.push(format!("Reason: {}", exception.reason));
        parts.push(format!("Approved by: {}", exception.approved_by));

        if let Some(ref ticket) = exception.ticket {
            parts.push(format!("Ticket: {}", ticket));
        }

        if let Some(ref expires) = exception.expires {
            parts.push(format!("Expires: {}", expires));
        }

        parts.join(" | ")
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wildcard_matching() {
        let exception = PolicyException {
            domain: Some("*.example.com".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Test".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(matcher.matches_domain("subdomain.example.com", "*.example.com"));
        assert!(matcher.matches_domain("test.example.com", "*.example.com"));
        // Base domain now matches the wildcard pattern
        assert!(matcher.matches_domain("example.com", "*.example.com"));
        assert!(!matcher.matches_domain("other.org", "*.example.com"));
        // Multi-level subdomains don't match
        assert!(!matcher.matches_domain("sub.sub.example.com", "*.example.com"));
    }

    #[test]
    fn test_exact_domain_matching() {
        let exception = PolicyException {
            domain: Some("example.com".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Test".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(matcher.matches_domain("example.com", "example.com"));
        assert!(!matcher.matches_domain("subdomain.example.com", "example.com"));
    }

    #[test]
    fn test_domain_matching_is_case_insensitive() {
        let exception = PolicyException {
            domain: Some("*.Example.COM".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Case insensitive DNS match".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(matcher.matches_domain("API.example.com:443", "*.Example.COM"));
        assert!(matcher.matches_domain("EXAMPLE.com", "*.Example.COM"));
        assert!(
            matcher
                .is_exception("API.example.com:443", "protocols.prohibited")
                .is_some()
        );
    }

    #[test]
    fn test_exception_match_trims_domain_and_rule_path() {
        let exception = PolicyException {
            domain: Some(" example.com ".to_string()),
            rules: vec![" Protocols.Prohibited ".to_string()],
            reason: "Formatting tolerant exception".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(
            matcher
                .is_exception("example.com:443", "protocols.prohibited")
                .is_some()
        );
    }

    #[test]
    fn test_malformed_target_does_not_match_domain_exception() {
        let exception = PolicyException {
            domain: Some("example.com:bad".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Malformed target should not match raw fallback".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(!matcher.matches_domain("example.com:bad", "example.com:bad"));
        assert!(
            matcher
                .is_exception("example.com:bad", "protocols.prohibited")
                .is_none()
        );
    }

    #[test]
    fn test_ipv6_domain_matching() {
        let exception = PolicyException {
            domain: Some("::1".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "IPv6 test".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(matcher.matches_domain("[::1]:443", "::1"));
        assert!(matcher.matches_domain("::1", "::1"));
        assert!(!matcher.matches_domain("[2001:db8::1]:443", "::1"));
    }

    #[test]
    fn test_exception_expiration() {
        let matcher = ExceptionMatcher::new(Vec::new());

        // Test expired date
        assert!(matcher.is_expired("2020-01-01"));

        // Test future date (will need to be updated in the future)
        assert!(!matcher.is_expired("2099-12-31"));

        // Test invalid date format
        assert!(matcher.is_expired("invalid-date"));
    }

    #[test]
    fn test_is_exception() {
        let exception = PolicyException {
            domain: Some("test.example.com".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Legacy system".to_string(),
            expires: Some("2099-12-31".to_string()),
            approved_by: "CISO".to_string(),
            ticket: Some("SEC-1234".to_string()),
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(
            matcher
                .is_exception("test.example.com", "protocols.prohibited")
                .is_some()
        );
        assert!(
            matcher
                .is_exception("test.example.com:443", "protocols.prohibited")
                .is_some()
        );
        assert!(
            matcher
                .is_exception("test.example.com", "ciphers.prohibited")
                .is_none()
        );
        assert!(
            matcher
                .is_exception("other.example.com", "protocols.prohibited")
                .is_none()
        );
    }

    #[test]
    fn test_exception_with_port() {
        let exception = PolicyException {
            domain: Some("example.com".to_string()),
            rules: vec!["certificates.max_days_until_expiry".to_string()],
            reason: "Test".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        // Should match even when target includes port
        assert!(
            matcher
                .is_exception("example.com:443", "certificates.max_days_until_expiry")
                .is_some()
        );
        assert!(
            matcher
                .is_exception("example.com:8443", "certificates.max_days_until_expiry")
                .is_some()
        );
    }

    #[test]
    fn test_rooted_fqdn_domain_matching() {
        let exception = PolicyException {
            domain: Some("example.com.".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Rooted FQDN".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(matcher.matches_domain("example.com.", "example.com"));
        assert!(matcher.matches_domain("example.com.", "example.com."));
        assert!(matcher.matches_domain("api.example.com.", "*.example.com."));
        assert!(
            matcher
                .is_exception("example.com.:443", "protocols.prohibited")
                .is_some()
        );
    }

    #[test]
    fn test_malformed_double_dot_target_does_not_match() {
        let exception = PolicyException {
            domain: Some("example.com".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Malformed target".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let matcher = ExceptionMatcher::new(vec![exception]);

        assert!(!matcher.matches_domain("example.com..", "example.com"));
        assert!(
            matcher
                .is_exception("example.com..:443", "protocols.prohibited")
                .is_none()
        );
    }

    #[test]
    fn test_get_exceptions_for_target_includes_global() {
        let exceptions = vec![
            PolicyException {
                domain: None,
                rules: vec!["protocols.prohibited".to_string()],
                reason: "Global".to_string(),
                expires: None,
                approved_by: "Admin".to_string(),
                ticket: None,
            },
            PolicyException {
                domain: Some("example.com".to_string()),
                rules: vec!["protocols.required".to_string()],
                reason: "Scoped".to_string(),
                expires: None,
                approved_by: "Admin".to_string(),
                ticket: None,
            },
            PolicyException {
                domain: Some("other.example".to_string()),
                rules: vec!["protocols.required".to_string()],
                reason: "Unmatched".to_string(),
                expires: None,
                approved_by: "Admin".to_string(),
                ticket: None,
            },
        ];

        let matcher = ExceptionMatcher::new(exceptions);
        let matched = matcher.get_exceptions_for_target("example.com:443");
        assert_eq!(matched.len(), 2);
    }

    #[test]
    fn test_format_exception_contains_fields() {
        let exception = PolicyException {
            domain: Some("example.com".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: "Legacy".to_string(),
            expires: Some("2099-12-31".to_string()),
            approved_by: "CISO".to_string(),
            ticket: Some("SEC-42".to_string()),
        };

        let formatted = ExceptionMatcher::format_exception(&exception);
        assert!(formatted.contains("example.com"));
        assert!(formatted.contains("SEC-42"));
        assert!(formatted.contains("Expires"));
    }

    #[test]
    fn test_format_exception_without_domain() {
        let exception = PolicyException {
            domain: None,
            rules: vec!["protocols.required".to_string()],
            reason: "Global".to_string(),
            expires: None,
            approved_by: "Admin".to_string(),
            ticket: None,
        };

        let formatted = ExceptionMatcher::format_exception(&exception);
        assert!(formatted.contains("Rules:"));
        assert!(formatted.contains("Reason:"));
        assert!(!formatted.contains("Domain:"));
    }

    #[test]
    fn expired_exceptions_are_skipped_and_active_domain_exceptions_are_returned() {
        let exception = |reason: &str, expires: &str| PolicyException {
            domain: Some("example.com".to_string()),
            rules: vec!["protocols.prohibited".to_string()],
            reason: reason.to_string(),
            expires: Some(expires.to_string()),
            approved_by: "Admin".to_string(),
            ticket: None,
        };
        let matcher = ExceptionMatcher::new(vec![
            exception("Expired", "2020-01-01"),
            exception("Active", "2099-12-31"),
        ]);

        let matched = matcher
            .is_exception("example.com", "protocols.prohibited")
            .expect("active exception should be returned");
        assert_eq!(matched.reason, "Active");
        let active = matcher.get_exceptions_for_target("example.com");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].reason, "Active");
    }
}
