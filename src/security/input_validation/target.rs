use super::ValidationError;
use super::hostname::{hostname_to_ascii, validate_hostname};
use super::port::validate_port;
use super::ssrf::is_private_ip;
use std::net::{IpAddr, Ipv6Addr};

/// Validate target format and check for SSRF
///
/// # Security Requirements
/// - Validates hostname or IP address
/// - Optionally validates port if present
/// - Checks for SSRF attempts via private IPs
/// - Enforces length limits
pub fn validate_target(
    target: &str,
    allow_private_ips: bool,
) -> std::result::Result<(String, Option<u16>), ValidationError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(ValidationError::InvalidHostname(
            "Target cannot be empty".to_string(),
        ));
    }

    let colon_count = target.matches(':').count();
    let (hostname, port) = if target.starts_with('[') {
        parse_bracketed_ipv6(target)?
    } else if target.contains("::") || (colon_count >= 2 && target.parse::<Ipv6Addr>().is_ok()) {
        parse_unbracketed_ipv6(target)?
    } else {
        parse_host_port(target)?
    };
    let hostname = hostname_to_ascii(&normalize_target_hostname(hostname))?;

    validate_hostname(&hostname)?;

    if !allow_private_ips {
        let normalized_host = hostname.trim_end_matches('.').to_ascii_lowercase();
        if normalized_host == "localhost"
            || normalized_host.ends_with(".local")
            || normalized_host.ends_with(".internal")
        {
            return Err(ValidationError::SsrfAttempt(format!(
                "Access to private hostnames is not allowed: {}",
                hostname
            )));
        }
    }

    if let Some(p) = port {
        validate_port(p)?;
    }

    if !allow_private_ips
        && let Ok(ip) = hostname.parse::<IpAddr>()
        && is_private_ip(&ip)
    {
        return Err(ValidationError::SsrfAttempt(format!(
            "Access to private IP addresses is not allowed: {}",
            ip
        )));
    }

    Ok((hostname, port))
}

fn normalize_target_hostname(hostname: String) -> String {
    if hostname.parse::<IpAddr>().is_ok() {
        return hostname;
    }
    if let Some(stripped) = hostname.strip_suffix('.')
        && stripped.parse::<IpAddr>().is_ok()
    {
        return hostname;
    }
    match hostname.strip_suffix('.') {
        _ if hostname.ends_with("..") => hostname,
        Some(stripped) if !stripped.is_empty() => stripped.to_string(),
        _ => hostname,
    }
}

/// Parse bracketed IPv6 target: `[::1]:443` or `[::1]`
fn parse_bracketed_ipv6(
    target: &str,
) -> std::result::Result<(String, Option<u16>), ValidationError> {
    if let Some(target) = target.strip_prefix('[')
        && let Some(bracket_end) = target.find(']')
    {
        let (hostname, rest) = target.split_at(bracket_end);
        if hostname.parse::<Ipv6Addr>().is_err() {
            return Err(ValidationError::InvalidHostname(
                "Bracketed targets must contain an IPv6 address".to_string(),
            ));
        }
        let rest = rest.strip_prefix(']').unwrap_or(rest);
        let port = if let Some(port_str) = rest.strip_prefix(':') {
            Some(
                port_str
                    .parse::<u16>()
                    .map_err(|_| ValidationError::InvalidPort("Invalid port format".to_string()))?,
            )
        } else if rest.is_empty() {
            None
        } else {
            return Err(ValidationError::InvalidPort(
                "Invalid format after IPv6 address".to_string(),
            ));
        };
        Ok((hostname.to_string(), port))
    } else {
        Err(ValidationError::InvalidHostname(
            "Invalid IPv6 address format - missing closing bracket".to_string(),
        ))
    }
}

/// Parse unbracketed IPv6 target (multiple colons, no brackets).
/// Handles cases like `::1` (localhost), `2001:db8::1` (IPv6 only).
///
/// IMPORTANT: IPv6 addresses with ports MUST use bracketed notation:
/// - Correct: `[::1]:443`, `[2001:db8::1]:8080`
/// - Unbracketed IPv6 targets are treated as host-only values, even when the
///   final hextet is numeric.
fn parse_unbracketed_ipv6(
    target: &str,
) -> std::result::Result<(String, Option<u16>), ValidationError> {
    // First, try parsing as pure IPv6 address (no port)
    if target.parse::<Ipv6Addr>().is_ok() {
        return Ok((target.to_string(), None));
    }

    // Check if this looks like an IPv6 address with a port appended
    // (e.g., "::1:443" or "2001:db8::1:8080")
    let Some(last_colon) = target.rfind(':') else {
        return Ok((target.to_string(), None));
    };
    let (potential_host, potential_port) = target.split_at(last_colon);
    let potential_port = potential_port.strip_prefix(':').unwrap_or(potential_port);
    if let Ok(port) = potential_port.parse::<u16>() {
        // The host part must be a valid IPv6 address
        if potential_host.parse::<Ipv6Addr>().is_ok() {
            // AMBIGUOUS: This could be:
            // - IPv6 address `::1:443` (with port component in address)
            // - IPv6 `::1` with port `443`
            //
            // We REQUIRE bracketed notation to disambiguate.
            // Return an error with helpful guidance
            return Err(ValidationError::InvalidHostname(format!(
                "Ambiguous IPv6 address with port: '{}'. \
                 IPv6 addresses with ports must use bracketed notation. \
                 Use '[{}]:{}' instead.",
                target, potential_host, port
            )));
        }
    }

    // If we reach here, the input looks like IPv6 but couldn't be fully parsed
    // Log a warning for the user to use bracketed notation
    let event_name = "input.target.malformed_ipv6";
    let error_type = "invalid_address_format";
    let message =
        "Potentially malformed IPv6 target; use bracketed notation for addresses with ports";
    tracing::warn!(event_name, error_type, message);

    Ok((target.to_string(), None))
}

/// Parse regular hostname or IPv4 with optional port: `host:port` or `host`
fn parse_host_port(target: &str) -> std::result::Result<(String, Option<u16>), ValidationError> {
    let Some((hostname, port)) = target.split_once(':') else {
        return Ok((target.to_string(), None));
    };
    if port.contains(':') {
        return Err(ValidationError::InvalidPort(
            "Invalid host:port format".to_string(),
        ));
    }

    let port = port
        .parse::<u16>()
        .map_err(|_| ValidationError::InvalidPort("Invalid port format".to_string()))?;
    Ok((hostname.to_string(), Some(port)))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_validate_target() {
        assert!(validate_target("example.com", true).is_ok());
        assert!(validate_target("example.com:443", true).is_ok());

        assert!(validate_target("127.0.0.1", false).is_err());
        assert!(validate_target("10.0.0.1:443", false).is_err());
        assert!(validate_target("192.168.1.1", false).is_err());

        assert!(validate_target("127.0.0.1", true).is_ok());
        assert!(validate_target("10.0.0.1:443", true).is_ok());

        assert!(validate_target("", true).is_err());
        assert!(validate_target("example.com:99999", true).is_err());
    }

    #[test]
    fn test_validate_target_rejects_zero_port_and_repeated_trailing_dots() {
        assert!(matches!(
            validate_target("example.com:0", true),
            Err(ValidationError::InvalidPort(_))
        ));
        assert!(matches!(
            validate_target("example.com..", true),
            Err(ValidationError::InvalidHostname(_))
        ));
    }

    #[test]
    fn test_validate_target_private_ipv6() {
        assert!(validate_target("fc00::1", false).is_err());
        assert!(validate_target("fc00::1", true).is_ok());
    }

    #[test]
    fn test_validate_target_rejects_private_hostnames() {
        assert!(validate_target("localhost", false).is_err());
        assert!(validate_target("service.local", false).is_err());
        assert!(validate_target("service.internal", false).is_err());
    }

    #[test]
    fn test_validate_target_rejects_obfuscated_ip_notation() {
        assert!(validate_target("2130706433", false).is_err());
        assert!(validate_target("127.1", false).is_err());
        assert!(validate_target("0x7f.0x0.0x0.0x1", false).is_err());
    }

    #[test]
    fn test_validate_target_converts_idn_to_ascii_before_ssrf_checks() {
        assert_eq!(
            validate_target("bücher.de:8443", false).unwrap(),
            ("xn--bcher-kva.de".to_string(), Some(8443))
        );
        assert_eq!(
            validate_target("münchen.de.", false).unwrap(),
            ("xn--mnchen-3ya.de".to_string(), None)
        );
        // Full-width forms fold to the ASCII private name before SSRF checks.
        assert!(matches!(
            validate_target("ｌｏｃａｌｈｏｓｔ", false),
            Err(ValidationError::SsrfAttempt(_))
        ));
        assert!(matches!(
            validate_target("dienst.ｌｏｃａｌ", false),
            Err(ValidationError::SsrfAttempt(_))
        ));
        assert!(matches!(
            validate_target("bü cher.de", false),
            Err(ValidationError::InvalidHostname(_))
        ));
    }

    #[test]
    fn test_validate_target_keeps_normal_numeric_hostnames() {
        assert!(validate_target("123.example.com", false).is_ok());
    }

    #[test]
    fn test_validate_target_public_ipv6_allowed() {
        let result = validate_target("2001:4860:4860::8888", false);
        assert!(result.is_ok(), "Expected IPv6 address to be valid");
        let (host, port) = result.expect("test assertion should succeed");
        assert_eq!(host, "2001:4860:4860::8888");
        assert!(port.is_none());
    }

    #[test]
    fn test_validate_target_ipv6_with_port() {
        let result = validate_target("[::1]:443", true);
        assert!(result.is_ok());
        let (host, port) = result.expect("test assertion should succeed");
        assert_eq!(host, "::1");
        assert_eq!(port, Some(443));
    }

    #[test]
    fn test_validate_target_ipv6_without_port() {
        let result = validate_target("::1", true);
        assert!(result.is_ok());
        let (host, port) = result.expect("test assertion should succeed");
        assert_eq!(host, "::1");
        assert!(port.is_none());
    }

    #[test]
    fn test_validate_target_with_max_port() {
        let result = validate_target("example.com:65535", true);
        assert!(result.is_ok());
        let (_host, port) = result.expect("test assertion should succeed");
        assert_eq!(port, Some(65535));
    }

    #[test]
    fn test_validate_target_rejects_hostname_with_extra_colon_segments() {
        let result = validate_target("example.com:443:extra", true);

        assert!(result.is_err());
    }

    #[test]
    fn test_validate_target_allows_max_hostname_with_port() {
        let hostname = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(hostname.len(), 253);

        let result = validate_target(&format!("{}:443", hostname), true);
        assert!(
            result.is_ok(),
            "Hostname at RFC limit should remain valid with a port"
        );
        let (host, port) = result.expect("test assertion should succeed");
        assert_eq!(host, hostname);
        assert_eq!(port, Some(443));
    }

    #[test]
    fn test_validate_target_normalizes_rooted_fqdn() {
        let (host, port) =
            validate_target("example.com.:443", true).expect("rooted FQDN target should be valid");

        assert_eq!(host, "example.com");
        assert_eq!(port, Some(443));
    }

    #[test]
    fn test_validate_target_rejects_dotted_ip_literal() {
        let result = validate_target("192.0.2.1.:443", true);

        assert!(result.is_err());
    }

    #[test]
    fn test_validate_target_trims_outer_whitespace() {
        let (host, port) =
            validate_target("  example.com:443\t", true).expect("target should be trimmed");

        assert_eq!(host, "example.com");
        assert_eq!(port, Some(443));
    }

    #[test]
    fn test_validate_target_rejects_double_trailing_dot() {
        let result = validate_target("example.com..:443", true);

        assert!(result.is_err());
    }

    #[test]
    fn test_validate_target_treats_valid_unbracketed_ipv6_as_host_only() {
        let result = validate_target("::1:443", true);

        assert!(
            result.is_ok(),
            "Valid IPv6 should not be rejected as a port"
        );
        let (host, port) = result.expect("test assertion should succeed");
        assert_eq!(host, "::1:443");
        assert!(port.is_none());
    }

    #[test]
    fn test_validate_target_allows_compact_ipv6_with_numeric_tail() {
        let result = validate_target("2001:db8::1:2", true);

        assert!(result.is_ok(), "Compact IPv6 should remain valid");
        let (host, port) = result.expect("test assertion should succeed");

        assert_eq!(host, "2001:db8::1:2");
        assert!(port.is_none());
    }

    #[test]
    fn test_validate_target_allows_ipv6_with_decimal_looking_hextet() {
        let result = validate_target("2001:db8::443", true);

        assert!(
            result.is_ok(),
            "Valid IPv6 hextet should not be treated as a port"
        );
        let (host, port) = result.expect("test assertion should succeed");

        assert_eq!(host, "2001:db8::443");
        assert!(port.is_none());
    }

    #[test]
    fn test_validate_target_allows_bracketed_ipv6_with_port_only() {
        let result = validate_target("[2001:db8::1]:8443", true);

        assert!(result.is_ok(), "Bracketed IPv6 with port should be allowed");
        let (host, port) = result.expect("test assertion should succeed");

        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, Some(8443));
    }

    #[test]
    fn test_validate_target_allows_bracketed_ipv6_without_port() {
        assert_eq!(
            validate_target("[::1]", true).unwrap(),
            ("::1".to_string(), None)
        );
    }

    #[test]
    fn test_validate_target_rejects_bracketed_hostname() {
        let result = validate_target("[example.com]:443", true);

        assert!(
            result.is_err(),
            "Bracketed target syntax is only valid for IPv6 literals"
        );
    }

    #[test]
    fn test_validate_target_rejects_bracketed_ipv4() {
        let result = validate_target("[192.0.2.1]:443", true);

        assert!(
            result.is_err(),
            "Bracketed target syntax is only valid for IPv6 literals"
        );
    }

    #[test]
    fn test_validate_target_rejects_malformed_bracketed_and_ambiguous_ipv6() {
        for (target, expected) in [
            ("[::1", "missing closing bracket"),
            ("[::1]extra", "Invalid format after IPv6 address"),
            ("[::1]:not-a-port", "Invalid port format"),
            ("2001:db8::1:65535", "Ambiguous IPv6 address with port"),
        ] {
            let error = validate_target(target, true).expect_err(target);
            assert!(error.to_string().contains(expected), "{target}: {error}");
        }

        assert!(validate_target("2001:::1", true).is_err());
        assert!(validate_target("2001:::1:80", true).is_err());
        assert!(validate_target("2001:::invalid", true).is_err());
    }

    #[test]
    fn test_validate_target_rejects_malformed_unbracketed_ipv6() {
        assert!(validate_target("2001::not-ip", true).is_err());
    }

    #[test]
    fn unbracketed_ipv6_parser_safely_handles_missing_colons() {
        assert_eq!(
            parse_unbracketed_ipv6("not-ipv6").unwrap(),
            ("not-ipv6".to_string(), None)
        );
    }

    #[test]
    fn malformed_ipv6_warning_is_structured_and_does_not_echo_target() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            for target in ["2001:::private-target", "2001:::1:80"] {
                assert!(validate_target(target, true).is_err());
            }
        });
        CapturedOutput(output.clone())
            .make_writer()
            .flush()
            .expect("captured event writer should flush");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| {
            event["fields"]["event_name"] == "input.target.malformed_ipv6"
                && event["fields"]["error_type"] == "invalid_address_format"
                && event["fields"]["message"]
                    == "Potentially malformed IPv6 target; use bracketed notation for addresses with ports"
        }));
        assert!(!output.contains("private-target"));
    }
}
