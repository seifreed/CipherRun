use super::ValidationError;
use super::looks_like_obfuscated_ip;
use std::net::IpAddr;

/// Maximum length for hostname (RFC 1035)
const MAX_HOSTNAME_LENGTH: usize = 253;

/// Maximum length for label in hostname (RFC 1035)
const MAX_LABEL_LENGTH: usize = 63;

/// Convert an internationalized (Unicode) hostname to its ASCII form.
///
/// ASCII input is returned unchanged, so IP literals, punycode (`xn--`) names
/// and ordinary hostnames keep their existing validation path. Input with any
/// non-ASCII character is mapped with strict UTS-46 / IDNA2008 processing
/// (STD3 ASCII rules, hyphen checks, Bidi and CONTEXTJ rules, DNS length
/// limits): `bücher.de` becomes `xn--bcher-kva.de`, ideographic full stops
/// are mapped to `.`, and disallowed code points are rejected. A single
/// rooted-FQDN trailing dot is preserved so callers keep their own
/// trailing-dot rules. The result still has to pass [`validate_hostname`].
pub fn hostname_to_ascii(hostname: &str) -> std::result::Result<String, ValidationError> {
    if hostname.is_ascii() {
        return Ok(hostname.to_string());
    }
    let (name, root_dot) = match hostname.strip_suffix('.') {
        Some(stripped) => (stripped, "."),
        None => (hostname, ""),
    };
    let ascii = idna::domain_to_ascii_strict(name).map_err(|_| {
        ValidationError::InvalidHostname(format!(
            "{:?} is not a valid internationalized domain name (IDNA2008/UTS-46 rejects it: disallowed code point, bad label, or invalid length)",
            hostname
        ))
    })?;
    tracing::debug!(event_name = "input.hostname.idn_converted", operation = "hostname_to_ascii", unicode = ?hostname, ascii = %ascii, outcome = "converted");
    Ok(format!("{ascii}{root_dot}"))
}

/// Validate hostname according to RFC 1035 and RFC 1123
///
/// # Security Requirements
/// - Prevents command injection via shell metacharacters
/// - Enforces DNS hostname format
/// - Rejects path separators and special characters
/// - Validates length constraints per RFC 1035
pub fn validate_hostname(hostname: &str) -> std::result::Result<(), ValidationError> {
    let hostname = match hostname.strip_suffix('.') {
        _ if hostname.ends_with("..") => hostname,
        Some(stripped) if !stripped.is_empty() && stripped.parse::<IpAddr>().is_err() => stripped,
        _ => hostname,
    };

    if hostname.is_empty() {
        return Err(ValidationError::InvalidHostname(
            "Hostname cannot be empty".to_string(),
        ));
    }

    if hostname.len() > MAX_HOSTNAME_LENGTH {
        return Err(ValidationError::InvalidHostname(format!(
            "Hostname too long (max {} characters)",
            MAX_HOSTNAME_LENGTH
        )));
    }

    // Check for dangerous characters that could enable command injection
    let dangerous_chars = [
        '|', '&', ';', '$', '`', '\n', '\r', '<', '>', '(', ')', '{', '}', '\'', '"', ' ',
    ];
    for ch in dangerous_chars.iter() {
        if hostname.contains(*ch) {
            return Err(ValidationError::InvalidHostname(format!(
                "Hostname contains forbidden character: '{}'",
                ch
            )));
        }
    }

    // Check for path separators
    if hostname.contains('/') || hostname.contains('\\') {
        return Err(ValidationError::InvalidHostname(
            "Hostname cannot contain path separators".to_string(),
        ));
    }

    // Validate as either IP address or DNS hostname
    if hostname.parse::<IpAddr>().is_ok() {
        return Ok(());
    }

    if looks_like_obfuscated_ip(hostname) {
        return Err(ValidationError::InvalidHostname(format!(
            "Hostname cannot use obfuscated IP notation: {}",
            hostname
        )));
    }

    // Validate DNS hostname format
    let labels: Vec<&str> = hostname.split('.').collect();

    for label in labels {
        if label.is_empty() || label.len() > MAX_LABEL_LENGTH {
            return Err(ValidationError::InvalidHostname(format!(
                "Label '{}' has invalid length (must be 1-{} characters)",
                label, MAX_LABEL_LENGTH
            )));
        }

        let label_char_count = label.chars().count();
        for (i, ch) in label.chars().enumerate() {
            let is_first = i == 0;
            let is_last = i == label_char_count - 1;

            let is_valid = ch.is_ascii_alphanumeric() || (ch == '-' && !is_first && !is_last);
            if !is_valid {
                return Err(ValidationError::InvalidHostname(format!(
                    "Label '{}' contains invalid character or invalid position for hyphen",
                    label
                )));
            }
        }
    }

    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_to_ascii_converts_unicode_idns() {
        for (unicode, ascii) in [
            ("bücher.de", "xn--bcher-kva.de"),
            ("münchen.de", "xn--mnchen-3ya.de"),
            ("例え.jp", "xn--r8jz45g.jp"),
            ("例え。jp", "xn--r8jz45g.jp"),
            ("BÜCHER.de", "xn--bcher-kva.de"),
            ("bücher.de.", "xn--bcher-kva.de."),
        ] {
            let converted = hostname_to_ascii(unicode).expect(unicode);
            assert_eq!(converted, ascii, "{unicode}");
            assert!(validate_hostname(&converted).is_ok(), "{unicode}");
        }
    }

    #[derive(Clone)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn hostname_to_ascii_logs_one_structured_conversion_event() {
        let captured = Captured(Default::default());
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            hostname_to_ascii("example.com").unwrap();
            hostname_to_ascii("bücher.de").unwrap();
        });

        let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 1, "{output}");
        let fields = &events[0]["fields"];
        assert_eq!(events[0]["level"], "DEBUG");
        assert_eq!(fields["event_name"], "input.hostname.idn_converted");
        assert_eq!(fields["ascii"], "xn--bcher-kva.de");
        assert_eq!(fields["outcome"], "converted");
    }

    #[test]
    fn hostname_to_ascii_leaves_ascii_input_unchanged() {
        for host in [
            "Example.COM",
            "xn--bcher-kva.de",
            "192.0.2.1",
            "::1",
            "bad host",
        ] {
            assert_eq!(hostname_to_ascii(host).unwrap(), host);
        }
    }

    #[test]
    fn hostname_to_ascii_rejects_invalid_idns() {
        for host in [
            "bü cher.de",
            "bü|cher.de",
            "bücher..de",
            "-bücher.de",
            "\u{202e}bücher.de",
            "a\u{200d}ü.de",
            "ü.1\u{05d0}.de",
            &format!("{}ü.de", "a".repeat(70)),
        ] {
            let error = hostname_to_ascii(host).expect_err(host).to_string();
            assert!(
                error.contains("not a valid internationalized domain name"),
                "{host}: {error}"
            );
        }
    }

    #[test]
    fn test_validate_hostname_valid() {
        assert!(validate_hostname("example.com").is_ok());
        assert!(validate_hostname("example.com.").is_ok());
        assert!(validate_hostname("sub.example.com").is_ok());
        assert!(validate_hostname("192.168.1.1").is_ok());
        assert!(validate_hostname("localhost").is_ok());
        assert!(validate_hostname("test-server-01.example.com").is_ok());
    }

    #[test]
    fn test_validate_hostname_rejects_dotted_ip_literal() {
        assert!(validate_hostname("192.168.1.1.").is_err());
    }

    #[test]
    fn test_validate_hostname_invalid() {
        assert!(validate_hostname("example.com; rm -rf /").is_err());
        assert!(
            validate_hostname("example\\com")
                .expect_err("backslash is a path separator")
                .to_string()
                .contains("path separators")
        );
        assert!(validate_hostname("example.com|whoami").is_err());
        assert!(validate_hostname("example.com`id`").is_err());
        assert!(validate_hostname("example.com$(whoami)").is_err());
        assert!(validate_hostname("../../etc/passwd").is_err());
        assert!(validate_hostname("example.com/../../etc").is_err());
        assert!(validate_hostname("example com").is_err());
        assert!(validate_hostname("example\ncom").is_err());
        assert!(validate_hostname("").is_err());
        assert!(validate_hostname(".").is_err());
        assert!(validate_hostname(&"a".repeat(300)).is_err());
        assert!(validate_hostname("127.1").is_err());
        assert!(validate_hostname("2130706433").is_err());
    }

    #[test]
    fn test_validate_hostname_label_length_boundaries() {
        let valid_label = "a".repeat(63);
        let valid_host = format!("{}.com", valid_label);
        assert!(validate_hostname(&valid_host).is_ok());

        let invalid_label = "b".repeat(64);
        let invalid_host = format!("{}.com", invalid_label);
        assert!(validate_hostname(&invalid_host).is_err());
    }

    #[test]
    fn test_validate_hostname_hyphen_positions() {
        assert!(validate_hostname("-example.com").is_err());
        assert!(validate_hostname("example-.com").is_err());
        assert!(validate_hostname("exa-mple.com").is_ok());
    }

    #[test]
    fn test_validate_hostname_rejects_empty_label() {
        assert!(validate_hostname("example..com").is_err());
        assert!(validate_hostname("example.com..").is_err());
    }
}
