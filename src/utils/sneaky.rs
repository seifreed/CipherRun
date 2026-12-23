// Sneaky mode utilities - Reduce traces in target logs

/// Generic User-Agent for sneaky mode (common Firefox on Linux)
pub const SNEAKY_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:94.0) Gecko/20100101 Firefox/94.0";

/// Default User-Agent of the scan's HTTP requests (Chrome on Windows, the
/// most common browser). Bot-management CDNs (Akamai) answer a bare
/// `Mozilla/5.0` or a request without User-Agent with a 403 or stall it for
/// tens of seconds, so probes that need the real page send this one.
pub const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Generic hostname for SMTP/LMTP EHLO/HELO commands
pub const SNEAKY_SMTP_HOSTNAME: &str = "google.com";

/// Generic hostname for other protocols
pub const SNEAKY_GENERIC_HOSTNAME: &str = "localhost";

/// Sneaky mode configuration
#[derive(Debug, Clone, Default)]
pub struct SneakyConfig {
    pub enabled: bool,
}

impl SneakyConfig {
    /// Create new sneaky config
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Get User-Agent to use
    pub fn user_agent(&self) -> &'static str {
        if self.enabled {
            SNEAKY_USER_AGENT
        } else {
            BROWSER_USER_AGENT
        }
    }

    /// Get hostname to use for SMTP/LMTP
    pub fn smtp_hostname(&self) -> &'static str {
        if self.enabled {
            SNEAKY_SMTP_HOSTNAME
        } else {
            "localhost"
        }
    }

    /// Get generic hostname
    pub fn generic_hostname(&self) -> &'static str {
        if self.enabled {
            SNEAKY_GENERIC_HOSTNAME
        } else {
            "localhost"
        }
    }

    /// Check if we should use sneaky mode
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sneaky_config() {
        let sneaky = SneakyConfig::new(true);
        assert!(sneaky.is_enabled());
        assert_eq!(sneaky.user_agent(), SNEAKY_USER_AGENT);
    }

    #[test]
    fn test_normal_config() {
        let normal = SneakyConfig::new(false);
        assert!(!normal.is_enabled());
        assert_eq!(
            normal.user_agent(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        );
    }

    #[test]
    fn test_hostname_toggles() {
        for (enabled, expected_smtp, expected_generic) in [
            (true, SNEAKY_SMTP_HOSTNAME, SNEAKY_GENERIC_HOSTNAME),
            (false, "localhost", "localhost"),
        ] {
            let config = SneakyConfig::new(enabled);
            assert_eq!(config.smtp_hostname(), expected_smtp);
            assert_eq!(config.generic_hostname(), expected_generic);
        }
    }

    #[test]
    fn test_default_config_is_disabled() {
        let config = SneakyConfig::default();
        assert!(!config.is_enabled());
        assert_eq!(config.generic_hostname(), "localhost");
    }

    #[test]
    fn test_user_agent_toggle() {
        for (enabled, expected) in [(false, "Chrome"), (true, "Firefox")] {
            let config = SneakyConfig::new(enabled);
            assert!(config.user_agent().contains(expected));
        }
    }
}
