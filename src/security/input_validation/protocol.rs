use super::ValidationError;

/// Validate STARTTLS protocol name
///
/// # Security Requirements
/// - Allows only known STARTTLS protocols
/// - Prevents command injection via protocol field
pub fn validate_starttls_protocol(protocol: &str) -> std::result::Result<(), ValidationError> {
    const VALID_PROTOCOLS: &[&str] = &[
        "smtp",
        "pop3",
        "imap",
        "ftp",
        "xmpp",
        "xmpp-server",
        "irc",
        "postgres",
        "postgresql",
        "psql",
        "mysql",
        "lmtp",
        "nntp",
        "sieve",
        "ldap",
        "telnet",
    ];

    let normalized = protocol.trim().to_ascii_lowercase();

    if !VALID_PROTOCOLS.contains(&normalized.as_str()) {
        return Err(ValidationError::InvalidProtocol(format!(
            "Unknown STARTTLS protocol: '{}'. Valid protocols: {}",
            protocol,
            VALID_PROTOCOLS.join(", ")
        )));
    }

    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_starttls_protocol() {
        assert!(validate_starttls_protocol("smtp").is_ok());
        assert!(validate_starttls_protocol("imap").is_ok());
        assert!(validate_starttls_protocol(" SMTP ").is_ok());
        assert!(validate_starttls_protocol("postgresql").is_ok());
        assert!(validate_starttls_protocol("psql").is_ok());
        assert!(validate_starttls_protocol("xmpp-server").is_ok());
        assert!(validate_starttls_protocol("telnet").is_ok());
        assert!(validate_starttls_protocol("invalid").is_err());
        assert!(validate_starttls_protocol("smtp; whoami").is_err());
    }
}
