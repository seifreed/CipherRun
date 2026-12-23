use crate::Result;
use crate::error::TlsError;
use crate::security::input_validation::{hostname_to_ascii, looks_like_obfuscated_ip};
use std::net::{IpAddr, Ipv6Addr};

/// Canonical target formatter.
///
/// Hostnames and IPv4 addresses are rendered as `host:port`.
/// IPv6 addresses are rendered as `[host]:port` to avoid ambiguity.
pub fn canonical_target(hostname: &str, port: u16) -> String {
    let hostname = unbracket_host(hostname);

    if hostname.parse::<IpAddr>().is_ok() && hostname.contains(':') {
        format!("[{}]:{}", hostname, port)
    } else {
        format!("{}:{}", hostname, port)
    }
}

/// Build a TLS server name from a hostname or IP literal.
///
/// This accepts DNS names, bracketed IPv6 literals, and raw IP literals.
/// IP targets are converted to `ServerName::IpAddress` so they can be used
/// in TLS handshakes without being treated as invalid DNS names.
pub fn server_name_for_hostname(
    hostname: &str,
) -> crate::Result<rustls_pki_types::ServerName<'static>> {
    let hostname = normalize_dns_hostname(unbracket_host(hostname).to_string());

    if looks_like_obfuscated_ip(&hostname) {
        return Err(crate::error::TlsError::ParseError {
            message: "Invalid DNS name".into(),
        });
    }

    if let Ok(ip) = hostname.parse::<IpAddr>() {
        return Ok(rustls_pki_types::ServerName::from(ip).to_owned());
    }

    rustls_pki_types::ServerName::try_from(hostname.to_string()).map_err(|_| {
        crate::error::TlsError::ParseError {
            message: "Invalid DNS name".into(),
        }
    })
}

/// Canonicalize a DNS hostname by removing a single trailing dot.
///
/// `example.com.` is a valid absolute (rooted) FQDN and resolves fine, but the
/// rooted form must not reach the TLS layer: the SNI extension (RFC 6066
/// `HostName`) forbids a trailing dot, rustls' DNS `ServerName` rejects it, and
/// a certificate's SAN never carries one — so leaving it on causes the TLS 1.3
/// probe to fail and a spurious hostname mismatch. IP literals (which never end
/// in a dot) and the bare root `.` are left untouched.
pub fn normalize_dns_hostname(hostname: String) -> String {
    if hostname.parse::<IpAddr>().is_ok() {
        return hostname;
    }
    if let Some(stripped) = hostname.strip_suffix('.')
        && stripped.parse::<IpAddr>().is_ok()
    {
        return hostname;
    }
    match hostname.strip_suffix('.') {
        Some(stripped) if !stripped.is_empty() => stripped.to_string(),
        _ => hostname,
    }
}

/// Choose the hostname to use for an SNI extension.
///
/// Explicit overrides win. Otherwise, raw IP literals are omitted because SNI
/// is defined for DNS hostnames, not address literals.
pub fn sni_hostname_for_target(hostname: &str, override_hostname: Option<&str>) -> Option<String> {
    if let Some(override_hostname) = override_hostname {
        return Some(override_hostname.to_string());
    }

    let hostname = unbracket_host(hostname);

    if hostname.parse::<IpAddr>().is_ok() || looks_like_obfuscated_ip(hostname) {
        None
    } else {
        Some(hostname.to_string())
    }
}

/// Display a hostname without a port.
///
/// IPv6 literals are bracketed so the display remains unambiguous.
pub fn display_target_host(hostname: &str) -> String {
    let hostname = unbracket_host(hostname);

    if hostname.contains(':') {
        format!("[{}]", hostname)
    } else {
        hostname.to_string()
    }
}

/// Split a target string into hostname and optional port without resolving DNS.
///
/// This parser accepts URLs, bracketed IPv6, raw IPv6 literals, and `host[:port]`
/// inputs. Raw IPv6 literals without brackets are treated as host-only values.
pub fn split_target_host_port(input: &str) -> Result<(String, Option<u16>)> {
    let input = input.trim();
    if input.trim().is_empty() {
        crate::tls_bail!("Target cannot be empty");
    }

    if input.contains("://") {
        return split_url_target(input);
    }

    if let Some(rest) = input.strip_prefix('[') {
        return split_bracketed_target(rest);
    }

    if let Ok(ipv6) = input.parse::<Ipv6Addr>() {
        return Ok((ipv6.to_string(), None));
    }

    if let Some((host, port_str)) = input.rsplit_once(':')
        && !host.contains(':')
    {
        let host = host.trim();
        if host.is_empty() {
            crate::tls_bail!("Target host cannot be empty");
        }
        return Ok((ascii_target_host(host)?, Some(parse_port(port_str.trim())?)));
    }

    if input.contains(':') {
        crate::tls_bail!("Invalid target format: use [IPv6]:port for IPv6 addresses with ports");
    }

    Ok((ascii_target_host(input)?, None))
}

/// Map a Unicode (IDN) target host to its ASCII form; ASCII is unchanged.
/// Reject a `--port` that differs from a port written in the target
/// (`host:443 --port 8443`): neither value silently wins. `embedded_port` is
/// the port [`split_target_host_port`] returned for `target`; a URL's scheme
/// default (`https://host`) is not a written port and never conflicts.
pub fn reject_port_conflict(
    target: &str,
    embedded_port: Option<u16>,
    port: Option<u16>,
) -> Result<()> {
    reject_port_flag_conflict(target, embedded_port, port, "--port")
}

/// [`reject_port_conflict`] for a port given by another flag, named in the
/// error (`pqc --ssh-host host:22 --ssh-port 2222`).
pub fn reject_port_flag_conflict(
    target: &str,
    embedded_port: Option<u16>,
    port: Option<u16>,
    flag: &str,
) -> Result<()> {
    match (embedded_port, port) {
        (Some(written), Some(port)) if written != port && names_port(target) => {
            Err(TlsError::InvalidInput {
                message: format!(
                    "conflicting ports: the target names port {written} but {flag} is {port}; give the port once or make them match"
                ),
            })
        }
        _ => Ok(()),
    }
}

/// Whether the target text itself carries a port; a URL without one gets its
/// scheme's default port from the parser.
fn names_port(target: &str) -> bool {
    let Some((_, rest)) = target.trim().split_once("://") else {
        return true;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_end = authority.rfind(']').map_or(0, |end| end + 1);
    authority[host_end..].contains(':')
}

fn ascii_target_host(host: &str) -> Result<String> {
    hostname_to_ascii(host).map_err(|error| TlsError::InvalidInput {
        message: error.to_string(),
    })
}

/// Parse port from string.
pub fn parse_port(port_str: &str) -> Result<u16> {
    let port = port_str
        .parse::<u16>()
        .map_err(|e| TlsError::Other(format!("Invalid port number: {e}")))?;
    if port == 0 {
        crate::tls_bail!("Port must be between 1 and 65535");
    }
    Ok(port)
}

fn split_url_target(input: &str) -> Result<(String, Option<u16>)> {
    let url = url::Url::parse(input)?;
    if !matches!(url.scheme(), "http" | "https") {
        crate::tls_bail!("Unsupported target URL scheme: {}", url.scheme());
    }
    if !url.username().is_empty() || url.password().is_some() {
        crate::tls_bail!("Target URL must not contain credentials");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        crate::tls_bail!("Target URL must not include a path, query, or fragment");
    }
    // `host_str()` keeps the brackets of an IPv6 literal (`[2001:db8::1]`),
    // which no later stage accepts; take the address itself instead.
    let host = match url.host().expect("parsed HTTP(S) URLs always have a host") {
        url::Host::Ipv6(address) => address.to_string(),
        host => host.to_string(),
    };
    if matches!(url.port(), Some(0)) {
        crate::tls_bail!("Port must be between 1 and 65535");
    }
    Ok((host, url.port_or_known_default()))
}

fn split_bracketed_target(rest: &str) -> Result<(String, Option<u16>)> {
    let Some(bracket_end) = rest.find(']') else {
        return Err(TlsError::Other(
            "Invalid IPv6 address format - missing closing bracket".to_string(),
        ));
    };

    let (hostname, suffix) = rest.split_at(bracket_end);
    if hostname.parse::<Ipv6Addr>().is_err() {
        crate::tls_bail!("Bracketed targets must contain an IPv6 address");
    }
    let hostname = hostname.to_string();
    let suffix = suffix.strip_prefix(']').unwrap_or(suffix);
    if suffix.is_empty() {
        return Ok((hostname, None));
    }
    if let Some(port_str) = suffix.strip_prefix(':') {
        return Ok((hostname, Some(parse_port(port_str.trim())?)));
    }
    Err(TlsError::Other(
        "Invalid format after IPv6 address".to_string(),
    ))
}

fn unbracket_host(hostname: &str) -> &str {
    hostname
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(hostname)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{reject_port_conflict, split_target_host_port};

    #[test]
    fn split_target_converts_unicode_hosts_to_ascii() {
        for (input, expected) in [
            ("bücher.de", ("xn--bcher-kva.de", None)),
            ("münchen.de:8443", ("xn--mnchen-3ya.de", Some(8443))),
            ("https://例え.jp", ("xn--r8jz45g.jp", Some(443))),
        ] {
            let (host, port) = split_target_host_port(input).expect(input);
            assert_eq!((host.as_str(), port), expected, "{input}");
        }
        let error = split_target_host_port("bü cher.de:443").unwrap_err();
        assert!(matches!(error, crate::TlsError::InvalidInput { .. }));
        assert!(error.to_string().contains("internationalized domain name"));
        assert!(split_target_host_port("bü|cher.de").is_err());
    }

    #[test]
    fn split_url_target_unbrackets_ipv6_hosts() {
        for (input, port) in [
            ("https://[2606:4700::6810:84e5]", Some(443)),
            ("https://[2606:4700::6810:84E5]:8443/", Some(8443)),
            ("http://[2606:4700::6810:84e5]", Some(80)),
        ] {
            assert_eq!(
                split_target_host_port(input).expect(input),
                ("2606:4700::6810:84e5".to_string(), port),
                "{input}"
            );
        }
        assert_eq!(
            split_target_host_port("https://192.0.2.1:8443").unwrap(),
            ("192.0.2.1".to_string(), Some(8443))
        );
    }

    #[test]
    fn reject_port_conflict_only_rejects_two_different_written_ports() {
        for (target, port) in [
            ("example.com:443", Some(443)),
            ("example.com", Some(8443)),
            ("example.com:443", None),
            ("https://example.com", Some(8443)),
            ("https://[2001:db8::1]/", Some(8443)),
        ] {
            let (_, embedded) = split_target_host_port(target).unwrap();
            reject_port_conflict(target, embedded, port).expect(target);
        }
        for (target, written) in [
            ("example.com:443", 443),
            ("https://example.com:443/", 443),
            ("https://[2001:db8::1]:8080", 8080),
            ("[2001:db8::1]:443", 443),
        ] {
            let (_, embedded) = split_target_host_port(target).unwrap();
            let error = reject_port_conflict(target, embedded, Some(8443))
                .expect_err(target)
                .to_string();
            assert!(
                error.contains(&format!(
                    "the target names port {written} but --port is 8443"
                )),
                "{error}"
            );
        }
    }

    #[test]
    fn split_https_target_uses_explicit_port() {
        assert_eq!(
            split_target_host_port("https://example.com:8443").unwrap(),
            ("example.com".to_string(), Some(8443))
        );
    }
}
