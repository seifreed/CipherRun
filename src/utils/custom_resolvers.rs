/// Custom DNS Resolvers - Support for custom DNS resolver configuration
///
/// This module provides functionality to use custom DNS resolvers instead of
/// the system default resolvers. This is useful for:
/// - Testing with specific DNS servers (e.g., Google DNS, Cloudflare DNS)
/// - DNS enumeration and reconnaissance
/// - Testing behind corporate proxies with custom DNS
/// - Avoiding DNS spoofing or poisoning from ISP DNS
use crate::Result;
use crate::security::input_validation::{looks_like_obfuscated_ip, validate_resolved_ips};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, Record};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use tokio::net::TcpStream;

/// Custom DNS resolver configuration
pub struct CustomResolver {
    /// Addresses of DNS resolvers to use
    resolvers: Vec<SocketAddr>,
    /// Timeout for DNS queries
    query_timeout: Duration,
}

impl CustomResolver {
    /// Create a new custom resolver from a list of resolver addresses
    ///
    /// # Arguments
    /// * `resolvers` - List of DNS resolver addresses (can be IP:port or just IP)
    ///   - If only IP is provided, port 53 is assumed
    ///   - Examples: "8.8.8.8", "1.1.1.1:53", "208.67.222.222:5353"
    ///
    /// # Returns
    /// A Result containing the new CustomResolver or an error if parsing fails
    ///
    /// # Errors
    /// Returns an error if any resolver address cannot be parsed
    ///
    /// # Examples
    /// ```ignore
    /// let resolver = CustomResolver::new(vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()])?;
    /// ```
    pub fn new(resolvers: Vec<String>) -> Result<Self> {
        let mut parsed_resolvers = Vec::new();

        for resolver_str in resolvers {
            let resolver_str = resolver_str.trim();

            // Prefer full socket address parsing first (handles IPv4:port and [IPv6]:port).
            let socket_addr = if let Ok(addr) = SocketAddr::from_str(resolver_str) {
                addr
            } else if let Some(ip_str) = resolver_str
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
            {
                let ip = IpAddr::from_str(ip_str).map_err(|_| crate::TlsError::InvalidInput {
                    message: format!("Invalid resolver address '{}'", resolver_str),
                })?;
                SocketAddr::new(ip, 53)
            } else if let Ok(ip) = IpAddr::from_str(resolver_str) {
                // Bare IP (IPv4 or IPv6) -> default DNS port 53.
                SocketAddr::new(ip, 53)
            } else if resolver_str.contains(':') {
                return Err(crate::TlsError::InvalidInput {
                    message: format!(
                        "Invalid resolver address '{}': expected [IPv6]:port or IPv4:port",
                        resolver_str
                    ),
                });
            } else {
                return Err(crate::TlsError::InvalidInput {
                    message: format!("Invalid resolver address '{}'", resolver_str),
                });
            };

            if socket_addr.port() == 0 {
                return Err(crate::TlsError::InvalidInput {
                    message: format!(
                        "Invalid resolver address '{}': port must be between 1 and 65535",
                        resolver_str
                    ),
                });
            }

            parsed_resolvers.push(socket_addr);
        }

        if parsed_resolvers.is_empty() {
            return Err(crate::TlsError::InvalidInput {
                message: "No valid resolvers provided".to_string(),
            });
        }

        Ok(Self {
            resolvers: parsed_resolvers,
            query_timeout: crate::constants::DNS_QUERY_TIMEOUT,
        })
    }

    /// Set the query timeout
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.query_timeout = timeout;
        self
    }

    /// Build a plain (non-validating) resolver over the configured servers.
    pub fn build_resolver(&self) -> Result<TokioResolver> {
        self.resolver_builder()
            .build()
            .map_err(map_resolver_initialization_error)
    }

    /// Build a resolver over the configured servers that validates DNSSEC
    /// from the root trust anchor and marks each answer with its proof.
    pub fn build_validating_resolver(&self) -> Result<TokioResolver> {
        let mut builder = self.resolver_builder();
        builder.options_mut().validate = true;
        builder.build().map_err(map_resolver_initialization_error)
    }

    fn resolver_builder(&self) -> hickory_resolver::ResolverBuilder<TokioRuntimeProvider> {
        let name_servers = self
            .resolvers
            .iter()
            .map(|resolver| {
                let mut udp = ConnectionConfig::udp();
                udp.port = resolver.port();

                let mut tcp = ConnectionConfig::tcp();
                tcp.port = resolver.port();

                NameServerConfig::new(resolver.ip(), true, vec![udp, tcp])
            })
            .collect();

        let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);

        TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
    }

    /// Resolve a hostname to IP addresses using custom resolvers
    ///
    /// Attempts to resolve the hostname using each configured resolver.
    /// Returns results from the first resolver that successfully responds.
    ///
    /// # Arguments
    /// * `hostname` - The hostname to resolve
    ///
    /// # Returns
    /// A Result containing a vector of resolved IP addresses
    ///
    /// # Errors
    /// Returns an error if all resolvers fail or the hostname cannot be resolved
    ///
    /// # Examples
    /// ```ignore
    /// let ips = resolver.resolve("example.com").await?;
    /// for ip in ips {
    ///     println!("IP: {}", ip);
    /// }
    /// ```
    pub async fn resolve(&self, hostname: &str) -> Result<Vec<IpAddr>> {
        let ips = self.resolve_addresses(hostname).await?;
        validate_custom_resolved_ips(hostname, &ips)?;
        Ok(ips)
    }

    /// Resolve a hostname like [`Self::resolve`] but without the
    /// private-address check, sorted and de-duplicated.
    ///
    /// SECURITY: the caller must apply its own SSRF policy to every address it
    /// will connect to. The scanner uses this so the check runs after the
    /// `-4`/`-6` family filter, on exactly the addresses it will contact.
    pub async fn resolve_addresses(&self, hostname: &str) -> Result<Vec<IpAddr>> {
        validate_custom_resolver_hostname(hostname, "hostname")?;

        let resolver = self.build_resolver()?;
        // DnsResolutionFailed keeps the system resolver's classification: an
        // authoritative NXDOMAIN/NODATA is NotFound (permanent), SERVFAIL, a
        // refused or unreachable resolver and timeouts are transient.
        let response = tokio::time::timeout(self.query_timeout, resolver.lookup_ip(hostname))
            .await
            .map_err(|_| crate::TlsError::DnsResolutionFailed {
                hostname: hostname.to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Timed out resolving hostname with custom resolvers",
                ),
            })?
            .map_err(|error| crate::TlsError::DnsResolutionFailed {
                hostname: hostname.to_string(),
                source: crate::utils::network::dns_lookup_error(&error, "custom resolvers"),
            })?;

        normalize_custom_resolved_ips(hostname, response.iter().collect())
    }

    /// Resolve MX records for a domain using the configured resolvers.
    pub async fn lookup_mx(&self, hostname: &str) -> Result<Vec<(u16, String)>> {
        validate_custom_resolver_hostname(hostname, "MX hostname")?;

        let resolver = self.build_resolver()?;
        let response = tokio::time::timeout(self.query_timeout, resolver.mx_lookup(hostname))
            .await
            .map_err(|_| crate::TlsError::InvalidHandshake {
                details: format!(
                    "Timed out resolving MX records for '{}' with custom resolvers",
                    hostname
                ),
            })?
            .map_err(|error| crate::TlsError::InvalidHandshake {
                details: format!(
                    "Failed to resolve MX records for '{}' with custom resolvers: {}",
                    hostname, error
                ),
            })?;

        collect_mx_records(response.answers(), hostname)
    }

    /// Get the list of configured resolvers
    pub fn resolvers(&self) -> &[SocketAddr] {
        &self.resolvers
    }

    /// Validate resolver addresses without actually performing queries
    ///
    /// This checks that all resolver addresses are valid and reachable.
    /// Returns a list of which resolvers are responsive.
    pub async fn validate_resolvers(&self) -> Vec<(SocketAddr, bool)> {
        let mut results = Vec::new();

        for resolver in &self.resolvers {
            let is_responsive = resolver_is_responsive(*resolver, Duration::from_secs(2)).await;
            results.push((*resolver, is_responsive));
        }

        results
    }

    /// Get the primary (first) resolver
    pub fn primary_resolver(&self) -> Option<SocketAddr> {
        self.resolvers.first().copied()
    }

    /// Get the number of configured resolvers
    pub fn count(&self) -> usize {
        self.resolvers.len()
    }

    /// Get the query timeout
    pub fn delay(&self) -> Duration {
        self.query_timeout
    }
}

fn map_resolver_initialization_error(error: impl std::fmt::Display) -> crate::TlsError {
    crate::TlsError::ConfigError {
        message: format!("Failed to initialize custom DNS resolver: {error}"),
    }
}

fn normalize_custom_resolved_ips(hostname: &str, mut all_ips: Vec<IpAddr>) -> Result<Vec<IpAddr>> {
    all_ips.sort();
    all_ips.dedup();

    if all_ips.is_empty() {
        return Err(crate::TlsError::InvalidHandshake {
            details: format!(
                "Failed to resolve hostname '{}' with custom resolvers",
                hostname
            ),
        });
    }

    Ok(all_ips)
}

fn collect_mx_records(answers: &[Record], hostname: &str) -> Result<Vec<(u16, String)>> {
    let mut records = Vec::new();
    for record in answers {
        if let RData::MX(mx) = &record.data
            && let Some(hostname) = normalize_mx_hostname(&mx.exchange.to_utf8())?
        {
            records.push((mx.preference, hostname));
        }
    }
    records.sort_by_key(|(priority, hostname)| (*priority, hostname.clone()));
    records.dedup();

    if records.is_empty() {
        return Err(no_mx_records_error(hostname));
    }

    Ok(records)
}

/// A domain without a usable MX record: none published, or only a null MX
/// (`.`, RFC 7505). It names only the domain the user asked for, so the CLI
/// shows it instead of exiting with just an error code.
pub(crate) fn no_mx_records_error(domain: &str) -> crate::TlsError {
    crate::TlsError::DnsResolutionFailed {
        hostname: domain.to_string(),
        source: std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "No MX records found (none published, or a null MX \".\": the domain accepts no mail, RFC 7505)",
        ),
    }
}

async fn resolver_is_responsive(resolver: SocketAddr, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect(resolver)).await,
        Ok(Ok(_))
    )
}

fn normalize_mx_hostname(hostname: &str) -> Result<Option<String>> {
    let hostname = hostname.trim();
    if hostname == "." {
        return Ok(None);
    }
    let hostname = hostname.trim_end_matches('.').to_string();
    crate::security::validate_hostname(&hostname).map_err(|error| {
        crate::TlsError::InvalidInput {
            message: format!("Invalid MX hostname: {error}"),
        }
    })?;
    let normalized_host = hostname.to_ascii_lowercase();
    if normalized_host == "localhost"
        || normalized_host.ends_with(".local")
        || normalized_host.ends_with(".internal")
    {
        return Err(crate::TlsError::InvalidInput {
            message: format!("Invalid MX hostname: private/local host {hostname}"),
        });
    }
    if hostname.parse::<IpAddr>().is_ok() || looks_like_obfuscated_ip(&hostname) {
        return Err(crate::TlsError::InvalidInput {
            message: format!("Invalid MX hostname: IP-like host {hostname}"),
        });
    }
    Ok(Some(hostname))
}

fn validate_custom_resolver_hostname(hostname: &str, label: &str) -> Result<()> {
    crate::security::validate_hostname(hostname).map_err(|error| crate::TlsError::InvalidInput {
        message: format!("Invalid custom resolver {label}: {error}"),
    })
}

fn validate_custom_resolved_ips(hostname: &str, ips: &[IpAddr]) -> Result<()> {
    validate_resolved_ips(ips, false).map_err(|error| crate::TlsError::InvalidInput {
        message: format!("Custom resolver result failed SSRF validation for {hostname}: {error}"),
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::{Name, rdata::MX};

    fn mx_record(preference: u16, exchange: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii("example.test").expect("owner name should be valid"),
            60,
            RData::MX(MX::new(
                preference,
                Name::from_ascii(exchange).expect("MX exchange should be valid"),
            )),
        )
    }

    #[test]
    fn resolver_initialization_errors_keep_actionable_context() {
        let error = map_resolver_initialization_error("resolver build failed");

        assert!(matches!(
            error,
            crate::TlsError::ConfigError { message }
                if message == "Failed to initialize custom DNS resolver: resolver build failed"
        ));
    }

    #[test]
    fn mx_answers_are_normalized_sorted_deduplicated_and_null_mx_is_ignored() {
        let answers = [
            Record::from_rdata(
                Name::from_ascii("example.test").expect("owner name should be valid"),
                60,
                RData::A("192.0.2.1".parse().expect("IPv4 address should be valid")),
            ),
            mx_record(20, "mx-b.example.test."),
            mx_record(10, "MX-A.EXAMPLE.TEST."),
            mx_record(10, "MX-A.EXAMPLE.TEST."),
            mx_record(0, "."),
        ];

        let records =
            collect_mx_records(&answers, "example.test").expect("valid MX records should parse");

        assert_eq!(
            records,
            vec![
                (10, "MX-A.EXAMPLE.TEST".to_string()),
                (20, "mx-b.example.test".to_string()),
            ]
        );
    }

    #[test]
    fn mx_answers_without_usable_mx_records_return_a_diagnostic_error() {
        let answers = [mx_record(0, ".")];

        let error = collect_mx_records(&answers, "example.test")
            .expect_err("null MX means that no mail exchanger is published");

        assert!(error.to_string().contains("No MX records found"));
        assert!(
            matches!(error, crate::TlsError::DnsResolutionFailed { ref hostname, .. } if hostname == "example.test"),
            "a domain without MX records is a user-facing DNS failure: {error:?}"
        );
    }

    #[test]
    fn empty_custom_resolution_returns_a_diagnostic_error() {
        let error = normalize_custom_resolved_ips("example.test", Vec::new())
            .expect_err("empty resolver answers should fail");

        assert!(error.to_string().contains("Failed to resolve hostname"));
    }

    #[tokio::test]
    async fn resolver_validation_marks_an_expired_timeout_as_unresponsive() {
        let address = SocketAddr::from(([127, 0, 0, 1], 9));

        assert!(!resolver_is_responsive(address, Duration::ZERO).await);
    }

    #[tokio::test]
    async fn resolver_validation_reports_reachable_and_refused_addresses() {
        let reachable_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reachable test listener should bind");
        let reachable = reachable_listener
            .local_addr()
            .expect("reachable test address should exist");
        let refused_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("refused test listener should bind");
        let refused = refused_listener
            .local_addr()
            .expect("refused test address should exist");
        drop(refused_listener);

        let resolver = CustomResolver::new(vec![reachable.to_string(), refused.to_string()])
            .expect("loopback resolver addresses should parse");
        assert_eq!(
            resolver.validate_resolvers().await,
            vec![(reachable, true), (refused, false)]
        );
    }

    #[test]
    fn test_parse_with_port() {
        let resolvers = vec!["8.8.8.8:53".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");

        assert_eq!(resolver.count(), 1);
        assert_eq!(
            resolver.primary_resolver().unwrap(),
            SocketAddr::from_str("8.8.8.8:53").unwrap()
        );
    }

    #[test]
    fn test_parse_without_port() {
        let resolvers = vec!["8.8.8.8".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");

        assert_eq!(resolver.count(), 1);
        let expected = SocketAddr::new("8.8.8.8".parse().unwrap(), 53);
        assert_eq!(resolver.primary_resolver().unwrap(), expected);
    }

    #[test]
    fn test_normalize_mx_hostname_rejects_invalid_name() {
        let err = normalize_mx_hostname("bad/host.example.")
            .expect_err("invalid MX hostname should fail");

        assert!(err.to_string().contains("Invalid MX hostname"));
    }

    #[test]
    fn test_normalize_mx_hostname_rejects_ip_literal() {
        let err = normalize_mx_hostname("127.0.0.1.").expect_err("MX exchange must be a hostname");

        assert!(err.to_string().contains("IP-like host"));
    }

    #[test]
    fn test_normalize_mx_hostname_rejects_obfuscated_ip() {
        let err =
            normalize_mx_hostname("127.1.").expect_err("obfuscated MX exchange must be a hostname");

        assert!(err.to_string().contains("obfuscated IP"));
    }

    #[test]
    fn test_normalize_mx_hostname_rejects_private_host() {
        let err =
            normalize_mx_hostname("localhost.").expect_err("private MX exchange must be rejected");

        assert!(err.to_string().contains("private/local host"));
    }

    #[test]
    fn test_parse_multiple_resolvers() {
        let resolvers = vec![
            "8.8.8.8".to_string(),
            "1.1.1.1:53".to_string(),
            "208.67.222.222:5353".to_string(),
        ];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");

        assert_eq!(resolver.count(), 3);
    }

    #[test]
    fn test_primary_resolver_is_first() {
        let resolvers = vec!["8.8.8.8".to_string(), "1.1.1.1:53".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");
        assert_eq!(
            resolver.primary_resolver().unwrap(),
            SocketAddr::new("8.8.8.8".parse().unwrap(), 53)
        );
    }

    #[test]
    fn test_empty_resolvers() {
        let resolvers: Vec<String> = vec![];
        let result = CustomResolver::new(resolvers);

        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_ip() {
        let resolvers = vec!["invalid-ip".to_string()];
        let result = CustomResolver::new(resolvers);

        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_port() {
        let resolvers = vec!["8.8.8.8:notaport".to_string()];
        let result = CustomResolver::new(resolvers);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ipv6_with_port() {
        let resolvers = vec!["[2001:db8::1]:5353".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");

        assert_eq!(resolver.count(), 1);
        let expected = SocketAddr::from_str("[2001:db8::1]:5353").unwrap();
        assert_eq!(resolver.primary_resolver().unwrap(), expected);
    }

    #[test]
    fn test_parse_bracketed_ipv6_without_port_defaults_53() {
        let resolvers = vec!["[2001:db8::1]".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("bracketed IPv6 should parse");

        let expected = SocketAddr::new("2001:db8::1".parse().unwrap(), 53);
        assert_eq!(resolver.primary_resolver().unwrap(), expected);
    }

    #[test]
    fn test_resolver_port_zero_is_error() {
        let result = CustomResolver::new(vec!["8.8.8.8:0".to_string()]);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolvers_access() {
        let resolvers = vec!["8.8.8.8".to_string(), "1.1.1.1:53".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");

        let list = resolver.resolvers();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|addr| addr.ip().to_string() == "8.8.8.8"));
    }

    #[test]
    fn test_with_timeout() {
        let resolvers = vec!["8.8.8.8".to_string()];
        let resolver = CustomResolver::new(resolvers)
            .unwrap()
            .with_timeout(std::time::Duration::from_secs(10));

        assert_eq!(resolver.query_timeout, std::time::Duration::from_secs(10));
    }

    #[test]
    fn test_delay_returns_timeout() {
        let resolvers = vec!["8.8.8.8".to_string()];
        let resolver = CustomResolver::new(resolvers)
            .unwrap()
            .with_timeout(std::time::Duration::from_secs(5));

        assert_eq!(resolver.delay(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn test_parse_ipv6_without_port_defaults_53() {
        let resolvers = vec!["2001:db8::1".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");

        assert_eq!(resolver.count(), 1);
        let expected = SocketAddr::new("2001:db8::1".parse().unwrap(), 53);
        assert_eq!(resolver.primary_resolver().unwrap(), expected);
    }

    #[test]
    fn test_parse_trims_whitespace() {
        let resolvers = vec![" 1.1.1.1:53 ".to_string()];
        let resolver = CustomResolver::new(resolvers).expect("test assertion should succeed");
        assert_eq!(resolver.count(), 1);
    }

    #[test]
    fn test_empty_string_resolver_is_error() {
        let resolvers = vec!["".to_string()];
        let result = CustomResolver::new(resolvers);
        assert!(result.is_err());
    }

    #[test]
    fn test_default_delay_is_five_seconds() {
        let resolver = CustomResolver::new(vec!["8.8.8.8".to_string()])
            .expect("test assertion should succeed");
        assert_eq!(resolver.delay(), Duration::from_secs(5));
    }

    #[test]
    fn test_normalize_mx_hostname_skips_null_mx() {
        assert_eq!(
            normalize_mx_hostname(".").expect("null MX should parse"),
            None
        );
        assert_eq!(
            normalize_mx_hostname("mx.example.com.").expect("hostname should parse"),
            Some("mx.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn test_resolve_rejects_invalid_hostname_before_lookup() {
        let resolver =
            CustomResolver::new(vec!["8.8.8.8".to_string()]).expect("resolver should parse");

        let err = resolver
            .resolve("example.com/path")
            .await
            .expect_err("invalid hostname should fail before lookup");
        assert!(err.to_string().contains("Invalid custom resolver hostname"));
    }

    /// Answers an A query with `answer` and any other query with no records.
    fn a_record_dns_response(query: &[u8], answer: [u8; 4]) -> Vec<u8> {
        let mut question_end = 12;
        while query[question_end] != 0 {
            question_end += usize::from(query[question_end]) + 1;
        }
        question_end += 5;
        let is_a = query[question_end - 4..question_end - 2] == 1_u16.to_be_bytes();
        let mut response = query[..question_end].to_vec();
        response[2] |= 0x80;
        response[3] |= 0x80;
        response[6..8].copy_from_slice(&u16::from(is_a).to_be_bytes());
        response[8..12].fill(0);
        if is_a {
            response.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
            ]);
            response.extend_from_slice(&answer);
        }
        response
    }

    /// Serves `answer` for every A query on a local UDP DNS fixture.
    async fn spawn_a_record_dns_fixture(
        answer: [u8; 4],
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("local DNS fixture should bind");
        let address = socket.local_addr().expect("DNS fixture address");
        let server = tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut query).await {
                let response = a_record_dns_response(&query[..length], answer);
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        (address, server)
    }

    #[tokio::test]
    async fn resolve_returns_public_answers() {
        let (address, server) = spawn_a_record_dns_fixture([8, 8, 8, 8]).await;
        let resolver = CustomResolver::new(vec![address.to_string()]).expect("resolver");

        let ips = resolver
            .resolve("public.example.test")
            .await
            .expect("a public answer passes the private-address check");
        assert_eq!(ips, vec![IpAddr::from([8, 8, 8, 8])]);
        server.abort();
    }

    #[tokio::test]
    async fn resolve_rejects_private_answers_and_resolve_addresses_leaves_them_to_the_caller() {
        let (address, server) = spawn_a_record_dns_fixture([127, 0, 0, 1]).await;
        let resolver = CustomResolver::new(vec![address.to_string()]).expect("resolver");

        let error = resolver
            .resolve("loopback.example.test")
            .await
            .expect_err("resolve must keep its private-address check");
        assert!(
            error.to_string().contains("failed SSRF validation"),
            "{error}"
        );

        let ips = resolver
            .resolve_addresses("loopback.example.test")
            .await
            .expect("resolve_addresses leaves the SSRF policy to its caller");
        assert_eq!(ips, vec![IpAddr::from([127, 0, 0, 1])]);
        server.abort();
    }

    #[tokio::test]
    async fn custom_resolver_queries_report_timeout_without_dns_response() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("local DNS socket should bind");
        let resolver_addr = blackhole
            .local_addr()
            .expect("local DNS address should exist");
        let resolver = CustomResolver::new(vec![resolver_addr.to_string()])
            .expect("local resolver address should parse")
            .with_timeout(Duration::from_millis(10));

        let resolve_error = resolver
            .resolve("example.test")
            .await
            .expect_err("unanswered A/AAAA lookups should time out");
        assert!(
            resolve_error
                .to_string()
                .contains("Timed out resolving hostname")
        );

        let mx_error = resolver
            .lookup_mx("example.test")
            .await
            .expect_err("unanswered MX lookup should time out");
        assert!(
            mx_error
                .to_string()
                .contains("Timed out resolving MX records")
        );

        drop(blackhole);
    }

    #[test]
    fn test_bracketed_invalid_resolver_ip_is_rejected() {
        let error = CustomResolver::new(vec!["[not-an-ip]".to_string()])
            .err()
            .expect("invalid bracketed resolver IP should be rejected");

        assert!(error.to_string().contains("Invalid resolver address"));
        // A bad --resolvers value is the user's input, not a TLS handshake.
        assert_eq!(error.observability_code(), "invalid_input");
        assert!(!error.to_string().contains("handshake"));
    }

    #[tokio::test]
    async fn test_lookup_mx_rejects_invalid_hostname_before_lookup() {
        let resolver =
            CustomResolver::new(vec!["8.8.8.8".to_string()]).expect("resolver should parse");

        let err = resolver
            .lookup_mx("example.com/path")
            .await
            .expect_err("invalid MX hostname should fail before lookup");
        assert!(
            err.to_string()
                .contains("Invalid custom resolver MX hostname")
        );
    }

    #[test]
    fn test_validate_custom_resolved_ips_rejects_private_ip() {
        let ips = ["127.0.0.1".parse().unwrap()];

        let err = validate_custom_resolved_ips("example.com", &ips)
            .expect_err("private custom resolver answers should be blocked");
        assert!(err.to_string().contains("SSRF validation"));
    }

    #[test]
    fn test_resolver_order_preserved() {
        let resolver = CustomResolver::new(vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()])
            .expect("test assertion should succeed");

        let list = resolver.resolvers();
        assert_eq!(list[0].ip().to_string(), "1.1.1.1");
        assert_eq!(list[1].ip().to_string(), "8.8.8.8");
    }

    #[test]
    fn test_count_matches_resolvers_len() {
        let resolver = CustomResolver::new(vec!["8.8.8.8".to_string()])
            .expect("test assertion should succeed");
        assert_eq!(resolver.count(), resolver.resolvers().len());
    }
}
