/// Where a request's private-address scope comes from, so a refused address
/// names the setting that would admit it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PrivateScopeSource {
    /// The `--allow-private` and `--allow-cidr` flags of a CLI invocation.
    #[default]
    CliFlags,
    /// The `worker_allowed_cidrs` setting of the API server or worker, which
    /// API clients cannot change.
    WorkerAllowedCidrs,
}

/// Vulnerability tests run against one target at once by default: sslyze's
/// default per-server concurrent connection limit.
pub const DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS: usize = 5;

#[derive(Debug, Clone)]
pub struct ScanRequestNetwork {
    pub ipv4_only: bool,
    pub ipv6_only: bool,
    pub proxy: Option<String>,
    pub resolvers: Vec<String>,
    pub allow_private: bool,
    pub allow_cidrs: Vec<ipnetwork::IpNetwork>,
    pub test_all_ips: bool,
    pub first_ip_only: bool,
    pub max_concurrent_ciphers: usize,
    pub max_concurrent_vulnerability_tests: usize,
    pub private_scope_source: PrivateScopeSource,
}

impl Default for ScanRequestNetwork {
    fn default() -> Self {
        Self {
            ipv4_only: false,
            ipv6_only: false,
            proxy: None,
            resolvers: Vec::new(),
            allow_private: false,
            allow_cidrs: Vec::new(),
            test_all_ips: false,
            first_ip_only: false,
            max_concurrent_ciphers: 10,
            max_concurrent_vulnerability_tests: DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS,
            private_scope_source: PrivateScopeSource::CliFlags,
        }
    }
}

impl ScanRequestNetwork {
    pub fn permits_private_resolution(&self) -> bool {
        self.allow_private || !self.allow_cidrs.is_empty()
    }

    pub fn validate_resolved_ips(&self, ips: &[std::net::IpAddr]) -> crate::Result<()> {
        for ip in ips {
            if crate::security::is_private_ip(ip)
                && !self.allow_private
                && !self.allow_cidrs.iter().any(|cidr| cidr.contains(*ip))
            {
                let remedy = match self.private_scope_source {
                    PrivateScopeSource::CliFlags => {
                        "use --allow-private or an explicit --allow-cidr"
                    }
                    PrivateScopeSource::WorkerAllowedCidrs => {
                        "it is outside the server's worker_allowed_cidrs"
                    }
                };
                return Err(crate::TlsError::InvalidInput {
                    message: format!(
                        "Resolved target uses private/reserved address {ip}; {remedy}"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Resolve `target` (`host[:port]`) the way a scan connects to it: the
    /// custom `--resolvers` or system DNS, then the `-4`/`-6` filter, then the
    /// private-address policy on exactly the addresses that remain.
    ///
    /// Resolution itself skips the private-address check so that a private
    /// AAAA record does not refuse an IPv4-only scan, while any private
    /// address of a used family still does (DNS-rebinding guard).
    pub async fn resolve_target(
        &self,
        target: &str,
        port_override: Option<u16>,
    ) -> crate::Result<crate::utils::network::Target> {
        use crate::utils::network::Target;

        let (hostname, embedded_port) = crate::utils::network::split_target_host_port(target)?;
        let target = if self.resolvers.is_empty() {
            Target::parse_with_port_override_and_private(target, port_override, true).await?
        } else {
            let port = port_override.or(embedded_port).unwrap_or(443);
            let ips = match hostname.parse::<std::net::IpAddr>() {
                Ok(ip) => vec![ip],
                Err(_) => {
                    crate::utils::custom_resolvers::CustomResolver::new(self.resolvers.clone())?
                        .resolve_addresses(&hostname)
                        .await?
                }
            };
            Target::with_ips(hostname, port, ips)?
        };

        let target = self.retain_requested_family(target)?;
        self.validate_resolved_ips(&target.ip_addresses)?;
        Ok(target)
    }

    /// Restrict resolved addresses to the family requested via `-4`/`-6`.
    pub fn retain_requested_family(
        &self,
        mut target: crate::utils::network::Target,
    ) -> crate::Result<crate::utils::network::Target> {
        if !self.ipv4_only && !self.ipv6_only {
            return Ok(target);
        }

        let ipv4_only = self.ipv4_only;
        target.ip_addresses.retain(|ip| {
            if ipv4_only {
                ip.is_ipv4()
            } else {
                ip.is_ipv6()
            }
        });

        if target.ip_addresses.is_empty() {
            // The user's own -4/-6 choice excludes every address of the target,
            // so explain it instead of failing with only an error code.
            let family = if ipv4_only { "IPv4" } else { "IPv6" };
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "No {family} addresses resolved for {} (drop -{} or pick another target)",
                    target.hostname,
                    if ipv4_only { 4 } else { 6 }
                ),
            });
        }

        Ok(target)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    /// A local DNS server that answers every query with `rcode`
    /// (3 = NXDOMAIN, 2 = SERVFAIL) and no records.
    async fn spawn_rcode_dns_server(rcode: u8) -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut query = [0; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut query).await {
                let mut response = query[..length].to_vec();
                response[2] |= 0x80;
                response[3] = 0x80 | rcode;
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        resolver
    }

    async fn custom_resolver_error(rcode: u8) -> crate::TlsError {
        let network = ScanRequestNetwork {
            resolvers: vec![spawn_rcode_dns_server(rcode).await.to_string()],
            ..Default::default()
        };
        network
            .resolve_target("missing.example.test:8443", None)
            .await
            .expect_err("an unresolvable name must fail")
    }

    #[tokio::test]
    async fn custom_resolver_nxdomain_is_an_authoritative_not_found() {
        let error = custom_resolver_error(3).await;

        let crate::TlsError::DnsResolutionFailed { hostname, source } = &error else {
            panic!("NXDOMAIN must be a DNS resolution failure: {error:?}");
        };
        assert_eq!(hostname, "missing.example.test");
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        assert!(error.to_string().contains("no such name"), "{error}");
        assert!(error.to_string().contains("custom resolvers"), "{error}");
    }

    #[tokio::test]
    async fn custom_resolver_servfail_is_a_resolver_failure() {
        let error = custom_resolver_error(2).await;

        let crate::TlsError::DnsResolutionFailed { hostname, source } = &error else {
            panic!("SERVFAIL must be a DNS resolution failure: {error:?}");
        };
        assert_eq!(hostname, "missing.example.test");
        assert_ne!(source.kind(), std::io::ErrorKind::NotFound);
        assert!(
            error
                .to_string()
                .contains("custom resolvers failed or did not answer"),
            "{error}"
        );
    }

    #[test]
    fn private_network_exceptions_are_explicit_and_scoped() {
        let private = "10.20.1.5".parse().unwrap();
        let outside = "10.21.1.5".parse().unwrap();
        assert!(
            ScanRequestNetwork::default()
                .validate_resolved_ips(&[private])
                .is_err()
        );

        let unrestricted = ScanRequestNetwork {
            allow_private: true,
            ..Default::default()
        };
        assert!(unrestricted.validate_resolved_ips(&[private]).is_ok());

        let scoped = ScanRequestNetwork {
            allow_cidrs: vec!["10.20.0.0/16".parse().unwrap()],
            ..Default::default()
        };
        assert!(scoped.validate_resolved_ips(&[private]).is_ok());
        assert!(scoped.validate_resolved_ips(&[outside]).is_err());
    }
}
