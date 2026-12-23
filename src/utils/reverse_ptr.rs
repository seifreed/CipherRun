// Reverse PTR Lookup Module
// Performs reverse DNS lookups to determine SNI from IP addresses

use crate::Result;
use crate::error::TlsError;
use crate::utils::network::build_system_resolver;
use crate::utils::sni_generator::SniGenerator;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use std::future::Future;
use std::net::IpAddr;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_RESOLVER: std::result::Result<TokioResolver, ()>;
}

fn system_resolver() -> Result<TokioResolver> {
    #[cfg(test)]
    if let Ok(resolver) = TEST_RESOLVER.try_with(Clone::clone) {
        return resolver.map_err(|()| TlsError::Other("test resolver failure".to_string()));
    }

    build_system_resolver()
}

/// Reverse PTR lookup utilities
pub struct ReversePtrLookup;

impl ReversePtrLookup {
    /// Perform reverse PTR lookup for IP address
    pub async fn lookup_ptr(ip: &IpAddr) -> Result<String> {
        let resolver = system_resolver().map_err(|error| TlsError::ConfigError {
            message: format!("Failed to initialize DNS resolver: {error}"),
        })?;
        Self::lookup_ptr_with_resolver(&resolver, ip).await
    }

    async fn lookup_ptr_with_resolver(resolver: &TokioResolver, ip: &IpAddr) -> Result<String> {
        let lookup =
            resolver
                .reverse_lookup(*ip)
                .await
                .map_err(|e| TlsError::DnsResolutionFailed {
                    hostname: ip.to_string(),
                    source: std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()),
                })?;

        Self::hostname_from_ptr_answers(ip, lookup.answers())
    }

    fn hostname_from_ptr_answers(
        ip: &IpAddr,
        answers: &[hickory_resolver::proto::rr::Record],
    ) -> Result<String> {
        // Get first PTR record
        let ptr_name = answers
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(ptr) => Some(ptr.to_string()),
                _ => None,
            })
            .ok_or_else(|| TlsError::DnsResolutionFailed {
                hostname: ip.to_string(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "No PTR records found"),
            })?;

        // Remove trailing dot if present
        let hostname = ptr_name.strip_suffix('.').unwrap_or(&ptr_name).to_string();

        // Validate hostname format
        if SniGenerator::is_valid_hostname(&hostname) {
            Ok(hostname)
        } else {
            Err(TlsError::InvalidInput {
                message: format!("Invalid hostname from PTR: {}", hostname),
            })
        }
    }

    fn forward_answers_match_ip(
        ip: &IpAddr,
        answers: &[hickory_resolver::proto::rr::Record],
    ) -> bool {
        answers.iter().any(|record| match (&record.data, ip) {
            (RData::A(address), IpAddr::V4(ip)) => IpAddr::V4(address.0) == *ip,
            (RData::AAAA(address), IpAddr::V6(ip)) => IpAddr::V6(address.0) == *ip,
            _ => false,
        })
    }

    /// Get SNI from IP address with fallback strategies
    pub async fn get_sni_for_ip(ip: &IpAddr) -> String {
        Self::get_sni_for_ip_with_lookup(ip, Self::lookup_ptr(ip)).await
    }

    async fn get_sni_for_ip_with_lookup(
        ip: &IpAddr,
        lookup: impl Future<Output = Result<String>>,
    ) -> String {
        // Strategy 1: Try reverse PTR lookup
        if let Ok(hostname) = lookup.await {
            return hostname;
        }

        // Strategy 2: Try common patterns for known IP ranges
        if let Some(hostname) = Self::try_common_patterns(ip) {
            return hostname;
        }

        // Strategy 3: Generate random SNI as fallback
        SniGenerator::generate_random()
    }

    /// Try common hostname patterns for known IP ranges
    fn try_common_patterns(ip: &IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();

                // Check for common cloud provider patterns
                // AWS pattern: ec2-x-x-x-x.compute-1.amazonaws.com
                if (octets[0] == 3 || octets[0] == 52 || octets[0] == 54) && octets[1] < 255 {
                    return Some(format!(
                        "ec2-{}-{}-{}-{}.compute-1.amazonaws.com",
                        octets[0], octets[1], octets[2], octets[3]
                    ));
                }

                // Google Cloud pattern: x.x.x.x.bc.googleusercontent.com
                if octets[0] == 35 || octets[0] == 34 {
                    return Some(format!(
                        "{}.{}.{}.{}.bc.googleusercontent.com",
                        octets[3], octets[2], octets[1], octets[0]
                    ));
                }

                // Cloudflare pattern
                if octets[0] == 104 && octets[1] >= 16 && octets[1] <= 31 {
                    return Some("cloudflare.example.com".to_string());
                }

                None
            }
            IpAddr::V6(_) => {
                // For IPv6, we don't attempt pattern matching
                None
            }
        }
    }

    /// Construct reverse DNS query name (for debugging/manual queries)
    pub fn construct_reverse_query_name(ip: &IpAddr) -> String {
        match ip {
            IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                format!(
                    "{}.{}.{}.{}.in-addr.arpa",
                    octets[3], octets[2], octets[1], octets[0]
                )
            }
            IpAddr::V6(ipv6) => {
                let segments = ipv6.segments();
                let mut nibbles = Vec::new();

                for segment in segments.iter().rev() {
                    for i in 0..4 {
                        let nibble = (segment >> (i * 4)) & 0xF;
                        nibbles.push(format!("{:x}", nibble));
                    }
                }

                format!("{}.ip6.arpa", nibbles.join("."))
            }
        }
    }

    /// Batch lookup multiple IPs
    pub async fn lookup_batch(ips: &[IpAddr]) -> Vec<(IpAddr, Option<String>)> {
        if ips.is_empty() {
            return Vec::new();
        }

        let resolver = match system_resolver() {
            Ok(resolver) => resolver,
            Err(error) => {
                // One warning for the whole batch: every result is None because
                // no lookup could be made, not because the PTR records are absent.
                #[rustfmt::skip]
                tracing::warn!(event_name = "dns.reverse_ptr.resolver_unavailable", addresses = ips.len(), error = %error, "DNS resolver unavailable; reverse PTR lookups skipped");
                return ips.iter().map(|ip| (*ip, None)).collect();
            }
        };

        Self::lookup_batch_with_resolver(ips, &resolver).await
    }

    async fn lookup_batch_with_resolver(
        ips: &[IpAddr],
        resolver: &TokioResolver,
    ) -> Vec<(IpAddr, Option<String>)> {
        let mut results = Vec::with_capacity(ips.len());

        for ip in ips {
            let hostname = Self::lookup_ptr_with_resolver(resolver, ip).await.ok();
            results.push((*ip, hostname));
        }

        results
    }

    /// Validate if PTR record matches forward lookup (for security)
    pub async fn validate_ptr_forward_match(ip: &IpAddr) -> Result<bool> {
        let resolver = system_resolver().map_err(|error| TlsError::ConfigError {
            message: format!("Failed to initialize DNS resolver: {error}"),
        })?;
        let hostname = Self::lookup_ptr_with_resolver(&resolver, ip).await?;
        Self::validate_ptr_forward_match_with_resolver(ip, &hostname, &resolver).await
    }

    /// The PTR hostname of `ip`, only when it resolves back to `ip`
    /// (forward-confirmed reverse DNS); otherwise the reason it cannot be used.
    pub async fn forward_confirmed_hostname(ip: &IpAddr) -> Result<String> {
        let resolver = system_resolver().map_err(|error| TlsError::ConfigError {
            message: format!("Failed to initialize DNS resolver: {error}"),
        })?;
        let hostname = Self::lookup_ptr_with_resolver(&resolver, ip).await?;
        if Self::validate_ptr_forward_match_with_resolver(ip, &hostname, &resolver).await? {
            Ok(hostname)
        } else {
            Err(TlsError::InvalidInput {
                message: format!("PTR hostname {hostname} does not resolve back to {ip}"),
            })
        }
    }

    async fn validate_ptr_forward_match_with_resolver(
        ip: &IpAddr,
        hostname: &str,
        resolver: &TokioResolver,
    ) -> Result<bool> {
        match ip {
            IpAddr::V4(_) => {
                let lookup = resolver.ipv4_lookup(hostname).await.map_err(|e| {
                    TlsError::DnsResolutionFailed {
                        hostname: hostname.to_string(),
                        source: std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()),
                    }
                })?;
                Ok(Self::forward_answers_match_ip(ip, lookup.answers()))
            }
            IpAddr::V6(_) => {
                let lookup = resolver.ipv6_lookup(hostname).await.map_err(|e| {
                    TlsError::DnsResolutionFailed {
                        hostname: hostname.to_string(),
                        source: std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()),
                    }
                })?;
                Ok(Self::forward_answers_match_ip(ip, lookup.answers()))
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hickory_resolver::config::{
        ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
    };
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::{Name, Record, RecordType, rdata};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    pub(crate) async fn local_resolver_for(
        ptr_name: Option<&str>,
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        answer_forward_queries: bool,
    ) -> TokioResolver {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("local DNS socket should bind");
        let address = socket
            .local_addr()
            .expect("local DNS socket should have an address");
        let ptr_name = ptr_name.map(str::to_owned);
        tokio::spawn(async move {
            let mut buffer = [0; 2048];
            loop {
                let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(query) = Message::from_vec(&buffer[..length]) else {
                    continue;
                };
                let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                response.add_queries(query.queries.iter().cloned());
                for question in &query.queries {
                    if question.query_type() == RecordType::PTR {
                        response.add_answer(Record::from_rdata(
                            question.name().clone(),
                            60,
                            RData::TXT(rdata::TXT::new(vec!["ignored record".to_string()])),
                        ));
                    }
                    let answer = match question.query_type() {
                        RecordType::PTR => ptr_name.as_ref().map(|name| {
                            Record::from_rdata(
                                question.name().clone(),
                                60,
                                RData::PTR(rdata::PTR(
                                    Name::from_ascii(name).expect("valid fixture DNS name"),
                                )),
                            )
                        }),
                        RecordType::A if answer_forward_queries => Some(Record::from_rdata(
                            question.name().clone(),
                            60,
                            RData::A(rdata::A(ipv4)),
                        )),
                        RecordType::AAAA if answer_forward_queries => Some(Record::from_rdata(
                            question.name().clone(),
                            60,
                            RData::AAAA(rdata::AAAA(ipv6)),
                        )),
                        _ => None,
                    };
                    if let Some(answer) = answer {
                        response.add_answer(answer);
                    }
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });

        let SocketAddr::V4(address) = address else {
            unreachable!("local DNS server uses IPv4");
        };
        let mut udp = ConnectionConfig::udp();
        udp.port = address.port();
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::new(
                IpAddr::V4(*address.ip()),
                false,
                vec![udp],
            )],
        );
        TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .expect("local DNS resolver should build")
    }

    async fn resolver_with_closed_nameserver() -> TokioResolver {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test DNS socket should bind");
        let address = socket
            .local_addr()
            .expect("test DNS socket should have an address");
        drop(socket);

        let SocketAddr::V4(address) = address else {
            unreachable!("test DNS server uses IPv4");
        };
        let mut udp = ConnectionConfig::udp();
        udp.port = address.port();
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::new(
                IpAddr::V4(*address.ip()),
                false,
                vec![udp],
            )],
        );
        let mut options = ResolverOpts::default();
        options.timeout = std::time::Duration::from_millis(10);
        options.attempts = 1;
        TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(options)
            .build()
            .expect("resolver with closed local nameserver should build")
    }

    #[test]
    fn system_resolver_builds_without_performing_dns_queries() {
        assert!(system_resolver().is_ok());
    }

    #[test]
    fn ptr_answer_parser_rejects_empty_and_non_ptr_answers() {
        let ip: IpAddr = "192.0.2.1".parse().expect("valid IPv4 address");
        let non_ptr_answer = Record::from_rdata(
            Name::root(),
            60,
            RData::TXT(rdata::TXT::new(vec!["not a PTR".to_string()])),
        );

        for answers in [&[][..], &[non_ptr_answer][..]] {
            assert!(matches!(
                ReversePtrLookup::hostname_from_ptr_answers(&ip, answers),
                Err(TlsError::DnsResolutionFailed { .. })
            ));
        }
    }

    #[test]
    fn ptr_answer_parser_normalizes_valid_name_and_rejects_invalid_name() {
        let ip: IpAddr = "192.0.2.1".parse().expect("valid IPv4 address");
        let valid_answer = Record::from_rdata(
            Name::root(),
            60,
            RData::PTR(rdata::PTR(
                Name::from_ascii("host.example.").expect("valid fixture DNS name"),
            )),
        );
        assert_eq!(
            ReversePtrLookup::hostname_from_ptr_answers(&ip, &[valid_answer])
                .expect("valid PTR host should be returned"),
            "host.example"
        );

        let invalid_answer = Record::from_rdata(
            Name::root(),
            60,
            RData::PTR(rdata::PTR(
                Name::from_ascii("localhost.").expect("valid fixture DNS name"),
            )),
        );
        assert!(matches!(
            ReversePtrLookup::hostname_from_ptr_answers(&ip, &[invalid_answer]),
            Err(TlsError::InvalidInput { .. })
        ));
    }

    #[test]
    fn forward_answer_match_filters_record_types_and_address_families() {
        let ipv4: IpAddr = "192.0.2.1".parse().expect("valid IPv4 address");
        let ipv6: IpAddr = "2001:db8::1".parse().expect("valid IPv6 address");
        let ipv4_answer = Record::from_rdata(
            Name::root(),
            60,
            RData::A(rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
        );
        let ipv6_answer = Record::from_rdata(
            Name::root(),
            60,
            RData::AAAA(rdata::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
        );
        let text_answer = Record::from_rdata(
            Name::root(),
            60,
            RData::TXT(rdata::TXT::new(vec!["ignored record".to_string()])),
        );

        assert!(ReversePtrLookup::forward_answers_match_ip(
            &ipv4,
            &[text_answer.clone(), ipv4_answer.clone()]
        ));
        assert!(!ReversePtrLookup::forward_answers_match_ip(
            &ipv4,
            &[text_answer.clone(), ipv6_answer.clone()]
        ));
        assert!(ReversePtrLookup::forward_answers_match_ip(
            &ipv6,
            &[text_answer.clone(), ipv6_answer]
        ));
        assert!(!ReversePtrLookup::forward_answers_match_ip(
            &ipv6,
            &[text_answer]
        ));
    }

    #[test]
    fn test_construct_reverse_query_name_ipv4() {
        let ip: IpAddr = "192.0.2.1".parse().expect("test assertion should succeed");
        let query = ReversePtrLookup::construct_reverse_query_name(&ip);
        assert_eq!(query, "1.2.0.192.in-addr.arpa");
    }

    #[test]
    fn test_construct_reverse_query_name_ipv4_zero() {
        let ip: IpAddr = "0.0.0.0".parse().expect("test assertion should succeed");
        let query = ReversePtrLookup::construct_reverse_query_name(&ip);
        assert_eq!(query, "0.0.0.0.in-addr.arpa");
    }

    #[test]
    fn test_construct_reverse_query_name_ipv6() {
        let ip: IpAddr = "2001:db8::1"
            .parse()
            .expect("test assertion should succeed");
        let query = ReversePtrLookup::construct_reverse_query_name(&ip);
        assert!(query.ends_with(".ip6.arpa"));
        assert!(query.contains("1.0.0.0"));
    }

    #[test]
    fn test_sni_generator_rejects_ip_literals() {
        assert!(!SniGenerator::is_valid_hostname("127.0.0.1"));
        assert!(!SniGenerator::is_valid_hostname("127.1"));
    }

    #[test]
    fn test_try_common_patterns_aws() {
        let ip: IpAddr = "52.1.2.3".parse().expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_some());
        assert!(pattern.unwrap().contains("amazonaws.com"));
    }

    #[test]
    fn test_try_common_patterns_gcp() {
        let ip: IpAddr = "35.1.2.3".parse().expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_some());
        assert!(pattern.unwrap().contains("googleusercontent.com"));
    }

    #[test]
    fn test_try_common_patterns_unknown() {
        let ip: IpAddr = "192.168.1.1"
            .parse()
            .expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_none());
    }

    #[test]
    fn test_try_common_patterns_cloudflare() {
        let ip: IpAddr = "104.16.1.2".parse().expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert_eq!(pattern.as_deref(), Some("cloudflare.example.com"));
    }

    #[test]
    fn test_try_common_patterns_provider_boundaries() {
        let cases = [
            ("52.255.1.2", None),
            ("34.1.2.3", Some("3.2.1.34.bc.googleusercontent.com")),
            ("104.15.1.2", None),
            ("104.31.1.2", Some("cloudflare.example.com")),
            ("104.32.1.2", None),
        ];

        for (address, expected) in cases {
            let ip: IpAddr = address.parse().expect("test assertion should succeed");
            assert_eq!(
                ReversePtrLookup::try_common_patterns(&ip).as_deref(),
                expected,
                "{address}"
            );
        }
    }

    #[test]
    fn test_try_common_patterns_ipv6_none_additional() {
        let ip: IpAddr = "2001:db8::1"
            .parse()
            .expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_none());
    }

    #[test]
    fn test_try_common_patterns_aws_alt_block() {
        let ip: IpAddr = "3.1.2.3".parse().expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_some());
        assert!(pattern.unwrap().contains("amazonaws.com"));
    }

    #[test]
    fn test_try_common_patterns_ipv6_none() {
        let ip: IpAddr = "2001:db8::2"
            .parse()
            .expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_none());
    }

    #[test]
    fn test_construct_reverse_query_name_ipv6_contains_tail() {
        let ip: IpAddr = "2001:db8::1"
            .parse()
            .expect("test assertion should succeed");
        let query = ReversePtrLookup::construct_reverse_query_name(&ip);
        assert!(query.starts_with("1.0.0.0"));
        assert!(query.contains("8.b.d.0.1.0.0.2"));
        assert!(query.ends_with(".ip6.arpa"));
    }

    #[test]
    fn test_try_common_patterns_aws_54_block() {
        let ip: IpAddr = "54.10.20.30"
            .parse()
            .expect("test assertion should succeed");
        let pattern = ReversePtrLookup::try_common_patterns(&ip);
        assert!(pattern.is_some());
        assert!(pattern.unwrap().contains("amazonaws.com"));
    }

    #[tokio::test]
    async fn get_sni_for_ip_prefers_ptr_lookup() {
        let ip: IpAddr = "52.1.2.3".parse().expect("test assertion should succeed");
        let hostname = ReversePtrLookup::get_sni_for_ip_with_lookup(&ip, async {
            Ok("ptr.example.com".to_string())
        })
        .await;

        assert_eq!(hostname, "ptr.example.com");
    }

    #[tokio::test]
    async fn get_sni_for_ip_uses_cloud_pattern_after_ptr_failure() {
        let ip: IpAddr = "52.1.2.3".parse().expect("test assertion should succeed");
        let hostname = ReversePtrLookup::get_sni_for_ip_with_lookup(&ip, async {
            Err(TlsError::InvalidInput {
                message: "PTR lookup failed".to_string(),
            })
        })
        .await;

        assert_eq!(hostname, "ec2-52-1-2-3.compute-1.amazonaws.com");
    }

    #[tokio::test]
    async fn get_sni_for_ip_generates_valid_fallback_after_ptr_failure() {
        let ip: IpAddr = "192.0.2.1".parse().expect("test assertion should succeed");
        let hostname = ReversePtrLookup::get_sni_for_ip_with_lookup(&ip, async {
            Err(TlsError::InvalidInput {
                message: "PTR lookup failed".to_string(),
            })
        })
        .await;

        assert!(SniGenerator::is_valid_hostname(&hostname));
    }

    #[tokio::test]
    async fn local_dns_exercises_ptr_and_forward_match_for_both_ip_families() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
        let ipv6 = "2001:db8::1".parse().expect("valid IPv6 address");
        let resolver = local_resolver_for(Some("ptr.example.com."), ipv4, ipv6, true).await;

        let hostname = ReversePtrLookup::lookup_ptr_with_resolver(&resolver, &ipv4.into())
            .await
            .expect("PTR response should produce a hostname");
        assert_eq!(hostname, "ptr.example.com");
        assert!(
            ReversePtrLookup::validate_ptr_forward_match_with_resolver(
                &ipv4.into(),
                &hostname,
                &resolver
            )
            .await
            .expect("matching A record should validate")
        );
        assert!(
            !ReversePtrLookup::validate_ptr_forward_match_with_resolver(
                &"192.0.2.2".parse().expect("valid IPv4 address"),
                &hostname,
                &resolver
            )
            .await
            .expect("non-matching forward address should be rejected")
        );

        let invalid_resolver =
            local_resolver_for(Some("invalid_hostname."), ipv4, ipv6, true).await;
        assert!(matches!(
            ReversePtrLookup::lookup_ptr_with_resolver(&invalid_resolver, &ipv4.into()).await,
            Err(TlsError::InvalidInput { .. })
        ));

        let empty_resolver = local_resolver_for(None, ipv4, ipv6, true).await;
        assert!(matches!(
            ReversePtrLookup::lookup_ptr_with_resolver(&empty_resolver, &ipv4.into()).await,
            Err(TlsError::DnsResolutionFailed { .. })
        ));
        assert!(
            ReversePtrLookup::validate_ptr_forward_match_with_resolver(
                &ipv6.into(),
                &hostname,
                &resolver
            )
            .await
            .expect("matching AAAA record should validate")
        );
        assert!(
            !ReversePtrLookup::validate_ptr_forward_match_with_resolver(
                &"2001:db8::2".parse().expect("valid IPv6 address"),
                &hostname,
                &resolver
            )
            .await
            .expect("non-matching forward IPv6 address should be rejected")
        );
    }

    #[tokio::test]
    async fn closed_nameserver_errors_are_mapped_for_ptr_and_forward_lookups() {
        let resolver = resolver_with_closed_nameserver().await;
        let ipv4: IpAddr = "192.0.2.1".parse().expect("valid IPv4 address");
        let ipv6: IpAddr = "2001:db8::1".parse().expect("valid IPv6 address");

        assert!(matches!(
            ReversePtrLookup::lookup_ptr_with_resolver(&resolver, &ipv4).await,
            Err(TlsError::DnsResolutionFailed { .. })
        ));
        for ip in [ipv4, ipv6] {
            assert!(matches!(
                ReversePtrLookup::validate_ptr_forward_match_with_resolver(
                    &ip,
                    "ptr.example.com",
                    &resolver
                )
                .await,
                Err(TlsError::DnsResolutionFailed { .. })
            ));
        }
    }

    #[tokio::test]
    async fn batch_lookup_reuses_resolver_for_ipv4_and_ipv6() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
        let ipv6: Ipv6Addr = "2001:db8::1".parse().expect("valid IPv6 address");
        let resolver = local_resolver_for(Some("ptr.example.com."), ipv4, ipv6, true).await;
        let ips = [IpAddr::V4(ipv4), IpAddr::V6(ipv6)];

        let results = ReversePtrLookup::lookup_batch_with_resolver(&ips, &resolver).await;
        assert_eq!(
            results,
            ips.map(|ip| (ip, Some("ptr.example.com".to_string())))
        );
        assert!(
            ReversePtrLookup::lookup_batch_with_resolver(&[], &resolver)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn public_lookups_use_system_resolver_and_handle_failures() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
        let ipv6: Ipv6Addr = "2001:db8::1".parse().expect("valid IPv6 address");
        let resolver = local_resolver_for(Some("ptr.example.com."), ipv4, ipv6, true).await;
        TEST_RESOLVER
            .scope(Ok(resolver), async {
                assert_eq!(
                    ReversePtrLookup::lookup_ptr(&ipv4.into())
                        .await
                        .expect("public PTR lookup should succeed"),
                    "ptr.example.com"
                );
                assert_eq!(
                    ReversePtrLookup::get_sni_for_ip(&ipv4.into()).await,
                    "ptr.example.com"
                );
                assert_eq!(
                    ReversePtrLookup::lookup_batch(&[ipv4.into(), ipv6.into()]).await,
                    vec![
                        (ipv4.into(), Some("ptr.example.com".to_string())),
                        (ipv6.into(), Some("ptr.example.com".to_string()))
                    ]
                );
                assert!(ReversePtrLookup::lookup_batch(&[]).await.is_empty());
                assert!(
                    ReversePtrLookup::validate_ptr_forward_match(&ipv4.into())
                        .await
                        .expect("public forward lookup should match")
                );
                assert!(
                    ReversePtrLookup::validate_ptr_forward_match(&ipv6.into())
                        .await
                        .expect("public IPv6 forward lookup should match")
                );
            })
            .await;

        let no_forward_answers =
            local_resolver_for(Some("ptr.example.com."), ipv4, ipv6, false).await;
        TEST_RESOLVER
            .scope(Ok(no_forward_answers), async {
                assert!(matches!(
                    ReversePtrLookup::validate_ptr_forward_match(&ipv4.into()).await,
                    Err(TlsError::DnsResolutionFailed { .. })
                ));
                assert!(matches!(
                    ReversePtrLookup::validate_ptr_forward_match(&ipv6.into()).await,
                    Err(TlsError::DnsResolutionFailed { .. })
                ));
            })
            .await;

        let invalid_resolver =
            local_resolver_for(Some("invalid_hostname."), ipv4, ipv6, true).await;
        TEST_RESOLVER
            .scope(Ok(invalid_resolver), async {
                assert!(matches!(
                    ReversePtrLookup::lookup_ptr(&ipv4.into()).await,
                    Err(TlsError::InvalidInput { .. })
                ));
                assert_eq!(
                    ReversePtrLookup::get_sni_for_ip(
                        &"52.1.2.3".parse().expect("valid AWS IPv4 address")
                    )
                    .await,
                    "ec2-52-1-2-3.compute-1.amazonaws.com"
                );
                assert_eq!(
                    ReversePtrLookup::lookup_batch(&[ipv4.into()]).await,
                    vec![(ipv4.into(), None)]
                );
                assert!(matches!(
                    ReversePtrLookup::validate_ptr_forward_match(&ipv4.into()).await,
                    Err(TlsError::InvalidInput { .. })
                ));
            })
            .await;

        let (logs, _guard) = crate::test_tracing::capture_json_logs();
        TEST_RESOLVER
            .scope(Err(()), async {
                assert!(matches!(
                    ReversePtrLookup::lookup_ptr(&ipv4.into()).await,
                    Err(TlsError::ConfigError { .. })
                ));
                assert!(matches!(
                    ReversePtrLookup::forward_confirmed_hostname(&ipv4.into()).await,
                    Err(TlsError::ConfigError { .. })
                ));
                assert_eq!(
                    ReversePtrLookup::lookup_batch(&[ipv4.into()]).await,
                    vec![(ipv4.into(), None)]
                );
                let logged = String::from_utf8_lossy(
                    &logs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
                .into_owned();
                assert!(
                    logged.contains("dns.reverse_ptr.resolver_unavailable")
                        && logged.contains("\"level\":\"WARN\""),
                    "a resolver failure must be logged, not silently turned into None"
                );
                assert!(matches!(
                    ReversePtrLookup::validate_ptr_forward_match(&ipv4.into()).await,
                    Err(TlsError::ConfigError { .. })
                ));
            })
            .await;
    }

    #[tokio::test]
    async fn forward_confirmed_hostname_rejects_a_ptr_name_resolving_elsewhere() {
        let fixture_ip = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let ipv6: std::net::Ipv6Addr = "2001:db8::1".parse().expect("valid IPv6 address");
        let resolver = local_resolver_for(Some("ptr.example.com."), fixture_ip, ipv6, true).await;
        let scanned: IpAddr = std::net::Ipv4Addr::new(192, 0, 2, 99).into();

        let (confirmed, mismatched) = TEST_RESOLVER
            .scope(Ok(resolver), async {
                (
                    ReversePtrLookup::forward_confirmed_hostname(&fixture_ip.into()).await,
                    ReversePtrLookup::forward_confirmed_hostname(&scanned).await,
                )
            })
            .await;

        assert_eq!(
            confirmed.expect("matching PTR should be confirmed"),
            "ptr.example.com"
        );
        let error = mismatched.expect_err("a PTR name resolving elsewhere must be rejected");
        assert!(
            error
                .to_string()
                .contains("ptr.example.com does not resolve back to 192.0.2.99"),
            "{error}"
        );
    }

    // Note: Actual PTR lookups require network access and working DNS
    // These tests would be integration tests rather than unit tests
}

#[cfg(test)]
mod production_coverage_tests {
    use super::{ReversePtrLookup, TEST_RESOLVER, tests::local_resolver_for};
    use crate::utils::sni_generator::SniGenerator;
    use crate::{Result, TlsError};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn public_lookup_paths_use_the_resolver_and_preserve_fallbacks() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
        let ipv6: Ipv6Addr = "2001:db8::1".parse().expect("valid IPv6 address");
        let resolver = local_resolver_for(Some("ptr.example.com."), ipv4, ipv6, true).await;

        TEST_RESOLVER
            .scope(Ok(resolver), async {
                assert_eq!(
                    ReversePtrLookup::lookup_ptr(&ipv4.into())
                        .await
                        .expect("PTR lookup should succeed"),
                    "ptr.example.com"
                );
                assert_eq!(
                    ReversePtrLookup::get_sni_for_ip(&ipv4.into()).await,
                    "ptr.example.com"
                );
                assert_eq!(
                    ReversePtrLookup::lookup_batch(&[ipv4.into(), ipv6.into()]).await,
                    vec![
                        (ipv4.into(), Some("ptr.example.com".to_string())),
                        (ipv6.into(), Some("ptr.example.com".to_string()))
                    ]
                );
                assert!(ReversePtrLookup::lookup_batch(&[]).await.is_empty());
                assert!(
                    ReversePtrLookup::validate_ptr_forward_match(&IpAddr::V4(ipv4))
                        .await
                        .expect("IPv4 forward lookup should match")
                );
                assert!(
                    ReversePtrLookup::validate_ptr_forward_match(&IpAddr::V6(ipv6))
                        .await
                        .expect("IPv6 forward lookup should match")
                );
            })
            .await;
    }

    #[tokio::test]
    async fn ready_lookup_covers_ptr_pattern_and_random_strategies() {
        // One future type for every strategy, so a single instantiation of
        // `get_sni_for_ip_with_lookup` exercises each fallback.
        async fn resolve(ip: &str, lookup: Result<String>) -> String {
            let ip: IpAddr = ip.parse().expect("valid IP address");
            ReversePtrLookup::get_sni_for_ip_with_lookup(&ip, std::future::ready(lookup)).await
        }
        let failed = || {
            Err(TlsError::InvalidInput {
                message: "PTR lookup failed".to_string(),
            })
        };

        assert_eq!(
            resolve("52.1.2.3", Ok("ptr.example.com".to_string())).await,
            "ptr.example.com"
        );
        assert_eq!(
            resolve("52.1.2.3", failed()).await,
            "ec2-52-1-2-3.compute-1.amazonaws.com"
        );
        assert!(SniGenerator::is_valid_hostname(
            &resolve("192.0.2.1", failed()).await
        ));
    }
}
