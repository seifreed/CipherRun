// Network configuration arguments
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use clap::Args;

pub const DEFAULT_MAX_PARALLEL: usize = crate::scanner::mass::MAX_MASS_PARALLEL;
const DEFAULT_MAX_CONCURRENT_CIPHERS: usize = 10;

/// Network configuration options
///
/// This struct contains all arguments related to network configuration,
/// including IP version selection, proxy settings, DNS resolvers,
/// and multi-IP scanning behavior.
#[derive(Args, Debug, Clone)]
pub struct NetworkArgs {
    /// Use only IPv4
    #[arg(short = '4', global = true)]
    pub ipv4_only: bool,

    /// Use only IPv6
    #[arg(short = '6', global = true)]
    pub ipv6_only: bool,

    /// Proxy: host:port or an http://, socks5:// or socks5h:// URL
    #[arg(long = "proxy", value_name = "HOST:PORT|URL", global = true)]
    pub proxy: Option<String>,

    /// Custom DNS resolvers (comma-separated: 8.8.8.8,1.1.1.1)
    #[arg(long = "resolvers", value_delimiter = ',', global = true)]
    pub resolvers: Vec<String>,

    /// Allow private/reserved target addresses for this local CLI invocation
    #[arg(long = "allow-private", global = true)]
    pub allow_private: bool,

    /// Allow private/reserved targets only within these CIDRs
    #[arg(
        long = "allow-cidr",
        value_name = "CIDR",
        value_delimiter = ',',
        global = true
    )]
    pub allow_cidrs: Vec<String>,

    /// Test all IP addresses resolved for hostname (default behavior when multiple IPs found)
    /// When a hostname resolves to multiple IPs (load balancers, Anycast), all IPs are tested
    /// by default and results are aggregated using worst-case approach. Use --first-ip-only
    /// to scan only the first IP for faster results.
    #[arg(long = "test-all-ips")]
    pub test_all_ips: bool,

    /// Scan only the first resolved IP address (faster, single IP mode)
    /// Use this flag to explicitly scan only the first IP when you want faster results,
    /// especially for hosts with multiple load balancer IPs. By default, all IPs are scanned.
    /// If that first address accepts no TCP connection the scan is not started, even when
    /// a later address answers; the error names the reachable ones (pin one with --ip).
    #[arg(long = "first-ip-only")]
    pub first_ip_only: bool,

    /// Scan all resolved IP addresses for hostname (Anycast detection)
    /// Tests each A and AAAA record individually to detect Anycast deployments
    #[arg(long = "scan-all-ips", alias = "sa")]
    pub scan_all_ips: bool,

    /// Parallel testing mode
    #[arg(long = "parallel")]
    pub parallel: bool,

    /// Maximum parallel target scans (1-20, needs --parallel)
    #[arg(
        long = "max-parallel",
        value_name = "NUM",
        default_value_t = DEFAULT_MAX_PARALLEL,
        requires = "parallel"
    )]
    pub max_parallel: usize,

    /// Maximum concurrent cipher tests per protocol (default: 10)
    /// Lower values reduce network load and prevent "Network is down" errors
    #[arg(
        long = "max-concurrent-ciphers",
        value_name = "NUM",
        default_value_t = DEFAULT_MAX_CONCURRENT_CIPHERS
    )]
    pub max_concurrent_ciphers: usize,

    /// Maximum vulnerability tests (-U, --full) run at once against a target (default: 5)
    /// Lower it for servers that accept few simultaneous connections (embedded devices,
    /// single-threaded servers, rate-limited mail servers); 1 runs the tests one by one
    #[arg(
        long = "max-concurrent-vuln-tests",
        value_name = "NUM",
        default_value_t = crate::application::scan_request::DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS
    )]
    pub max_concurrent_vuln_tests: usize,
}

impl Default for NetworkArgs {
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
            scan_all_ips: false,
            parallel: false,
            max_parallel: DEFAULT_MAX_PARALLEL,
            max_concurrent_ciphers: DEFAULT_MAX_CONCURRENT_CIPHERS,
            max_concurrent_vuln_tests:
                crate::application::scan_request::DEFAULT_MAX_CONCURRENT_VULNERABILITY_TESTS,
        }
    }
}

impl NetworkArgs {
    /// The network settings of a request built from these flags: the one
    /// mapping shared by the scan, the monitor and the SSH probe.
    pub fn to_scan_request_network(
        &self,
    ) -> crate::Result<crate::application::scan_request::ScanRequestNetwork> {
        Ok(crate::application::scan_request::ScanRequestNetwork {
            ipv4_only: self.ipv4_only,
            ipv6_only: self.ipv6_only,
            proxy: self.proxy.clone(),
            resolvers: self.resolvers.clone(),
            allow_private: self.allow_private,
            allow_cidrs: self.parsed_allow_cidrs()?,
            test_all_ips: self.test_all_ips,
            first_ip_only: self.first_ip_only,
            max_concurrent_ciphers: self.max_concurrent_ciphers,
            max_concurrent_vulnerability_tests: self.max_concurrent_vuln_tests,
            private_scope_source: crate::application::scan_request::PrivateScopeSource::CliFlags,
        })
    }

    /// Parse `--allow-cidr` values, naming the offending value on error.
    pub fn parsed_allow_cidrs(&self) -> crate::Result<Vec<ipnetwork::IpNetwork>> {
        self.allow_cidrs
            .iter()
            .map(|cidr| {
                cidr.parse::<ipnetwork::IpNetwork>().map_err(|error| {
                    crate::TlsError::InvalidInput {
                        message: format!("Invalid --allow-cidr '{cidr}': {error}"),
                    }
                })
            })
            .collect()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: NetworkArgs,
    }

    #[test]
    fn test_network_args_defaults_from_clap() {
        let parsed = TestCli::parse_from(["test"]);
        let args = parsed.args;

        assert!(!args.ipv4_only);
        assert!(!args.ipv6_only);
        assert!(args.proxy.is_none());
        assert!(args.resolvers.is_empty());
        assert!(!args.allow_private);
        assert!(args.allow_cidrs.is_empty());
        assert!(!args.test_all_ips);
        assert!(!args.first_ip_only);
        assert!(!args.scan_all_ips);
        assert!(!args.parallel);
        assert_eq!(args.max_parallel, 20);
        assert_eq!(args.max_concurrent_ciphers, 10);
        assert_eq!(args.max_concurrent_vuln_tests, 5);
    }

    #[test]
    fn test_network_args_custom_values() {
        let parsed = TestCli::parse_from([
            "test",
            "--resolvers",
            "8.8.8.8,1.1.1.1",
            "--max-parallel",
            "7",
            "--max-concurrent-ciphers",
            "3",
            "--max-concurrent-vuln-tests",
            "1",
            "--parallel",
            "--first-ip-only",
        ]);
        let args = parsed.args;

        assert_eq!(
            args.resolvers,
            vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]
        );
        assert_eq!(args.max_parallel, 7);
        assert_eq!(args.max_concurrent_ciphers, 3);
        assert_eq!(args.max_concurrent_vuln_tests, 1);
        assert_eq!(
            args.to_scan_request_network()
                .unwrap()
                .max_concurrent_vulnerability_tests,
            1
        );
        assert!(args.parallel);
        assert!(args.first_ip_only);
    }

    #[test]
    fn test_network_args_ip_version_flags() {
        let parsed = TestCli::parse_from(["test", "-4", "-6"]);
        let args = parsed.args;

        assert!(args.ipv4_only);
        assert!(args.ipv6_only);
    }
}
