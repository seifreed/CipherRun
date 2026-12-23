// CLI module - Command line interface and argument parsing
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use crate::scanner::mass::MAX_MASS_PARALLEL;
use crate::security::{hostname_to_ascii, validate_hostname};
use crate::utils::{
    custom_resolvers::CustomResolver, network::normalize_dns_hostname, proxy::ProxyConfig,
};
use clap::{CommandFactory, FromArgMatches, Parser, parser::ValueSource};
use std::path::PathBuf;

// Sub-modules for organized CLI arguments
mod api_server_args;
mod certificate_filter_args;
mod compliance_args;
mod connection_args;
mod ct_logs_args;
mod database_args;
mod fingerprint_args;
mod http_args;
mod monitoring_args;
mod network_args;
mod output_args;
mod scan_args;
mod starttls_args;
mod subcommands;
mod tls_config_args;
mod vulnerability_args;

// Re-export sub-structs
pub use api_server_args::ApiServerArgs;
pub use certificate_filter_args::CertificateFilterArgs;
pub use compliance_args::ComplianceArgs;
pub use connection_args::ConnectionArgs;
pub use ct_logs_args::CtLogsArgs;
pub use database_args::DatabaseArgs;
pub use fingerprint_args::FingerprintArgs;
pub use http_args::HttpArgs;
pub use monitoring_args::MonitoringArgs;
pub use network_args::{DEFAULT_MAX_PARALLEL, NetworkArgs};
pub use output_args::{FailOnSeverity, OutputArgs};
pub use scan_args::{ScanArgs, ScanProfile};
pub use starttls_args::StarttlsArgs;
pub use subcommands::CipherRunSubcommand;
pub use tls_config_args::TlsConfigArgs;
pub use vulnerability_args::VulnerabilityArgs;

#[derive(Debug, Clone, Default)]
pub struct ExplicitFingerprintFlags {
    pub ja3_explicit: bool,
    pub ja3s_explicit: bool,
    pub jarm_explicit: bool,
}

/// CipherRun - Fast, modular TLS/SSL security scanner
///
/// This is the main CLI arguments struct that composes all domain-specific
/// configuration sub-structs using clap's #[command(flatten)] attribute.
///
/// The Args struct is organized into logical domains:
/// - Target specification and input
/// - STARTTLS protocol options (StarttlsArgs)
/// - Database operations (DatabaseArgs)
/// - Monitoring daemon (MonitoringArgs)
/// - API server (ApiServerArgs)
/// - TLS fingerprinting (FingerprintArgs)
/// - Output formats (OutputArgs)
/// - Core scanning (ScanArgs)
/// - Compliance frameworks (ComplianceArgs)
/// - CT logs streaming (CtLogsArgs)
/// - Network settings (NetworkArgs)
/// - Connection and timeout settings (ConnectionArgs)
/// - TLS/SSL configuration (TlsConfigArgs)
/// - HTTP settings (HttpArgs)
/// - Certificate filters (CertificateFilterArgs)
/// - Analytics and database queries
#[derive(Parser, Debug, Clone, Default)]
#[command(author, about, long_about = None, disable_version_flag = true)]
#[command(name = "cipherrun")]
#[command(about = "Fast, modular TLS/SSL security scanner", long_about = None)]
pub struct Args {
    // ============ Subcommands ============
    #[command(subcommand)]
    pub subcommand: Option<CipherRunSubcommand>,

    // ============ Target Specification and Input ============
    /// Target URI (host:port or URL)
    #[arg(value_name = "URI")]
    pub target: Option<String>,

    /// Input file with multiple targets
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub input_file: Option<PathBuf>,

    /// Test MX records for a domain (mail servers)
    #[arg(long = "mx", value_name = "DOMAIN")]
    pub mx_domain: Option<String>,

    /// Scan every host in a CIDR range (e.g. 192.0.2.0/24 or 2001:db8::/120)
    #[arg(long = "cidr", value_name = "CIDR")]
    pub cidr: Option<String>,

    /// Scan every host announced by an Autonomous System (e.g. AS13335 or 13335);
    /// prefixes are resolved via RIPEstat and expanded to host addresses
    #[arg(long = "asn", value_name = "ASN")]
    pub asn: Option<String>,

    /// Port to test
    #[arg(long = "port", value_name = "PORT", id = "target_port")]
    pub port: Option<u16>,

    /// Specific IP to test
    #[arg(long = "ip", value_name = "IP")]
    pub ip: Option<String>,

    // ============ STARTTLS Protocol Options ============
    #[command(flatten)]
    pub starttls: StarttlsArgs,

    // ============ Database Operations ============
    #[command(flatten)]
    pub database: DatabaseArgs,

    // ============ Certificate Monitoring ============
    #[command(flatten)]
    pub monitoring: MonitoringArgs,

    // ============ REST API Server ============
    #[command(flatten)]
    pub api_server: ApiServerArgs,

    // ============ TLS Fingerprinting ============
    #[command(flatten)]
    pub fingerprint: FingerprintArgs,

    // ============ Output Formats and Display ============
    #[command(flatten)]
    pub output: OutputArgs,

    // ============ Core Scanning Options ============
    #[command(flatten)]
    pub scan: ScanArgs,

    // ============ Compliance Framework Engine ============
    #[command(flatten)]
    pub compliance: ComplianceArgs,

    // ============ Certificate Transparency Logs ============
    #[command(flatten)]
    pub ct_logs: CtLogsArgs,

    // ============ Network Configuration ============
    #[command(flatten)]
    pub network: NetworkArgs,

    // ============ Connection and Timeout Settings ============
    #[command(flatten)]
    pub connection: ConnectionArgs,

    // ============ TLS/SSL Configuration ============
    #[command(flatten)]
    pub tls: TlsConfigArgs,

    // ============ HTTP Settings ============
    #[command(flatten)]
    pub http: HttpArgs,

    // ============ Certificate Validation Filters ============
    #[command(flatten)]
    pub cert_filters: CertificateFilterArgs,

    // ============ Database Analytics ============
    /// Compare two scans (format: SCAN_ID_1:SCAN_ID_2)
    #[arg(long = "compare", value_name = "SCAN_ID_1:SCAN_ID_2")]
    pub compare: Option<String>,

    /// Detect changes for hostname in last N days (format: HOSTNAME:PORT:DAYS)
    #[arg(long = "changes", value_name = "HOSTNAME:PORT:DAYS")]
    pub changes: Option<String>,

    /// Analyze trends for hostname in last N days (format: HOSTNAME:PORT:DAYS)
    #[arg(long = "trends", value_name = "HOSTNAME:PORT:DAYS")]
    pub trends: Option<String>,

    /// Generate dashboard data for hostname (format: HOSTNAME:PORT:DAYS)
    #[arg(long = "dashboard", value_name = "HOSTNAME:PORT:DAYS")]
    pub dashboard: Option<String>,

    /// Display version information and exit
    #[arg(long = "version", short = 'V')]
    pub version: bool,

    #[arg(skip = ExplicitFingerprintFlags::default())]
    pub fingerprint_flag_sources: ExplicitFingerprintFlags,

    /// Ids of the arguments given on the command line.
    #[arg(skip)]
    pub command_line_args: Vec<String>,
}

/// Flags the monitor and the alert test act on: their own, and logging/colour.
const MONITOR_MODE_ARGS: &[&str] = &[
    "monitor_enable",
    "monitor_config",
    "domains_file",
    "domain",
    "test_alert",
    "verbose",
    "logfile",
    "color",
    "no_colour",
    "no_color",
];

/// Network flags the monitor's certificate fetches honour (not `--test-alert`).
const MONITOR_NETWORK_ARGS: &[&str] = &[
    "ipv4_only",
    "ipv6_only",
    "resolvers",
    "allow_private",
    "allow_cidrs",
];

impl Args {
    pub fn parse_with_sources() -> Result<Self, clap::Error> {
        Self::parse_with_sources_from(std::env::args_os())
    }

    pub fn parse_with_sources_from<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let mut command = Self::command();
        let matches = command.try_get_matches_from_mut(itr)?;
        let mut args = Self::from_arg_matches(&matches)?;
        args.fingerprint_flag_sources = ExplicitFingerprintFlags {
            ja3_explicit: Self::is_explicit_value(&matches, "ja3"),
            ja3s_explicit: Self::is_explicit_value(&matches, "ja3s"),
            jarm_explicit: Self::is_explicit_value(&matches, "jarm"),
        };
        args.command_line_args = command
            .get_arguments()
            .map(|arg| arg.get_id().as_str())
            .filter(|id| matches.value_source(id) == Some(ValueSource::CommandLine))
            .map(str::to_string)
            .collect();
        Ok(args)
    }

    /// Reject flags `--monitor` / `--test-alert` would silently ignore.
    fn validate_monitor_mode_args(&self) -> crate::Result<()> {
        let (mode, network_allowed) = if self.monitoring.test_alert {
            ("--test-alert", false)
        } else if self.monitoring.enable {
            ("--monitor", true)
        } else {
            return Ok(());
        };
        let command = Self::command();
        let unsupported = command.get_arguments().find(|arg| {
            let id = arg.get_id().as_str();
            self.command_line_args.iter().any(|given| given == id)
                && !MONITOR_MODE_ARGS.contains(&id)
                && !(network_allowed && MONITOR_NETWORK_ARGS.contains(&id))
        });
        let Some(arg) = unsupported else {
            return Ok(());
        };
        let flag = match (arg.get_long(), arg.get_short()) {
            (Some(long), _) => format!("--{long}"),
            (None, Some(short)) => format!("-{short}"),
            (None, None) => format!("<{}>", arg.get_id()),
        };
        crate::tls_bail!(
            "{flag} is not supported with {mode}; {mode} accepts only the --monitor-*/--test-alert flags, -v, --logfile, --color/--no-color{}",
            if network_allowed {
                ", -4, -6, --resolvers, --allow-private and --allow-cidr"
            } else {
                ""
            }
        )
    }

    fn is_explicit_value(matches: &clap::ArgMatches, id: &str) -> bool {
        matches
            .value_source(id)
            .is_some_and(|source| source != ValueSource::DefaultValue)
    }

    /// Convert Unicode (IDN) hostname flags to their ASCII (punycode) form.
    ///
    /// Runs once, right after parsing, so validation, SNI, DNS and output all
    /// see the same ASCII name. Positional and `-f` targets are converted by
    /// the target parser instead.
    pub fn normalize_idn_hostnames(&mut self) -> crate::Result<()> {
        let flags = [
            &mut self.mx_domain,
            &mut self.tls.sni_name,
            &mut self.starttls.xmpphost,
        ];
        for value in flags.into_iter().flatten() {
            *value =
                hostname_to_ascii(value).map_err(|error| crate::error::TlsError::InvalidInput {
                    message: error.to_string(),
                })?;
        }
        Ok(())
    }

    /// Validate CLI arguments for mutual exclusivity and logical consistency
    ///
    /// Returns an error if conflicting flags are used together
    #[cfg_attr(coverage_nightly, inline(never))]
    pub fn validate(&self) -> crate::Result<()> {
        self.validate_monitor_mode_args()?;
        self.compliance.validate()?;

        if self.scan.profile == Some(ScanProfile::Safe)
            && (self.scan.full
                || self.scan.vulnerabilities
                || self.scan.vulns.heartbleed
                || self.scan.vulns.ccs
                || self.scan.vulns.ticketbleed
                || self.scan.vulns.robot
                || self.scan.vulns.renegotiation
                || self.scan.vulns.crime
                || self.scan.vulns.breach
                || self.scan.vulns.poodle
                || self.scan.vulns.fallback
                || self.scan.vulns.sweet32
                || self.scan.vulns.beast
                || self.scan.vulns.lucky13
                || self.scan.vulns.freak
                || self.scan.vulns.logjam
                || self.scan.vulns.drown
                || self.scan.vulns.early_data
                || self.scan.vulns.grease
                || self.scan.vulns.winshock
                || self.compliance.framework.is_some()
                || self.compliance.policy.is_some()
                || self.output.fail_on.is_some())
        {
            crate::tls_bail!(
                "--profile safe cannot be combined with vulnerability probes, compliance/policy evaluation, --fail-on, or --full"
            );
        }

        if let Some(mx_domain) = &self.mx_domain {
            validate_hostname(mx_domain)
                .map_err(|e| crate::error::TlsError::Other(e.to_string()))?;
        }

        // Only the single-target scan writes the multi-IP report; the other
        // modes would silently never create the requested file.
        if self.output.json_multi_ip.is_some()
            && (self.mx_domain.is_some()
                || self.input_file.is_some()
                || self.asn.is_some()
                || self.cidr.is_some()
                || self.network.scan_all_ips)
        {
            crate::tls_bail!(
                "--json-multi-ip is only supported for multi-IP single-target scans, not --mx, --file, --asn, --cidr or --scan-all-ips"
            );
        }

        // Every resolved address is scanned by default (--test-all-ips only
        // makes it explicit), so only the single-address modes conflict.
        if self.output.json_multi_ip.is_some() && (self.network.first_ip_only || self.ip.is_some())
        {
            crate::tls_bail!(
                "--json-multi-ip needs every resolved address scanned; drop --first-ip-only / --ip"
            );
        }

        // CIDR/ASN targets are addresses already and MX hosts are separate
        // servers: one pinned address would be scanned under every name.
        if self.ip.is_some()
            && (self.cidr.is_some() || self.asn.is_some() || self.mx_domain.is_some())
        {
            crate::tls_bail!(
                "--ip pins one address and cannot be combined with --cidr, --asn or --mx"
            );
        }

        if self.database.store_results && self.database.config.is_none() {
            crate::tls_bail!("--store requires --db-config <FILE>");
        }

        if self.output.baseline.is_some()
            && (self.input_file.is_some()
                || self.asn.is_some()
                || self.cidr.is_some()
                || self.mx_domain.is_some()
                || self.network.scan_all_ips)
        {
            crate::tls_bail!("--baseline is only supported for a single-target scan");
        }

        if self.scan.discover_hosts
            && (self.input_file.is_some()
                || self.asn.is_some()
                || self.cidr.is_some()
                || self.mx_domain.is_some()
                || self.network.scan_all_ips)
        {
            crate::tls_bail!("--discover-hosts is only supported for a single-target scan");
        }

        if self.network.max_parallel == 0 {
            crate::tls_bail!("--max-parallel must be greater than 0");
        }

        if self.network.max_parallel > MAX_MASS_PARALLEL {
            crate::tls_bail!(
                "--max-parallel must not exceed {} to avoid exhausting process resources",
                MAX_MASS_PARALLEL
            );
        }

        if self.network.scan_all_ips {
            if self.output.csv.is_some()
                || self.output.html.is_some()
                || self.output.xml.is_some()
                || self.output.sarif.is_some()
                || self.output.junit.is_some()
                || self.output.output_all.is_some()
            {
                crate::tls_bail!(
                    "--scan-all-ips supports JSON output only; CSV/HTML/XML/SARIF/JUnit and --output-all are not available"
                );
            }
            if self.target.is_none() || self.input_file.is_some() || self.mx_domain.is_some() {
                crate::tls_bail!("--scan-all-ips requires a single target scan");
            }
            if self.ip.is_some() {
                crate::tls_bail!("Cannot use --scan-all-ips with --ip");
            }
            if self.network.test_all_ips {
                crate::tls_bail!("Cannot use --scan-all-ips with --test-all-ips");
            }
            if self.network.first_ip_only {
                crate::tls_bail!("Cannot use --scan-all-ips with --first-ip-only");
            }
        }

        if self.target.is_some()
            && self.input_file.is_none()
            && self.mx_domain.is_none()
            && (self.network.parallel || self.network.max_parallel != DEFAULT_MAX_PARALLEL)
        {
            crate::tls_bail!(
                "--parallel and --max-parallel are only supported with --file, --mx, --asn, or --cidr"
            );
        }

        if let Some(delay) = &self.connection.delay {
            crate::utils::rate_limiter::parse_delay(delay).map_err(|e| {
                crate::error::TlsError::Other(format!("Invalid --delay value '{delay}': {e}"))
            })?;
        }

        if self.database.history.is_some() && self.database.history_limit <= 0 {
            crate::tls_bail!("--history-limit must be positive");
        }

        if let Some(days) = self.database.cleanup_days
            && days < 0
        {
            crate::tls_bail!("--cleanup-days cannot be negative");
        }

        if let Some(format) = &self.fingerprint.export_hello {
            crate::output::hello_export::HelloExportFormat::parse(format)?;
        }

        if let Some(xmpphost) = &self.starttls.xmpphost {
            validate_hostname(xmpphost)
                .map_err(|e| crate::error::TlsError::Other(e.to_string()))?;
            if xmpphost.ends_with('.') {
                crate::tls_bail!("--xmpphost must not include a trailing dot");
            }

            if !matches!(
                self.starttls_protocol()?,
                Some(crate::starttls::StarttlsProtocol::XMPP)
            ) {
                crate::tls_bail!("--xmpphost requires an XMPP STARTTLS mode");
            }
        }

        self.validate_proxy()?;

        if !self.network.resolvers.is_empty() {
            CustomResolver::new(self.network.resolvers.clone())?;
        }

        if self.api_server.enable
            && (self.network.allow_private || !self.network.allow_cidrs.is_empty())
        {
            crate::tls_bail!(
                "--allow-private and --allow-cidr are local CLI scan options and cannot configure the API server"
            );
        }

        if self.output.append && self.output.overwrite {
            crate::tls_bail!("Cannot combine --append with --overwrite");
        }

        // Only CSV exports can be appended; reject other formats before the
        // scan runs instead of failing at export time after a full scan.
        if self.output.append
            && (self.output.json.is_some()
                || self.output.json_multi_ip.is_some()
                || self.output.html.is_some()
                || self.output.xml.is_some()
                || self.output.sarif.is_some()
                || self.output.junit.is_some()
                || self.output.output_all.is_some())
        {
            crate::tls_bail!("--append is only supported for CSV exports");
        }

        if let Some(mode) = self.output.warnings.as_deref() {
            match mode.trim().to_ascii_lowercase().as_str() {
                "default" | "off" | "batch" => {}
                other => {
                    crate::tls_bail!(
                        "Invalid warning mode '{}'. Supported values: default, off, batch",
                        other
                    );
                }
            }
        }

        let effective_color = if self.output.no_colour || self.output.no_color {
            0
        } else {
            self.output.color
        };

        if effective_color > 3 {
            crate::tls_bail!(
                "Invalid color mode '{}'. Supported values: 0, 1, 2, 3",
                self.output.color
            );
        }

        // Mass and --scan-all-ips scans never evaluate a framework or policy
        // or persist results; accepting these flags would exit 0 without the
        // requested verdict (fail-open in CI).
        if (self.input_file.is_some()
            || self.asn.is_some()
            || self.cidr.is_some()
            || self.network.scan_all_ips)
            && (self.compliance.framework.is_some()
                || self.compliance.policy.is_some()
                || self.database.store_results)
        {
            crate::tls_bail!(
                "--compliance, --policy and --store are not supported with --file/--asn/--cidr/--scan-all-ips; scan each target on its own (or use --mx for mail hosts)"
            );
        }

        if (self.input_file.is_some() || self.asn.is_some() || self.cidr.is_some())
            && (self.output.csv.is_some()
                || self.output.html.is_some()
                || self.output.xml.is_some()
                || self.output.sarif.is_some()
                || self.output.junit.is_some())
        {
            crate::tls_bail!(
                "Mass scan only supports JSON collection export (--json or --output-all); CSV/HTML/XML/SARIF/JUnit are not available with --file/--asn/--cidr"
            );
        }

        self.to_scan_request()?.validate_common()
    }

    /// Validate `--proxy` (http://, socks5:// or socks5h://).
    fn validate_proxy(&self) -> crate::Result<()> {
        if let Some(proxy) = &self.network.proxy {
            ProxyConfig::parse(proxy)?;
        }
        Ok(())
    }

    /// Effective inter-connection throttle in milliseconds.
    ///
    /// An explicit `--sleep`/`--delay` wins; otherwise `--ids-friendly` applies a
    /// conservative delay (the IDS-friendly preset minimum) so scanning is slowed
    /// enough to reduce IDS/IPS triggering, matching the flag's documented intent.
    fn effective_throttle_ms(&self) -> crate::Result<Option<u64>> {
        Ok(self.connection.effective_sleep_ms()?.or_else(|| {
            self.http
                .ids_friendly
                .then(|| crate::utils::ids_friendly::IdsFriendlyConfig::default().min_delay_ms)
        }))
    }

    pub fn to_scan_request(&self) -> crate::Result<crate::application::ScanRequest> {
        let safe_profile = self.scan.profile == Some(ScanProfile::Safe);
        let aggressive_profile = self.scan.profile == Some(ScanProfile::Aggressive);
        let standard_profile = self.scan.profile == Some(ScanProfile::Standard);
        let mut request = crate::application::ScanRequest {
            target: self.target.clone(),
            port: self.port,
            ip: self.ip.clone(),
            scan: crate::application::scan_request::ScanRequestScan {
                scope: crate::application::scan_request::ScanRequestScope {
                    all: if safe_profile {
                        false
                    } else if standard_profile || aggressive_profile {
                        true
                    } else {
                        self.scan.all
                    },
                    // A compliance framework or policy is assessed against the
                    // scan results, and its rules consume protocol, cipher,
                    // certificate AND vulnerability data. Without a full scan the
                    // vulnerability phase does not run, so a "vulnerability-free"
                    // requirement (e.g. PCI-DSS 4.2.8) would pass vacuously —
                    // reporting a host with SWEET32/etc. as compliant. Force a
                    // full scan so compliance/policy verdicts cannot fail open.
                    full: self.scan.full
                        || aggressive_profile
                        || self.compliance.framework.is_some()
                        || self.compliance.policy.is_some(),
                    discover_hosts: self.scan.discover_hosts,
                    discover_limit: self.scan.discover_limit.map_or(0, usize::from),
                },
                proto: crate::application::scan_request::ScanRequestProto {
                    enabled: self.scan.protocols || self.scan.quic || self.scan.ech || safe_profile,
                    ssl2: self.scan.ssl2,
                    ssl3: self.scan.ssl3,
                    tls10: self.scan.tls10,
                    tls11: self.scan.tls11,
                    tls12: self.scan.tls12,
                    tls13: self.scan.tls13,
                    quic: self.scan.quic,
                    tlsall: self.scan.tlsall,
                },
                ciphers: crate::application::scan_request::ScanRequestCiphers {
                    each_cipher: self.scan.each_cipher,
                    cipher_per_proto: self.scan.cipher_per_proto,
                    categories: self.scan.categories,
                    forward_secrecy: self.scan.forward_secrecy,
                    server_defaults: self.scan.server_defaults,
                    server_preference: self.scan.server_preference,
                    no_ciphersuites: self.scan.no_ciphersuites || safe_profile,
                    show_groups: self.scan.show_groups,
                    no_groups: self.scan.no_groups,
                    show_sigs: self.scan.show_sigs,
                    show_client_cas: self.scan.show_client_cas,
                    pqc_readiness: self.scan.pqc_readiness,
                },
                vulns: crate::application::scan_request::ScanRequestVulns {
                    vulnerabilities: self.scan.vulnerabilities,
                    heartbleed: self.scan.vulns.heartbleed,
                    no_heartbleed: self.scan.no_heartbleed,
                    ccs: self.scan.vulns.ccs,
                    ticketbleed: self.scan.vulns.ticketbleed,
                    robot: self.scan.vulns.robot,
                    renegotiation: self.scan.vulns.renegotiation,
                    no_renegotiation: self.scan.no_renegotiation,
                    crime: self.scan.vulns.crime,
                    no_compression: self.scan.no_compression,
                    breach: self.scan.vulns.breach,
                    poodle: self.scan.vulns.poodle,
                    fallback: self.scan.vulns.fallback,
                    no_fallback: self.scan.no_fallback,
                    starttls_injection: self.scan.vulns.starttls_injection,
                    sweet32: self.scan.vulns.sweet32,
                    beast: self.scan.vulns.beast,
                    lucky13: self.scan.vulns.lucky13,
                    freak: self.scan.vulns.freak,
                    logjam: self.scan.vulns.logjam,
                    drown: self.scan.vulns.drown,
                    early_data: self.scan.vulns.early_data,
                    grease: self.scan.vulns.grease,
                    winshock: self.scan.vulns.winshock,
                },
                certs: crate::application::scan_request::ScanRequestCerts {
                    analyze_certificates: self.scan.show_certificates || safe_profile,
                    ocsp: self.scan.ocsp,
                    no_check_certificate: self.scan.no_check_certificate,
                },
                prefs: crate::application::scan_request::ScanRequestPrefs {
                    fast: self.scan.fast,
                    disable_rating: self.scan.disable_rating,
                    pre_handshake: self.scan.pre_handshake,
                    probe_status: self.scan.probe_status,
                    headers: self.scan.headers || safe_profile,
                },
            },
            network: self.network.to_scan_request_network()?,
            connection: crate::application::scan_request::ScanRequestConnection {
                socket_timeout: self.connection.socket_timeout,
                connect_timeout: self.connection.connect_timeout,
                sleep: self.effective_throttle_ms()?,
                max_retries: self.connection.max_retries,
                retry_backoff_ms: self.connection.retry_backoff_ms,
                max_backoff_ms: self.connection.max_backoff_ms,
                no_retry: self.connection.no_retry,
            },
            tls: crate::application::scan_request::ScanRequestTls {
                openssl_path: self.tls.openssl_path.clone(),
                openssl_timeout: self.tls.openssl_timeout,
                ssl_native: self.tls.ssl_native,
                bugs: self.tls.bugs,
                local: self.tls.local,
                phone_out: self.tls.phone_out,
                hardfail: self.tls.hardfail,
                add_ca: self.tls.add_ca.clone(),
                sni_name: self.tls.sni_name.clone(),
                random_sni: self.tls.random_sni,
                reverse_ptr_sni: self.tls.reverse_ptr_sni,
                mtls_cert: self.tls.mtls_cert.clone(),
                client_key: self.tls.client_key.clone(),
                client_key_password: self.tls.client_key_password.clone(),
                client_certs: self.tls.client_certs.clone(),
                ech: self.scan.ech,
            },
            fingerprint: crate::application::scan_request::ScanRequestFingerprint {
                ja3: self.fingerprint.ja3,
                explicit_ja3: self.fingerprint_flag_sources.ja3_explicit,
                client_hello: self.fingerprint.client_hello,
                ja3_database: self.fingerprint.ja3_database.clone(),
                ja3s: self.fingerprint.ja3s,
                explicit_ja3s: self.fingerprint_flag_sources.ja3s_explicit,
                server_hello: self.fingerprint.server_hello,
                ja3s_database: self.fingerprint.ja3s_database.clone(),
                jarm: self.fingerprint.jarm,
                explicit_jarm: self.fingerprint_flag_sources.jarm_explicit,
                jarm_database: self.fingerprint.jarm_database.clone(),
                client_simulation: self.fingerprint.client_simulation,
                export_hello: self.fingerprint.export_hello.clone(),
            },
            http: crate::application::scan_request::ScanRequestHttp {
                custom_headers: self.http.custom_headers.clone(),
                sneaky: self.http.sneaky,
                user_agent: self.http.user_agent.clone(),
                basicauth: self.http.basicauth.clone(),
                assume_http: self.http.assume_http,
                hsts_preload: self.http.hsts_preload,
                non_http_service: false,
            },
            starttls: self.starttls.to_scan_request_starttls(),
            ct_logs: crate::application::scan_request::ScanRequestCtLogs {
                enable: self.ct_logs.enable,
            },
            presentation_mode: self.scan_presentation_mode(),
        };
        // `--fail-on` gates the exit code on confirmed vulnerability findings,
        // which only the vulnerability phase produces. Without it the threshold
        // could never be met and CI would always pass, so a scan that selects no
        // vulnerability check is promoted to a full scan.
        if self.output.fail_on.is_some() && !request.should_run_vulnerability_phase() {
            request.scan.scope.full = true;
        }
        // Mass-scan certificate filters (--expired, --self-signed, ...) keep
        // only results whose certificate matches; without the certificate
        // phase every result lacks one and the filter drops them all.
        if self.cert_filters.has_filters() && !request.should_run_certificate_phase() {
            request.scan.certs.analyze_certificates = true;
        }
        Ok(request)
    }

    /// The scanner's progress mode: `-q` silences progress for a normal scan.
    fn scan_presentation_mode(&self) -> crate::application::OutputPresentationMode {
        match self.cert_filters.presentation_mode() {
            crate::application::OutputPresentationMode::Normal if self.output.quiet => {
                crate::application::OutputPresentationMode::Quiet
            }
            mode => mode,
        }
    }

    pub fn output_presentation_mode(&self) -> crate::application::OutputPresentationMode {
        self.cert_filters.presentation_mode()
    }

    pub fn to_certificate_filters(&self) -> crate::application::CertificateFilters {
        crate::application::CertificateFilters {
            expired: self.cert_filters.filter_expired,
            self_signed: self.cert_filters.filter_self_signed,
            mismatched: self.cert_filters.filter_mismatched,
            revoked: self.cert_filters.filter_revoked,
            untrusted: self.cert_filters.filter_untrusted,
        }
    }

    /// Detect which STARTTLS protocol is requested
    pub fn starttls_protocol(&self) -> crate::Result<Option<crate::starttls::StarttlsProtocol>> {
        Ok(self.to_scan_request()?.starttls_protocol())
    }

    /// Check if we should run the default test suite
    pub fn run_default_suite(&self) -> crate::Result<bool> {
        Ok(self.to_scan_request()?.baseline_scan_requested())
    }

    /// Check if vulnerability testing is enabled
    pub fn test_vulnerabilities(&self) -> crate::Result<bool> {
        Ok(self.to_scan_request()?.should_run_vulnerability_phase())
    }

    /// Get the SNI hostname to use (custom or default)
    pub fn effective_sni(&self, default_hostname: &str) -> String {
        self.tls
            .sni_name
            .clone()
            .unwrap_or_else(|| normalize_dns_hostname(default_hostname.to_string()))
    }

    /// Get list of protocols to test based on flags
    pub fn protocols_to_test(&self) -> crate::Result<Option<Vec<crate::protocols::Protocol>>> {
        Ok(self.to_scan_request()?.protocols_to_test())
    }

    /// Build a RetryConfig from CLI arguments
    ///
    /// Returns None if retry is disabled (--no-retry or --max-retries 0)
    /// Otherwise returns a configured RetryConfig with the specified parameters
    pub fn retry_config(&self) -> crate::Result<Option<crate::utils::retry::RetryConfig>> {
        Ok(self.to_scan_request()?.retry_config())
    }

    /// Check if any certificate validation filters are active
    ///
    /// Returns true if at least one certificate filter flag is set,
    /// indicating that scan results should be filtered based on certificate validation status
    pub fn has_certificate_filters(&self) -> bool {
        self.cert_filters.has_filters()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod coverage_tests {
    use super::*;

    #[test]
    fn cli_parse_helpers_and_scan_query_accessors_are_exercised() {
        let parsed = Args::parse_with_sources_from(["cipherrun", "--port", "443"])
            .expect("valid CLI arguments should parse");
        assert_eq!(parsed.port, Some(443));

        let mut args = Args::default();
        args.http.ids_friendly = true;
        assert!(args.effective_throttle_ms().unwrap().unwrap() > 0);
        assert_eq!(args.starttls_protocol().unwrap(), None);
        assert!(!args.run_default_suite().unwrap());
        assert!(!args.test_vulnerabilities().unwrap());
        assert_eq!(args.protocols_to_test().unwrap(), None);
        assert!(args.retry_config().unwrap().is_some());

        let mut invalid_scan = Args::default();
        invalid_scan
            .network
            .allow_cidrs
            .push("not-a-cidr".to_string());
        invalid_scan.compliance.format = "terminal".to_string();
        invalid_scan.compliance.policy_format = "terminal".to_string();
        assert!(invalid_scan.starttls_protocol().is_err());
        assert!(invalid_scan.run_default_suite().is_err());
        assert!(invalid_scan.test_vulnerabilities().is_err());
        assert!(invalid_scan.protocols_to_test().is_err());
        assert!(invalid_scan.retry_config().is_err());
        assert!(
            invalid_scan
                .validate()
                .unwrap_err()
                .to_string()
                .contains("Invalid --allow-cidr")
        );

        let mut invalid_delay = Args::default();
        invalid_delay.connection.delay = Some("not-a-duration".to_string());
        assert!(invalid_delay.effective_throttle_ms().is_err());
        assert!(invalid_delay.to_scan_request().is_err());
    }

    #[test]
    fn validate_rejects_api_scan_options_xmpp_host_and_invalid_ip_family() {
        let mut api = Args::default();
        api.api_server.enable = true;
        api.network.allow_private = true;
        api.compliance.format = "terminal".to_string();
        api.compliance.policy_format = "terminal".to_string();
        assert!(
            api.validate()
                .unwrap_err()
                .to_string()
                .contains("local CLI scan options")
        );

        let mut api_cidrs = Args::default();
        api_cidrs.api_server.enable = true;
        api_cidrs
            .network
            .allow_cidrs
            .push("192.0.2.0/24".to_string());
        api_cidrs.compliance.format = "terminal".to_string();
        api_cidrs.compliance.policy_format = "terminal".to_string();
        assert!(
            api_cidrs
                .validate()
                .unwrap_err()
                .to_string()
                .contains("local CLI scan options")
        );

        let mut xmpp = Args::default();
        xmpp.starttls.xmpphost = Some("chat.example.com".to_string());
        xmpp.compliance.format = "terminal".to_string();
        xmpp.compliance.policy_format = "terminal".to_string();
        assert!(xmpp.validate().is_err());

        let mut invalid_xmpp = Args::default();
        invalid_xmpp.starttls.xmpphost = Some("chat.example.com".to_string());
        invalid_xmpp
            .network
            .allow_cidrs
            .push("not-a-cidr".to_string());
        invalid_xmpp.compliance.format = "terminal".to_string();
        invalid_xmpp.compliance.policy_format = "terminal".to_string();
        assert!(invalid_xmpp.validate().is_err());

        let mut ip_family = Args::default();
        ip_family.network.ipv4_only = true;
        ip_family.network.ipv6_only = true;
        ip_family.compliance.format = "terminal".to_string();
        ip_family.compliance.policy_format = "terminal".to_string();
        assert!(
            ip_family
                .validate()
                .unwrap_err()
                .to_string()
                .contains("Cannot enable both IPv4-only and IPv6-only scanning")
        );
    }

    #[test]
    fn validate_accepts_socks5_proxies_for_scans_and_the_ssh_probe() {
        let with_proxy = |proxy: &str, ssh_host: Option<&str>| {
            let mut args = Args::default();
            args.compliance.format = "terminal".to_string();
            args.compliance.policy_format = "terminal".to_string();
            args.network.proxy = Some(proxy.to_string());
            args.subcommand = ssh_host.map(|host| CipherRunSubcommand::Pqc {
                ssh: None,
                vpn: None,
                code: None,
                ssh_host: Some(host.to_string()),
                ssh_port: None,
                json: false,
            });
            if ssh_host.is_none() {
                args.target = Some("example.com".to_string());
            }
            args.validate()
        };
        with_proxy("socks5h://user:pw@127.0.0.1:1080", Some("github.com")).unwrap();
        with_proxy("socks5://127.0.0.1", None).unwrap();
        assert!(with_proxy("socks5://", Some("github.com")).is_err());
        assert!(with_proxy("socks4://127.0.0.1", None).is_err());
        with_proxy("http://127.0.0.1:3128", Some("github.com")).unwrap();
    }

    #[test]
    fn validate_accepts_supported_scan_all_ips_and_xmpphost_combinations() {
        let mut scan_all_ips = Args {
            target: Some("example.com".to_string()),
            network: NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
            ..Default::default()
        };
        scan_all_ips.compliance.format = "terminal".to_string();
        scan_all_ips.compliance.policy_format = "terminal".to_string();
        scan_all_ips
            .validate()
            .expect("a single-target all-IP JSON scan should be valid");

        let mut xmpp = Args {
            starttls: StarttlsArgs {
                xmpp: true,
                xmpphost: Some("chat.example.com".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        xmpp.compliance.format = "terminal".to_string();
        xmpp.compliance.policy_format = "terminal".to_string();
        xmpp.validate()
            .expect("an XMPP host should be valid with XMPP STARTTLS enabled");
    }

    #[test]
    fn validate_rejects_incompatible_scan_and_output_options() {
        let rejects = |args: Args, expected: &str| {
            let mut args = args;
            args.compliance.format = "terminal".to_string();
            args.compliance.policy_format = "terminal".to_string();
            let error = args.validate().unwrap_err().to_string();
            assert!(
                error.contains(expected),
                "expected {expected:?}, got {error:?}"
            );
        };

        rejects(
            Args {
                mx_domain: Some("mail.example.com".into()),
                output: OutputArgs {
                    json_multi_ip: Some("multi.json".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "--json-multi-ip is only supported",
        );
        rejects(
            Args {
                output: OutputArgs {
                    json_multi_ip: Some("multi.json".into()),
                    ..Default::default()
                },
                network: NetworkArgs {
                    first_ip_only: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "--json-multi-ip needs every resolved address scanned",
        );
        rejects(
            Args {
                target: Some("example.com".into()),
                database: DatabaseArgs {
                    store_results: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "--store requires --db-config",
        );
        rejects(
            Args {
                target: Some("example.com".into()),
                network: NetworkArgs {
                    scan_all_ips: true,
                    test_all_ips: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "Cannot use --scan-all-ips with --test-all-ips",
        );
        rejects(
            Args {
                target: Some("example.com".into()),
                ip: Some("192.0.2.1".into()),
                network: NetworkArgs {
                    scan_all_ips: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "Cannot use --scan-all-ips with --ip",
        );
        rejects(
            Args {
                target: Some("example.com".into()),
                network: NetworkArgs {
                    scan_all_ips: true,
                    first_ip_only: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "Cannot use --scan-all-ips with --first-ip-only",
        );
        rejects(
            Args {
                target: Some("example.com".into()),
                network: NetworkArgs {
                    scan_all_ips: true,
                    first_ip_only: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "Cannot use --scan-all-ips with --first-ip-only",
        );
        rejects(
            Args {
                target: Some("example.com".into()),
                network: NetworkArgs {
                    parallel: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "--parallel and --max-parallel are only supported",
        );
        rejects(
            Args {
                connection: ConnectionArgs {
                    delay: Some("invalid".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "Invalid --delay value",
        );
        rejects(
            Args {
                starttls: StarttlsArgs {
                    protocol: Some("smtp".into()),
                    xmpphost: Some("chat.example.com".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "--xmpphost requires an XMPP STARTTLS mode",
        );
        rejects(
            Args {
                fingerprint: FingerprintArgs {
                    export_hello: Some("invalid".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "Unknown --export-hello format",
        );
        rejects(
            Args {
                starttls: StarttlsArgs {
                    xmpphost: Some("chat.example.com".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "--xmpphost requires an XMPP STARTTLS mode",
        );
        rejects(
            Args {
                network: NetworkArgs {
                    proxy: Some("proxy.example.com:not-a-port".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "Invalid port number",
        );
        rejects(
            Args {
                network: NetworkArgs {
                    resolvers: vec!["not-an-ip".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
            "Invalid resolver address",
        );
        rejects(
            Args {
                network: NetworkArgs {
                    allow_private: true,
                    ..Default::default()
                },
                api_server: ApiServerArgs {
                    enable: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            "--allow-private and --allow-cidr are local CLI scan options",
        );
        rejects(
            Args {
                output: OutputArgs {
                    warnings: Some("invalid".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "Invalid warning mode",
        );
        rejects(
            Args {
                output: OutputArgs {
                    color: 4,
                    ..Default::default()
                },
                ..Default::default()
            },
            "Invalid color mode",
        );
        rejects(
            Args {
                input_file: Some("targets.txt".into()),
                output: OutputArgs {
                    csv: Some("report.csv".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            "Mass scan only supports JSON collection export",
        );
    }
}
