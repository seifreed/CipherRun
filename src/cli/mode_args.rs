// Per-mode flag audit: modes that are not a TLS scan act on a few flags only,
// so every other flag given on the command line is rejected by name instead
// of being silently ignored.

use super::{Args, CipherRunSubcommand, ScanProfile};
use clap::CommandFactory;

/// Logging, colour and `--version`, which every mode honours.
const COMMON_ARGS: &[&str] = &[
    "verbose",
    "logfile",
    "color",
    "no_colour",
    "no_color",
    "version",
];

/// Flags the monitor and the alert test act on.
const MONITOR_ARGS: &[&str] = &[
    "monitor_enable",
    "monitor_config",
    "domains_file",
    "domain",
    "test_alert",
];

/// Network and trust flags the monitor's certificate checks honour (not
/// `--test-alert`).
const MONITOR_NETWORK_ARGS: &[&str] = &[
    "ipv4_only",
    "ipv6_only",
    "resolvers",
    "allow_private",
    "allow_cidrs",
    "add_ca",
    "phone_out",
];

/// Network and timeout flags the live SSH probe (`pqc --ssh-host`) honours.
const SSH_PROBE_ARGS: &[&str] = &[
    "ipv4_only",
    "ipv6_only",
    "resolvers",
    "allow_private",
    "allow_cidrs",
    "proxy",
    "connect_timeout",
    "socket_timeout",
];

/// Flags `--starttls-only` acts on: the protocol selection, the target and how
/// it is resolved and reached, and the JSON result. It probes one address (the
/// first resolved), negotiates STARTTLS and stops before any TLS handshake.
const STARTTLS_ONLY_ARGS: &[&str] = &[
    "only",
    "protocol",
    "smtp",
    "imap",
    "pop3",
    "ftp",
    "ldap",
    "xmpp",
    "psql",
    "mysql",
    "irc",
    "xmpp_server",
    "xmpphost",
    "rdp",
    "nntp",
    "sieve",
    "lmtp",
    "target",
    "target_port",
    "ip",
    "ipv4_only",
    "ipv6_only",
    "resolvers",
    "allow_private",
    "allow_cidrs",
    "proxy",
    "first_ip_only",
    "connect_timeout",
    "socket_timeout",
    "output_json",
    "json_pretty",
    "overwrite",
];

const API_SERVER_ARGS: &[&str] = &[
    "api_enable",
    "api_host",
    "api_port",
    "api_config",
    "max_concurrent",
    "swagger",
    "db_config",
];

const WORKER_ARGS: &[&str] = &["worker_enable", "api_config", "db_config"];

const CT_LOGS_ARGS: &[&str] = &[
    "ct_logs_enable",
    "beginning",
    "index",
    "poll_interval",
    "batch_size",
    "ct_json",
    "silent",
    "ct_monitor_config",
];

/// Analytics queries read the database and print or save JSON.
const ANALYTICS_ARGS: &[&str] = &[
    "compare",
    "changes",
    "trends",
    "dashboard",
    "db_config",
    "output_json",
    "json_pretty",
    "output_all",
    "outprefix",
    "overwrite",
    "quiet",
];

/// Database actions run without a scan.
const DATABASE_ARGS: &[&str] = &[
    "db_config",
    "init",
    "cleanup_days",
    "history",
    "history_limit",
];

/// Flags that only act together with one of other flags: given without any
/// of them, they would be silently ignored.
const DEPENDENT_ARGS: &[(&str, &[&str])] = &[
    ("history_limit", &["history"]),
    (
        "db_config",
        &[
            "store_results",
            "history",
            "init",
            "cleanup_days",
            "compare",
            "changes",
            "trends",
            "dashboard",
            "api_enable",
            "worker_enable",
        ],
    ),
    ("api_host", &["api_enable"]),
    ("api_port", &["api_enable"]),
    ("max_concurrent", &["api_enable"]),
    ("swagger", &["api_enable"]),
    ("api_config", &["api_enable", "worker_enable"]),
    ("monitor_config", &["monitor_enable", "test_alert"]),
    ("domains_file", &["monitor_enable"]),
    ("domain", &["monitor_enable"]),
    ("poll_interval", &["ct_logs_enable"]),
    ("batch_size", &["ct_logs_enable"]),
    ("format", &["framework"]),
    ("severity", &["framework"]),
    ("policy_format", &["policy"]),
    ("enforce", &["policy"]),
    ("append", &["csv"]),
    // The raw hellos are written only into the JSON report.
    (
        "client_hello",
        &["output_json", "output_json_multi_ip", "output_all"],
    ),
    (
        "server_hello",
        &["output_json", "output_json_multi_ip", "output_all"],
    ),
    (
        "outprefix",
        &[
            "output_json",
            "output_json_multi_ip",
            "csv",
            "html",
            "xml",
            "sarif",
            "junit",
            "output_all",
        ],
    ),
    (
        "overwrite",
        &[
            "output_json",
            "output_json_multi_ip",
            "csv",
            "html",
            "xml",
            "sarif",
            "junit",
            "output_all",
            "export_hello",
        ],
    ),
];

/// Flags that switch others off: `--no-retry` makes the retry count and
/// backoff flags do nothing.
/// `--sni-name` likewise replaces the generated SNI of `--random-sni` and
/// `--reverse-ptr-sni`.
const OVERRIDING_ARGS: &[(&str, &[&str])] = &[
    (
        "no_retry",
        &["max_retries", "retry_backoff_ms", "max_backoff_ms"],
    ),
    ("sni_name", &["random_sni", "reverse_ptr_sni"]),
    // --sneaky only picks a browser User-Agent, which --user-agent replaces.
    ("user_agent", &["sneaky"]),
];

/// Flags that shape the HTTP requests of the header check and BREACH.
const HTTP_REQUEST_ARGS: &[&str] = &["user_agent", "basicauth", "custom_headers"];

/// Flags that run the HTTP header check.
const HTTP_CHECK_ARGS: &[&str] = &["headers", "hsts_preload", "assume_http"];

/// Flags that run the cipher suite phase, which `--no-ciphersuites` and
/// `--profile safe` turn off.
const CIPHER_PHASE_ARGS: &[&str] = &[
    "each_cipher",
    "cipher_per_proto",
    "categories",
    "forward_secrecy",
    "server_defaults",
    "server_preference",
];

/// SNI generators that only act on a target named by IP address.
const IP_TARGET_SNI_ARGS: &[&str] = &["random_sni", "reverse_ptr_sni"];

/// Terminal-detail, `--dns`/`--response-only` and ClientHello-export flags:
/// only the single-target scan renders full results and exports hellos, so
/// the summary scan modes
/// (`--mx`, mass scans, `--scan-all-ips`) would ignore them.
const SCAN_DETAIL_ARGS: &[&str] = &[
    "wide",
    "hints",
    "show_times",
    "iana_names",
    "show_cipher_ids",
    "colorblind",
    "show_certificates",
    "warnings",
    "export_hello",
    "dns_only",
    "response_only",
];

/// Certificate filters that only the mass scan applies to its results.
const MASS_FILTER_ARGS: &[&str] = &[
    "filter_expired",
    "filter_self_signed",
    "filter_mismatched",
    "filter_revoked",
    "filter_untrusted",
];

/// A mode that is not a TLS scan and the flags it acts on.
struct ModeFlags {
    name: &'static str,
    allowed: &'static [&'static [&'static str]],
}

impl Args {
    /// The active non-scan mode, chosen with the router's precedence.
    fn non_scan_mode(&self) -> Option<ModeFlags> {
        let (name, allowed): (&'static str, &'static [&'static [&'static str]]) = match &self
            .subcommand
        {
            Some(CipherRunSubcommand::Pqc { ssh_host, .. }) => match ssh_host {
                Some(_) => ("pqc --ssh-host", &[COMMON_ARGS, SSH_PROBE_ARGS]),
                None => ("pqc", &[COMMON_ARGS]),
            },
            Some(CipherRunSubcommand::Diff { .. }) => ("diff", &[COMMON_ARGS]),
            Some(CipherRunSubcommand::Schema { .. }) => ("schema", &[COMMON_ARGS]),
            Some(CipherRunSubcommand::Remediate { .. }) => ("remediate", &[COMMON_ARGS]),
            // main.rs runs --starttls-only before every other mode.
            None if self.starttls.only => ("--starttls-only", &[COMMON_ARGS, STARTTLS_ONLY_ARGS]),
            None if self.api_server.worker => ("--worker", &[COMMON_ARGS, WORKER_ARGS]),
            None if self.api_server.enable => ("--serve", &[COMMON_ARGS, API_SERVER_ARGS]),
            None if self.monitoring.test_alert => ("--test-alert", &[COMMON_ARGS, MONITOR_ARGS]),
            None if self.monitoring.enable => (
                "--monitor",
                &[COMMON_ARGS, MONITOR_ARGS, MONITOR_NETWORK_ARGS],
            ),
            // The CT-fed monitor checks the names it discovers like
            // --monitor does, so it honours the same network and trust flags.
            None if self.ct_logs.enable && self.ct_logs.monitor_config.is_some() => (
                "--ct-logs --ct-monitor-config",
                &[COMMON_ARGS, CT_LOGS_ARGS, MONITOR_NETWORK_ARGS],
            ),
            None if self.ct_logs.enable => ("--ct-logs", &[COMMON_ARGS, CT_LOGS_ARGS]),
            None if self.compare.is_some()
                || self.changes.is_some()
                || self.trends.is_some()
                || self.dashboard.is_some() =>
            {
                ("analytics", &[COMMON_ARGS, ANALYTICS_ARGS])
            }
            None if self.is_database_action() => (
                "--db-init/--cleanup-days/--history",
                &[COMMON_ARGS, DATABASE_ARGS],
            ),
            // Listing and example-file flags print or write once and exit
            // before any scan, in this order.
            None if self.api_server.config_example.is_some() => (
                "--api-config-example",
                &[COMMON_ARGS, &["api_config_example"]],
            ),
            None if self.compliance.list_frameworks => {
                ("--list-compliance", &[COMMON_ARGS, &["list_frameworks"]])
            }
            None if self.database.config_example.is_some() => (
                "--db-config-example",
                &[COMMON_ARGS, &["db_config_example"]],
            ),
            None if self.scan.show_ciphers => ("--show-ciphers", &[COMMON_ARGS, &["show_ciphers"]]),
            None if self.tls.local => ("--local", &[COMMON_ARGS, &["local", "openssl_path"]]),
            None => return None,
        };
        Some(ModeFlags { name, allowed })
    }

    /// A database action without a scan source (otherwise the router rejects
    /// the combination itself).
    fn is_database_action(&self) -> bool {
        (self.database.init
            || self.database.cleanup_days.is_some()
            || self.database.history.is_some())
            && self.target.is_none()
            && self.input_file.is_none()
            && self.asn.is_none()
            && self.cidr.is_none()
            && self.mx_domain.is_none()
    }

    fn given(&self, id: &str) -> bool {
        self.command_line_args.iter().any(|given| given == id)
    }

    /// Reject a flag that acts only together with another flag when none of
    /// those was given.
    pub(super) fn validate_dependent_args(&self) -> crate::Result<()> {
        let command = Self::command();
        let name = |id: &str| flag_names(&command, &[id]).concat();
        if let Some((id, needs)) = DEPENDENT_ARGS
            .iter()
            .find(|(id, needs)| self.given(id) && !needs.iter().any(|need| self.given(need)))
        {
            crate::tls_bail!(
                "{} is used only with {}; without it the flag would be ignored",
                name(id),
                flag_names(&command, needs).join(" or ")
            );
        }
        for (overriding, overridden) in OVERRIDING_ARGS {
            if let Some(id) = overridden
                .iter()
                .find(|id| self.given(overriding) && self.given(id))
            {
                crate::tls_bail!(
                    "{} has no effect with {}; drop one of them",
                    name(id),
                    name(overriding)
                );
            }
        }
        Ok(())
    }

    /// Reject a cipher suite flag (`-e`, `-E`, `-s`, `-F`, `-S`, `-P`) together
    /// with `--no-ciphersuites` or `--profile safe`, which skip the cipher
    /// suite phase that flag runs.
    pub(super) fn validate_cipher_phase_args(&self) -> crate::Result<()> {
        let disabler = if self.given("no_ciphersuites") {
            "--no-ciphersuites"
        } else if self.scan.profile == Some(ScanProfile::Safe) {
            "--profile safe"
        } else {
            return Ok(());
        };
        let Some(id) = CIPHER_PHASE_ARGS.iter().find(|id| self.given(id)) else {
            return Ok(());
        };
        crate::tls_bail!(
            "{} tests cipher suites, but {disabler} turns cipher suite enumeration off; drop one of them",
            flag_names(&Self::command(), &[id]).concat()
        )
    }

    /// Reject a fingerprint database (`--ja3-db`, `--ja3s-db`, `--jarm-db`)
    /// when the scan does not compute that fingerprint, instead of loading
    /// (and failing on) a file it would not use.
    pub(super) fn validate_fingerprint_database_args(
        &self,
        request: &crate::application::ScanRequest,
    ) -> crate::Result<()> {
        let databases = [
            ("ja3_database", "ja3", request.should_run_ja3_fingerprint()),
            (
                "ja3s_database",
                "ja3s",
                request.should_run_ja3s_fingerprint(),
            ),
            (
                "jarm_database",
                "jarm",
                request.should_run_jarm_fingerprint(),
            ),
        ];
        let Some((database, fingerprint, _)) = databases
            .into_iter()
            .find(|(database, _, computed)| self.given(database) && !computed)
        else {
            return Ok(());
        };
        let command = Self::command();
        let name = |id: &str| flag_names(&command, &[id]).concat();
        crate::tls_bail!(
            "{} is used only when the scan computes the {} fingerprint, which this one does not ({}=false, or a focused scan without {}=true); without it the database would be ignored",
            name(database),
            fingerprint.to_ascii_uppercase(),
            name(fingerprint),
            name(fingerprint)
        )
    }

    /// Reject `--random-sni`/`--reverse-ptr-sni` where every target is a
    /// hostname, whose own name is always sent as SNI: `--mx` hosts and a
    /// single hostname target. File targets may mix names and addresses.
    pub(super) fn validate_ip_target_sni_args(&self) -> crate::Result<()> {
        let Some(id) = IP_TARGET_SNI_ARGS.iter().find(|id| self.given(id)) else {
            return Ok(());
        };
        let hostname_target = match (&self.mx_domain, &self.target) {
            (Some(_), _) => true,
            (None, Some(target)) if self.input_file.is_none() => {
                crate::utils::network::split_target_host_port(target)
                    .is_ok_and(|(host, _)| host.parse::<std::net::IpAddr>().is_err())
            }
            _ => false,
        };
        if !hostname_target {
            return Ok(());
        }
        crate::tls_bail!(
            "{} applies only to targets given as an IP address; a hostname target is always sent as its own SNI (use --sni-name to send another name)",
            flag_names(&Self::command(), &[id]).concat()
        )
    }

    /// Reject HTTP request flags when the scan sends no HTTP request: neither
    /// the header check nor any vulnerability check (BREACH) runs. `--sneaky`
    /// only changes the header check's User-Agent, so it needs that check.
    pub(super) fn validate_http_request_args(
        &self,
        request: &crate::application::ScanRequest,
    ) -> crate::Result<()> {
        // The header check (also run by --hsts-preload and --assume-http)
        // sends an HTTPS request straight to the scanned port, which a
        // STARTTLS, RDP or mail service does not answer.
        if let Some(id) = HTTP_CHECK_ARGS.iter().find(|id| self.given(id))
            && (request.http.non_http_service || request.starttls_protocol().is_some())
        {
            crate::tls_bail!(
                "{} sends an HTTPS request to the scanned port, which a STARTTLS, RDP or mail (--mx) service does not answer",
                flag_names(&Self::command(), &[id]).concat()
            );
        }
        let headers = request.should_run_http_headers_phase();
        let sends_http = headers || request.should_run_vulnerability_phase();
        if let Some(id) = HTTP_REQUEST_ARGS.iter().find(|id| self.given(id))
            && !sends_http
        {
            crate::tls_bail!(
                "{} has no effect: this scan sends no HTTP request; add --headers (or a vulnerability check such as -B for BREACH)",
                flag_names(&Self::command(), &[id]).concat()
            );
        }
        if self.given("sneaky") && !headers {
            crate::tls_bail!(
                "--sneaky has no effect: it sets the User-Agent of the HTTP header check, which this scan does not run; add --headers"
            );
        }
        Ok(())
    }

    /// Reject `--max-concurrent-vuln-tests` when the scan runs no
    /// vulnerability test (no `-U`, `--full`, `--fail-on` or single check):
    /// the limit applies only to the vulnerability phase.
    pub(super) fn validate_vulnerability_args(
        &self,
        request: &crate::application::ScanRequest,
    ) -> crate::Result<()> {
        if !self.given("max_concurrent_vuln_tests") || request.should_run_vulnerability_phase() {
            return Ok(());
        }
        crate::tls_bail!(
            "--max-concurrent-vuln-tests has no effect: this scan runs no vulnerability test; add -U, --full or a single check such as -H"
        )
    }

    /// The scan modes that print a per-target summary instead of full results.
    fn summary_scan_mode(&self) -> Option<&'static str> {
        if self.mx_domain.is_some() {
            Some("--mx")
        } else if self.input_file.is_some() || self.asn.is_some() || self.cidr.is_some() {
            Some("--file/--asn/--cidr")
        } else if self.network.scan_all_ips {
            Some("--scan-all-ips")
        } else {
            None
        }
    }

    /// Reject result-detail flags the summary scan modes would ignore.
    pub(super) fn validate_summary_mode_args(&self) -> crate::Result<()> {
        let Some(mode) = self.summary_scan_mode() else {
            return Ok(());
        };
        let command = Self::command();
        let Some(arg) = command.get_arguments().find(|arg| {
            let id = arg.get_id().as_str();
            SCAN_DETAIL_ARGS.contains(&id) && self.given(id)
        }) else {
            return Ok(());
        };
        crate::tls_bail!(
            "{} is not supported with {mode}: it prints a summary per target, and only a single-target scan shows full results or exports ClientHellos",
            flag_name(arg)
        )
    }

    /// Reject the mass-scan certificate filters outside `--file`/`--asn`/
    /// `--cidr`: a single-target, `--mx` or `--scan-all-ips` scan shows its
    /// result whatever the certificate, so the filter would be ignored.
    pub(super) fn validate_mass_filter_args(&self) -> crate::Result<()> {
        if self.input_file.is_some() || self.asn.is_some() || self.cidr.is_some() {
            return Ok(());
        }
        let Some(id) = MASS_FILTER_ARGS.iter().find(|id| self.given(id)) else {
            return Ok(());
        };
        crate::tls_bail!(
            "{} filters mass-scan results (--file, --asn, --cidr); this scan shows its result whatever the certificate",
            flag_names(&Self::command(), &[id]).concat()
        )
    }

    /// Reject a flag given on the command line that the active non-scan mode
    /// would silently ignore, naming the flag and what the mode accepts.
    pub(super) fn validate_mode_args(&self) -> crate::Result<()> {
        let Some(mode) = self.non_scan_mode() else {
            return Ok(());
        };
        let allowed = |id: &str| mode.allowed.iter().any(|set| set.contains(&id));
        let command = Self::command();
        let Some(arg) = command.get_arguments().find(|arg| {
            let id = arg.get_id().as_str();
            self.given(id) && !allowed(id)
        }) else {
            return Ok(());
        };
        let accepted: Vec<String> = command
            .get_arguments()
            .filter(|arg| allowed(arg.get_id().as_str()))
            .map(flag_name)
            .collect();
        // Plain --ct-logs only prints entries; the CT-fed monitor checks them.
        let hint =
            if mode.name == "--ct-logs" && MONITOR_NETWORK_ARGS.contains(&arg.get_id().as_str()) {
                " (it applies to the checks of the CT-fed monitor, so it needs --ct-monitor-config)"
            } else {
                ""
            };
        crate::tls_bail!(
            "{} is not supported with {mode}{hint}; {mode} accepts only these global flags: {}",
            flag_name(arg),
            accepted.join(", "),
            mode = mode.name
        )
    }
}

/// The command-line names of the arguments `ids`, in the order given. The
/// ids come from the tables above, which a test checks against the command.
fn flag_names(command: &clap::Command, ids: &[&str]) -> Vec<String> {
    ids.iter()
        .filter_map(|id| command.get_arguments().find(|arg| arg.get_id() == *id))
        .map(flag_name)
        .collect()
}

fn flag_name(arg: &clap::Arg) -> String {
    match (arg.get_long(), arg.get_short()) {
        (Some(long), _) => format!("--{long}"),
        (None, Some(short)) => format!("-{short}"),
        (None, None) => format!("<{}>", arg.get_id()),
    }
}

/// Every id in the allowlists, for the test that they name real arguments.
#[cfg(test)]
pub(super) const ALL_MODE_ARG_LISTS: &[&[&str]] = &[
    COMMON_ARGS,
    MONITOR_ARGS,
    MONITOR_NETWORK_ARGS,
    SSH_PROBE_ARGS,
    STARTTLS_ONLY_ARGS,
    API_SERVER_ARGS,
    WORKER_ARGS,
    CT_LOGS_ARGS,
    ANALYTICS_ARGS,
    DATABASE_ARGS,
    SCAN_DETAIL_ARGS,
    MASS_FILTER_ARGS,
    IP_TARGET_SNI_ARGS,
    CIPHER_PHASE_ARGS,
    HTTP_REQUEST_ARGS,
    HTTP_CHECK_ARGS,
];

/// Every id in the dependency table, for the same test.
#[cfg(test)]
pub(super) fn dependent_arg_ids() -> impl Iterator<Item = &'static str> {
    DEPENDENT_ARGS
        .iter()
        .chain(OVERRIDING_ARGS)
        .flat_map(|(id, needs)| std::iter::once(*id).chain(needs.iter().copied()))
}
