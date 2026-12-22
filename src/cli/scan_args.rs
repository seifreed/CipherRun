// Core scanning configuration arguments
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use clap::{ArgAction, Args, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanProfile {
    Safe,
    Standard,
    Aggressive,
}

/// Core TLS/SSL scanning options
///
/// This struct contains all arguments related to protocol testing,
/// cipher suite enumeration, vulnerability scanning, certificate analysis,
/// and server configuration testing.
#[derive(Args, Debug, Clone, Default)]
pub struct ScanArgs {
    /// Scan intensity preset
    #[arg(long = "profile", value_name = "PROFILE", value_enum)]
    pub profile: Option<ScanProfile>,

    /// Test all protocols
    #[arg(short = 'p', long = "protocols")]
    pub protocols: bool,

    /// Test all ciphers
    #[arg(short = 'e', long = "each-cipher")]
    pub each_cipher: bool,

    /// Test ciphers per protocol
    #[arg(short = 'E', long = "cipher-per-proto")]
    pub cipher_per_proto: bool,

    /// Test standard cipher categories
    #[arg(short = 's', long = "std")]
    pub categories: bool,

    /// Test forward secrecy
    #[arg(short = 'F', long = "fs")]
    pub forward_secrecy: bool,

    /// Test server defaults
    #[arg(short = 'S', long = "server-defaults")]
    pub server_defaults: bool,

    /// Test server cipher preference
    #[arg(short = 'P', long = "server-preference")]
    pub server_preference: bool,

    /// Test HTTP headers
    #[arg(long = "headers")]
    pub headers: bool,

    /// Test all vulnerabilities
    #[arg(short = 'U', long = "vulnerable")]
    pub vulnerabilities: bool,

    /// Test for Heartbleed
    #[arg(short = 'H', long = "heartbleed")]
    pub heartbleed: bool,

    /// Test for CCS Injection
    #[arg(short = 'I', long = "ccs")]
    pub ccs: bool,

    /// Test for Ticketbleed
    #[arg(short = 'T', long = "ticketbleed")]
    pub ticketbleed: bool,

    /// Test for ROBOT
    #[arg(long = "robot")]
    pub robot: bool,

    /// Test for renegotiation vulnerabilities
    #[arg(short = 'R', long = "renegotiation")]
    pub renegotiation: bool,

    /// Test for CRIME
    #[arg(short = 'C', long = "crime")]
    pub crime: bool,

    /// Test for BREACH
    #[arg(short = 'B', long = "breach")]
    pub breach: bool,

    /// Test for POODLE
    #[arg(short = 'O', long = "poodle")]
    pub poodle: bool,

    /// Test for TLS_FALLBACK_SCSV
    #[arg(short = 'Z', long = "tls-fallback")]
    pub fallback: bool,

    /// Test for STARTTLS command injection
    #[arg(long = "starttls-injection")]
    pub starttls_injection: bool,

    /// Test for SWEET32
    #[arg(short = 'W', long = "sweet32")]
    pub sweet32: bool,

    /// Test for BEAST
    #[arg(short = 'A', long = "beast")]
    pub beast: bool,

    /// Test for LUCKY13
    #[arg(short = 'L', long = "lucky13")]
    pub lucky13: bool,

    /// Test for FREAK
    #[arg(long = "freak")]
    pub freak: bool,

    /// Test for LOGJAM
    #[arg(short = 'J', long = "logjam")]
    pub logjam: bool,

    /// Test for DROWN
    #[arg(short = 'D', long = "drown")]
    pub drown: bool,

    /// Test for 0-RTT / Early Data replay attacks (TLS 1.3)
    #[arg(long = "early-data")]
    pub early_data: bool,

    /// Test server tolerance for GREASE values (RFC 8701)
    #[arg(long = "grease")]
    pub grease: bool,

    /// Test for Winshock (MS14-066 / CVE-2014-6321). Remote evidence can only
    /// rule a server out, so an unpatched-looking Schannel stays inconclusive
    #[arg(long = "winshock")]
    pub winshock: bool,

    /// Run full test suite
    #[arg(short = '9', long = "full")]
    pub full: bool,

    /// Run all tests (default: enabled, use --all=false to disable)
    #[arg(short = 'a', long = "all", default_value_t = true, action = ArgAction::Set)]
    pub all: bool,

    /// Test only SSLv2
    #[arg(long = "ssl2")]
    pub ssl2: bool,

    /// Test only SSLv3
    #[arg(long = "ssl3")]
    pub ssl3: bool,

    /// Test only TLS 1.0
    #[arg(long = "tls10")]
    pub tls10: bool,

    /// Test only TLS 1.1
    #[arg(long = "tls11")]
    pub tls11: bool,

    /// Test only TLS 1.2
    #[arg(long = "tls12")]
    pub tls12: bool,

    /// Test only TLS 1.3
    #[arg(long = "tls13")]
    pub tls13: bool,

    /// Probe QUIC/UDP version negotiation on the target port
    #[arg(long = "quic")]
    pub quic: bool,

    /// Offer Encrypted ClientHello using the target's HTTPS/SVCB record
    #[arg(long = "ech")]
    pub ech: bool,

    /// Test all TLS protocols (skip SSLv2/SSLv3)
    #[arg(long = "tlsall")]
    pub tlsall: bool,

    /// Enumerate server signature algorithms
    #[arg(long = "show-sigs")]
    pub show_sigs: bool,

    /// Enumerate key exchange groups (curves, DH groups)
    #[arg(long = "show-groups")]
    pub show_groups: bool,

    /// Show list of CAs acceptable for client certificates
    #[arg(long = "show-client-cas")]
    pub show_client_cas: bool,

    /// Analyze post-quantum cryptography readiness (also enabled by --full)
    #[arg(long = "pq-readiness")]
    pub pqc_readiness: bool,

    /// After the scan, discover other hosts of the target's domain (Certificate
    /// Transparency via crt.sh, certificate SANs, MX) and check each one on
    /// port 443 for a post-quantum hybrid key exchange group
    #[arg(long = "discover-hosts")]
    pub discover_hosts: bool,

    /// Maximum sibling hosts checked by --discover-hosts (default 25, max 500)
    #[arg(long = "discover-limit", value_name = "N", requires = "discover_hosts", value_parser = clap::value_parser!(u16).range(1..=500))]
    pub discover_limit: Option<u16>,

    /// List all ciphers supported by CipherRun and exit
    #[arg(long = "show-ciphers")]
    pub show_ciphers: bool,

    /// Show the full certificate chain (not just leaf)
    #[arg(long = "show-certificates")]
    pub show_certificates: bool,

    /// Skip cipher suite enumeration (faster, only protocols + vulnerabilities)
    #[arg(long = "no-ciphersuites")]
    pub no_ciphersuites: bool,

    /// Skip TLS Fallback SCSV check
    #[arg(long = "no-fallback")]
    pub no_fallback: bool,

    /// Hide EC curve names and DHE key lengths
    #[arg(long = "no-cipher-details")]
    pub no_cipher_details: bool,

    /// Display OCSP stapling status
    #[arg(long = "ocsp")]
    pub ocsp: bool,

    /// Skip key exchange groups enumeration
    #[arg(long = "no-groups")]
    pub no_groups: bool,

    /// Skip TLS compression check (CRIME)
    #[arg(long = "no-compression")]
    pub no_compression: bool,

    /// Skip Heartbleed vulnerability check
    #[arg(long = "no-heartbleed")]
    pub no_heartbleed: bool,

    /// Skip renegotiation vulnerability check
    #[arg(long = "no-renegotiation")]
    pub no_renegotiation: bool,

    /// Ignore certificate trust, expiry and hostname problems in the grade
    /// (the report still shows the real certificate status)
    #[arg(long = "no-check-certificate")]
    pub no_check_certificate: bool,

    /// Disable SSL Labs rating
    #[arg(long = "disable-rating")]
    pub disable_rating: bool,

    /// Fast mode - skip some tests for speed
    #[arg(long = "fast")]
    pub fast: bool,

    /// Use pre-handshake mode for fast certificate retrieval (early termination)
    /// Disconnects after ServerHello without completing full handshake (2-3x faster)
    /// Only works with TLS 1.0-1.2
    #[arg(long = "pre-handshake", alias = "ps")]
    pub pre_handshake: bool,

    /// Show probe status (success/failure) for each target
    /// Displays connection status with timing information
    #[arg(long = "probe-status", alias = "tps")]
    pub probe_status: bool,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: ScanArgs,
    }

    #[test]
    fn test_scan_args_defaults_from_clap() {
        let parsed = TestCli::parse_from(["test"]);
        let args = parsed.args;

        assert!(!args.protocols);
        assert!(args.profile.is_none());
        assert!(!args.each_cipher);
        assert!(!args.cipher_per_proto);
        assert!(!args.categories);
        assert!(!args.forward_secrecy);
        assert!(!args.server_defaults);
        assert!(!args.server_preference);
        assert!(!args.headers);
        assert!(!args.vulnerabilities);
        assert!(!args.heartbleed);
        assert!(!args.ccs);
        assert!(!args.ticketbleed);
        assert!(!args.robot);
        assert!(!args.renegotiation);
        assert!(!args.crime);
        assert!(!args.breach);
        assert!(!args.poodle);
        assert!(!args.fallback);
        assert!(!args.sweet32);
        assert!(!args.beast);
        assert!(!args.lucky13);
        assert!(!args.freak);
        assert!(!args.logjam);
        assert!(!args.drown);
        assert!(!args.early_data);
        assert!(!args.grease);
        assert!(!args.winshock);
        assert!(!args.full);
        assert!(args.all);
        assert!(!args.ssl2);
        assert!(!args.ssl3);
        assert!(!args.tls10);
        assert!(!args.tls11);
        assert!(!args.tls12);
        assert!(!args.tls13);
        assert!(!args.quic);
        assert!(!args.ech);
        assert!(!args.tlsall);
        assert!(!args.show_sigs);
        assert!(!args.show_groups);
        assert!(!args.show_client_cas);
        assert!(!args.show_ciphers);
        assert!(!args.show_certificates);
        assert!(!args.no_ciphersuites);
        assert!(!args.no_fallback);
        assert!(!args.no_cipher_details);
        assert!(!args.ocsp);
        assert!(!args.no_groups);
        assert!(!args.no_compression);
        assert!(!args.no_heartbleed);
        assert!(!args.no_renegotiation);
        assert!(!args.no_check_certificate);
        assert!(!args.disable_rating);
        assert!(!args.fast);
        assert!(!args.pre_handshake);
        assert!(!args.probe_status);
    }

    #[test]
    fn test_scan_args_all_flag_disable() {
        let parsed = TestCli::parse_from(["test", "--all=false"]);
        let args = parsed.args;
        assert!(!args.all);
    }

    #[test]
    fn test_scan_args_full_flag() {
        let parsed = TestCli::parse_from(["test", "--full"]);
        let args = parsed.args;
        assert!(args.full);
    }
}
