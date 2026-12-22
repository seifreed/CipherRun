// STARTTLS protocol configuration arguments
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0

use clap::Args;

/// STARTTLS protocol configuration options
///
/// This struct contains all arguments related to STARTTLS protocol selection
/// and configuration for various application protocols (SMTP, IMAP, POP3, FTP,
/// LDAP, XMPP, PostgreSQL, MySQL, IRC, etc.)
#[derive(Args, Debug, Clone, Default)]
pub struct StarttlsArgs {
    /// STARTTLS protocol (smtp, imap, pop3, ftp, xmpp, etc.)
    #[arg(short = 't', long = "starttls", value_name = "PROTOCOL")]
    pub protocol: Option<String>,

    /// Only negotiate STARTTLS and emit the protocol result; do not run a TLS scan.
    #[arg(long = "starttls-only")]
    pub only: bool,

    /// STARTTLS for SMTP (ports 25, 587, 465)
    #[arg(long = "starttls-smtp")]
    pub smtp: bool,

    /// STARTTLS for IMAP (port 143)
    #[arg(long = "starttls-imap")]
    pub imap: bool,

    /// STARTTLS for POP3 (port 110)
    #[arg(long = "starttls-pop3")]
    pub pop3: bool,

    /// STARTTLS for FTP (port 21)
    #[arg(long = "starttls-ftp")]
    pub ftp: bool,

    /// STARTTLS for LDAP (port 389)
    #[arg(long = "starttls-ldap")]
    pub ldap: bool,

    /// STARTTLS for XMPP/Jabber (port 5222)
    #[arg(long = "starttls-xmpp")]
    pub xmpp: bool,

    /// STARTTLS for PostgreSQL (port 5432)
    #[arg(long = "starttls-psql")]
    pub psql: bool,

    /// STARTTLS for MySQL (port 3306)
    #[arg(long = "starttls-mysql")]
    pub mysql: bool,

    /// STARTTLS for IRC (port 6667)
    #[arg(long = "starttls-irc")]
    pub irc: bool,

    /// XMPP server-to-server mode (alternative to --starttls-xmpp)
    #[arg(long = "xmpp-server")]
    pub xmpp_server: bool,

    /// XMPP host domain (for STARTTLS XMPP)
    #[arg(long = "xmpphost", value_name = "DOMAIN")]
    pub xmpphost: Option<String>,

    /// RDP mode - negotiate RDP TLS/NLA security (X.224) before every TLS handshake (implied for port 3389)
    #[arg(long = "rdp")]
    pub rdp: bool,

    /// NNTP STARTTLS mode
    #[arg(long = "nntp")]
    pub nntp: bool,

    /// SIEVE STARTTLS mode
    #[arg(long = "sieve")]
    pub sieve: bool,

    /// LMTP STARTTLS mode
    #[arg(long = "lmtp")]
    pub lmtp: bool,
}

impl StarttlsArgs {
    /// The STARTTLS part of a scan request.
    pub fn to_scan_request_starttls(
        &self,
    ) -> crate::application::scan_request::ScanRequestStarttls {
        crate::application::scan_request::ScanRequestStarttls {
            protocol: self.protocol.clone(),
            xmpphost: self.xmpphost.clone(),
            smtp: self.smtp,
            imap: self.imap,
            pop3: self.pop3,
            ftp: self.ftp,
            ldap: self.ldap,
            xmpp: self.xmpp,
            psql: self.psql,
            mysql: self.mysql,
            irc: self.irc,
            xmpp_server: self.xmpp_server,
            rdp: self.rdp,
            nntp: self.nntp,
            sieve: self.sieve,
            lmtp: self.lmtp,
        }
    }

    /// A request carrying only these options, so the flag-to-protocol and
    /// protocol-to-port mappings have one definition (`ScanRequest`) instead
    /// of a CLI copy that drifts (it once missed `-t telnet` and `--rdp`).
    fn as_scan_request(&self) -> crate::application::scan_request::ScanRequest {
        crate::application::scan_request::ScanRequest {
            starttls: self.to_scan_request_starttls(),
            ..Default::default()
        }
    }

    /// Detect which STARTTLS protocol is requested
    pub fn starttls_protocol(&self) -> Option<crate::starttls::StarttlsProtocol> {
        self.as_scan_request().starttls_protocol()
    }

    /// Detect which port should be used for the requested STARTTLS mode.
    pub fn starttls_port(&self) -> Option<u16> {
        self.as_scan_request().starttls_port()
    }

    /// Whether the requested XMPP STARTTLS mode is the server-to-server variant.
    pub fn xmpp_server_mode(&self) -> bool {
        self.as_scan_request().starttls_server_mode()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::starttls::StarttlsProtocol;

    #[test]
    fn test_starttls_protocol_none() {
        let args = StarttlsArgs::default();
        assert!(args.starttls_protocol().is_none());
    }

    #[test]
    fn test_starttls_protocol_smtp() {
        let args = StarttlsArgs {
            smtp: true,
            ..Default::default()
        };
        assert_eq!(args.starttls_protocol(), Some(StarttlsProtocol::SMTP));
    }

    #[test]
    fn test_starttls_protocol_xmpp_server() {
        let args = StarttlsArgs {
            xmpp_server: true,
            ..Default::default()
        };
        assert_eq!(args.starttls_protocol(), Some(StarttlsProtocol::XMPP));
    }

    #[test]
    fn test_starttls_protocol_precedence() {
        let args = StarttlsArgs {
            imap: true,
            smtp: true,
            ..Default::default()
        };
        assert_eq!(args.starttls_protocol(), Some(StarttlsProtocol::SMTP));
    }

    #[test]
    fn test_starttls_args_parse_protocol_string() {
        use clap::Parser;

        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            args: StarttlsArgs,
        }

        let parsed = TestCli::parse_from(["test", "--starttls", "pop3"]);
        let args = parsed.args;
        assert_eq!(args.protocol.as_deref(), Some("pop3"));
        assert_eq!(args.starttls_protocol(), Some(StarttlsProtocol::POP3));
    }

    #[test]
    fn test_starttls_protocol_extended_flags() {
        assert_eq!(
            StarttlsArgs {
                nntp: true,
                ..Default::default()
            }
            .starttls_protocol(),
            Some(StarttlsProtocol::NNTP)
        );
        assert_eq!(
            StarttlsArgs {
                sieve: true,
                ..Default::default()
            }
            .starttls_protocol(),
            Some(StarttlsProtocol::SIEVE)
        );
        assert_eq!(
            StarttlsArgs {
                lmtp: true,
                ..Default::default()
            }
            .starttls_protocol(),
            Some(StarttlsProtocol::LMTP)
        );
        assert_eq!(
            StarttlsArgs {
                protocol: Some(" telnet ".to_string()),
                ..Default::default()
            }
            .starttls_protocol(),
            Some(StarttlsProtocol::Telnet)
        );
    }

    #[test]
    fn test_starttls_protocol_string_normalization() {
        let args = StarttlsArgs {
            protocol: Some(" PostgreSQL ".to_string()),
            ..Default::default()
        };
        assert_eq!(args.starttls_protocol(), Some(StarttlsProtocol::POSTGRES));
    }

    #[test]
    fn test_starttls_protocol_string_aliases() {
        let cases = [
            ("smtp", StarttlsProtocol::SMTP),
            ("imap", StarttlsProtocol::IMAP),
            ("pop3", StarttlsProtocol::POP3),
            ("ftp", StarttlsProtocol::FTP),
            ("ldap", StarttlsProtocol::LDAP),
            ("xmpp", StarttlsProtocol::XMPP),
            ("xmpp-server", StarttlsProtocol::XMPP),
            ("postgres", StarttlsProtocol::POSTGRES),
            ("postgresql", StarttlsProtocol::POSTGRES),
            ("psql", StarttlsProtocol::POSTGRES),
            ("mysql", StarttlsProtocol::MYSQL),
            ("irc", StarttlsProtocol::IRC),
            ("nntp", StarttlsProtocol::NNTP),
            ("sieve", StarttlsProtocol::SIEVE),
            ("lmtp", StarttlsProtocol::LMTP),
            ("telnet", StarttlsProtocol::Telnet),
        ];

        for (name, expected) in cases {
            let args = StarttlsArgs {
                protocol: Some(name.to_string()),
                ..Default::default()
            };
            assert_eq!(args.starttls_protocol(), Some(expected), "{name}");
        }
    }

    #[test]
    fn test_starttls_port_string_aliases() {
        let cases = [
            ("smtp", 25),
            ("imap", 143),
            ("pop3", 110),
            ("ftp", 21),
            ("ldap", 389),
            ("xmpp", 5222),
            ("xmpp-server", 5269),
            ("postgres", 5432),
            ("postgresql", 5432),
            ("psql", 5432),
            ("mysql", 3306),
            ("irc", 6667),
            ("nntp", 119),
            ("sieve", 4190),
            ("lmtp", 24),
        ];

        for (name, expected) in cases {
            let args = StarttlsArgs {
                protocol: Some(name.to_string()),
                ..Default::default()
            };
            assert_eq!(args.starttls_port(), Some(expected), "{name}");
        }
    }

    #[test]
    fn test_starttls_flag_mappings_and_unknown_protocol() {
        let cases = [
            (
                StarttlsArgs {
                    imap: true,
                    ..Default::default()
                },
                StarttlsProtocol::IMAP,
                143,
            ),
            (
                StarttlsArgs {
                    pop3: true,
                    ..Default::default()
                },
                StarttlsProtocol::POP3,
                110,
            ),
            (
                StarttlsArgs {
                    ftp: true,
                    ..Default::default()
                },
                StarttlsProtocol::FTP,
                21,
            ),
            (
                StarttlsArgs {
                    ldap: true,
                    ..Default::default()
                },
                StarttlsProtocol::LDAP,
                389,
            ),
            (
                StarttlsArgs {
                    xmpp: true,
                    ..Default::default()
                },
                StarttlsProtocol::XMPP,
                5222,
            ),
            (
                StarttlsArgs {
                    psql: true,
                    ..Default::default()
                },
                StarttlsProtocol::POSTGRES,
                5432,
            ),
            (
                StarttlsArgs {
                    mysql: true,
                    ..Default::default()
                },
                StarttlsProtocol::MYSQL,
                3306,
            ),
            (
                StarttlsArgs {
                    irc: true,
                    ..Default::default()
                },
                StarttlsProtocol::IRC,
                6667,
            ),
            (
                StarttlsArgs {
                    nntp: true,
                    ..Default::default()
                },
                StarttlsProtocol::NNTP,
                119,
            ),
            (
                StarttlsArgs {
                    sieve: true,
                    ..Default::default()
                },
                StarttlsProtocol::SIEVE,
                4190,
            ),
            (
                StarttlsArgs {
                    lmtp: true,
                    ..Default::default()
                },
                StarttlsProtocol::LMTP,
                24,
            ),
        ];

        for (args, protocol, port) in cases {
            assert_eq!(args.starttls_protocol(), Some(protocol));
            assert_eq!(args.starttls_port(), Some(port));
        }

        let unknown = StarttlsArgs {
            protocol: Some("unknown".to_string()),
            ..Default::default()
        };
        assert_eq!(unknown.starttls_protocol(), None);
        assert_eq!(unknown.starttls_port(), None);
    }

    #[test]
    fn test_xmpp_server_mode_defaults_false_and_recognizes_flag() {
        assert!(!StarttlsArgs::default().xmpp_server_mode());
        assert!(
            StarttlsArgs {
                xmpp_server: true,
                ..Default::default()
            }
            .xmpp_server_mode()
        );
    }

    #[test]
    fn test_starttls_port_covers_telnet_and_rdp() {
        let telnet = StarttlsArgs {
            protocol: Some("telnet".to_string()),
            ..Default::default()
        };
        assert_eq!(telnet.starttls_port(), Some(23));

        let rdp = StarttlsArgs {
            rdp: true,
            ..Default::default()
        };
        assert_eq!(rdp.starttls_protocol(), Some(StarttlsProtocol::RDP));
        assert_eq!(rdp.starttls_port(), Some(3389));
    }

    #[test]
    fn test_starttls_port_xmpp_server() {
        let args = StarttlsArgs {
            xmpp_server: true,
            ..Default::default()
        };
        assert_eq!(args.starttls_port(), Some(5269));
    }

    #[test]
    fn test_xmpp_server_mode_detects_alias() {
        let args = StarttlsArgs {
            protocol: Some(" xmpp-server ".to_string()),
            ..Default::default()
        };
        assert!(args.xmpp_server_mode());
    }
}
