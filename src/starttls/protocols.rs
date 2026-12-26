// STARTTLS Protocol Definitions and Trait

use crate::Result;
use crate::error::TlsError;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// STARTTLS protocol type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StarttlsProtocol {
    SMTP,
    SMTPS,
    POP3,
    POP3S,
    IMAP,
    IMAPS,
    FTP,
    FTPS,
    XMPP,
    XMPPS,
    LDAP,
    LDAPS,
    IRC,
    IRCS,
    POSTGRES,
    MYSQL,
    NNTP,
    NNTPS,
    SIEVE,
    LMTP,
    Telnet,
    /// RDP X.224 security negotiation (not STARTTLS proper, but the same
    /// "plaintext exchange, then TLS on the same socket" shape).
    RDP,
}

impl StarttlsProtocol {
    /// Get default port for protocol
    pub fn default_port(&self) -> u16 {
        match self {
            StarttlsProtocol::SMTP => 25,
            StarttlsProtocol::SMTPS => 465,
            StarttlsProtocol::POP3 => 110,
            StarttlsProtocol::POP3S => 995,
            StarttlsProtocol::IMAP => 143,
            StarttlsProtocol::IMAPS => 993,
            StarttlsProtocol::FTP => 21,
            StarttlsProtocol::FTPS => 990,
            StarttlsProtocol::XMPP => 5222,
            StarttlsProtocol::XMPPS => 5223,
            StarttlsProtocol::LDAP => 389,
            StarttlsProtocol::LDAPS => 636,
            StarttlsProtocol::IRC => 6667,
            StarttlsProtocol::IRCS => 6697,
            StarttlsProtocol::POSTGRES => 5432,
            StarttlsProtocol::MYSQL => 3306,
            StarttlsProtocol::NNTP => 119,
            StarttlsProtocol::NNTPS => 563,
            StarttlsProtocol::SIEVE => 4190,
            StarttlsProtocol::LMTP => 24,
            StarttlsProtocol::Telnet => 23,
            StarttlsProtocol::RDP => 3389,
        }
    }

    /// Check if protocol uses implicit TLS (no STARTTLS negotiation)
    pub fn is_implicit_tls(&self) -> bool {
        matches!(
            self,
            StarttlsProtocol::SMTPS
                | StarttlsProtocol::POP3S
                | StarttlsProtocol::IMAPS
                | StarttlsProtocol::FTPS
                | StarttlsProtocol::XMPPS
                | StarttlsProtocol::LDAPS
                | StarttlsProtocol::IRCS
                | StarttlsProtocol::NNTPS
        )
    }

    /// Get protocol name
    pub fn name(&self) -> &'static str {
        match self {
            StarttlsProtocol::SMTP => "SMTP",
            StarttlsProtocol::SMTPS => "SMTPS",
            StarttlsProtocol::POP3 => "POP3",
            StarttlsProtocol::POP3S => "POP3S",
            StarttlsProtocol::IMAP => "IMAP",
            StarttlsProtocol::IMAPS => "IMAPS",
            StarttlsProtocol::FTP => "FTP",
            StarttlsProtocol::FTPS => "FTPS",
            StarttlsProtocol::XMPP => "XMPP",
            StarttlsProtocol::XMPPS => "XMPPS",
            StarttlsProtocol::LDAP => "LDAP",
            StarttlsProtocol::LDAPS => "LDAPS",
            StarttlsProtocol::IRC => "IRC",
            StarttlsProtocol::IRCS => "IRCS",
            StarttlsProtocol::POSTGRES => "PostgreSQL",
            StarttlsProtocol::MYSQL => "MySQL",
            StarttlsProtocol::NNTP => "NNTP",
            StarttlsProtocol::NNTPS => "NNTPS",
            StarttlsProtocol::SIEVE => "SIEVE",
            StarttlsProtocol::LMTP => "LMTP",
            StarttlsProtocol::Telnet => "Telnet",
            StarttlsProtocol::RDP => "RDP",
        }
    }
}

impl std::fmt::Display for StarttlsProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests_extra {
    use super::*;

    #[test]
    fn test_starttls_protocol_display_and_ports() {
        assert_eq!(StarttlsProtocol::SMTP.to_string(), "SMTP");
        assert_eq!(StarttlsProtocol::IMAPS.default_port(), 993);
        assert!(StarttlsProtocol::IMAPS.is_implicit_tls());
        assert!(!StarttlsProtocol::IMAP.is_implicit_tls());
    }
}

/// STARTTLS negotiation trait
#[async_trait]
pub trait StarttlsNegotiator: Send + Sync {
    /// Negotiate STARTTLS on the connection
    /// Returns Ok(()) if STARTTLS was successfully negotiated
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()>;

    /// Get the protocol type
    fn protocol(&self) -> StarttlsProtocol;

    /// Get the expected server greeting (for validation)
    fn expected_greeting(&self) -> Option<&str> {
        None
    }
}

struct ImplicitTlsNegotiator {
    protocol: StarttlsProtocol,
}

#[async_trait]
impl StarttlsNegotiator for ImplicitTlsNegotiator {
    async fn negotiate_starttls(&self, _stream: &mut TcpStream) -> Result<()> {
        Err(TlsError::StarttlsError {
            protocol: self.protocol.to_string(),
            details: "Implicit TLS protocol (no STARTTLS negotiation)".to_string(),
        })
    }

    fn protocol(&self) -> StarttlsProtocol {
        self.protocol
    }
}

use crate::utils::backend_pacer::{SessionRefusal, sessions_blocked_error};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub async fn negotiate_starttls_with_timeout(
    negotiator: &dyn StarttlsNegotiator,
    stream: &mut TcpStream,
    duration: Duration,
) -> Result<()> {
    timeout(duration, negotiator.negotiate_starttls(stream))
        .await
        .map_err(|_| crate::TlsError::Timeout {
            duration: Some(duration),
        })?
}

/// STARTTLS negotiation on a connection to `addr`, paced with the other
/// connections of the scan to that backend (see
/// `crate::utils::backend_pacer`). Once the server has taken a session of
/// the scan, a session it turns away before the ClientHello (a `421` past
/// its per-client session limit, a `454`, a greeting that does not come in
/// time) is throttling and says nothing about TLS: the connection is opened
/// again after the shared pause, at the shared pace, until the server takes
/// it or blocks the client. A blocked client fails at once with
/// `crate::utils::backend_pacer::SESSIONS_BLOCKED` instead of a verdict. Without a pacer for `addr`
/// (no scan holds one) this is [`negotiate_starttls_with_timeout`].
pub async fn negotiate_starttls_paced(
    addr: std::net::SocketAddr,
    negotiator: &dyn StarttlsNegotiator,
    stream: &mut TcpStream,
    duration: Duration,
) -> Result<()> {
    negotiate_starttls_reopening(addr, negotiator, stream, duration)
        .await
        .map(drop)
}

/// [`negotiate_starttls_paced`], answering when and after how many of the
/// scan's connections (`ProbePacer::opened`) the session that was taken was
/// opened, when it is not the connection passed in: a handshake timed from
/// the first connection would count the pause between them as the server's
/// handshake time.
pub(crate) async fn negotiate_starttls_reopening(
    addr: std::net::SocketAddr,
    negotiator: &dyn StarttlsNegotiator,
    stream: &mut TcpStream,
    duration: Duration,
) -> Result<Option<(tokio::time::Instant, u64)>> {
    let Some(pacer) = crate::utils::backend_pacer::for_addr(addr) else {
        return negotiate_starttls_with_timeout(negotiator, stream, duration)
            .await
            .map(|()| None);
    };
    let mut reopened = None;
    if pacer.refuses_sessions() {
        return Err(sessions_blocked_error(
            &negotiator.protocol().to_string(),
            None,
        ));
    }
    // The session was opened again at once after a refusal (see
    // `SessionRefusal::RetryNow`): its outcome tells the pacer whether
    // refusals depend on the rate.
    let mut retried_now = false;
    loop {
        let generation = pacer.session_generation();
        let outcome = negotiate_starttls_with_timeout(negotiator, stream, duration).await;
        if retried_now {
            pacer.quick_retry_settled(outcome.is_ok());
        }
        let error = match outcome {
            Ok(()) => {
                pacer.session_taken();
                return Ok(reopened);
            }
            Err(error) => error,
        };
        let refusal = if retried_now {
            pacer.session_refused_again(generation)
        } else {
            pacer.session_refused(generation)
        };
        retried_now = refusal == SessionRefusal::RetryNow;
        match refusal {
            SessionRefusal::NotThrottling => return Err(error),
            SessionRefusal::Blocked => {
                return Err(sessions_blocked_error(
                    &negotiator.protocol().to_string(),
                    Some(&error),
                ));
            }
            SessionRefusal::Retry | SessionRefusal::RetryNow => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "starttls.session_refused.retry", protocol = %negotiator.protocol(), addr = %addr, error_code = error.observability_code(), error = %error, outcome = "retrying", "Server turned a STARTTLS session away; connecting again after the shared pause");
            }
        }
        // The connection start waits for the pause and the pace.
        *stream = crate::utils::network::connect_with_timeout(addr, duration, None).await?;
        reopened = Some((tokio::time::Instant::now(), pacer.opened()));
    }
}

/// Get a negotiator instance for the given protocol and hostname
pub fn get_negotiator(
    protocol: StarttlsProtocol,
    hostname: String,
    server_mode: bool,
) -> Box<dyn StarttlsNegotiator> {
    match protocol {
        StarttlsProtocol::SMTP => {
            Box::new(crate::starttls::smtp::SmtpNegotiator::new(hostname.clone()))
        }
        StarttlsProtocol::SMTPS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::IMAP => Box::new(crate::starttls::imap::ImapNegotiator::new()),
        StarttlsProtocol::IMAPS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::POP3 => Box::new(crate::starttls::pop3::Pop3Negotiator::new()),
        StarttlsProtocol::POP3S => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::FTP => Box::new(crate::starttls::ftp::FtpNegotiator::new()),
        StarttlsProtocol::FTPS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::LDAP => Box::new(crate::starttls::ldap::LdapNegotiator::new()),
        StarttlsProtocol::LDAPS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::XMPP => Box::new(crate::starttls::xmpp::XmppNegotiator::new(
            hostname.clone(),
            server_mode,
        )),
        StarttlsProtocol::XMPPS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::POSTGRES => {
            Box::new(crate::starttls::postgres::PostgresNegotiator::new())
        }
        StarttlsProtocol::MYSQL => Box::new(crate::starttls::mysql::MysqlNegotiator::new()),
        StarttlsProtocol::IRC => Box::new(crate::starttls::irc::IrcNegotiator::new()),
        StarttlsProtocol::IRCS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::NNTP => Box::new(crate::starttls::nntp::NntpNegotiator::new()),
        StarttlsProtocol::NNTPS => Box::new(ImplicitTlsNegotiator { protocol }),
        StarttlsProtocol::SIEVE => Box::new(crate::starttls::sieve::SieveNegotiator::new()),
        StarttlsProtocol::LMTP => {
            Box::new(crate::starttls::lmtp::LmtpNegotiator::new(hostname.clone()))
        }
        StarttlsProtocol::Telnet => Box::new(crate::starttls::telnet::TelnetNegotiator::new()),
        StarttlsProtocol::RDP => Box::new(crate::protocols::rdp::RdpNegotiator),
    }
}

/// STARTTLS test result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StarttlsTestResult {
    pub protocol: StarttlsProtocol,
    pub port: u16,
    pub starttls_supported: bool,
    pub error: Option<String>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    struct PendingNegotiator;

    #[async_trait]
    impl StarttlsNegotiator for PendingNegotiator {
        async fn negotiate_starttls(&self, _stream: &mut TcpStream) -> Result<()> {
            std::future::pending().await
        }

        fn protocol(&self) -> StarttlsProtocol {
            StarttlsProtocol::SMTP
        }
    }

    async fn connected_stream() -> TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (_peer, _) = server.unwrap();
        client.unwrap()
    }

    #[test]
    fn test_default_ports() {
        assert_eq!(StarttlsProtocol::SMTP.default_port(), 25);
        assert_eq!(StarttlsProtocol::SMTPS.default_port(), 465);
        assert_eq!(StarttlsProtocol::IMAP.default_port(), 143);
        assert_eq!(StarttlsProtocol::IMAPS.default_port(), 993);
    }

    #[test]
    fn test_implicit_tls() {
        assert!(!StarttlsProtocol::SMTP.is_implicit_tls());
        assert!(StarttlsProtocol::SMTPS.is_implicit_tls());
        assert!(!StarttlsProtocol::IMAP.is_implicit_tls());
        assert!(StarttlsProtocol::IMAPS.is_implicit_tls());
        assert!(StarttlsProtocol::NNTPS.is_implicit_tls());
    }

    #[test]
    fn test_protocol_names() {
        assert_eq!(StarttlsProtocol::SMTP.name(), "SMTP");
        assert_eq!(StarttlsProtocol::POSTGRES.name(), "PostgreSQL");
    }

    #[test]
    fn every_protocol_has_a_stable_display_name() {
        let cases = [
            (StarttlsProtocol::SMTP, "SMTP"),
            (StarttlsProtocol::SMTPS, "SMTPS"),
            (StarttlsProtocol::POP3, "POP3"),
            (StarttlsProtocol::POP3S, "POP3S"),
            (StarttlsProtocol::IMAP, "IMAP"),
            (StarttlsProtocol::IMAPS, "IMAPS"),
            (StarttlsProtocol::FTP, "FTP"),
            (StarttlsProtocol::FTPS, "FTPS"),
            (StarttlsProtocol::XMPP, "XMPP"),
            (StarttlsProtocol::XMPPS, "XMPPS"),
            (StarttlsProtocol::LDAP, "LDAP"),
            (StarttlsProtocol::LDAPS, "LDAPS"),
            (StarttlsProtocol::IRC, "IRC"),
            (StarttlsProtocol::IRCS, "IRCS"),
            (StarttlsProtocol::POSTGRES, "PostgreSQL"),
            (StarttlsProtocol::MYSQL, "MySQL"),
            (StarttlsProtocol::NNTP, "NNTP"),
            (StarttlsProtocol::NNTPS, "NNTPS"),
            (StarttlsProtocol::SIEVE, "SIEVE"),
            (StarttlsProtocol::LMTP, "LMTP"),
            (StarttlsProtocol::Telnet, "Telnet"),
            (StarttlsProtocol::RDP, "RDP"),
        ];

        for (protocol, name) in cases {
            assert_eq!(protocol.name(), name);
            assert_eq!(protocol.to_string(), name);
        }
    }

    #[test]
    fn test_protocol_display() {
        assert_eq!(StarttlsProtocol::Telnet.to_string(), "Telnet");
        assert_eq!(StarttlsProtocol::LMTP.to_string(), "LMTP");
    }

    #[test]
    fn test_get_negotiator_protocols() {
        let hostname = "example.com".to_string();

        for protocol in [
            StarttlsProtocol::SMTP,
            StarttlsProtocol::IMAP,
            StarttlsProtocol::POP3,
            StarttlsProtocol::LMTP,
            StarttlsProtocol::POSTGRES,
        ] {
            let negotiator = get_negotiator(protocol, hostname.clone(), false);
            assert_eq!(negotiator.protocol(), protocol);
        }
    }

    #[test]
    fn test_get_negotiator_implicit_tls_returns_erroring_negotiator() {
        let negotiator = get_negotiator(StarttlsProtocol::SMTPS, "example.com".to_string(), false);
        assert_eq!(negotiator.protocol(), StarttlsProtocol::SMTPS);
    }

    #[tokio::test]
    async fn implicit_tls_negotiator_returns_an_actionable_error() {
        let negotiator = get_negotiator(StarttlsProtocol::SMTPS, "example.com".to_string(), false);
        let error = negotiator
            .negotiate_starttls(&mut connected_stream().await)
            .await
            .unwrap_err();

        assert!(
            matches!(error, crate::TlsError::StarttlsError { ref protocol, .. } if protocol == "SMTPS")
        );
        assert!(error.to_string().contains("Implicit TLS protocol"));
    }

    #[tokio::test]
    async fn negotiate_starttls_timeout_preserves_the_requested_duration() {
        let duration = Duration::from_millis(1);
        assert_eq!(PendingNegotiator.protocol(), StarttlsProtocol::SMTP);
        assert!(PendingNegotiator.expected_greeting().is_none());
        let mut stream = connected_stream().await;
        let error = negotiate_starttls_with_timeout(&PendingNegotiator, &mut stream, duration)
            .await
            .unwrap_err();

        assert!(
            matches!(error, crate::TlsError::Timeout { duration: Some(value) } if value == duration)
        );
    }

    #[test]
    fn every_protocol_maps_to_its_port_tls_mode_and_negotiator() {
        let cases = [
            (StarttlsProtocol::SMTP, 25, false),
            (StarttlsProtocol::SMTPS, 465, true),
            (StarttlsProtocol::POP3, 110, false),
            (StarttlsProtocol::POP3S, 995, true),
            (StarttlsProtocol::IMAP, 143, false),
            (StarttlsProtocol::IMAPS, 993, true),
            (StarttlsProtocol::FTP, 21, false),
            (StarttlsProtocol::FTPS, 990, true),
            (StarttlsProtocol::XMPP, 5222, false),
            (StarttlsProtocol::XMPPS, 5223, true),
            (StarttlsProtocol::LDAP, 389, false),
            (StarttlsProtocol::LDAPS, 636, true),
            (StarttlsProtocol::IRC, 6667, false),
            (StarttlsProtocol::IRCS, 6697, true),
            (StarttlsProtocol::POSTGRES, 5432, false),
            (StarttlsProtocol::MYSQL, 3306, false),
            (StarttlsProtocol::NNTP, 119, false),
            (StarttlsProtocol::NNTPS, 563, true),
            (StarttlsProtocol::SIEVE, 4190, false),
            (StarttlsProtocol::LMTP, 24, false),
            (StarttlsProtocol::Telnet, 23, false),
            (StarttlsProtocol::RDP, 3389, false),
        ];

        for (protocol, port, implicit_tls) in cases {
            assert_eq!(protocol.default_port(), port);
            assert_eq!(protocol.is_implicit_tls(), implicit_tls);
            assert_eq!(
                get_negotiator(protocol, "example.com".to_string(), false).protocol(),
                protocol
            );
        }
    }

    #[test]
    fn test_starttls_test_result_fields() {
        let result = StarttlsTestResult {
            protocol: StarttlsProtocol::SMTP,
            port: 25,
            starttls_supported: true,
            error: None,
        };
        assert!(result.starttls_supported);
        assert!(result.error.is_none());
    }
}
