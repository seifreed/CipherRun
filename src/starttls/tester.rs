// STARTTLS Tester - Test STARTTLS support on various protocols

use super::protocols::{StarttlsNegotiator, StarttlsProtocol, StarttlsTestResult, get_negotiator};
use crate::Result;
use crate::utils::network::Target;
use std::sync::Arc;
use std::time::Duration;

/// STARTTLS tester
pub struct StarttlsTester {
    target: Target,
    connect_timeout: Duration,
    server_mode: bool,
    negotiation_hostname: Option<String>,
}

impl StarttlsTester {
    /// Create new STARTTLS tester
    pub fn new(target: Target) -> Self {
        Self {
            target,
            connect_timeout: Duration::from_secs(10),
            server_mode: false,
            negotiation_hostname: None,
        }
    }

    /// Override the connect/negotiation timeout (`--connect-timeout`).
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Override the name announced during negotiation (e.g. `--xmpphost` for
    /// the XMPP `to` attribute) instead of the target hostname.
    pub fn with_negotiation_hostname(mut self, hostname: Option<String>) -> Self {
        self.negotiation_hostname = hostname;
        self
    }

    pub fn with_server_mode(mut self, server_mode: bool) -> Self {
        self.server_mode = server_mode;
        self
    }

    /// Test STARTTLS for a specific protocol
    pub async fn test_protocol(&self, protocol: StarttlsProtocol) -> StarttlsTestResult {
        let port = self.target.port;

        // For implicit TLS protocols (SMTPS, IMAPS, etc.), we don't test STARTTLS
        if protocol.is_implicit_tls() {
            return StarttlsTestResult {
                protocol,
                port,
                starttls_supported: false,
                error: Some("Implicit TLS protocol (no STARTTLS negotiation)".to_string()),
            };
        }

        // Build the negotiator via the canonical dispatcher so every protocol
        // with an implementation (SMTP, IMAP, POP3, FTP, XMPP, LDAP, IRC,
        // PostgreSQL, MySQL, NNTP, Sieve, LMTP, Telnet) is exercised.
        let negotiator: Arc<dyn StarttlsNegotiator> = Arc::from(get_negotiator(
            protocol,
            self.negotiation_hostname
                .clone()
                .unwrap_or_else(|| self.target.hostname.clone()),
            self.server_mode,
        ));

        // Test STARTTLS
        match self.test_starttls_with_negotiator(port, negotiator).await {
            Ok(_) => StarttlsTestResult {
                protocol,
                port,
                starttls_supported: true,
                error: None,
            },
            Err(e) => StarttlsTestResult {
                protocol,
                port,
                starttls_supported: false,
                error: Some(e.to_string()),
            },
        }
    }

    /// Test STARTTLS with a specific negotiator
    async fn test_starttls_with_negotiator(
        &self,
        port: u16,
        negotiator: Arc<dyn StarttlsNegotiator>,
    ) -> Result<()> {
        // Connect to target
        let addr = std::net::SocketAddr::new(self.target.primary_ip()?, port);
        let mut stream =
            crate::utils::network::connect_with_timeout(addr, self.connect_timeout, None).await?;

        // Negotiate STARTTLS
        super::protocols::negotiate_starttls_paced(
            addr,
            negotiator.as_ref(),
            &mut stream,
            self.connect_timeout,
        )
        .await?;

        Ok(())
    }

    /// Test common STARTTLS protocols
    pub async fn test_common_protocols(&self) -> Vec<StarttlsTestResult> {
        let protocols = vec![
            StarttlsProtocol::SMTP,
            StarttlsProtocol::IMAP,
            StarttlsProtocol::POP3,
            StarttlsProtocol::FTP,
            StarttlsProtocol::XMPP,
        ];

        let mut results = Vec::new();
        for protocol in protocols {
            results.push(self.test_protocol(protocol).await);
        }

        results
    }

    /// Test all supported STARTTLS protocols
    pub async fn test_all_protocols(&self) -> Vec<StarttlsTestResult> {
        let protocols = Self::all_starttls_protocols();

        let mut results = Vec::new();
        for protocol in protocols {
            results.push(self.test_protocol(protocol).await);
        }

        results
    }

    fn all_starttls_protocols() -> Vec<StarttlsProtocol> {
        vec![
            StarttlsProtocol::SMTP,
            StarttlsProtocol::IMAP,
            StarttlsProtocol::POP3,
            StarttlsProtocol::FTP,
            StarttlsProtocol::XMPP,
            StarttlsProtocol::LDAP,
            StarttlsProtocol::IRC,
            StarttlsProtocol::POSTGRES,
            StarttlsProtocol::MYSQL,
            StarttlsProtocol::NNTP,
            StarttlsProtocol::SIEVE,
            StarttlsProtocol::LMTP,
            StarttlsProtocol::Telnet,
        ]
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use tokio::net::TcpListener;

    fn example_target(port: u16) -> Target {
        Target::with_ips(
            "example.com".to_string(),
            port,
            vec!["93.184.216.34".parse().unwrap()],
        )
        .unwrap()
    }

    fn loopback_target(hostname: &str, port: u16) -> Target {
        Target::with_ips(
            hostname.to_string(),
            port,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap()
    }

    #[test]
    fn test_tester_creation() {
        let target = example_target(25);
        let tester = StarttlsTester::new(target);
        assert_eq!(tester.connect_timeout, Duration::from_secs(10));
        assert!(!tester.server_mode);
    }

    #[test]
    fn test_tester_default_timeouts() {
        let target = example_target(110);
        let tester = StarttlsTester::new(target);
        assert!(tester.connect_timeout.as_secs() > 0);
    }

    #[tokio::test]
    async fn test_protocol_implicit_tls_returns_error() {
        let target = loopback_target("example.com", 993);
        let tester = StarttlsTester::new(target);
        let result = tester.test_protocol(StarttlsProtocol::IMAPS).await;
        assert!(!result.starttls_supported);
        assert!(result.error.unwrap_or_default().contains("Implicit TLS"));
    }

    #[tokio::test]
    async fn test_protocol_ldap_is_dispatched_not_stubbed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = loopback_target("example.com", port);
        let tester = StarttlsTester {
            target,
            connect_timeout: Duration::from_millis(50),
            server_mode: false,
            negotiation_hostname: None,
        };
        let result = tester.test_protocol(StarttlsProtocol::LDAP).await;
        assert!(!result.starttls_supported);
        let error = result.error.expect("closed port should return an error");
        assert!(error.contains("Connection") || error.contains("timed out"));
    }

    #[tokio::test]
    async fn test_protocol_irc_resolves_default_port() {
        let target = loopback_target("127.0.0.1", 6667);
        let tester = StarttlsTester {
            target,
            connect_timeout: Duration::from_millis(50),
            server_mode: false,
            negotiation_hostname: None,
        };
        let result = tester.test_protocol(StarttlsProtocol::IRC).await;
        assert!(!result.starttls_supported);
        assert_eq!(result.port, StarttlsProtocol::IRC.default_port());
    }

    #[tokio::test]
    async fn test_protocol_respects_explicit_443_port() {
        let target = loopback_target("127.0.0.1", 443);
        let tester = StarttlsTester {
            target,
            connect_timeout: Duration::from_millis(50),
            server_mode: false,
            negotiation_hostname: None,
        };

        let result = tester.test_protocol(StarttlsProtocol::SMTP).await;

        assert!(!result.starttls_supported);
        assert_eq!(result.port, 443);
    }

    #[tokio::test]
    async fn test_protocol_implicit_tls_uses_default_port() {
        let target = loopback_target("example.com", 465);
        let tester = StarttlsTester::new(target);
        let result = tester.test_protocol(StarttlsProtocol::SMTPS).await;
        assert!(!result.starttls_supported);
        assert_eq!(result.port, 465);
    }

    #[tokio::test]
    async fn test_protocol_connection_failure_sets_error() {
        let target = loopback_target("127.0.0.1", 143);
        let tester = StarttlsTester {
            target,
            connect_timeout: Duration::from_millis(50),
            server_mode: false,
            negotiation_hostname: None,
        };

        let result = tester.test_protocol(StarttlsProtocol::IMAP).await;
        assert!(!result.starttls_supported);
        assert!(result.error.is_some());
    }

    #[tokio::test]
    async fn test_common_and_all_protocol_sweeps_report_unresolved_targets() {
        let target = Target {
            hostname: "example.com".to_string(),
            port: 25,
            ip_addresses: Vec::new(),
        };
        let tester = StarttlsTester::new(target);

        let common = tester.test_common_protocols().await;
        assert_eq!(common.len(), 5);
        assert!(common.iter().all(|result| !result.starttls_supported));
        assert!(common.iter().all(|result| result.error.is_some()));

        let all = tester.test_all_protocols().await;
        assert_eq!(all.len(), 13);
        assert!(all.iter().all(|result| !result.starttls_supported));
        assert!(all.iter().all(|result| result.error.is_some()));
    }

    #[tokio::test]
    async fn test_protocol_reports_supported_after_smtp_negotiation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"220 ready\r\n").await.unwrap();
            let mut ehlo = [0; 18];
            socket.read_exact(&mut ehlo).await.unwrap();
            socket
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .unwrap();
            let mut starttls = [0; 10];
            socket.read_exact(&mut starttls).await.unwrap();
            socket.write_all(b"220 begin TLS\r\n").await.unwrap();
        });
        let tester = StarttlsTester::new(loopback_target("example.com", port));

        let result = tester.test_protocol(StarttlsProtocol::SMTP).await;
        server.await.unwrap();

        assert!(result.starttls_supported);
        assert!(result.error.is_none());
        assert_eq!(result.protocol, StarttlsProtocol::SMTP);
    }

    #[tokio::test]
    async fn test_protocol_announces_negotiation_hostname_override() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            socket.get_mut().write_all(b"220 ready\r\n").await.unwrap();
            let mut ehlo = String::new();
            socket.read_line(&mut ehlo).await.unwrap();
            socket
                .get_mut()
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .unwrap();
            let mut starttls = String::new();
            socket.read_line(&mut starttls).await.unwrap();
            socket
                .get_mut()
                .write_all(b"220 begin TLS\r\n")
                .await
                .unwrap();
            ehlo
        });
        let tester = StarttlsTester::new(loopback_target("example.com", port))
            .with_connect_timeout(Duration::from_secs(5))
            .with_negotiation_hostname(Some("mail.example.net".to_string()));

        let result = tester.test_protocol(StarttlsProtocol::SMTP).await;
        let ehlo = server.await.unwrap();

        assert!(result.starttls_supported);
        assert_eq!(tester.connect_timeout, Duration::from_secs(5));
        assert_eq!(ehlo.trim_end(), "EHLO mail.example.net");
    }

    #[test]
    fn test_all_protocols_includes_every_explicit_starttls_negotiator() {
        let protocols = StarttlsTester::all_starttls_protocols();
        assert!(protocols.contains(&StarttlsProtocol::LMTP));
        assert!(protocols.contains(&StarttlsProtocol::Telnet));
        assert!(protocols.iter().all(|protocol| !protocol.is_implicit_tls()));
    }
}
