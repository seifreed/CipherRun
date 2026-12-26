// Protocol Testing Phase - Tests SSL/TLS protocol support
//
// This phase is responsible for determining which SSL/TLS protocols
// the target server supports (SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3).
//
// Responsibilities (Single Responsibility Principle):
// - Configure protocol tester with CLI arguments
// - Execute protocol enumeration
// - Store results in scan context
//
// Dependencies:
// - ProtocolTester (domain logic for protocol testing)
// - ScanRequest (scan configuration)
// - Target (server information)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::protocols::tester::ProtocolTester;
use async_trait::async_trait;

/// Protocol testing phase
///
/// Tests which SSL/TLS protocol versions are supported by the target server.
/// This phase must execute before CipherPhase since cipher testing requires
/// knowing which protocols are available.
///
/// Configuration sources (from ScanRequest):
/// - STARTTLS protocol selection (--starttls-smtp, --starttls-imap, etc.)
/// - Protocol filters (--ssl2, --ssl3, --tls10, --tls11, --tls12, --tls13)
/// - SNI hostname override (--sni-name)
/// - Bug workarounds (--bugs)
/// - RDP mode (--rdp)
/// - Multi-IP testing (--test-all-ips)
/// - mTLS client authentication (--mtls, --pk, --certs)
pub struct ProtocolPhase;

impl ProtocolPhase {
    /// Create a new protocol testing phase
    pub fn new() -> Self {
        Self
    }

    /// Configure ProtocolTester with CLI arguments
    ///
    /// This method implements the Builder Pattern to construct a properly
    /// configured ProtocolTester based on CLI flags. It centralizes all
    /// protocol testing configuration logic in one place.
    ///
    /// Configuration applied:
    /// - mTLS: Client certificate authentication if --mtls specified
    /// - STARTTLS: Protocol-specific handshake negotiation
    /// - RDP: Special RDP-specific TLS handling
    /// - Bugs mode: OpenSSL bug workarounds for broken servers
    /// - SNI: Custom Server Name Indication
    /// - Protocol filter: Test only specific protocols
    /// - Multi-IP: Test all resolved IP addresses
    fn configure_tester(&self, context: &ScanContext) -> ProtocolTester {
        let target = context.target();
        let adaptive = context.adaptive.clone();

        // Base tester with optional mTLS
        let mut tester = if let Some(ref mtls_config) = context.mtls_config {
            ProtocolTester::with_mtls(target.clone(), mtls_config.clone())
        } else {
            ProtocolTester::new(target.clone())
        };

        // Apply adaptive timeouts and retry configuration
        tester = tester
            .with_connect_timeout(adaptive.connect_timeout())
            .with_read_timeout(adaptive.socket_timeout());
        if let Some(retry_config) = context.args.retry_config() {
            tester = tester.with_retry_config(Some(retry_config.with_adaptive(adaptive.clone())));
        }

        // Enable bug workarounds if specified
        // This helps scan servers with broken TLS implementations
        if context.args.tls.bugs {
            tester = tester.with_bugs_mode(true);
        }

        // Enable STARTTLS if specified
        // Examples: SMTP, IMAP, POP3, FTP, LDAP, XMPP
        if let Some(starttls_proto) = context.args.starttls_protocol() {
            tester = tester
                .with_starttls(Some(starttls_proto))
                .with_starttls_server_mode(context.args.starttls_server_mode());
            tester = tester.with_starttls_hostname(context.args.starttls.xmpphost.clone());
        }

        // Set custom SNI if specified
        // Useful for CDN/vhost testing where SNI affects certificate selection
        if let Some(ref sni) = context.args.tls.sni_name {
            tester = tester.with_sni(Some(sni.clone()));
        }

        // The --ech HTTPS record lookup asks the same resolvers as the target.
        tester = tester.with_dns_resolvers(context.args.network.resolvers.clone());

        // Set protocol filter when specific protocols were requested.
        tester.with_protocol_filter(context.args.protocols_to_test())
    }
}

impl Default for ProtocolPhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for ProtocolPhase {
    fn name(&self) -> &'static str {
        "Testing SSL/TLS Protocols"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        args.should_run_protocol_phase()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Configure tester with all CLI options
        let tester = self.configure_tester(context);

        // Execute protocol enumeration
        let mut protocol_results = tester.test_all_protocols().await?;

        // The tester probes protocols concurrently, so the collected order is
        // nondeterministic. Sort by protocol version for stable, consistent
        // output across every formatter (terminal, JSON, XML, ...).
        protocol_results.sort_by_key(|result| result.protocol);

        // Store results in context
        let inconclusive = protocol_results.iter().any(|result| result.inconclusive);
        context.results.protocols = protocol_results;
        // An inconclusive probe may only show a target that went silent
        // after the reachability gate.
        if inconclusive {
            context.ensure_target_still_answers().await?;
        }

        // ECH has its own verdict; the TLS 1.3 row stays about TLS 1.3.
        if context.args.tls.ech {
            context.results.ech = Some(tester.probe_ech().await);
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::phases::test_scan_context;

    #[test]
    fn test_protocol_phase_should_run() {
        let phase = ProtocolPhase::new();

        // Test with --protocols flag
        let mut args = ScanRequest::default();
        args.scan.proto.enabled = true;
        assert!(phase.should_run(&args));

        // Test with --all flag
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(phase.should_run(&args));

        // Target alone should not imply baseline scanning
        let args = ScanRequest {
            target: Some("example.com".to_string()),
            ..Default::default()
        };
        assert!(!phase.should_run(&args));

        // Test with no relevant flags
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));
    }

    #[tokio::test]
    async fn ech_request_adds_an_ech_verdict() {
        let mut args = ScanRequest::default();
        args.scan.proto.tls13 = true;
        args.tls.ech = true;
        args.connection.connect_timeout = Some(1);
        // A server that closes every connection: the probes finish quickly
        // and the target still answers; the ECH verdict is recorded whatever
        // it is.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.expect("probe should connect");
                drop(socket);
            }
        });
        let mut context = test_scan_context(args);
        context.target = crate::utils::test_support::localhost_target(port);
        ProtocolPhase::new()
            .execute(&mut context)
            .await
            .expect("protocol phase should complete");
        server.abort();
        assert!(context.results.ech.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn protocol_probes_of_a_target_that_went_silent_leave_the_phase_incomplete() {
        // Regression: every protocol came back inconclusive and the phase
        // succeeded, so `-p` exited 0 against a target that stopped answering.
        let (addr, _accepted, server) = crate::utils::test_support::spawn_tarpit().await;
        let mut context = crate::utils::test_support::tarpit_scan_context(addr);

        let error = ProtocolPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that went silent leaves the phase incomplete");
        server.abort();

        assert!(error.to_string().contains("stopped answering"), "{error}");
        assert!(context.target_lost());
        assert!(
            !context.results.protocols.is_empty()
                && context.results.protocols.iter().all(|row| row.inconclusive),
            "the inconclusive rows are kept"
        );
    }

    #[test]
    fn test_protocol_phase_name() {
        let phase = ProtocolPhase::new();
        assert_eq!(phase.name(), "Testing SSL/TLS Protocols");
    }

    #[test]
    fn test_protocol_phase_configure_tester_branches() {
        let mut args = ScanRequest::default();
        args.starttls.smtp = true;
        args.starttls.rdp = true;
        args.tls.bugs = true;
        args.tls.sni_name = Some("sni.example".to_string());
        args.scan.proto.tls12 = true;
        args.connection.max_retries = 2;
        args.connection.no_retry = false;
        args.network.resolvers = vec!["192.0.2.53".to_string()];

        let mut context = test_scan_context(args);
        context.mtls_config = Some(crate::utils::mtls::MtlsConfig {
            cert_chain: Vec::new(),
            private_key: rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(vec![0]),
            ),
        });
        let phase = ProtocolPhase::new();
        let tester = phase.configure_tester(&context);
        // --ech looks its HTTPS record up through --resolvers.
        assert_eq!(tester.dns_resolvers, ["192.0.2.53"]);
    }

    #[tokio::test]
    async fn test_protocol_phase_execute_stores_sorted_filtered_probe_results() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();
        // Closes every connection: inconclusive probes from a server that
        // still answers the liveness recheck.
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.expect("probe should connect");
                drop(socket);
            }
        });

        let mut args = ScanRequest::default();
        args.connection.no_retry = true;
        args.scan.proto.tls12 = true;
        args.scan.proto.tls13 = true;
        let mut context = test_scan_context(args);
        context.target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid loopback address")],
        )
        .expect("loopback target should build");

        ProtocolPhase::new()
            .execute(&mut context)
            .await
            .expect("probe failure should be represented as a result");
        server.abort();

        assert_eq!(context.results.protocols.len(), 2);
        assert_eq!(
            context
                .results
                .protocols
                .iter()
                .map(|result| result.protocol)
                .collect::<Vec<_>>(),
            [
                crate::protocols::Protocol::TLS12,
                crate::protocols::Protocol::TLS13,
            ]
        );
    }

    #[test]
    fn test_protocol_phase_default_name() {
        let phase: ProtocolPhase = Default::default();
        assert_eq!(phase.name(), "Testing SSL/TLS Protocols");
    }
}
