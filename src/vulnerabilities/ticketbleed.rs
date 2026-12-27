// Ticketbleed Vulnerability Test
// CVE-2016-9244
//
// Ticketbleed is a vulnerability in F5 BIG-IP that leaks 31 bytes of uninitialized memory
// when processing TLS session tickets. This can expose sensitive information including
// session keys, passwords, and other confidential data.

use crate::Result;
use crate::constants::{BUFFER_SIZE_MAX_WITH_OVERHEAD, TLS_HANDSHAKE_TIMEOUT};
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

mod client_hello;
mod outcome;
mod read_io;
mod server_hello;
mod ticket_source;

use outcome::TicketbleedProbeOutcome;
pub use outcome::TicketbleedTestResult;
use ticket_source::TicketSource;

/// Ticketbleed vulnerability tester
pub struct TicketbleedTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
}

impl TicketbleedTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before the Ticketbleed probe.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
        server_mode: bool,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self.starttls_server_mode = server_mode;
        self
    }

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    fn sni(&self) -> Option<String> {
        crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        )
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Connect, upgrading via STARTTLS first for plaintext-first services.
    async fn starttls_connect(
        &self,
        addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> Result<tokio::net::TcpStream> {
        crate::utils::network::connect_with_starttls_target(
            addr,
            timeout,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    /// Test for Ticketbleed vulnerability
    pub async fn test(&self) -> Result<TicketbleedTestResult> {
        Ok(self.test_session_ticket_leak().await?.into_test_result())
    }

    /// Test for session ticket memory leak
    async fn test_session_ticket_leak(&self) -> Result<TicketbleedProbeOutcome> {
        self.test_session_ticket_leak_addr(self.probe_addr()?).await
    }

    /// Obtain a ticket through a full handshake, then resume it with a short
    /// Session ID: a vulnerable F5 BIG-IP echoes 32 bytes, the rest of them
    /// uninitialized memory.
    async fn test_session_ticket_leak_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<TicketbleedProbeOutcome> {
        let (ticket, cipher_suite) = match self.obtain_ticket(addr).await {
            Ok(TicketSource::Ticket {
                ticket,
                cipher_suite,
            }) => (ticket, cipher_suite),
            Ok(TicketSource::NoTicket) => {
                return Ok(TicketbleedProbeOutcome::NotVulnerable(
                    "Server issued no TLS 1.0-1.2 session ticket; vulnerability not applicable",
                ));
            }
            // A TLS 1.3-only server issues no RFC 5077 ticket to leak through
            // (testssl.sh and SSL Labs report it as not vulnerable).
            Ok(TicketSource::ProtocolRefused) => {
                return Ok(TicketbleedProbeOutcome::NotVulnerable(
                    "Server refuses TLS 1.2 and lower (protocol_version alert); vulnerability not applicable",
                ));
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.ticketbleed.ticket_handshake.failed", error_code = error.observability_code(), "Ticketbleed full handshake failed");
                return Ok(self.ssl3_ticket_outcome(addr).await);
            }
        };

        let Ok(mut stream) = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await else {
            return Ok(TicketbleedProbeOutcome::Inconclusive(
                "Failed to establish TCP connection to target",
            ));
        };
        let client_hello =
            client_hello::resuming_ticket(&ticket, cipher_suite, self.sni().as_deref())?;
        stream.write_all(&client_hello).await?;

        let mut response = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let read =
            read_io::complete_tls_record(&mut stream, &mut response, Duration::from_secs(3)).await;
        let Some(server_response) = read.ok().filter(|&n| n > 0).map(|n| &response[..n]) else {
            return Ok(TicketbleedProbeOutcome::Inconclusive(
                "No response to follow-up ClientHello with session ticket",
            ));
        };
        Ok(match server_hello::detect_memory_leak(server_response) {
            Ok(Some(true)) => TicketbleedProbeOutcome::Vulnerable,
            Ok(Some(false)) => TicketbleedProbeOutcome::NotVulnerable(
                "No memory leak detected in session ticket handling",
            ),
            Ok(None) | Err(_) => TicketbleedProbeOutcome::Inconclusive(
                "No well-formed ServerHello answered the session ticket ClientHello",
            ),
        })
    }

    /// The verdict once the OpenSSL handshake (TLS 1.0-1.2; the local
    /// OpenSSL has no SSL 3.0) failed. testssl.sh probes Ticketbleed over the
    /// server's highest protocol, SSL 3.0 included: a server whose highest
    /// protocol is SSL 3.0 and that announces no session ticket to a hello
    /// offering one (RFC 5077 §3.2: a server that will issue a ticket sends
    /// an empty SessionTicket extension) has no ticket to leak through.
    async fn ssl3_ticket_outcome(&self, addr: std::net::SocketAddr) -> TicketbleedProbeOutcome {
        let announced = match self.ssl3_ticket_announcement(addr).await {
            Ok(announced) => announced,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.ticketbleed.ssl3_probe.failed", error_code = error.observability_code(), outcome = "inconclusive", "Ticketbleed SSL 3.0 ticket announcement probe could not complete");
                None
            }
        };
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.ticketbleed.ssl3_probe.completed", ssl3_ticket_announced = ?announced, "Ticketbleed SSL 3.0 ticket announcement probe completed");
        match announced {
            Some(false) => TicketbleedProbeOutcome::NotVulnerable(
                "Server's highest protocol is SSL 3.0 and it announces no session ticket; vulnerability not applicable",
            ),
            Some(true) => TicketbleedProbeOutcome::Inconclusive(
                "Server announces a session ticket over SSL 3.0, which the local OpenSSL cannot complete a handshake in",
            ),
            None => TicketbleedProbeOutcome::Inconclusive(
                "Full TLS 1.0-1.2 handshake to obtain a session ticket failed",
            ),
        }
    }

    /// `Some(announced)` when the server answers a hello offering TLS 1.2
    /// and an empty session ticket with an SSL 3.0 ServerHello (its highest
    /// protocol), `None` when it answers with another version; an error
    /// when the exchange could not complete (the caller logs it).
    async fn ssl3_ticket_announcement(&self, addr: std::net::SocketAddr) -> Result<Option<bool>> {
        let hello = client_hello::announcing_ticket(self.sni().as_deref())?;
        let mut stream = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await?;
        stream.write_all(&hello).await?;
        let mut response = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let read = read_io::complete_tls_record(&mut stream, &mut response, Duration::from_secs(3))
            .await?;
        let server_hello =
            crate::protocols::handshake::ServerHelloParser::parse(&response[..read])?;
        Ok((server_hello.version == crate::protocols::Protocol::SSLv3)
            .then(|| server_hello.has_extension(crate::constants::EXTENSION_SESSION_TICKET)))
    }

    /// The ticket a full TLS 1.0-1.2 handshake yields.
    async fn obtain_ticket(&self, addr: std::net::SocketAddr) -> Result<TicketSource> {
        let stream = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await?;
        let stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let task = crate::utils::task::spawn_blocking_with_current_span(move || {
            ticket_source::full_handshake_ticket(stream, &hostname, use_sni)
        });
        crate::utils::task::await_blocking_task(task, "Ticketbleed handshake").await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::CONTENT_TYPE_HANDSHAKE;
    use crate::vulnerabilities::test_support::{localhost_target, write_u24_at};
    use std::io::{Read, Write};
    use tokio::io::AsyncWriteExt;

    async fn local_tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let port = listener.local_addr().expect("local addr").port();
        let client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect local client");
        let (server, _) = listener.accept().await.expect("accept local client");
        (client, server)
    }

    /// First connection: a real TLS 1.2 handshake (issuing a ticket when
    /// `issue_tickets`). Second connection, when `resumed_response` is set:
    /// read the resumption ClientHello and answer with `resumed_response`.
    /// Returns the resumption ClientHello.
    fn spawn_ticket_server(
        issue_tickets: bool,
        resumed_response: Option<Vec<u8>>,
    ) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(issue_tickets);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut tls = acceptor.accept(stream).expect("full handshake");
            let _ = tls.shutdown();
            let Some(response) = resumed_response else {
                return Vec::new();
            };
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = vec![0u8; 4096];
            let read = stream.read(&mut hello).unwrap();
            hello.truncate(read);
            stream.write_all(&response).unwrap();
            hello
        });
        (port, server)
    }

    #[tokio::test]
    async fn refused_resumption_connection_is_inconclusive() {
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(true);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Close the port before the ticket is issued: the resumption
            // connection that follows is refused.
            drop(listener);
            acceptor.accept(stream).expect("full handshake")
        });

        let result = test_ticketbleed_port(port).await;
        drop(server.join().unwrap());

        assert!(result.inconclusive && !result.vulnerable, "{result:?}");
        assert!(
            result
                .details
                .contains("Failed to establish TCP connection"),
            "{}",
            result.details
        );
    }

    /// A TLS 1.3-only server (OpenSSL `s_server -tls1_3`) answers the TLS 1.2
    /// ClientHello with a protocol_version alert.
    #[tokio::test]
    async fn tls13_only_server_is_not_vulnerable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = vec![0u8; 4096];
            let _ = stream.read(&mut hello).unwrap();
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .unwrap();
        });

        let result = test_ticketbleed_port(port).await;
        server.join().unwrap();

        assert!(!result.inconclusive && !result.vulnerable, "{result:?}");
        assert!(
            result.details.contains("refuses TLS 1.2 and lower"),
            "{}",
            result.details
        );
    }

    async fn test_ticketbleed_port(port: u16) -> TicketbleedTestResult {
        TicketbleedTester::new(localhost_target(port))
            .test()
            .await
            .unwrap()
    }

    fn handshake_message(handshake_type: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![handshake_type, 0, 0, 0];
        message.extend_from_slice(body);
        write_u24_at(&mut message, 1, body.len());
        message
    }

    fn handshake_record(messages: &[Vec<u8>]) -> Vec<u8> {
        let body_len: usize = messages.iter().map(Vec::len).sum();
        let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03];
        record.extend_from_slice(&(body_len as u16).to_be_bytes());
        for message in messages {
            record.extend_from_slice(message);
        }
        record
    }

    fn server_hello_message_with_session_id(session_id: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0xc0, 0x2f]); // cipher suite
        body.push(0x00); // compression method
        body
    }

    /// Build a ServerHello TLS record echoing `session_id`.
    fn server_hello_record_with_session_id(session_id: &[u8]) -> Vec<u8> {
        let body = server_hello_message_with_session_id(session_id);
        handshake_record(&[handshake_message(0x02, &body)])
    }

    fn leaked_session_id() -> Vec<u8> {
        let mut session_id = client_hello::SESSION_ID_MARKER.to_vec();
        session_id.extend_from_slice(&[0x77u8; 16]);
        session_id
    }

    #[test]
    fn test_detect_memory_leak_flags_padded_session_id_echo() {
        // Vulnerable F5: echoes a 32-byte Session ID that begins with our marker,
        // the trailing 16 bytes being leaked memory.
        let response = server_hello_record_with_session_id(&leaked_session_id());
        assert_eq!(
            server_hello::detect_memory_leak(&response).unwrap(),
            Some(true)
        );
    }

    #[test]
    fn test_detect_memory_leak_finds_serverhello_inside_combined_record() {
        let response = handshake_record(&[
            handshake_message(0x0b, &[]),
            handshake_message(
                0x02,
                &server_hello_message_with_session_id(&leaked_session_id()),
            ),
        ]);

        assert_eq!(
            server_hello::detect_memory_leak(&response).unwrap(),
            Some(true)
        );
    }

    #[test]
    fn test_detect_memory_leak_clears_exact_marker_echo_and_fresh_session_id() {
        // Healthy resumption: the marker echoed at its exact length.
        let response = server_hello_record_with_session_id(&client_hello::SESSION_ID_MARKER);
        assert_eq!(
            server_hello::detect_memory_leak(&response).unwrap(),
            Some(false)
        );
        // Fresh full handshake: a 32-byte Session ID not beginning with the marker.
        let fresh: Vec<u8> = (0..32u8).map(|i| 0x10 ^ i).collect();
        let response = server_hello_record_with_session_id(&fresh);
        assert_eq!(
            server_hello::detect_memory_leak(&response).unwrap(),
            Some(false)
        );
    }

    #[test]
    fn test_detect_memory_leak_rejects_truncated_record() {
        let mut response = server_hello_record_with_session_id(&leaked_session_id());
        response[4] = 0xff; // inflate the record length past the buffer
        assert!(server_hello::detect_memory_leak(&response).is_err());
    }

    #[test]
    fn test_ticketbleed_connection_refused_is_inconclusive() {
        // Connection failures must yield inconclusive, not a clean verdict.
        let target = localhost_target(1);

        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let result = rt.block_on(async {
            TicketbleedTester::new(target)
                .test()
                .await
                .expect("probe should not error")
        });
        assert!(!result.vulnerable);
        assert!(result.inconclusive, "{result:?}");
    }

    /// Regression: the ticket used to be looked for in the server's first
    /// flight, where no server sends one, so every ticket-issuing server was
    /// reported as "did not issue a session ticket".
    #[tokio::test]
    async fn test_ticketbleed_resumes_ticket_from_full_handshake() {
        for (session_id, expected_vulnerable) in [
            (client_hello::SESSION_ID_MARKER.to_vec(), false),
            (leaked_session_id(), true),
        ] {
            let (port, server) =
                spawn_ticket_server(true, Some(server_hello_record_with_session_id(&session_id)));

            let result = test_ticketbleed_port(port).await;
            let resumption_hello = server.join().unwrap();

            assert_eq!(result.vulnerable, expected_vulnerable, "{result:?}");
            assert!(!result.inconclusive, "{result:?}");
            // The resumption ClientHello presents a real ticket (a non-empty
            // session_ticket extension) and the marker Session ID.
            let ticket_ext = resumption_hello
                .windows(4)
                .position(|w| w[..2] == [0x00, 0x23])
                .expect("session_ticket extension");
            let ticket_len = u16::from_be_bytes([
                resumption_hello[ticket_ext + 2],
                resumption_hello[ticket_ext + 3],
            ]);
            assert!(ticket_len > 0);
            assert_eq!(&resumption_hello[44..60], &client_hello::SESSION_ID_MARKER);
        }
    }

    /// Regression: the resuming ClientHello offered only the broad probe
    /// suites, so a server whose session used a suite outside them (here
    /// ECDHE-ECDSA-AES256-SHA384; also NULL-SHA256 or anonymous suites) could
    /// not resume the ticket and the check came out inconclusive.
    #[tokio::test]
    async fn ticket_of_a_session_outside_the_probe_suites_is_resumed() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES256-SHA384",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                // The full handshake, then the resumption, which the probe
                // abandons after the ServerHello.
                if let Ok(mut tls) = acceptor.accept(stream) {
                    drop(tls.shutdown());
                }
            }
        });

        let result = test_ticketbleed_port(port).await;
        server.join().unwrap();

        assert!(!result.inconclusive, "{result:?}");
        assert!(!result.vulnerable, "{result:?}");
    }

    /// A TLS 1.0-only server (OpenSSL `s_server -tls1`): the ticket of a
    /// TLS 1.0 session is resumed and the check settles.
    #[tokio::test]
    async fn tls10_only_server_ticket_is_resumed() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1,
            "ECDHE-ECDSA-AES128-SHA",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                if let Ok(mut tls) = acceptor.accept(stream) {
                    drop(tls.shutdown());
                }
            }
        });

        let result = test_ticketbleed_port(port).await;
        server.join().unwrap();

        assert!(!result.inconclusive && !result.vulnerable, "{result:?}");
        assert!(result.details.contains("No memory leak"), "{result:?}");
    }

    /// Regression: a server whose highest protocol is SSL 3.0 (OpenSSL
    /// 1.0.2 `s_server -ssl3`, which issues no ticket over SSL 3.0) failed
    /// the local OpenSSL's handshake, which has no SSL 3.0, and was reported
    /// inconclusive although it announces no session ticket.
    #[tokio::test]
    async fn ssl3_only_server_without_ticket_is_not_vulnerable() {
        let addr =
            crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0xc014, 0x002f]).await;

        let result = test_ticketbleed_port(addr.port()).await;

        assert!(!result.inconclusive && !result.vulnerable, "{result:?}");
        assert!(
            result.details.contains("highest protocol is SSL 3.0"),
            "{result:?}"
        );
    }

    /// An SSL 3.0 server announcing a ticket cannot be resumed with the
    /// local OpenSSL: the check stays inconclusive and says why.
    #[tokio::test]
    async fn ssl3_server_announcing_ticket_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                let mut hello =
                    crate::vulnerabilities::test_support::server_hello_selecting(0x002f);
                hello[1..3].copy_from_slice(&[0x03, 0x00]);
                hello[9..11].copy_from_slice(&[0x03, 0x00]);
                // Empty session_ticket extension.
                hello.extend_from_slice(&[0x00, 0x04, 0x00, 0x23, 0x00, 0x00]);
                hello[4] += 6;
                hello[8] += 6;
                let _ = socket.write_all(&hello).await;
            }
        });

        let result = test_ticketbleed_port(port).await;

        assert!(result.inconclusive && !result.vulnerable, "{result:?}");
        assert!(
            result
                .details
                .contains("announces a session ticket over SSL 3.0"),
            "{result:?}"
        );
    }

    /// The SSL 3.0 announcement probe names the server it asks for and
    /// reads its ServerHello; one that cannot complete is logged and
    /// leaves the check inconclusive.
    #[tokio::test]
    async fn ssl3_announcement_probe_sends_sni_and_logs_a_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let client_hello =
                crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
            let _ = seen_tx.send(client_hello);
            let mut hello = crate::vulnerabilities::test_support::server_hello_selecting(0x002f);
            hello[1..3].copy_from_slice(&[0x03, 0x00]);
            hello[9..11].copy_from_slice(&[0x03, 0x00]);
            let _ = socket.write_all(&hello).await;
        });
        let tester = TicketbleedTester::new(localhost_target(addr.port()))
            .with_sni(Some("ssl3.example".to_string()));
        assert_eq!(
            tester.ssl3_ticket_announcement(addr).await.unwrap(),
            Some(false)
        );
        let client_hello = seen_rx.await.unwrap();
        assert!(
            client_hello
                .windows(b"ssl3.example".len())
                .any(|window| window == b"ssl3.example")
        );

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let outcome = TicketbleedTester::new(localhost_target(closed_addr.port()))
            .ssl3_ticket_outcome(closed_addr)
            .await;
        drop(guard);
        assert!(matches!(outcome, TicketbleedProbeOutcome::Inconclusive(_)));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| {
                event["fields"]["event_name"] == "vulnerability.ticketbleed.ssl3_probe.failed"
            })
            .expect("probe failure logged");
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["outcome"], "inconclusive");
    }

    #[tokio::test]
    async fn test_ticketbleed_reports_server_without_tickets_as_not_applicable() {
        let (port, server) = spawn_ticket_server(false, None);

        let result = test_ticketbleed_port(port).await;
        server.join().unwrap();

        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(
            result
                .details
                .contains("issued no TLS 1.0-1.2 session ticket")
        );
    }

    #[tokio::test]
    async fn test_ticketbleed_resumption_answers_without_server_hello_are_inconclusive() {
        for response in [
            vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
            vec![0x16, 0x03, 0x03, 0x00, 0x01, 0x02],
            Vec::new(),
        ] {
            let empty = response.is_empty();
            let (port, server) = spawn_ticket_server(true, Some(response));

            let result = test_ticketbleed_port(port).await;
            server.join().unwrap();

            assert!(!result.vulnerable, "{result:?}");
            assert!(result.inconclusive, "{result:?}");
            let expected = if empty {
                "No response to follow-up ClientHello"
            } else {
                "No well-formed ServerHello"
            };
            assert!(result.details.contains(expected), "{result:?}");
        }
    }

    #[tokio::test]
    async fn test_ticketbleed_failed_full_handshake_is_inconclusive() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = [0u8; 4096];
            let _ = stream.read(&mut hello).unwrap();
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .unwrap();
        });

        let result = test_ticketbleed_port(port).await;
        server.join().unwrap();

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.contains("Full TLS 1.0-1.2 handshake"));
    }

    #[tokio::test]
    async fn ticketbleed_record_reader_reassembles_split_record() {
        let (mut client, mut server) = local_tcp_pair().await;
        let response = server_hello_record_with_session_id(&client_hello::SESSION_ID_MARKER);
        let writer = tokio::spawn(async move {
            server.write_all(&response[..4]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            server.write_all(&response[4..]).await.unwrap();
            response.len()
        });
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];

        let n = read_io::complete_tls_record(&mut client, &mut buffer, Duration::from_secs(2))
            .await
            .expect("record should read");

        assert_eq!(n, writer.await.unwrap());
    }

    #[tokio::test]
    async fn ticketbleed_record_reader_handles_short_buffers_timeouts_and_eof() {
        let (mut client, mut server) = local_tcp_pair().await;
        server
            .write_all(&[0x16, 0x03, 0x03])
            .await
            .expect("write short header");
        drop(server);
        let mut buffer = [0; 3];
        assert_eq!(
            read_io::complete_tls_record(&mut client, &mut buffer, Duration::from_secs(1))
                .await
                .expect("short buffer should return bytes read"),
            buffer.len()
        );

        let (mut client, _server) = local_tcp_pair().await;
        let mut buffer = [0; 8];
        assert_eq!(
            read_io::complete_tls_record(&mut client, &mut buffer, Duration::from_millis(1))
                .await
                .expect("timeout should return bytes read"),
            0
        );

        let (mut client, mut server) = local_tcp_pair().await;
        server
            .write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x01])
            .await
            .expect("write partial record");
        drop(server);
        let mut buffer = [0; 8];
        assert_eq!(
            read_io::complete_tls_record(&mut client, &mut buffer, Duration::from_secs(1))
                .await
                .expect("EOF should return bytes read"),
            6
        );
    }

    #[tokio::test]
    async fn ticketbleed_record_reader_rejects_records_larger_than_buffer() {
        let (mut client, mut server) = local_tcp_pair().await;
        server
            .write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x01])
            .await
            .expect("write oversized record header");
        let mut buffer = [0; 6];

        let error = read_io::complete_tls_record(&mut client, &mut buffer, Duration::from_secs(1))
            .await
            .expect_err("oversized record should be rejected");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
