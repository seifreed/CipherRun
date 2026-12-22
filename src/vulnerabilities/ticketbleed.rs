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

/// Ticketbleed vulnerability tester
pub struct TicketbleedTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    test_all_ips: bool,
}

impl TicketbleedTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            test_all_ips: false,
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

    pub fn with_test_all_ips(mut self, test_all_ips: bool) -> Self {
        self.test_all_ips = test_all_ips;
        self
    }

    fn probe_addrs(&self) -> Result<Vec<std::net::SocketAddr>> {
        crate::utils::target_addrs::socket_addrs_for_probe(&self.target, self.test_all_ips)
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
        let mut outcome: Option<TicketbleedProbeOutcome> = None;
        for addr in self.probe_addrs()? {
            let next = self.test_session_ticket_leak_addr(addr).await?;
            outcome = Some(match outcome {
                Some(current) => current.merge(next),
                None => next,
            });
            if matches!(outcome, Some(TicketbleedProbeOutcome::Vulnerable)) {
                break;
            }
        }

        outcome.ok_or(crate::TlsError::NoSocketAddresses)
    }

    /// Obtain a ticket through a full handshake, then resume it with a short
    /// Session ID: a vulnerable F5 BIG-IP echoes 32 bytes, the rest of them
    /// uninitialized memory.
    async fn test_session_ticket_leak_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<TicketbleedProbeOutcome> {
        let ticket = match self.obtain_ticket(addr).await {
            Ok(Some(ticket)) => ticket,
            Ok(None) => {
                return Ok(TicketbleedProbeOutcome::NotVulnerable(
                    "Server issued no TLS 1.2 session ticket; vulnerability not applicable",
                ));
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.ticketbleed.ticket_handshake.failed", error_code = error.observability_code(), "Ticketbleed full handshake failed");
                return Ok(TicketbleedProbeOutcome::Inconclusive(
                    "Full TLS 1.2 handshake to obtain a session ticket failed",
                ));
            }
        };

        let Ok(mut stream) = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await else {
            return Ok(TicketbleedProbeOutcome::Inconclusive(
                "Failed to establish TCP connection to target",
            ));
        };
        let client_hello = client_hello::resuming_ticket(&ticket, self.sni().as_deref())?;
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

    /// The ticket a full TLS 1.2 handshake yields (`None`: none issued).
    async fn obtain_ticket(&self, addr: std::net::SocketAddr) -> Result<Option<Vec<u8>>> {
        let stream = self
            .starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT)
            .await?
            .into_std()?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(TLS_HANDSHAKE_TIMEOUT))?;
        stream.set_write_timeout(Some(TLS_HANDSHAKE_TIMEOUT))?;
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
    use crate::vulnerabilities::test_support::{
        localhost_target, two_ip_localhost_target, write_u24_at,
    };
    use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVersion};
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

    /// TLS 1.2 OpenSSL acceptor with a fresh self-signed P-256 certificate.
    fn tls12_acceptor(issue_tickets: bool) -> SslAcceptor {
        use openssl::asn1::Asn1Time;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = X509Builder::new().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();

        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert.build()).unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        if !issue_tickets {
            acceptor.set_options(SslOptions::NO_TICKET);
        }
        acceptor.build()
    }

    /// First connection: a real TLS 1.2 handshake (issuing a ticket when
    /// `issue_tickets`). Second connection, when `resumed_response` is set:
    /// read the resumption ClientHello and answer with `resumed_response`.
    /// Returns the resumption ClientHello.
    fn spawn_ticket_server(
        issue_tickets: bool,
        resumed_response: Option<Vec<u8>>,
    ) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let acceptor = tls12_acceptor(issue_tickets);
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

    async fn test_ticketbleed_port(port: u16) -> TicketbleedTestResult {
        TicketbleedTester::new(localhost_target(port))
            .test()
            .await
            .unwrap()
    }

    #[test]
    fn test_ticketbleed_probe_addrs_honors_all_ips() {
        let target = two_ip_localhost_target(443);

        let single = TicketbleedTester::new(target.clone())
            .probe_addrs()
            .unwrap();
        let all = TicketbleedTester::new(target)
            .with_test_all_ips(true)
            .probe_addrs()
            .unwrap();

        assert_eq!(single.len(), 1);
        assert_eq!(all.len(), 2);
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

    #[tokio::test]
    async fn test_ticketbleed_reports_server_without_tickets_as_not_applicable() {
        let (port, server) = spawn_ticket_server(false, None);

        let result = test_ticketbleed_port(port).await;
        server.join().unwrap();

        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(result.details.contains("issued no TLS 1.2 session ticket"));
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
        assert!(result.details.contains("Full TLS 1.2 handshake"));
    }

    #[tokio::test]
    async fn test_ticketbleed_merges_clean_and_unreachable_ip_results() {
        let (port, server) = spawn_ticket_server(false, None);
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        )
        .expect("two-IP target should be valid");

        let result = TicketbleedTester::new(target)
            .with_test_all_ips(true)
            .test()
            .await
            .expect("both local IPs should be probed");
        server.join().unwrap();

        assert!(!result.vulnerable, "{result:?}");
        assert!(result.inconclusive, "{result:?}");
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
