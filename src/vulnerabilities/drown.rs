// DROWN (Decrypting RSA with Obsolete and Weakened eNcryption) Vulnerability Test
// CVE-2016-0800
//
// DROWN allows attackers to decrypt TLS sessions by exploiting SSLv2 on the same
// server or another server using the same private key. Even if the server doesn't
// support SSLv2 on HTTPS, if it supports SSLv2 on another port (like SMTP), it's vulnerable.
//
// DETECTION APPROACH:
// This implementation detects SSLv2 support with varying levels of confidence:
//
// 1. Confirmed: Valid SSLv2 ServerHello (message type 0x04) - definitive SSLv2 support
// 2. Probable: SSLv2 record structure with known SSLv2 message types - likely SSLv2
// 3. Suspicious: SSLv2-like header but unusual message - manual review recommended
// 4. Not Supported: No SSLv2 response or connection error
//
// SSLv2 message types:
// - 0x00: Error
// - 0x01: ClientHello
// - 0x02: ClientMasterKey
// - 0x03: ClientFinished (ClientVerify in some implementations)
// - 0x04: ServerHello
// - 0x05: ServerVerify
// - 0x06: ServerFinished
// - 0x07: RequestCertificate
// - 0x08: ClientCertificate

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

mod read_io;
mod result;
mod sslv2;

pub use result::DrownTestResult;

/// SSLv2 detection status with granular confidence levels
///
/// # DROWN Vulnerability Context
///
/// DROWN (CVE-2016-0800) exploits SSLv2 connections to decrypt TLS sessions.
/// A server is DROWN-vulnerable if it accepts SSLv2 connections, allowing an attacker
/// to perform a "cross-protocol" attack.
///
/// # Status Interpretation
///
/// - **Confirmed**: Server sent a valid SSLv2 ServerHello (message type 0x04).
///   This definitively proves SSLv2 support and DROWN vulnerability.
///
/// - **Probable**: Server sent an SSLv2 Error (0x00) or other known SSLv2 message.
///   The server SPEAKS SSLv2, but our specific handshake was rejected.
///   DROWN may still be possible with different cipher configurations.
///   Manual verification is recommended.
///
/// - **Suspicious**: Server sent data that looks like SSLv2 but has unusual structure.
///   Further manual analysis required.
///
/// - **NotSupported**: No SSLv2 response detected - server likely doesn't support SSLv2.
///
/// - **Inconclusive**: Connection error prevented detection - retry recommended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sslv2Status {
    /// Valid SSLv2 ServerHello (0x04) - definitive support
    Confirmed,
    /// SSLv2 record structure with known message type (0x00-0x08)
    /// Server speaks SSLv2 but our handshake was rejected - DROWN may still be possible
    Probable,
    /// SSLv2-like header but unusual message type - manual review needed
    Suspicious,
    /// No SSLv2 response detected
    NotSupported,
    /// Connection error prevented detection
    Inconclusive,
}

impl Sslv2Status {
    /// Returns true only when the server actually accepted an SSLv2 handshake
    /// (issued an SSLv2 ServerHello), which is the precondition for a DROWN
    /// decryption oracle (CVE-2016-0800). `Probable` means the server merely
    /// spoke SSLv2 but rejected our probe (e.g. an SSLv2 Error record) — that is
    /// not a usable oracle and must not be reported as a hard vulnerable verdict.
    pub fn is_vulnerable(&self) -> bool {
        matches!(self, Self::Confirmed)
    }
}

/// DROWN vulnerability tester
pub struct DrownTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
}

impl DrownTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before each DROWN/SSLv2 probe.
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

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Test for DROWN vulnerability
    pub async fn test(&self) -> Result<DrownTestResult> {
        let sslv2_status = self.test_sslv2().await?;
        let sslv2_supported = sslv2_status.is_vulnerable();

        let sslv2_export_status = if sslv2_supported {
            self.test_sslv2_export_ciphers().await?.detailed()
        } else {
            None
        };

        Ok(DrownTestResult::from_statuses(
            sslv2_status,
            sslv2_export_status,
        ))
    }

    /// Test if SSLv2 is supported with detailed status
    async fn test_sslv2(&self) -> Result<Sslv2Status> {
        self.test_sslv2_addr(self.probe_addr()?).await
    }

    /// A reset of the SSLv2 hello is run again while the backend throttles
    /// (see `crate::utils::backend_pacer`); a reset the server keeps is a
    /// refusal, one a throttling backend keeps is its limiter's (no verdict).
    async fn test_sslv2_addr(&self, addr: std::net::SocketAddr) -> Result<Sslv2Status> {
        let outcome = crate::utils::backend_pacer::retry_resets(
            addr,
            crate::utils::backend_pacer::error_run,
            || self.sslv2_probe(addr),
        )
        .await;
        match outcome {
            Err(error)
                if crate::utils::backend_pacer::is_connection_reset(&error)
                    && crate::utils::backend_pacer::resets_throttled(addr) =>
            {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.drown.reset_throttled", error_code = error.observability_code(), outcome = "inconclusive", "SSLv2 hello still reset by a throttling server; no verdict");
                Ok(Sslv2Status::Inconclusive)
            }
            // A reset right after the SSLv2 CLIENT-HELLO is a refusal, as the
            // protocol phase's SSLv2 probe reports it (badssl.com and nginx
            // reset).
            Err(error) if crate::utils::backend_pacer::is_connection_reset(&error) => {
                Ok(Sslv2Status::NotSupported)
            }
            outcome => outcome,
        }
    }

    async fn sslv2_probe(&self, addr: std::net::SocketAddr) -> Result<Sslv2Status> {
        let mut stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(Sslv2Status::Inconclusive),
        };

        // Send SSLv2 ClientHello
        let client_hello = sslv2::client_hello();
        stream.write_all(&client_hello).await?;

        // Read the full SSLv2 response record so fragmented headers do not get
        // misclassified as truncation.
        let mut buffer = read_io::record_buffer();
        match timeout(
            Duration::from_secs(3),
            read_io::read_complete_sslv2_record(&mut stream, &mut buffer),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => {
                let response = &buffer[..n];
                sslv2::analyze_response(response)
            }
            // A clean close right after the SSLv2 CLIENT-HELLO is a refusal:
            // an SSLv2 server would answer with SERVER-HELLO. This matches
            // the protocol phase's SSLv2 probe.
            Ok(Ok(_)) => Ok(Sslv2Status::NotSupported),
            // A reset goes to the reset handling of `test_sslv2_addr`.
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                Err(error.into())
            }
            Ok(Err(_)) | Err(_) => {
                // Other read errors or timeout
                Ok(Sslv2Status::Inconclusive)
            }
        }
    }

    /// Test for SSLv2 export ciphers (makes DROWN easier to exploit)
    async fn test_sslv2_export_ciphers(&self) -> Result<Sslv2Status> {
        self.test_sslv2_export_ciphers_addr(self.probe_addr()?)
            .await
    }

    async fn test_sslv2_export_ciphers_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<Sslv2Status> {
        let mut stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(Sslv2Status::Inconclusive),
        };

        // Send SSLv2 ClientHello with export ciphers only
        let client_hello = sslv2::export_client_hello();
        stream.write_all(&client_hello).await?;

        // Read the full SSLv2 response record so fragmented headers do not get
        // misclassified as truncation.
        let mut buffer = read_io::record_buffer();
        match timeout(
            Duration::from_secs(3),
            read_io::read_complete_sslv2_record(&mut stream, &mut buffer),
        )
        .await
        {
            Ok(Ok(n)) if n >= 2 => {
                let response = &buffer[..n];
                match sslv2::analyze_response(response)? {
                    // Only the cipher specs the SERVER-HELLO lists settle the
                    // export ciphers: none listed (OpenSSL with SSLv2 ciphers
                    // disabled) enables none of them.
                    Sslv2Status::Confirmed => Ok(sslv2::export_cipher_status(response)),
                    status => Ok(status),
                }
            }
            _ => Ok(Sslv2Status::Inconclusive),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::localhost_target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    fn byte_at(data: &[u8], offset: usize) -> Option<u8> {
        data.get(offset).copied()
    }

    fn sslv2_header_len(data: &[u8]) -> usize {
        let first = data
            .first()
            .copied()
            .expect("test SSLv2 header should contain first byte");
        let second = data
            .get(1)
            .copied()
            .expect("test SSLv2 header should contain second byte");
        ((first as usize & 0x7f) << 8) | second as usize
    }

    #[test]
    fn test_sslv2_status_is_vulnerable() {
        // Only an accepted SSLv2 handshake (Confirmed) is a usable DROWN oracle.
        assert!(Sslv2Status::Confirmed.is_vulnerable());
        // Probable = the server spoke SSLv2 but rejected our probe (e.g. an SSLv2
        // Error record) — not a confirmed oracle, must not be a vulnerable verdict.
        assert!(!Sslv2Status::Probable.is_vulnerable());
        assert!(!Sslv2Status::Suspicious.is_vulnerable());
        assert!(!Sslv2Status::NotSupported.is_vulnerable());
        assert!(!Sslv2Status::Inconclusive.is_vulnerable());
    }

    #[test]
    fn test_detailed_status_omits_inconclusive() {
        assert_eq!(Sslv2Status::Inconclusive.detailed(), None);
        assert_eq!(
            Sslv2Status::NotSupported.detailed(),
            Some(Sslv2Status::NotSupported)
        );
        assert_eq!(
            Sslv2Status::Confirmed.detailed(),
            Some(Sslv2Status::Confirmed)
        );
    }

    #[test]
    fn test_analyze_sslv2_responses() {
        for (case, response, expected) in [
            ("server hello", sslv2_response(0x04), Sslv2Status::Confirmed),
            (
                "three byte header",
                vec![0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00],
                Sslv2Status::Confirmed,
            ),
            ("error", sslv2_response(0x00), Sslv2Status::Probable),
            (
                "client error from server",
                sslv2_response(0x02),
                Sslv2Status::Suspicious,
            ),
            (
                "client hello from server",
                sslv2_response(0x03),
                Sslv2Status::Suspicious,
            ),
            ("server verify", sslv2_response(0x05), Sslv2Status::Probable),
            (
                "client finished from server",
                sslv2_response(0x08),
                Sslv2Status::Suspicious,
            ),
            ("unknown", sslv2_response(0xff), Sslv2Status::Suspicious),
            (
                "empty record",
                vec![0x80, 0x00, 0x04],
                Sslv2Status::Suspicious,
            ),
            (
                "truncated record",
                vec![0x80, 0x04, 0x04],
                Sslv2Status::Suspicious,
            ),
            (
                "tls record",
                vec![0x16, 0x03, 0x01],
                Sslv2Status::NotSupported,
            ),
            ("truncated", vec![0x80], Sslv2Status::Inconclusive),
        ] {
            assert_eq!(
                sslv2::analyze_response(&response).expect(case),
                expected,
                "{case}"
            );
        }
    }

    fn sslv2_response(message_type: u8) -> Vec<u8> {
        let mut response = vec![0x80, 0x40, message_type];
        response.extend(vec![0u8; 63]);
        response
    }

    fn sslv2_server_hello_response() -> Vec<u8> {
        sslv2_response(0x04)
    }

    /// SSLv2 SERVER-HELLO listing `cipher_specs` (no certificate).
    fn sslv2_server_hello_with_ciphers(cipher_specs: &[u8]) -> Vec<u8> {
        let mut message = vec![0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00];
        message.extend((cipher_specs.len() as u16).to_be_bytes());
        message.extend([0x00, 0x10]);
        message.extend_from_slice(cipher_specs);
        message.extend([0xab; 16]);
        let mut record = vec![0x80 | (message.len() >> 8) as u8, message.len() as u8];
        record.extend(message);
        record
    }

    async fn spawn_two_phase_server(responses: [Vec<u8>; 2]) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            for response in responses {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 128];
                let n = socket.read(&mut buf).await.expect("read client hello");
                assert!(n > 0, "client hello should be sent");
                socket.write_all(&response).await.expect("write response");
            }
        });
        (port, server)
    }

    /// OpenSSL < 1.0.2f with SSLv2 ciphers disabled answers SSLv2 with a
    /// SERVER-HELLO listing no cipher (still DROWN-exploitable through
    /// CVE-2015-3197), which used to be reported as "export ciphers enabled".
    #[tokio::test]
    async fn test_server_hello_without_ciphers_does_not_claim_export_ciphers() {
        let hello = sslv2_server_hello_with_ciphers(&[]);
        let (port, server) = spawn_two_phase_server([hello.clone(), hello]).await;

        let result = DrownTester::new(localhost_target(port))
            .test()
            .await
            .expect("SSLv2 probes should complete");
        server.await.expect("two-phase server");

        assert!(result.vulnerable);
        assert!(!result.sslv2_export_ciphers);
        assert_eq!(result.sslv2_export_status, Some(Sslv2Status::NotSupported));
        assert!(!result.details.contains("export"), "{}", result.details);
    }

    #[tokio::test]
    async fn test_server_hello_listing_an_export_cipher_confirms_export_ciphers() {
        let (port, server) = spawn_two_phase_server([
            sslv2_server_hello_with_ciphers(&[0x07, 0x00, 0xc0]),
            sslv2_server_hello_with_ciphers(&[0x02, 0x00, 0x80]),
        ])
        .await;

        let result = DrownTester::new(localhost_target(port))
            .test()
            .await
            .expect("SSLv2 probes should complete");
        server.await.expect("two-phase server");

        assert!(result.sslv2_export_ciphers);
        assert!(result.details.contains("export ciphers enabled"));
    }

    /// A server answering the export-only CLIENT-HELLO with a SERVER-HELLO
    /// that lists only DES-CBC3-MD5, which was not offered, has not shown
    /// that it enables an export cipher.
    #[tokio::test]
    async fn test_server_hello_listing_only_unoffered_ciphers_leaves_export_inconclusive() {
        let hello = sslv2_server_hello_with_ciphers(&[0x07, 0x00, 0xc0]);
        let (port, server) = spawn_two_phase_server([hello.clone(), hello]).await;

        let result = DrownTester::new(localhost_target(port))
            .test()
            .await
            .expect("SSLv2 probes should complete");
        server.await.expect("two-phase server");

        assert!(result.vulnerable);
        assert!(!result.sslv2_export_ciphers);
        assert_eq!(result.sslv2_export_status, None);
        assert!(
            !result.details.contains("export ciphers enabled"),
            "{}",
            result.details
        );
    }

    /// An SSLv2 server that answers the export-only CLIENT-HELLO with an
    /// SSLv2 ERROR (NO-CIPHER) enables no export cipher.
    #[tokio::test]
    async fn test_sslv2_error_to_export_hello_reports_no_export_ciphers() {
        let (port, server) =
            spawn_two_phase_server([sslv2_server_hello_response(), sslv2_response(0x00)]).await;

        let result = DrownTester::new(localhost_target(port))
            .test()
            .await
            .expect("SSLv2 probes should complete");
        server.await.expect("two-phase server");

        assert!(result.vulnerable);
        assert!(!result.sslv2_export_ciphers);
        assert_eq!(result.sslv2_export_status, Some(Sslv2Status::Probable));
        assert!(
            !result.details.contains("export ciphers enabled"),
            "{}",
            result.details
        );
    }

    async fn spawn_sslv2_response_server(response: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("local addr").port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 128];
            let _ = socket.read(&mut buf).await.expect("read client hello");
            socket.write_all(&response).await.expect("write response");
        });

        (port, server)
    }

    async fn spawn_fragmented_sslv2_response_server(
        response: Vec<u8>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("local addr").port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 128];
            let _ = socket.read(&mut buf).await.expect("read client hello");
            let _ = socket.write_all(&response[..1]).await;
            sleep(Duration::from_millis(50)).await;
            let _ = socket.write_all(&response[1..]).await;
        });

        (port, server)
    }

    #[tokio::test]
    async fn test_sslv2_closed_or_reset_connection_is_not_supported() {
        for reset in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
            let port = listener.local_addr().expect("local addr").port();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 128];
                let _ = socket.read(&mut buf).await.expect("read client hello");
                if reset {
                    // SO_LINGER 0 turns the close into a TCP RST.
                    socket2::SockRef::from(&socket)
                        .set_linger(Some(Duration::ZERO))
                        .expect("linger");
                }
            });

            let result = DrownTester::new(localhost_target(port))
                .test()
                .await
                .unwrap();
            server.await.expect("server task");

            assert!(!result.vulnerable, "reset={reset}: {result:?}");
            assert_eq!(
                result.sslv2_status,
                Some(Sslv2Status::NotSupported),
                "reset={reset}: {result:?}"
            );
        }
    }

    /// Regression: an SSLv2 hello a throttling backend (one whose resets
    /// were shown to be its connection limiter's) still reset after its
    /// runs read as "SSLv2 not supported", although the limiter, not the
    /// server, sent the reset; Heartbleed, JARM and client simulation leave
    /// such a probe without a verdict.
    #[tokio::test]
    async fn test_sslv2_reset_kept_by_a_throttling_backend_is_inconclusive() {
        let (addr, _resets) = crate::utils::test_support::spawn_reset_limiter(
            std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            0,
            Duration::from_secs(60),
        )
        .await;
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.set_verdict(crate::utils::backend_pacer::ResetVerdict::Throttling);
        let result = DrownTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        assert!(!result.vulnerable, "{result:?}");
        assert_eq!(result.sslv2_status, None, "{result:?}");
        assert!(result.details.contains("inconclusive"), "{result:?}");
    }

    #[tokio::test]
    async fn test_sslv2_short_responses_are_inconclusive() {
        for (case, response) in [("one byte", Some(vec![0x80]))] {
            let (port, server) = spawn_sslv2_response_server(response.expect("response")).await;

            let result = DrownTester::new(localhost_target(port))
                .test()
                .await
                .unwrap();
            server.await.expect("server task");

            assert!(!result.vulnerable, "{case}: {result:?}");
            assert!(!result.sslv2_supported, "{case}: {result:?}");
            assert_eq!(result.sslv2_status, None, "{case}");
            assert!(
                result.details.contains("inconclusive"),
                "{case}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_sslv2_read_timeout_without_response_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.expect("accept");
            sleep(Duration::from_secs(4)).await;
        });

        let result = DrownTester::new(localhost_target(port))
            .test_sslv2()
            .await
            .expect("a response timeout should be classified");
        server.await.expect("timeout server");

        assert_eq!(result, Sslv2Status::Inconclusive);
    }

    #[tokio::test]
    async fn test_sslv2_reads_fragmented_response_record() {
        let (port, server) =
            spawn_fragmented_sslv2_response_server(sslv2_server_hello_response()).await;

        let target = localhost_target(port);

        let result = DrownTester::new(target)
            .test_sslv2()
            .await
            .expect("sslv2 probe should not error");
        server.await.expect("server task");

        assert_eq!(result, Sslv2Status::Confirmed);
    }

    #[tokio::test]
    async fn test_export_cipher_probe_treats_short_response_and_refusal_as_inconclusive() {
        let (port, server) = spawn_sslv2_response_server(vec![0x80]).await;
        let short_response = DrownTester::new(localhost_target(port))
            .test_sslv2_export_ciphers()
            .await
            .expect("a short SSLv2 export response should be classified");
        server.await.expect("short-response server");
        assert_eq!(short_response, Sslv2Status::Inconclusive);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        drop(listener);

        let refused_connection = DrownTester::new(localhost_target(port))
            .test_sslv2_export_ciphers()
            .await
            .expect("a refused SSLv2 export connection should be classified");
        assert_eq!(refused_connection, Sslv2Status::Inconclusive);
    }

    /// An SSLv2 server whose only enabled kind is EXP-RC4-MD5 answers a
    /// CLIENT-HELLO without it with an SSLv2 ERROR (NO-CIPHER), which is no
    /// DROWN confirmation; the detection probe must offer every kind.
    #[tokio::test]
    async fn test_sslv2_detects_server_limited_to_export_rc4() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut hello = [0u8; 256];
            let n = socket.read(&mut hello).await.expect("CLIENT-HELLO");
            let specs_len = usize::from(u16::from_be_bytes([hello[5], hello[6]]));
            let offers_exp_rc4 = hello[11..11 + specs_len]
                .chunks(3)
                .any(|kind| kind == [0x02, 0x00, 0x80]);
            assert!(n > 11 + specs_len);
            let reply = if offers_exp_rc4 {
                sslv2_server_hello_response()
            } else {
                // SSLv2 ERROR, NO-CIPHER (0x0001)
                vec![0x80, 0x03, 0x00, 0x00, 0x01]
            };
            socket.write_all(&reply).await.expect("reply");
        });

        let result = DrownTester::new(localhost_target(port))
            .test_sslv2()
            .await
            .expect("sslv2 probe should not error");
        server.await.expect("server task");

        assert_eq!(result, Sslv2Status::Confirmed);
    }

    #[tokio::test]
    async fn test_sslv2_reads_large_response_record() {
        let record_len = 5000usize;
        let mut response = vec![0x80 | ((record_len >> 8) as u8), record_len as u8, 0x04];
        response.extend(vec![0u8; record_len - 1]);
        let (port, server) = spawn_sslv2_response_server(response).await;

        let target = localhost_target(port);

        let result = DrownTester::new(target)
            .test_sslv2()
            .await
            .expect("sslv2 probe should not error");
        server.await.expect("server task");

        assert_eq!(result, Sslv2Status::Confirmed);
    }

    #[test]
    fn test_sslv2_client_hello() {
        let hello = sslv2::client_hello();

        assert!(hello.len() > 40);
        assert_eq!(byte_at(&hello, 0), Some(0x80)); // SSLv2 record
        assert_eq!(byte_at(&hello, 2), Some(0x01)); // CLIENT-HELLO
        assert_eq!(byte_at(&hello, 3), Some(0x00)); // SSL 2.0 version
        assert_eq!(byte_at(&hello, 4), Some(0x02));
    }

    #[test]
    fn test_sslv2_export_client_hello() {
        let hello = sslv2::export_client_hello();

        assert!(hello.len() > 30);
        assert_eq!(byte_at(&hello, 0), Some(0x80));
        assert_eq!(byte_at(&hello, 2), Some(0x01));
        assert_eq!(byte_at(&hello, 3), Some(0x00));
        assert_eq!(byte_at(&hello, 4), Some(0x02));
        assert_eq!(byte_at(&hello, 6), Some(0x06)); // cipher specs length low byte
    }

    #[test]
    fn test_sslv2_export_client_hello_cipher_length_matches_payload() {
        let hello = sslv2::export_client_hello();
        let cipher_specs_len =
            ((byte_at(&hello, 5).unwrap() as usize) << 8) | byte_at(&hello, 6).unwrap() as usize;

        // Header(2) + fixed ClientHello fields(9) + cipher specs + challenge(16)
        let actual_cipher_specs_len = hello.len() - 2 - 9 - 16;
        assert_eq!(cipher_specs_len, actual_cipher_specs_len);
    }

    #[test]
    fn test_sslv2_client_hello_lengths_match_header() {
        for hello in [sslv2::client_hello(), sslv2::export_client_hello()] {
            let len = sslv2_header_len(&hello);
            assert_eq!(hello.len(), len + 2);
        }
    }
}

#[cfg(test)]
mod production_coverage_tests {
    use super::DrownTester;
    use crate::utils::network::Target;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn public_probe_reads_sslv2_records_from_a_loopback_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            // SERVER-HELLO listing one cipher spec (RC4_128_EXPORT40).
            let mut response = vec![0x80, 0x40, 0x04, 0, 1, 0, 2, 0, 0, 0, 3, 0, 0];
            response.extend([0x02, 0x00, 0x80]);
            response.resize(66, 0);
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("probe should connect");
                let mut client_hello = [0; 128];
                let length = socket
                    .read(&mut client_hello)
                    .await
                    .expect("client hello should arrive");
                assert!(length > 0);
                socket
                    .write_all(&response)
                    .await
                    .expect("SSLv2 response should send");
            }
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");

        let result = DrownTester::new(target)
            .test()
            .await
            .expect("loopback SSLv2 probes should complete");
        server
            .await
            .expect("test server should complete both probes");

        assert!(result.vulnerable);
        assert!(result.sslv2_supported);
        assert!(result.sslv2_export_ciphers);
    }
}
