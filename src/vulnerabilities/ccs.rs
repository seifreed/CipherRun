// CCS Injection (ChangeCipherSpec Injection) Vulnerability Test
// CVE-2014-0224
//
// CCS Injection allows an attacker to force the use of weak cryptographic material
// by injecting a ChangeCipherSpec message early in the handshake process.

use crate::Result;
use crate::constants::{
    BUFFER_SIZE_MAX_WITH_OVERHEAD, CONTENT_TYPE_ALERT, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, TLS_HANDSHAKE_TIMEOUT,
};
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

mod client_hello;
mod read_io;
mod record_analysis;
mod result;

pub use result::{CcsTestResult, TestStatus};

/// CCS Injection vulnerability tester
pub struct CcsInjectionTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
}

impl CcsInjectionTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before the CCS probe.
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

    /// Test for CCS Injection vulnerability
    pub async fn test(&self) -> Result<CcsTestResult> {
        Ok(CcsTestResult::from_status(self.test_ccs_injection().await?))
    }

    /// Test CCS injection by sending early ChangeCipherSpec
    async fn test_ccs_injection(&self) -> Result<TestStatus> {
        self.test_ccs_injection_addr(self.probe_addr()?).await
    }

    async fn test_ccs_injection_addr(&self, addr: std::net::SocketAddr) -> Result<TestStatus> {
        let hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        match crate::utils::network::connect_with_starttls(
            addr,
            TLS_HANDSHAKE_TIMEOUT,
            self.starttls,
            &hostname,
            self.starttls_server_mode,
        )
        .await
        {
            Ok(mut stream) => {
                // Send TLS ClientHello
                let client_hello = client_hello::broad_tls12(self.sni().as_deref())?;
                stream.write_all(&client_hello).await?;

                // Read ServerHello
                let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
                let n = match timeout(
                    Duration::from_secs(3),
                    read_io::read_server_hello_record(&mut stream, &mut buffer),
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "vulnerability.ccs.server_hello.read_failed", error_type = "TlsError", error_code = e.observability_code(), "CCS ServerHello read failed");
                        return Ok(TestStatus::HandshakeFailed);
                    }
                    Err(_) => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "vulnerability.ccs.server_hello.read_failed", error_type = "Timeout", error_code = "timeout", "CCS ServerHello read timed out");
                        return Ok(TestStatus::HandshakeFailed);
                    }
                };

                if crate::protocols::tls_record::is_protocol_version_alert(&buffer[..n]) {
                    return Ok(TestStatus::ProtocolRefused);
                }
                // Without a ServerHello no handshake is in progress, so the
                // premature CCS proves nothing either way.
                let Some(server_hello) = buffer.get(..n).filter(|record| {
                    record.first() == Some(&CONTENT_TYPE_HANDSHAKE) && record.get(5) == Some(&0x02)
                }) else {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.ccs.server_hello.unexpected", record_type = buffer.first().copied(), "CCS probe got no ServerHello");
                    return Ok(TestStatus::HandshakeFailed);
                };

                // Send a premature ChangeCipherSpec (before key exchange) in a
                // record of the negotiated version: the ServerHello's.
                let ccs = vec![
                    CONTENT_TYPE_CHANGE_CIPHER_SPEC, // 0x14
                    server_hello[1],
                    server_hello[2],
                    0x00,
                    0x01, // Length: 1 byte
                    0x01, // CCS message
                ];
                stream.write_all(&ccs).await?;
                // A patched server answers the premature CCS with an
                // unexpected_message alert at once. A vulnerable one accepts it
                // silently and switches to keys derived from an empty master
                // secret; a second CCS then fails decryption (bad_record_mac),
                // which is the definitive signal (same method as testssl.sh).
                let mut second_ccs_sent = false;

                // Read responses after sending premature CCS.
                // The server may still be sending handshake messages
                // (Certificate, ServerKeyExchange, ServerHelloDone) as part of the
                // original handshake -- these are NOT responses to our CCS.
                // We loop to consume all handshake continuation messages before
                // evaluating the actual CCS/Alert response.
                // Allow up to 15 handshake messages for complex handshakes (Certificate,
                // CertificateStatus, ServerKeyExchange, CertificateRequest, ServerHelloDone, etc.)
                const MAX_HANDSHAKE_MESSAGES: u8 = 15;
                // V7 fix: an outer iteration cap bounds total wall time on
                // servers that dribble bytes one at a time. `reads_remaining`
                // only decrements when a FULL handshake record is consumed, so
                // an adversarial peer could otherwise loop forever by always
                // leaving the tail record incomplete.
                const MAX_TOTAL_ITERATIONS: u32 = 100;
                let mut reads_remaining: u8 = MAX_HANDSHAKE_MESSAGES;
                let mut total_iterations: u32 = 0;
                // Accumulate bytes across reads so TLS records split across multiple
                // read() calls are reassembled before parsing.
                let mut accumulated: Vec<u8> = Vec::new();
                loop {
                    total_iterations += 1;
                    if total_iterations > MAX_TOTAL_ITERATIONS {
                        #[rustfmt::skip]
                        tracing::warn!(event_name = "vulnerability.ccs.response.inconclusive", reason = "read_iteration_limit", iteration_limit = MAX_TOTAL_ITERATIONS, "CCS probe reached read iteration limit");
                        break Ok(TestStatus::Inconclusive);
                    }
                    let mut read_buf = vec![0u8; 1024];
                    match timeout(Duration::from_secs(2), stream.read(&mut read_buf)).await {
                        Ok(Ok(n)) if n > 0 => {
                            // AsyncRead guarantees that n does not exceed the provided buffer.
                            let bytes = &read_buf[..n];
                            accumulated.extend_from_slice(bytes);
                            // A single read() may return multiple concatenated TLS records.
                            // Scan all complete records; carry forward any partial tail.
                            let mut offset = 0usize;
                            let mut result: Option<TestStatus> = None;
                            while let Some(header_end) = offset
                                .checked_add(5)
                                .filter(|&end| end <= accumulated.len())
                            {
                                // The checked range is exactly five bytes, and record_len is a
                                // u16, so these accesses and the resulting sum cannot overflow.
                                let record_type = accumulated[offset];
                                let record_len = u16::from_be_bytes([
                                    accumulated[offset + 3],
                                    accumulated[offset + 4],
                                ]) as usize;
                                let record_end = header_end + record_len;
                                if record_end > accumulated.len() {
                                    // Record not yet complete — wait for more data
                                    break;
                                }

                                if record_type == CONTENT_TYPE_ALERT {
                                    result = Some(
                                        match accumulated.get(offset..).filter(|record| {
                                            record_analysis::alert_is_complete(
                                                record,
                                                5 + record_len,
                                            )
                                        }) {
                                            Some(alert) => record_analysis::classify_alert(
                                                alert[6],
                                                second_ccs_sent,
                                            ),
                                            None => TestStatus::Inconclusive,
                                        },
                                    );
                                    break;
                                } else if record_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                                    // A server CCS (session resumption, TLS 1.3
                                    // compatibility mode) does not show that ours
                                    // was accepted.
                                    result = Some(TestStatus::Inconclusive);
                                    break;
                                } else if record_type == CONTENT_TYPE_HANDSHAKE {
                                    // ServerHello(0x02), Certificate(0x0B),
                                    // ServerKeyExchange(0x0C), CertificateRequest(0x0D),
                                    // ServerHelloDone(0x0E), CertificateStatus(0x16, OCSP
                                    // stapling). Omitting CertificateStatus made
                                    // stapling servers fall through to Inconclusive
                                    // instead of a conclusive not-vulnerable verdict.
                                    if accumulated.get(offset..record_end).is_some_and(|record| {
                                        record_analysis::handshake_is_normal_continuation(
                                            record, record_len,
                                        )
                                    }) {
                                        // Normal handshake continuation — skip this record
                                        reads_remaining = reads_remaining.saturating_sub(1);
                                        if reads_remaining == 0 {
                                            #[rustfmt::skip]
                                            tracing::debug!(event_name = "vulnerability.ccs.response.inconclusive", reason = "handshake_message_limit", handshake_message_limit = MAX_HANDSHAKE_MESSAGES, "CCS probe reached handshake message limit");
                                            result = Some(TestStatus::Inconclusive);
                                            break;
                                        }
                                        offset = record_end;
                                        continue;
                                    } else {
                                        result = Some(TestStatus::Inconclusive);
                                        break;
                                    }
                                } else {
                                    result = Some(TestStatus::Inconclusive);
                                    break;
                                }
                            }

                            // Discard fully processed bytes; keep the partial record tail
                            accumulated.drain(..offset);

                            if let Some(status) = result {
                                break Ok(status);
                            }
                            // All complete records were handshake continuations; read more
                            continue;
                        }
                        Ok(Ok(_)) => {
                            // Zero bytes — connection closed, not vulnerable
                            break Ok(TestStatus::NotVulnerable);
                        }
                        Err(_) if !second_ccs_sent => {
                            // Silence after the premature CCS: send the second
                            // CCS that a server which accepted the first one
                            // cannot decrypt.
                            stream.write_all(&ccs).await?;
                            second_ccs_sent = true;
                        }
                        Ok(Err(_)) | Err(_) => {
                            // Timeout or error — inconclusive
                            break Ok(TestStatus::Inconclusive);
                        }
                    }
                }
            }
            Err(_) => {
                // Connection failed
                Ok(TestStatus::ConnectionFailed)
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::BUFFER_SIZE_DEFAULT;
    use crate::constants::{CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_CLIENT_HELLO};
    use crate::vulnerabilities::test_support::localhost_target;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::net::TcpListener as TokioTcpListener;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    async fn ccs_response_server(
        response: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await
                .expect("ServerHello should be sent");
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("premature CCS should be read");
            socket
                .write_all(response)
                .await
                .expect("CCS probe response should be sent");
        });
        (addr, server)
    }

    async fn classify_ccs_response(response: &'static [u8]) -> TestStatus {
        let (addr, server) = ccs_response_server(response).await;
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .expect("CCS probe should return a classified result");
        server.await.expect("CCS response server should complete");
        result.status
    }

    async fn ccs_fragmented_alert_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await
                .expect("ServerHello should be sent");
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("premature CCS should be read");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02])
                .await
                .expect("partial alert record should be sent");
            tokio::time::sleep(Duration::from_millis(10)).await;
            socket
                .write_all(&[0x46])
                .await
                .expect("alert record tail should be sent");
        });
        (addr, server)
    }

    /// A TLS 1.3-only server (OpenSSL `s_server -tls1_3`) answers the TLS 1.2
    /// ClientHello with a protocol_version alert.
    #[tokio::test]
    async fn tls13_only_server_is_not_vulnerable() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .await
                .expect("protocol_version alert should be sent");
        });

        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .expect("CCS probe should classify the refusal");
        server.await.expect("alert server should complete");

        assert_eq!(result.status, TestStatus::ProtocolRefused);
        assert!(!result.status.is_inconclusive());
    }

    #[test]
    fn test_client_hello_build() {
        let hello =
            client_hello::broad_tls12(Some("example.com")).expect("ClientHello should build");

        assert!(hello.len() > 40);
        assert_eq!(hello.first(), Some(&CONTENT_TYPE_HANDSHAKE)); // Handshake (0x16)
        assert_eq!(hello.get(5), Some(&HANDSHAKE_TYPE_CLIENT_HELLO)); // ClientHello (0x01)
        // client_version TLS 1.2, so TLS 1.2-only servers answer with a ServerHello.
        assert_eq!(hello.get(9..11), Some(&[0x03, 0x03][..]));
        // ECDHE-RSA AES-GCM: ECDHE/AEAD-only servers must not refuse the probe.
        let ciphers = crate::vulnerabilities::test_support::offered_cipher_suites(&hello);
        assert!(ciphers.contains(&0xc02f));
    }

    #[test]
    fn test_status_methods() {
        assert!(TestStatus::Vulnerable.is_vulnerable());
        assert!(!TestStatus::NotVulnerable.is_vulnerable());

        assert!(TestStatus::Inconclusive.is_inconclusive());
        assert!(TestStatus::ConnectionFailed.is_inconclusive());
        assert!(TestStatus::HandshakeFailed.is_inconclusive());
        assert!(!TestStatus::Vulnerable.is_inconclusive());
        assert!(!TestStatus::NotVulnerable.is_inconclusive());
    }

    #[test]
    fn test_alert_record_is_complete_rejects_trailing_bytes() {
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00];
        assert!(!record_analysis::alert_is_complete(&alert, alert.len()));
    }

    #[test]
    fn test_alert_record_rejects_short_or_inconsistent_input() {
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        assert!(!record_analysis::alert_is_complete(&alert, 6));
        assert!(!record_analysis::alert_is_complete(&alert[..4], 7));
        assert!(!record_analysis::alert_is_complete(&alert, 8));
    }

    #[test]
    fn test_handshake_continuation_rejects_empty_record() {
        let record = [CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x00];
        assert!(!record_analysis::handshake_is_normal_continuation(
            &record, 0
        ));
    }

    #[test]
    fn test_handshake_continuation_accepts_server_hello_done() {
        let record = [
            CONTENT_TYPE_HANDSHAKE,
            0x03,
            0x03,
            0x00,
            0x04,
            0x0e,
            0x00,
            0x00,
            0x00,
        ];
        assert!(record_analysis::handshake_is_normal_continuation(
            &record, 4
        ));
    }

    #[test]
    fn test_handshake_continuation_rejects_wrong_content_and_length() {
        let record = [
            CONTENT_TYPE_HANDSHAKE,
            0x03,
            0x03,
            0x00,
            0x04,
            0x0e,
            0x00,
            0x00,
            0x00,
        ];
        let mut wrong_type = record;
        wrong_type[0] = 0x15;
        let mut unknown_message = record;
        unknown_message[5] = 0xff;

        assert!(!record_analysis::handshake_is_normal_continuation(
            &wrong_type,
            4
        ));
        assert!(!record_analysis::handshake_is_normal_continuation(
            &record, 3
        ));
        assert!(!record_analysis::handshake_is_normal_continuation(
            &unknown_message,
            4
        ));
    }

    #[tokio::test]
    async fn test_read_complete_tls_record_handles_fragmented_header_and_body() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let record = [0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00];
            socket.write_all(&record[..3]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            socket.write_all(&record[3..6]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            socket.write_all(&record[6..]).await.unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buffer = vec![0u8; 32];
        let n = read_io::read_complete_tls_record(&mut stream, &mut buffer)
            .await
            .unwrap();

        assert_eq!(n, 9);
        assert_eq!(
            &buffer[..n],
            &[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_tls_record_accepts_record_above_default_buffer() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let record_len = BUFFER_SIZE_DEFAULT as u16;
            let header = [
                CONTENT_TYPE_HANDSHAKE,
                0x03,
                0x03,
                (record_len >> 8) as u8,
                record_len as u8,
            ];
            socket.write_all(&header).await.unwrap();
            socket
                .write_all(&vec![0u8; BUFFER_SIZE_DEFAULT])
                .await
                .unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let n = read_io::read_complete_tls_record(&mut stream, &mut buffer)
            .await
            .unwrap();

        assert_eq!(n, 5 + BUFFER_SIZE_DEFAULT);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_ccs_injection_inactive_target_not_vulnerable() {
        // Keep the refused connection outside the ephemeral range so parallel
        // local test servers cannot claim the port after it is released.
        let target = localhost_target(1);

        let tester = CcsInjectionTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        // Connection to inactive port should be marked as connection failed
        assert!(result.status.is_inconclusive());
        assert!(matches!(result.status, TestStatus::ConnectionFailed));
    }

    #[tokio::test]
    async fn test_ccs_injection_reports_handshake_failure_when_peer_closes() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0; 4096];
            let read = socket.read(&mut client_hello).await.unwrap();
            assert!(read > 0, "client should send its TLS ClientHello");
        });

        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(matches!(result.status, TestStatus::HandshakeFailed));
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_ccs_injection_reports_handshake_failure_when_server_hello_times_out() {
        use tracing::instrument::WithSubscriber;

        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut client_hello)
                .await
                .expect("ClientHello should be read");
            std::future::pending::<()>().await;
        });
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("a ServerHello timeout should become a test result");
        server.abort();

        assert_eq!(result.status, TestStatus::HandshakeFailed);
        assert!(!result.vulnerable);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("vulnerability.ccs.server_hello.read_failed"));
        assert!(output.contains("\"error_code\":\"timeout\""));
    }

    #[tokio::test]
    async fn test_ccs_injection_classifies_complete_alert_as_not_vulnerable() {
        let (addr, server) = ccs_response_server(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]).await;
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(matches!(result.status, TestStatus::NotVulnerable));
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_ccs_injection_server_ccs_is_not_proof_of_acceptance() {
        // Servers send their own CCS when resuming a session or in TLS 1.3
        // compatibility mode; it says nothing about the injected one.
        let (addr, server) = ccs_response_server(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]).await;
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(result.status, TestStatus::Inconclusive);
        assert!(!result.vulnerable);
    }

    /// Server that accepts the premature CCS silently (OpenSSL < 1.0.1h) and
    /// answers the next CCS, which it cannot decrypt, with `second_answer`.
    async fn ccs_second_answer_server(
        second_answer: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await
                .expect("ServerHello should be sent");
            let first = read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("premature CCS should be read");
            let first_ccs = buffer[..first].to_vec();
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("second CCS should be read");
            socket
                .write_all(second_answer)
                .await
                .expect("answer to the second CCS should be sent");
            first_ccs
        });
        (addr, server)
    }

    #[tokio::test]
    async fn test_ccs_injection_detects_silently_accepted_ccs_by_bad_record_mac() {
        let (addr, server) =
            ccs_second_answer_server(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x14]).await;
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        let first_ccs = server.await.unwrap();

        assert_eq!(result.status, TestStatus::Vulnerable);
        assert!(result.vulnerable);
        // The CCS record carries the version the ServerHello negotiated.
        assert_eq!(first_ccs, [0x14, 0x03, 0x01, 0x00, 0x01, 0x01]);
    }

    #[tokio::test]
    async fn test_ccs_injection_unexpected_message_to_second_ccs_is_not_vulnerable() {
        let (addr, server) =
            ccs_second_answer_server(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x0a]).await;
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(result.status, TestStatus::NotVulnerable);
    }

    #[tokio::test]
    async fn test_ccs_injection_without_server_hello_is_handshake_failure() {
        // e.g. a handshake_failure alert: no handshake ran, so the CCS answer
        // proves nothing (it used to be reported as not vulnerable).
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .expect("alert should be sent");
        });
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(result.status, TestStatus::HandshakeFailed);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_ccs_injection_marks_alert_with_trailing_bytes_inconclusive() {
        let status = classify_ccs_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00]).await;

        assert_eq!(status, TestStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_ccs_injection_marks_unknown_handshake_message_inconclusive() {
        let status =
            classify_ccs_response(&[0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0x00, 0x00, 0x00]).await;

        assert_eq!(status, TestStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_ccs_injection_marks_unknown_record_type_inconclusive() {
        let status = classify_ccs_response(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]).await;

        assert_eq!(status, TestStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_ccs_injection_continues_after_normal_handshake_then_peer_close() {
        let status =
            classify_ccs_response(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]).await;

        assert_eq!(status, TestStatus::NotVulnerable);
    }

    #[tokio::test]
    async fn test_ccs_injection_classifies_post_ccs_read_timeout_as_inconclusive() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await
                .expect("ServerHello should be sent");
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("premature CCS should be read");
            std::future::pending::<()>().await;
        });

        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .expect("CCS probe should return an inconclusive result");
        server.abort();

        assert_eq!(result.status, TestStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_ccs_injection_reassembles_fragmented_alert_record() {
        let (addr, server) = ccs_fragmented_alert_server().await;
        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(matches!(result.status, TestStatus::NotVulnerable));
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_ccs_injection_handshake_limit_is_inconclusive() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await
                .unwrap();
            let record = [0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00];
            for _ in 0..16 {
                socket.write_all(&record).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let target = localhost_target(addr.port());

        let tester = CcsInjectionTester::new(target);
        let result = tester.test().await.unwrap();
        server.await.unwrap();

        assert!(result.status.is_inconclusive(), "{result:?}");
        assert!(!result.vulnerable);
        assert!(matches!(result.status, TestStatus::Inconclusive));
    }

    #[tokio::test]
    async fn test_ccs_injection_stops_after_total_read_iteration_limit() {
        use tracing::instrument::WithSubscriber;

        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let mut buffer = vec![0; BUFFER_SIZE_MAX_WITH_OVERHEAD];
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("ClientHello should be read");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                .await
                .expect("ServerHello should be sent");
            read_io::read_complete_tls_record(&mut socket, &mut buffer)
                .await
                .expect("premature CCS should be read");

            for _ in 0..101 {
                socket
                    .write_all(&[CONTENT_TYPE_HANDSHAKE])
                    .await
                    .expect("partial record byte should be sent");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        let result = CcsInjectionTester::new(localhost_target(addr.port()))
            .test()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("iteration-limited probe should return a test result");
        server.await.unwrap();

        assert_eq!(result.status, TestStatus::Inconclusive);
        assert!(!result.vulnerable);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("vulnerability.ccs.response.inconclusive"));
        assert!(output.contains("read_iteration_limit"));
    }
}
