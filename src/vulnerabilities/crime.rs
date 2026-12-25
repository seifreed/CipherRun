// CRIME (Compression Ratio Info-leak Made Easy) Vulnerability Test
// CVE-2012-4929
//
// CRIME exploits TLS/SSL compression to extract secrets (like session cookies)
// by observing changes in compression ratios when injecting known data.

use crate::Result;
use crate::constants::{BUFFER_SIZE_MAX_WITH_OVERHEAD, TLS_HANDSHAKE_TIMEOUT};
use crate::utils::network::Target;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

mod client_hello;
mod outcome;
mod read_io;
mod server_hello;

use outcome::CompressionProbeStatus;
pub use outcome::CrimeTestResult;

/// CRIME vulnerability tester
pub struct CrimeTester<'a> {
    target: &'a Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
}

impl<'a> CrimeTester<'a> {
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before each CRIME probe.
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

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(self.target)
    }

    fn sni(&self) -> Option<String> {
        crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        )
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
            self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    /// Test for CRIME vulnerability
    pub async fn test(&self) -> Result<CrimeTestResult> {
        let tls_compression = self.test_tls_compression().await?;
        let spdy_compression = self.test_spdy_compression().await?;

        Ok(CrimeTestResult::from_probe_statuses(
            tls_compression,
            spdy_compression,
        ))
    }

    /// Test if TLS compression is enabled
    ///
    /// Checks whether TLS-level compression (DEFLATE) was negotiated.
    /// Modern OpenSSL disables compression by default due to CRIME vulnerability.
    /// This test attempts to negotiate compression and checks if it was enabled.
    async fn test_tls_compression(&self) -> Result<CompressionProbeStatus> {
        self.test_tls_compression_addr(self.probe_addr()?).await
    }

    async fn test_tls_compression_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<CompressionProbeStatus> {
        // Modern OpenSSL (1.1.0+) disables compression by default.
        // OpenSSL 3.x removes it entirely. Most servers will have compression disabled.
        //
        // For legacy systems, we attempt to detect compression via the handshake.
        // We send a ClientHello offering DEFLATE compression and check if the
        // server accepts it by looking at the compression method in ServerHello.
        let client_hello = client_hello::with_compression(self.sni().as_deref())?;
        Ok(
            match self
                .exchange(addr, &client_hello, "tls_compression")
                .await?
            {
                Some(response) if refuses_tls12_and_lower(&response) => {
                    CompressionProbeStatus::Disabled
                }
                Some(response) if response.len() > 11 => {
                    server_hello::tls_compression_status(&response)
                }
                _ => CompressionProbeStatus::Inconclusive,
            },
        )
    }

    /// Send `client_hello` and read the server's first record; `None` when no
    /// usable answer came. A hello that got no byte within the read timeout is
    /// sent once more on a new connection: a server that serves one
    /// connection at a time (OpenSSL `s_server`, embedded devices) leaves it
    /// queued in the listen backlog while the other vulnerability tests hold
    /// their connections, so one silent read does not show that it will not
    /// answer, while a server silent twice stays inconclusive.
    async fn exchange(
        &self,
        addr: std::net::SocketAddr,
        client_hello: &[u8],
        probe: &'static str,
    ) -> Result<Option<Vec<u8>>> {
        match self.exchange_once(addr, client_hello).await? {
            Exchange::Unanswered => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "crime.probe.unanswered", probe, outcome = "retry", "CRIME probe hello got no answer; sending it once more");
                match self.exchange_once(addr, client_hello).await? {
                    Exchange::Answered(response) => Ok(Some(response)),
                    Exchange::Unanswered | Exchange::Failed => Ok(None),
                }
            }
            Exchange::Answered(response) => Ok(Some(response)),
            Exchange::Failed => Ok(None),
        }
    }

    async fn exchange_once(
        &self,
        addr: std::net::SocketAddr,
        client_hello: &[u8],
    ) -> Result<Exchange> {
        let mut stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(Exchange::Failed),
        };
        stream.write_all(client_hello).await?;

        // Read the full ServerHello record so a fragmented response is not
        // misclassified as inconclusive. Each read waits up to 3 s; the whole
        // record is bounded by the handshake timeout.
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        Ok(
            match timeout(
                TLS_HANDSHAKE_TIMEOUT,
                read_io::complete_tls_record(&mut stream, &mut buffer),
            )
            .await
            {
                Ok(Ok(n)) => {
                    buffer.truncate(n);
                    Exchange::Answered(buffer)
                }
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
                    Exchange::Unanswered
                }
                Ok(Err(_)) | Err(_) => Exchange::Failed,
            },
        )
    }

    /// Test if SPDY compression is enabled
    ///
    /// SPDY uses header compression (DEFLATE-based) which is vulnerable to CRIME.
    /// HTTP/2 uses HPACK which is specifically designed to resist CRIME-style attacks,
    /// so HTTP/2 is NOT flagged as vulnerable.
    ///
    /// Detection approach: Parse the ServerHello extensions to find NPN (0x3374),
    /// then check if any negotiated protocol is SPDY (not h2/HTTP2).
    async fn test_spdy_compression(&self) -> Result<CompressionProbeStatus> {
        self.test_spdy_compression_addr(self.probe_addr()?).await
    }

    async fn test_spdy_compression_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<CompressionProbeStatus> {
        // Send ClientHello with NPN extension advertising SPDY support
        let client_hello = client_hello::with_npn(self.sni().as_deref())?;
        Ok(match self.exchange(addr, &client_hello, "spdy").await? {
            Some(response) if refuses_tls12_and_lower(&response) => {
                CompressionProbeStatus::Disabled
            }
            Some(response) if response.len() > 43 => {
                server_hello::spdy_compression_status(&response)
            }
            _ => CompressionProbeStatus::Inconclusive,
        })
    }
}

/// What one probe connection got back.
enum Exchange {
    /// The server's first record (possibly empty: closed without an answer).
    Answered(Vec<u8>),
    /// No byte within the read timeout.
    Unanswered,
    /// Connect, STARTTLS or read failure.
    Failed,
}

/// A protocol_version alert to the TLS 1.2 hello: the server speaks only
/// TLS 1.3, which has no compression (RFC 8446 section 4.1.2) and no NPN, so
/// neither CRIME channel exists (testssl.sh: "TLS 1.3 only server").
fn refuses_tls12_and_lower(response: &[u8]) -> bool {
    crate::protocols::tls_record::is_protocol_version_alert(response)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{BUFFER_SIZE_DEFAULT, CONTENT_TYPE_HANDSHAKE};
    use crate::vulnerabilities::test_support::{localhost_target, write_u16_at, write_u24_at};
    use std::io::ErrorKind;
    use std::net::TcpListener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, sleep};

    fn crime_tester(target: &Target) -> CrimeTester<'_> {
        CrimeTester::new(target)
    }

    fn server_hello(compression: u8) -> Vec<u8> {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        response.extend_from_slice(&[0xAA; 32]);
        response.push(0x00);
        response.extend_from_slice(&[0x00, 0x9c]);
        response.push(compression);
        response.extend_from_slice(&[0x00, 0x00]);
        response
    }

    fn finish_server_hello(response: &mut [u8]) {
        let rec_len = (response.len() - 5) as u16;
        write_u16_at(response, 3, rec_len);
        let hs_len = response.len() - 9;
        write_u24_at(response, 6, hs_len);
    }

    async fn spawn_tls_response_server(response: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(&response).await.unwrap();
        });

        (port, server)
    }

    async fn spawn_closed_tls_server() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
        });

        (port, server)
    }

    async fn spdy_status_for_response(response: Vec<u8>) -> CompressionProbeStatus {
        let (port, server) = spawn_tls_response_server(response).await;
        let target = localhost_target(port);
        let status = crime_tester(&target)
            .test_spdy_compression()
            .await
            .expect("probe should return a status");
        server.await.unwrap();
        status
    }

    /// A TLS 1.3-only server (OpenSSL `s_server -tls1_3`) answers both TLS 1.2
    /// probe hellos with a protocol_version alert.
    #[tokio::test]
    async fn tls13_only_server_is_not_vulnerable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await.unwrap();
                socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                    .await
                    .unwrap();
            }
        });
        let target = localhost_target(port);

        let result = crime_tester(&target).test().await.unwrap();
        server.await.unwrap();

        assert!(!result.vulnerable && !result.inconclusive, "{result:?}");
    }

    #[tokio::test]
    async fn test_read_complete_tls_record_accepts_record_above_default_buffer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let record_len = BUFFER_SIZE_DEFAULT as u16;
            let header = [
                CONTENT_TYPE_HANDSHAKE,
                0x03,
                0x03,
                (record_len >> 8) as u8,
                record_len as u8,
            ];
            socket.write_all(&header).await.expect("write header");
            socket
                .write_all(&vec![0u8; BUFFER_SIZE_DEFAULT])
                .await
                .expect("write body");
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let n = read_io::complete_tls_record(&mut stream, &mut buffer)
            .await
            .expect("record should read");

        assert_eq!(n, 5 + BUFFER_SIZE_DEFAULT);
        server.await.expect("server should finish");
    }

    #[tokio::test]
    async fn test_read_complete_tls_record_rejects_oversized_record_for_buffer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            socket
                .write_all(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x20])
                .await
                .expect("write header");
            socket.write_all(&[0u8; 8]).await.expect("write body");
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let mut buffer = [0u8; 16];
        let err = read_io::complete_tls_record(&mut stream, &mut buffer)
            .await
            .expect_err("oversized record should fail");

        assert_eq!(err.kind(), ErrorKind::InvalidData);
        server.await.expect("server should finish");
    }

    #[test]
    fn test_client_hello_with_npn() {
        let hello = client_hello::with_npn(None).expect("ClientHello should build");

        assert!(hello.len() > 50);
        assert_eq!(hello.first(), Some(&0x16)); // Handshake
        assert_eq!(hello.get(5), Some(&0x01)); // ClientHello

        // Check for compression methods (DEFLATE = 0x01)
        let has_deflate = hello.windows(2).any(|w| w == [0x02, 0x01]);
        assert!(has_deflate);
        assert!(hello.windows(2).any(|w| w == [0x33, 0x74]));
    }

    #[tokio::test]
    async fn test_spdy_probe_rejects_truncated_npn_extension() {
        let mut response = server_hello(0x00);
        let ext_len_pos = response.len() - 2;
        response.extend_from_slice(&[0x33, 0x74, 0x00, 0x02]); // NPN ext header
        response.push(0x01); // truncated protocol list
        write_u16_at(&mut response, ext_len_pos, 6); // claims 6 bytes of extensions
        finish_server_hello(&mut response);

        let status = spdy_status_for_response(response).await;
        assert_eq!(status, CompressionProbeStatus::Inconclusive);
    }

    /// Regression: a server that serves one connection at a time (OpenSSL
    /// `s_server`) left the probe hello queued in its backlog while other
    /// vulnerability tests held their connections, and the single 3 s read
    /// made CRIME inconclusive. An unanswered hello is sent once more.
    #[tokio::test]
    async fn an_unanswered_hello_is_sent_once_more() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // First connection: read the hello and never answer.
            let (mut queued, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = queued.read(&mut buf).await.unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read(&mut buf).await.unwrap();
            let mut response = server_hello(0x00);
            finish_server_hello(&mut response);
            socket.write_all(&response).await.unwrap();
            drop(queued);
        });
        let target = localhost_target(port);

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let status = crime_tester(&target)
            .test_tls_compression()
            .await
            .expect("probe should return a status");
        drop(guard);
        server.await.unwrap();

        assert_eq!(status, CompressionProbeStatus::Disabled);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("crime.probe.unanswered"), "{logs}");
    }

    /// A server that answers neither hello stays inconclusive.
    #[tokio::test]
    async fn a_hello_unanswered_twice_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await.unwrap();
                held.push(socket);
            }
            held
        });
        let target = localhost_target(port);

        let status = crime_tester(&target)
            .test_spdy_compression()
            .await
            .expect("probe should return a status");

        assert_eq!(status, CompressionProbeStatus::Inconclusive);
        drop(server.await.unwrap());
    }

    #[tokio::test]
    async fn test_spdy_probe_returns_inconclusive_when_server_closes_without_response() {
        let (port, server) = spawn_closed_tls_server().await;
        let target = localhost_target(port);

        let status = crime_tester(&target)
            .test_spdy_compression()
            .await
            .expect("probe should return a status");

        assert_eq!(status, CompressionProbeStatus::Inconclusive);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_spdy_probe_rejects_trailing_extension_after_spdy() {
        let mut response = server_hello(0x00);
        let ext_len_pos = response.len() - 2;
        response.extend_from_slice(&[0x33, 0x74, 0x00, 0x07]);
        response.push(0x06);
        response.extend_from_slice(b"spdy/3");
        response.push(0xff); // trailing partial extension header
        let ext_len = (response.len() - ext_len_pos - 2) as u16;
        write_u16_at(&mut response, ext_len_pos, ext_len);
        finish_server_hello(&mut response);

        let status = spdy_status_for_response(response).await;
        assert_eq!(status, CompressionProbeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_spdy_probe_detects_npn_in_combined_handshake_record() {
        let mut response = server_hello(0x00);
        let ext_len_pos = response.len() - 2;
        response.extend_from_slice(&[0x33, 0x74, 0x00, 0x07]);
        response.push(0x06);
        response.extend_from_slice(b"spdy/3");
        let ext_len = (response.len() - ext_len_pos - 2) as u16;
        write_u16_at(&mut response, ext_len_pos, ext_len);
        let hs_len = response.len() - 9;
        write_u24_at(&mut response, 6, hs_len);
        response.extend_from_slice(&[0x0b, 0x00, 0x00, 0x00]);
        let rec_len = (response.len() - 5) as u16;
        write_u16_at(&mut response, 3, rec_len);

        let status = spdy_status_for_response(response).await;
        assert_eq!(status, CompressionProbeStatus::Enabled);
    }

    #[tokio::test]
    async fn test_tls_compression_reads_fragmented_server_hello_record() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            let mut response = server_hello(0x01);
            finish_server_hello(&mut response);

            let split = response.len() / 2;
            let _ = socket.write_all(&response[..split]).await;
            sleep(Duration::from_millis(50)).await;
            let _ = socket.write_all(&response[split..]).await;
        });

        let target = localhost_target(port);

        let status = crime_tester(&target)
            .test_tls_compression()
            .await
            .expect("probe should return a status");
        assert_eq!(status, CompressionProbeStatus::Enabled);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_tls_compression_truncated_server_hello_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            let mut response = vec![
                0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
            ];
            response.extend_from_slice(&[0xAA; 32]);

            let rec_len = (response.len() - 5) as u16;
            write_u16_at(&mut response, 3, rec_len);
            let hs_len = response.len() - 9;
            write_u24_at(&mut response, 6, hs_len);

            socket.write_all(&response).await.unwrap();
        });

        let target = localhost_target(port);

        let status = crime_tester(&target)
            .test_tls_compression()
            .await
            .expect("probe should return a status");
        assert_eq!(status, CompressionProbeStatus::Inconclusive);

        server.await.unwrap();
    }

    /// A reply that cannot be read as a record (a length past the probe's
    /// buffer) is a failed exchange, not an unanswered one: the hello is not
    /// sent again and the result is inconclusive.
    #[tokio::test]
    async fn an_unreadable_reply_is_inconclusive_without_a_retry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0xFF, 0xFF])
                .await
                .unwrap();
            // A second connection would be a retry of a failed exchange.
            tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_err()
        });
        let target = localhost_target(port);

        let status = crime_tester(&target)
            .test_tls_compression()
            .await
            .expect("probe should return a status");

        assert_eq!(status, CompressionProbeStatus::Inconclusive);
        assert!(
            server.await.unwrap(),
            "a failed exchange must not be retried"
        );
    }

    #[tokio::test]
    async fn test_tls_compression_returns_inconclusive_when_server_closes_without_response() {
        let (port, server) = spawn_closed_tls_server().await;
        let target = localhost_target(port);

        let status = crime_tester(&target)
            .test_tls_compression()
            .await
            .expect("probe should return a status");

        assert_eq!(status, CompressionProbeStatus::Inconclusive);
        server.await.unwrap();
    }

    #[test]
    fn test_client_hello_with_compression() {
        let hello = client_hello::with_compression(None).expect("ClientHello should build");

        assert!(hello.len() > 50);
        assert_eq!(hello.first(), Some(&0x16)); // Handshake
        assert_eq!(hello.get(5), Some(&0x01)); // ClientHello

        // Check for compression methods (should include DEFLATE = 0x01)
        let has_deflate = hello.windows(2).any(|w| w == [0x02, 0x01]);
        assert!(has_deflate, "ClientHello should offer DEFLATE compression");
    }

    #[tokio::test]
    async fn test_crime_inactive_target_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = localhost_target(port);

        let result = crime_tester(&target).test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(!result.tls_compression_enabled);
        assert!(!result.spdy_compression_enabled);
        assert!(
            result.details.to_ascii_lowercase().contains("inconclusive"),
            "inactive target must not be reported as a clean CRIME pass: {}",
            result.details
        );
    }

    #[tokio::test]
    async fn crime_probe_sends_sni_override_instead_of_target_hostname() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let target = sni_capture_target(addr);
        let result = CrimeTester::new(&target)
            .with_sni(Some("vhost.example.test".to_string()))
            .test()
            .await
            .expect("CRIME should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
        assert!(result.inconclusive, "a closed probe must stay inconclusive");
    }
}
