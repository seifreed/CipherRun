// Heartbleed (CVE-2014-0160) vulnerability checker

use crate::Result;
use crate::constants::{BUFFER_SIZE_MAX_WITH_OVERHEAD, TLS_HANDSHAKE_TIMEOUT};
use crate::protocols::Protocol;
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

mod client_hello;
mod heartbeat_probe;
mod heartbeat_response;
mod read_io;
mod result;
mod server_hello;

pub use result::HeartbleedResult;

/// Heartbleed vulnerability tester
pub struct HeartbleedTester<'a> {
    target: &'a Target,
    sni_hostname: Option<String>,
    connect_timeout: Duration,
    read_timeout: Duration,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
}

impl<'a> HeartbleedTester<'a> {
    /// Create new Heartbleed tester
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            connect_timeout: Duration::from_secs(10),
            read_timeout: TLS_HANDSHAKE_TIMEOUT,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Configure STARTTLS negotiation before the heartbeat probe.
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

    /// Hostname used for STARTTLS negotiation (EHLO/`to`/…).
    fn starttls_negotiation_hostname(&self) -> String {
        self.starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone())
    }

    /// Test for Heartbleed vulnerability
    /// CVE-2014-0160: TLS Heartbeat Extension memory disclosure
    pub async fn test(&self) -> Result<HeartbleedResult> {
        let mut any_tested = false;
        let mut all_refused = true;
        let mut failed = Vec::new();
        let mut answered = Vec::new();
        for protocol in [Protocol::TLS10, Protocol::TLS11, Protocol::TLS12] {
            let result = self.test_protocol(protocol).await?;
            if result.tested {
                any_tested = true;
                answered.extend(
                    result
                        .negotiated
                        .filter(|version| !answered.contains(version)),
                );
            } else if !result.declined {
                failed.push(protocol);
            }
            all_refused &= result.protocol_refused;
            if result.vulnerable {
                return Ok(result);
            }
        }

        if all_refused {
            return Ok(HeartbleedResult::tls12_and_lower_refused());
        }
        Ok(HeartbleedResult::aggregate_clean(
            any_tested, &failed, &answered,
        ))
    }

    /// Test specific protocol for Heartbleed
    async fn test_protocol(&self, protocol: Protocol) -> Result<HeartbleedResult> {
        let addr = crate::utils::target_addrs::first_socket_addr(self.target)?;
        self.test_protocol_addr(protocol, addr).await
    }

    /// A ClientHello the server resets is sent again while the backend
    /// throttles (see `crate::utils::backend_pacer`); a reset it keeps leaves
    /// the protocol untested.
    async fn test_protocol_addr(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<HeartbleedResult> {
        let outcome = crate::utils::backend_pacer::retry_resets(
            addr,
            crate::utils::backend_pacer::error_run,
            || self.probe_protocol_addr(protocol, addr),
        )
        .await;
        match outcome {
            // A throttling backend still resetting the hello after its runs:
            // the limiter's reset, so the protocol is untested.
            Err(error)
                if crate::utils::backend_pacer::is_connection_reset(&error)
                    && crate::utils::backend_pacer::resets_throttled(addr) =>
            {
                Ok(HeartbleedResult::server_hello_timeout())
            }
            // The server resets that hello itself.
            Err(error) if crate::utils::backend_pacer::is_connection_reset(&error) => {
                Ok(HeartbleedResult::hello_declined())
            }
            outcome => outcome,
        }
    }

    async fn probe_protocol_addr(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<HeartbleedResult> {
        // Connect TCP (upgrading via STARTTLS first for plaintext-first services)
        let mut stream = match crate::utils::network::connect_with_starttls(
            addr,
            self.connect_timeout,
            self.starttls,
            &self.starttls_negotiation_hostname(),
            self.starttls_server_mode,
        )
        .await
        {
            Ok(s) => s,
            Err(_) => {
                return Ok(HeartbleedResult::connection_failed());
            }
        };

        let client_hello = client_hello::with_heartbeat_extension(
            protocol,
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        )?;

        // Send ClientHello
        let response = match timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            read_io::complete_tls_record(
                &mut stream,
                BUFFER_SIZE_MAX_WITH_OVERHEAD,
                self.read_timeout,
            )
            .await
        })
        .await
        // An exchange that outlived the read timeout is a timeout like a
        // read that timed out inside it.
        .unwrap_or(Err(std::io::ErrorKind::TimedOut.into()))
        {
            Ok(resp) if !resp.is_empty() => resp,
            // A close on the ClientHello: the server does not take it.
            Ok(_) => return Ok(HeartbleedResult::hello_declined()),
            Err(error) => {
                let error = crate::TlsError::from(error);
                if crate::utils::backend_pacer::is_connection_reset(&error) {
                    return Err(error);
                }
                return Ok(HeartbleedResult::server_hello_timeout());
            }
        };

        if crate::protocols::tls_record::is_protocol_version_alert(&response) {
            return Ok(HeartbleedResult::protocol_refused());
        }
        if response.first() != Some(&0x16) || response.get(5) != Some(&0x02) {
            return Ok(HeartbleedResult::unexpected_server_hello(&response));
        }

        // Check if server accepted heartbeat extension
        match server_hello::has_heartbeat_extension(&response) {
            Ok(true) => {}
            Ok(false) => {
                return Ok(Self::negotiated(
                    HeartbleedResult::heartbeat_not_supported(),
                    &response,
                ));
            }
            Err(error) => {
                return Ok(HeartbleedResult::malformed_server_hello(error));
            }
        }

        // Send the malicious heartbeat in a record of the negotiated version
        // (ServerHello.server_version); a TLS 1.0-only server answers a TLS 1.1
        // or 1.2 ClientHello with a TLS 1.0 ServerHello.
        let negotiated_version = u16::from_be_bytes([response[9], response[10]]);
        let result = self
            .send_malicious_heartbeat(&mut stream, negotiated_version)
            .await?;
        Ok(Self::negotiated(result, &response))
    }

    /// `result` with the version the ServerHello in `response` negotiated
    /// (a parsed ServerHello holds at least 44 bytes).
    fn negotiated(mut result: HeartbleedResult, response: &[u8]) -> HeartbleedResult {
        result.negotiated = Some(Protocol::from(u16::from_be_bytes([
            response[9],
            response[10],
        ])));
        result
    }

    /// Send malicious heartbeat request and check for memory leak
    async fn send_malicious_heartbeat(
        &self,
        stream: &mut TcpStream,
        record_version: u16,
    ) -> Result<HeartbleedResult> {
        let heartbeat = heartbeat_probe::malicious_request(record_version)?;
        stream.write_all(&heartbeat).await?;
        let result = match read_io::next_non_handshake_record(stream, self.read_timeout).await {
            Ok(response) => response,
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                return Ok(HeartbleedResult::heartbeat_timeout(
                    heartbeat_probe::BYTES_SENT,
                ));
            }
            Err(_) => {
                return Ok(HeartbleedResult::heartbeat_connection_error(
                    heartbeat_probe::BYTES_SENT,
                ));
            }
        };

        Ok(heartbeat_probe::classify_response(&result))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{BUFFER_SIZE_MAX_TLS_RECORD, TLS_RECORD_HEADER_SIZE};
    use crate::vulnerabilities::test_support::{localhost_target, write_u16_at, write_u24_at};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn short_timeout_tester(target: &Target) -> HeartbleedTester<'_> {
        HeartbleedTester {
            target,
            sni_hostname: None,
            connect_timeout: Duration::from_millis(200),
            read_timeout: Duration::from_millis(200),
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    async fn connect_to_target(target: &Target) -> TcpStream {
        let addr = target
            .socket_addrs()
            .first()
            .copied()
            .expect("test target should have socket address");
        TcpStream::connect(addr).await.unwrap()
    }

    fn heartbeat_response(response_size: usize) -> Vec<u8> {
        let payload_len = response_size.saturating_sub(3);
        let record_len = 3 + payload_len;
        let mut response = vec![
            0x18,
            0x03,
            0x03,
            (record_len >> 8) as u8,
            (record_len & 0xff) as u8,
            0x02,
            (payload_len >> 8) as u8,
            (payload_len & 0xff) as u8,
        ];
        response.extend(vec![0u8; payload_len]);
        response
    }

    async fn spawn_heartbeat_server(response_size: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;

                let response = heartbeat_response(response_size);
                let _ = socket.write_all(&response).await;
            }
        });

        port
    }

    async fn spawn_split_heartbeat_server(response_size: usize, first_chunk_len: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;

                let response = heartbeat_response(response_size);

                let split = first_chunk_len.min(response.len());
                let _ = socket.write_all(&response[..split]).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = socket.write_all(&response[split..]).await;
            }
        });

        port
    }

    async fn spawn_heartbeat_alert_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
                let _ = socket.write_all(&alert).await;
            }
        });

        port
    }

    async fn spawn_heartbleed_probe_server(response_size: usize) -> u16 {
        spawn_heartbleed_probe_server_with(Some(heartbeat_response(response_size)), Duration::ZERO)
            .await
    }

    async fn spawn_heartbleed_probe_server_with(
        heartbeat_response: Option<Vec<u8>>,
        response_delay: Duration,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let _ = socket.write_all(&server_hello_with_heartbeat()).await;
                let _ = socket.read(&mut buffer).await;

                tokio::time::sleep(response_delay).await;
                if let Some(response) = heartbeat_response {
                    let _ = socket.write_all(&response).await;
                }
            }
        });

        port
    }

    fn server_hello_with_heartbeat() -> Vec<u8> {
        server_hello_with_extensions(&[0x00, 0x0f, 0x00, 0x01, 0x01])
    }

    fn server_hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, // TLS record header
            0x02, 0x00, 0x00, 0x00, // ServerHello header
            0x03, 0x03, // ServerHello version
        ];
        data.extend_from_slice(&[0xAA; 32]);
        data.push(0x00);
        data.extend_from_slice(&[0x13, 0x01]);
        data.push(0x00);
        data.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        data.extend_from_slice(extensions);
        let record_len = (data.len() - 5) as u16;
        write_u16_at(&mut data, 3, record_len);
        let hs_len = data.len() - 9;
        write_u24_at(&mut data, 6, hs_len);
        data
    }

    fn max_size_server_hello_with_heartbeat() -> Vec<u8> {
        let mut data = server_hello_with_heartbeat();
        let current_record_len = data.len() - TLS_RECORD_HEADER_SIZE;
        let filler_len = BUFFER_SIZE_MAX_TLS_RECORD - current_record_len - 4;
        data.push(0x0b);
        data.extend_from_slice(&[
            ((filler_len >> 16) & 0xff) as u8,
            ((filler_len >> 8) & 0xff) as u8,
            (filler_len & 0xff) as u8,
        ]);
        data.extend_from_slice(&vec![0u8; filler_len]);
        write_u16_at(&mut data, 3, BUFFER_SIZE_MAX_TLS_RECORD as u16);
        data
    }

    #[tokio::test]
    #[ignore] // Requires network access
    async fn test_heartbleed_modern_server() {
        let target = Target::parse("www.google.com:443")
            .await
            .expect("test assertion should succeed");
        let tester = HeartbleedTester::new(&target);

        let result = tester.test().await.expect("test assertion should succeed");

        // Google should not be vulnerable
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_heartbleed_unexpected_response_is_inconclusive() {
        let port = spawn_heartbeat_alert_server().await;
        let target = localhost_target(port);
        let tester = HeartbleedTester::new(&target);

        let result = tester
            .test_protocol(Protocol::TLS12)
            .await
            .expect("test assertion should succeed");

        assert!(!result.vulnerable);
        assert!(!result.tested);
        assert!(
            result
                .details
                .contains("unexpected TLS response while probing heartbeat extension")
        );
    }

    /// A TLS 1.3-only server answers every TLS 1.0-1.2 ClientHello with a
    /// protocol_version alert, as OpenSSL `s_server -tls1_3` does.
    #[tokio::test]
    async fn tls13_only_server_is_not_vulnerable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
                let _ = socket.write_all(&alert).await;
            }
        });
        let target = localhost_target(port);

        let result = HeartbleedTester::new(&target).test().await.unwrap();

        assert!(!result.vulnerable);
        assert!(result.tested, "{}", result.details);
        assert!(result.details.contains("refuses TLS 1.2 and lower"));
    }

    #[tokio::test]
    async fn test_heartbleed_protocol_rejects_target_without_addresses() {
        let target = Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let error = HeartbleedTester::new(&target)
            .test_protocol(Protocol::TLS12)
            .await
            .expect_err("protocol probe requires a resolved socket address");

        assert!(matches!(error, crate::TlsError::NoSocketAddresses));
    }

    #[tokio::test]
    async fn test_heartbleed_reports_serverhello_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            // Silent past the read timeout.
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
        let target = localhost_target(port);

        let result = short_timeout_tester(&target)
            .test_protocol(Protocol::TLS12)
            .await
            .unwrap();

        assert!(!result.tested && !result.declined);
        assert!(result.details.contains("ServerHello timeout"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_heartbleed_distinguishes_missing_and_malformed_heartbeat_extensions() {
        for (extensions, expected, tested) in [
            (&[][..], "Heartbeat extension not supported", true),
            (&[0x00, 0x0f, 0x00][..], "malformed ServerHello", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let response = server_hello_with_extensions(extensions);
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await;
                let _ = socket.write_all(&response).await;
            });
            let target = localhost_target(port);

            let result = short_timeout_tester(&target)
                .test_protocol(Protocol::TLS12)
                .await
                .unwrap();

            assert_eq!(result.tested, tested);
            assert!(result.details.contains(expected), "{result:?}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_heartbleed_reads_split_initial_serverhello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            let response = server_hello_with_heartbeat();
            let split = 12;
            let _ = socket.write_all(&response[..split]).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = socket.write_all(&response[split..]).await;
            let _ = timeout(Duration::from_millis(500), socket.read(&mut buffer)).await;
        });

        let target = localhost_target(port);
        let tester = short_timeout_tester(&target);
        let result = tester.test_protocol(Protocol::TLS12).await.unwrap();

        assert!(result.bytes_sent > 0, "{result:?}");
        assert!(!result.vulnerable);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_heartbleed_accepts_max_size_initial_serverhello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            let response = max_size_server_hello_with_heartbeat();
            let _ = socket.write_all(&response).await;
            let _ = timeout(Duration::from_millis(500), socket.read(&mut buffer)).await;
        });

        let target = localhost_target(port);
        let tester = short_timeout_tester(&target);
        let result = tester.test_protocol(Protocol::TLS12).await.unwrap();

        assert!(result.bytes_sent > 0, "{result:?}");
        assert!(!result.vulnerable);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_heartbleed_reports_a_vulnerable_server() {
        let port = spawn_heartbleed_probe_server(256).await;
        let target = localhost_target(port);
        let tester = short_timeout_tester(&target);

        let result = tester.test().await.unwrap();

        assert!(result.vulnerable, "{result:?}");
    }

    #[test]
    fn test_heartbeat_extension_check() {
        let data_with_ext = server_hello_with_heartbeat();

        assert!(server_hello::has_heartbeat_extension(&data_with_ext).unwrap());

        // Same ServerHello but WITHOUT the heartbeat extension (no extensions)
        let mut data_without_ext = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        data_without_ext.extend_from_slice(&[0xAA; 32]);
        data_without_ext.push(0x00);
        data_without_ext.extend_from_slice(&[0x13, 0x01]);
        data_without_ext.push(0x00);
        let record_len = (data_without_ext.len() - 5) as u16;
        write_u16_at(&mut data_without_ext, 3, record_len);
        let hs_len = data_without_ext.len() - 9;
        write_u24_at(&mut data_without_ext, 6, hs_len);
        assert!(!server_hello::has_heartbeat_extension(&data_without_ext).unwrap());

        // Extra bytes after the declared TLS record must not be parsed as
        // ServerHello extensions.
        let mut data_with_trailing_ext = data_without_ext;
        data_with_trailing_ext.extend_from_slice(&[
            0x00, 0x05, // extensions total length
            0x00, 0x0f, // heartbeat extension type
            0x00, 0x01, // extension length
            0x01, // heartbeat mode
        ]);
        assert!(!server_hello::has_heartbeat_extension(&data_with_trailing_ext).unwrap());
    }

    #[test]
    fn test_heartbeat_extension_in_combined_handshake_record() {
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, // TLS record header (length placeholder)
            0x02, 0x00, 0x00, 0x00, // ServerHello header (length placeholder)
            0x03, 0x03, // ServerHello version TLS 1.2
        ];
        data.extend_from_slice(&[0xAA; 32]);
        data.push(0x00);
        data.extend_from_slice(&[0x13, 0x01]);
        data.push(0x00);
        data.extend_from_slice(&[
            0x00, 0x05, // extensions total length
            0x00, 0x0f, // heartbeat extension type
            0x00, 0x01, // extension length
            0x01, // heartbeat mode
        ]);
        let hs_len = data.len() - 9;
        write_u24_at(&mut data, 6, hs_len);

        data.extend_from_slice(&[
            0x0b, 0x00, 0x00, 0x00, // next handshake message in the same record
        ]);
        let record_len = (data.len() - 5) as u16;
        write_u16_at(&mut data, 3, record_len);

        assert!(server_hello::has_heartbeat_extension(&data).unwrap());
    }

    #[test]
    fn test_heartbeat_extension_short_data_false() {
        assert!(!server_hello::has_heartbeat_extension(&[0x00]).unwrap());
    }

    #[test]
    fn test_heartbeat_extension_ignores_other_record_and_handshake_types() {
        let mut data = vec![0; 44];
        data[0] = 0x15;
        data[5] = 0x02;
        assert!(!server_hello::has_heartbeat_extension(&data).unwrap());

        data[0] = 0x16;
        data[5] = 0x01;
        assert!(!server_hello::has_heartbeat_extension(&data).unwrap());
    }

    #[test]
    fn test_heartbeat_extension_rejects_truncated_serverhello() {
        let err = server_hello::has_heartbeat_extension(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
            .expect_err("truncated ServerHello should fail");
        assert!(err.to_string().contains("session_id_len"));
    }

    #[test]
    fn test_heartbeat_extension_rejects_declared_record_beyond_buffer() {
        let mut data = server_hello_with_extensions(&[]);
        write_u16_at(&mut data, 3, 100);

        let err = server_hello::has_heartbeat_extension(&data)
            .expect_err("record length beyond the buffer should fail");

        assert!(
            err.to_string()
                .contains("record length extends beyond buffer")
        );
    }

    #[test]
    fn test_heartbeat_extension_rejects_handshake_beyond_record() {
        let mut data = server_hello_with_extensions(&[]);
        write_u16_at(&mut data, 3, 0);

        let err = server_hello::has_heartbeat_extension(&data)
            .expect_err("handshake length beyond record should fail");

        assert!(err.to_string().contains("handshake length exceeds record"));
    }

    #[test]
    fn test_heartbeat_extension_rejects_handshake_ending_before_extension_length() {
        let mut data = server_hello_with_extensions(&[]);
        write_u24_at(&mut data, 6, 37);

        let err = server_hello::has_heartbeat_extension(&data)
            .expect_err("handshake ending before extensions should fail");

        assert!(
            err.to_string()
                .contains("truncated before extensions length")
        );
    }

    #[test]
    fn test_heartbeat_extension_rejects_trailing_handshake_bytes() {
        let mut data = server_hello_with_extensions(&[]);
        data.push(0x00);
        let record_len = (data.len() - 5) as u16;
        write_u16_at(&mut data, 3, record_len);
        let handshake_len = data.len() - 9;
        write_u24_at(&mut data, 6, handshake_len);

        let err = server_hello::has_heartbeat_extension(&data)
            .expect_err("extension block must consume the ServerHello body");

        assert!(
            err.to_string()
                .contains("extension block contains trailing bytes")
        );
    }

    #[test]
    fn test_heartbeat_extension_returns_false_for_unknown_extensions() {
        let extensions = [0x00, 0x01, 0x00, 0x00];
        assert!(
            !server_hello::has_heartbeat_extension(&server_hello_with_extensions(&extensions))
                .unwrap()
        );
    }

    #[test]
    fn test_heartbeat_extension_rejects_oversized_session_id() {
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        data.extend_from_slice(&[0u8; 32]);
        data.push(33);
        let record_len = (data.len() - 5) as u16;
        write_u16_at(&mut data, 3, record_len);
        let hs_len = data.len() - 9;
        write_u24_at(&mut data, 6, hs_len);

        let err = server_hello::has_heartbeat_extension(&data)
            .expect_err("oversized session id should fail");
        assert!(err.to_string().contains("session_id_length"));
    }

    #[test]
    fn test_heartbeat_extension_exact_two_bytes() {
        // Two bytes alone is insufficient - need at least 3 bytes for the search loop
        // (saturating_sub(2) means we need at least 3 to have one iteration)
        // This test validates that minimum length is enforced
        assert!(!server_hello::has_heartbeat_extension(&[0x00, 0x0f]).unwrap());
    }

    #[test]
    fn test_validate_heartbeat_response_rejects_mismatched_lengths() {
        let response = [0x18, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x01];
        assert!(!heartbeat_response::is_valid(&response));
    }

    #[test]
    fn test_check_heartbeat_extension_rejects_truncated_extension_block() {
        let mut data = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        data.extend_from_slice(&[0u8; 32]);
        data.push(0x00);
        data.extend_from_slice(&[0x13, 0x01]);
        data.push(0x00);
        data.extend_from_slice(&[0x00, 0x06, 0x00, 0x0f, 0x00, 0x01]);

        let rec_len = (data.len() - 5) as u16;
        write_u16_at(&mut data, 3, rec_len);
        let hs_len = data.len() - 9;
        write_u24_at(&mut data, 6, hs_len);

        let err = server_hello::has_heartbeat_extension(&data)
            .expect_err("truncated extension block should fail");
        assert!(
            err.to_string()
                .contains("extension block extends beyond declared length")
        );
    }

    #[test]
    fn test_heartbeat_extension_skips_unknown_extensions() {
        let extensions = [
            0x00, 0x01, 0x00, 0x00, // unknown zero-length extension
            0x00, 0x0f, 0x00, 0x01, 0x01, // heartbeat extension
        ];
        assert!(
            server_hello::has_heartbeat_extension(&server_hello_with_extensions(&extensions))
                .unwrap()
        );
    }

    #[test]
    fn test_heartbeat_extension_rejects_malformed_extension_entries() {
        let partial_header = server_hello_with_extensions(&[0x00, 0x0f, 0x00]);
        let error = server_hello::has_heartbeat_extension(&partial_header)
            .expect_err("partial extension header must fail");
        assert!(error.to_string().contains("trailing bytes"));

        let oversized_entry = server_hello_with_extensions(&[0x00, 0x0f, 0x00, 0x02, 0x01]);
        let error = server_hello::has_heartbeat_extension(&oversized_entry)
            .expect_err("extension data length must fit its block");
        assert!(error.to_string().contains("extension data extends"));

        let mut oversized_block = server_hello_with_extensions(&[]);
        write_u16_at(&mut oversized_block, 47, 1);
        let error = server_hello::has_heartbeat_extension(&oversized_block)
            .expect_err("extension block must fit the ServerHello");
        assert!(error.to_string().contains("extension block extends"));
    }

    #[tokio::test]
    async fn test_send_malicious_heartbeat_detects_leak() {
        let port = spawn_heartbeat_server(256).await;
        let target = localhost_target(port);
        let tester = HeartbleedTester::new(&target);
        let mut stream = connect_to_target(&target).await;
        let result = tester
            .send_malicious_heartbeat(&mut stream, 0x0303)
            .await
            .unwrap();
        assert!(result.vulnerable);
        assert!(result.bytes_received > 16); // Above the threshold for vulnerability detection
    }

    #[tokio::test]
    async fn test_send_malicious_heartbeat_reads_split_record() {
        let port = spawn_split_heartbeat_server(256, 12).await;
        let target = localhost_target(port);
        let tester = HeartbleedTester::new(&target);
        let mut stream = connect_to_target(&target).await;

        let result = tester
            .send_malicious_heartbeat(&mut stream, 0x0303)
            .await
            .unwrap();

        assert!(result.vulnerable, "{result:?}");
        assert_eq!(result.bytes_received, 5 + 256);
    }

    #[tokio::test]
    async fn test_send_malicious_heartbeat_no_leak() {
        // Use a response size below the threshold to simulate a non-vulnerable server
        // A legitimate heartbeat echo would be ~11 bytes (3 payload + 3 header + 5 TLS record)
        // but we use 0 bytes to simulate a server that closes the connection immediately
        // or returns an error without leaking memory
        let port = spawn_heartbeat_server(0).await;
        let target = localhost_target(port);
        let tester = HeartbleedTester::new(&target);
        let mut stream = connect_to_target(&target).await;
        let result = tester
            .send_malicious_heartbeat(&mut stream, 0x0303)
            .await
            .unwrap();
        assert!(!result.vulnerable);
        assert!(!result.tested);
    }

    #[tokio::test]
    async fn test_heartbeat_record_uses_the_negotiated_tls10_version() {
        // A TLS 1.0-only server answers the TLS 1.2 ClientHello with a TLS 1.0
        // ServerHello and, like OpenSSL, rejects records of any other version.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            let mut hello = server_hello_with_heartbeat();
            hello[10] = 0x01;
            socket.write_all(&hello).await.unwrap();
            let read = socket.read(&mut buffer).await.unwrap();
            let response = if read >= 3 && buffer[1..3] == [0x03, 0x01] {
                heartbeat_response(256)
            } else {
                vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46]
            };
            socket.write_all(&response).await.unwrap();
        });
        let target = localhost_target(port);
        let tester = short_timeout_tester(&target);

        let result = tester.test_protocol(Protocol::TLS12).await.unwrap();

        assert!(result.vulnerable, "{result:?}");
    }

    /// Behaves like OpenSSL 1.0.1f: the heartbeat record is only processed
    /// once its declared length has arrived, the rest of the first flight is
    /// still queued behind the ServerHello, and the 16 KiB + 16 padding echo
    /// is split into a 16384-byte record and a tail record.
    #[tokio::test]
    async fn test_heartbleed_detects_openssl_101f_style_leak() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            socket
                .write_all(&server_hello_with_heartbeat())
                .await
                .unwrap();
            let mut header = [0u8; TLS_RECORD_HEADER_SIZE];
            socket.read_exact(&mut header).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(header[0], 0x18);
            let claimed = usize::from(u16::from_be_bytes([body[1], body[2]]));
            // ServerHelloDone, still in flight when the heartbeat is answered.
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00])
                .await
                .unwrap();
            let mut echo = vec![0x02, (claimed >> 8) as u8, claimed as u8];
            echo.extend(vec![0x41; claimed + 16]);
            for fragment in echo.chunks(0x4000) {
                let mut record = vec![0x18, 0x03, 0x03];
                record.extend((fragment.len() as u16).to_be_bytes());
                record.extend_from_slice(fragment);
                socket.write_all(&record).await.unwrap();
            }
        });
        let target = localhost_target(port);

        let result = short_timeout_tester(&target)
            .test_protocol(Protocol::TLS12)
            .await
            .unwrap();
        server.await.unwrap();

        assert!(result.vulnerable, "{result:?}");
        assert_eq!(result.bytes_received, TLS_RECORD_HEADER_SIZE + 0x4000);
    }

    /// Regression: an SSL 3.0-only OpenSSL 1.0.1f (`s_server -ssl3`)
    /// answers every hello with an SSL 3.0 ServerHello carrying the heartbeat
    /// extension and leaks over SSL 3.0 records, which the response check
    /// rejected as an unsupported version: reported not vulnerable.
    #[tokio::test]
    async fn test_heartbleed_detects_ssl3_only_leak() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            let mut server_hello = server_hello_with_heartbeat();
            server_hello[1..3].copy_from_slice(&[0x03, 0x00]);
            server_hello[9..11].copy_from_slice(&[0x03, 0x00]);
            socket.write_all(&server_hello).await.unwrap();
            let mut request = [0u8; heartbeat_probe::BYTES_SENT];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(request[..3], [0x18, 0x03, 0x00]);
            let mut echo = vec![0x18, 0x03, 0x00, 0x40, 0x00, 0x02, 0x40, 0x00];
            echo.extend(vec![0x41; 0x4000 - 3]);
            socket.write_all(&echo).await.unwrap();
        });
        let target = localhost_target(port);

        let result = short_timeout_tester(&target).test().await.unwrap();
        server.await.unwrap();

        assert!(result.vulnerable, "{result:?}");
    }

    #[tokio::test]
    async fn test_heartbeat_answer_after_too_many_handshake_records_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; heartbeat_probe::BYTES_SENT];
            socket.read_exact(&mut request).await.unwrap();
            for _ in 0..40 {
                socket
                    .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00])
                    .await
                    .unwrap();
            }
        });
        let target = localhost_target(port);
        let tester = HeartbleedTester::new(&target);
        let mut stream = connect_to_target(&target).await;

        let result = tester
            .send_malicious_heartbeat(&mut stream, 0x0303)
            .await
            .unwrap();
        server.await.unwrap();

        assert!(!result.tested, "{result:?}");
        assert!(!result.vulnerable, "{result:?}");
    }

    #[tokio::test]
    async fn test_send_malicious_heartbeat_reports_timeout() {
        let port = spawn_heartbleed_probe_server_with(None, Duration::from_millis(300)).await;
        let target = localhost_target(port);
        let tester = short_timeout_tester(&target);

        let result = tester.test_protocol(Protocol::TLS12).await.unwrap();

        assert!(result.tested, "{result:?}");
        assert!(!result.vulnerable, "{result:?}");
        assert!(result.details.contains("silently discarded"), "{result:?}");
        assert_eq!(result.bytes_sent, heartbeat_probe::BYTES_SENT);
    }

    #[tokio::test]
    async fn test_send_malicious_heartbeat_reports_connection_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; heartbeat_probe::BYTES_SENT];
            socket.read_exact(&mut request).await.unwrap();
            socket2::SockRef::from(&socket)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        });
        let target = localhost_target(port);
        let tester = HeartbleedTester::new(&target);
        let mut stream = connect_to_target(&target).await;

        let result = tester
            .send_malicious_heartbeat(&mut stream, 0x0303)
            .await
            .unwrap();
        server.await.unwrap();

        assert!(!result.tested, "{result:?}");
        assert!(result.details.contains("Connection error"), "{result:?}");
        assert_eq!(result.bytes_sent, heartbeat_probe::BYTES_SENT);
    }

    /// A reset of the ClientHello leaves the protocol untested, never "not
    /// vulnerable": the server's own reset declines the hello, one a
    /// throttling backend still sends after its runs is a failed probe.
    #[tokio::test]
    async fn test_heartbleed_reset_hello_is_untested() {
        let (addr, _resets) = crate::utils::test_support::spawn_reset_limiter(
            std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            0,
            std::time::Duration::from_secs(60),
        )
        .await;
        let target = localhost_target(addr.port());
        let result = short_timeout_tester(&target)
            .test_protocol(Protocol::TLS12)
            .await
            .unwrap();
        assert!(!result.tested && result.declined, "{result:?}");
        assert!(result.details.contains("closed or reset"), "{result:?}");

        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.set_verdict(crate::utils::backend_pacer::ResetVerdict::Throttling);
        let result = short_timeout_tester(&target)
            .test_protocol(Protocol::TLS12)
            .await
            .unwrap();
        assert!(!result.tested && !result.declined, "{result:?}");
        assert!(result.details.contains("ServerHello timeout"), "{result:?}");
    }

    /// A server answering a TLS 1.2 ClientHello without the heartbeat
    /// extension and treating TLS 1.0/1.1 hellos as `older` says.
    async fn spawn_tls12_server_with_older(older: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hello = [0u8; 4096];
                    let read = socket.read(&mut hello).await.unwrap();
                    if read > 10 && hello[9..11] == [0x03, 0x03] {
                        let _ = socket.write_all(&server_hello_with_extensions(&[])).await;
                        return;
                    }
                    match older {
                        "alert" => {
                            let alert = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28];
                            let _ = socket.write_all(&alert).await;
                        }
                        "close" => {}
                        _ => tokio::time::sleep(Duration::from_millis(500)).await,
                    }
                });
            }
        });
        port
    }

    /// Regression: a clean TLS 1.2 probe made the verdict "not vulnerable"
    /// although the TLS 1.0 and 1.1 probes had failed (timed out), which can
    /// hide a vulnerable implementation behind those versions. The verdict
    /// is inconclusive unless every protocol the server takes was tested; a
    /// protocol the server declines (an alert or a close) is not one.
    #[tokio::test]
    async fn a_clean_protocol_with_failed_others_is_inconclusive() {
        let port = spawn_tls12_server_with_older("silent").await;
        let target = localhost_target(port);
        let result = short_timeout_tester(&target).test().await.unwrap();
        assert!(!result.vulnerable && !result.tested, "{result:?}");
        assert!(
            result.details.contains("Unable to test TLS 1.0, TLS 1.1"),
            "{}",
            result.details
        );

        for older in ["alert", "close"] {
            let port = spawn_tls12_server_with_older(older).await;
            let target = localhost_target(port);
            let result = short_timeout_tester(&target).test().await.unwrap();
            assert!(!result.vulnerable && result.tested, "{older}: {result:?}");
            assert_eq!(
                result.details,
                "Not vulnerable - No memory leak detected over TLS 1.2"
            );
        }
    }

    /// A reply that cannot be read (a record longer than the buffer) is not
    /// a reset: untested at once.
    #[tokio::test]
    async fn test_heartbleed_unreadable_hello_reply_is_untested() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            tokio::io::AsyncWriteExt::write_all(&mut socket, &[0x16, 0x03, 0x03, 0xff, 0xff])
                .await
                .unwrap();
        });
        let target = localhost_target(port);
        let result = short_timeout_tester(&target)
            .test_protocol(Protocol::TLS12)
            .await
            .unwrap();
        server.await.unwrap();
        assert!(!result.tested, "{result:?}");
        assert!(result.details.contains("ServerHello timeout"), "{result:?}");
    }

    /// An SSL 3.0-only server answers every TLS 1.0-1.2 hello in SSL 3.0;
    /// the clean verdict names that version, not the TLS versions offered.
    #[tokio::test]
    async fn clean_verdict_names_the_versions_the_server_negotiated() {
        static ACCEPTED: [u16; 2] = [0xc02f, 0x002f];
        let addr = crate::vulnerabilities::test_support::spawn_ssl3_only_server(&ACCEPTED).await;
        let target = localhost_target(addr.port());
        let result = short_timeout_tester(&target).test().await.unwrap();
        assert!(!result.vulnerable && result.tested, "{result:?}");
        assert_eq!(
            result.details,
            "Not vulnerable - No memory leak detected over SSLv3"
        );
    }
}
