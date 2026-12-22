// Pre-handshake façade.

#[path = "pre_handshake/client_hello.rs"]
mod client_hello;
#[path = "pre_handshake/parser.rs"]
mod parser;

use crate::Result;
use crate::certificates::parser::CertificateInfo;
use crate::error::TlsError;
use crate::utils::network::Target;
use crate::vulnerabilities::handshake_read;
use std::time::{Duration, Instant};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

const PRE_HANDSHAKE_RESPONSE_BUFFER_SIZE: usize = 32 * 1024;

fn checked_response_data(buffer: &[u8], bytes_read: usize) -> Result<&[u8]> {
    buffer
        .get(..bytes_read)
        .ok_or_else(|| TlsError::ParseError {
            message: "Pre-handshake read length exceeded buffer".to_string(),
        })
}

async fn write_client_hello<W: AsyncWrite + Unpin>(
    stream: &mut W,
    client_hello: &[u8],
) -> Result<()> {
    stream
        .write_all(client_hello)
        .await
        .map_err(|source| TlsError::IoError { source })
}

/// Pre-handshake scanner for fast certificate retrieval
pub struct PreHandshakeScanner {
    target: Target,
    timeout_duration: Duration,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
}

impl PreHandshakeScanner {
    /// Create new pre-handshake scanner
    pub fn new(target: Target) -> Self {
        Self {
            target,
            timeout_duration: Duration::from_secs(10),
            sni_hostname: None,
        }
    }

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Set custom timeout
    pub fn with_timeout(mut self, timeout_duration: Duration) -> Self {
        self.timeout_duration = timeout_duration;
        self
    }

    /// Perform pre-handshake scan - early termination after ServerHello
    pub async fn scan_pre_handshake(&self) -> Result<PreHandshakeScanResult> {
        let start_time = Instant::now();

        let addr = self.target.primary_ip()?;
        let socket_addr = std::net::SocketAddr::new(addr, self.target.port);
        let mut stream =
            crate::utils::network::connect_with_timeout(socket_addr, self.timeout_duration, None)
                .await?;

        let client_hello = self.build_client_hello()?;
        write_client_hello(&mut stream, &client_hello).await?;

        let mut response_buffer = vec![0u8; PRE_HANDSHAKE_RESPONSE_BUFFER_SIZE];
        let bytes_read = timeout(
            self.timeout_duration,
            handshake_read::read_until_server_hello_done(
                &mut stream,
                &mut response_buffer,
                self.timeout_duration,
            ),
        )
        .await
        .map_err(|_| TlsError::Timeout {
            duration: Some(self.timeout_duration),
        })?;

        if bytes_read == 0 {
            return Err(TlsError::ConnectionClosed {
                details: "Server closed connection before sending ServerHello".to_string(),
            });
        }

        let response_data = checked_response_data(&response_buffer, bytes_read)?;
        let parse_result = self.parse_handshake_response(response_data)?;

        drop(stream);
        let elapsed = start_time.elapsed();

        Ok(PreHandshakeScanResult {
            success: true,
            certificate_data: parse_result.certificate_data,
            server_hello_data: parse_result.server_hello_data,
            handshake_data: response_data.to_vec(),
            handshake_time_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            protocol_version: parse_result.protocol_version,
            cipher_suite: parse_result.cipher_suite,
            compression_method: parse_result.compression_method,
        })
    }
}

/// Result of pre-handshake scan
#[derive(Debug, Clone)]
pub struct PreHandshakeScanResult {
    pub success: bool,
    pub certificate_data: Option<CertificateInfo>,
    pub server_hello_data: Option<Vec<u8>>,
    pub handshake_data: Vec<u8>,
    pub handshake_time_ms: u64,
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub compression_method: Option<u8>,
}

/// Internal struct for parsing handshake
struct HandshakeParseResult {
    certificate_data: Option<CertificateInfo>,
    server_hello_data: Option<Vec<u8>>,
    protocol_version: Option<String>,
    cipher_suite: Option<String>,
    compression_method: Option<u8>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    fn u24_len(len: usize) -> [u8; 3] {
        crate::protocols::tls_vector::u24_len(len, "test handshake")
            .expect("test handshake length fits in u24")
    }

    fn test_target() -> Target {
        Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["93.184.216.34".parse().expect("valid IP")],
        )
        .expect("target should build")
    }

    fn loopback_target(port: u16) -> Target {
        Target::with_ips(
            "example.com".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("target should build")
    }

    fn test_scanner() -> PreHandshakeScanner {
        PreHandshakeScanner::new(test_target())
    }

    fn assert_parse_error_contains(data: &[u8], expected: &str) {
        let scanner = test_scanner();
        let err = match scanner.parse_handshake_response(data) {
            Ok(_) => panic!("parse should fail"),
            Err(err) => err,
        };
        assert!(err.to_string().contains(expected), "{err}");
    }

    fn build_handshake_message(handshake_type: u8, body: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(4 + body.len());
        message.push(handshake_type);
        message.extend_from_slice(&u24_len(body.len()));
        message.extend_from_slice(body);
        message
    }

    fn build_handshake_record(messages: &[Vec<u8>]) -> Vec<u8> {
        let body_len: usize = messages.iter().map(Vec::len).sum();
        let mut record = Vec::with_capacity(5 + body_len);
        record.push(0x16);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&(body_len as u16).to_be_bytes());
        for message in messages {
            record.extend_from_slice(message);
        }
        record
    }

    fn build_certificate_record(cert_der: &[u8]) -> Vec<u8> {
        let certs_len = cert_der.len() + 3;
        let mut body = Vec::with_capacity(6 + cert_der.len());
        body.extend_from_slice(&u24_len(certs_len));
        body.extend_from_slice(&u24_len(cert_der.len()));
        body.extend_from_slice(cert_der);
        build_handshake_message(0x0b, &body)
    }

    async fn read_server_hello_done_from_port(port: u16) -> usize {
        let target = loopback_target(port);
        let addr = std::net::SocketAddr::new("127.0.0.1".parse().expect("valid IP"), target.port);
        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("client should connect");
        let client_hello = PreHandshakeScanner::new(target)
            .build_client_hello()
            .expect("client hello should build");
        client
            .write_all(&client_hello)
            .await
            .expect("client should write hello");

        let mut response_buffer = vec![0u8; PRE_HANDSHAKE_RESPONSE_BUFFER_SIZE];
        handshake_read::read_until_server_hello_done(
            &mut client,
            &mut response_buffer,
            Duration::from_secs(2),
        )
        .await
    }

    /// Build an RFC-compliant ServerHello body: version(2) + random(32) +
    /// session_id_len(1) + session_id(sid_len) + cipher(2) + compression(1).
    /// Takes `session_id_len` to let tests exercise non-zero IDs as well.
    fn build_server_hello_body(
        version_major: u8,
        version_minor: u8,
        session_id_len: usize,
        cipher_suite: u16,
        compression: u8,
    ) -> Vec<u8> {
        let total = 2 + 32 + 1 + session_id_len + 2 + 1;
        let mut body = vec![0u8; total];
        body[0] = version_major;
        body[1] = version_minor;
        for byte in body[2..34].iter_mut() {
            *byte = 0x11;
        }
        body[34] = session_id_len as u8;
        for byte in body[35..35 + session_id_len].iter_mut() {
            *byte = 0x42;
        }
        let cipher_off = 35 + session_id_len;
        body[cipher_off] = (cipher_suite >> 8) as u8;
        body[cipher_off + 1] = (cipher_suite & 0xff) as u8;
        body[cipher_off + 2] = compression;
        body
    }

    #[test]
    fn test_build_server_hello_body_length() {
        let body = build_server_hello_body(0x03, 0x03, 0, 0x1301, 0x00);
        assert_eq!(body.len(), 38);
        assert_eq!(body[34], 0x00); // session_id_len
        assert_eq!(body[35], 0x13); // cipher high byte
        assert_eq!(body[36], 0x01); // cipher low byte
    }

    #[test]
    fn test_client_hello_build() {
        let scanner = test_scanner();
        let client_hello = scanner
            .build_client_hello()
            .expect("test assertion should succeed");

        assert_eq!(client_hello[0], 0x16);
        assert_eq!(client_hello[1], 0x03);
        assert_eq!(client_hello[2], 0x01);
        assert_eq!(client_hello[5], 0x01);
    }

    #[test]
    fn client_hello_offers_ml_dsa_signature_schemes() {
        let client_hello = test_scanner()
            .build_client_hello()
            .expect("client hello should build");
        let header = [0x00, 0x0d, 0x00, 0x24, 0x00, 0x22];
        let start = client_hello
            .windows(header.len())
            .position(|window| window == header)
            .expect("signature_algorithms extension")
            + header.len();
        let schemes = &client_hello[start..start + 0x22];

        assert!(schemes.ends_with(&[0x09, 0x04, 0x09, 0x05, 0x09, 0x06]));
    }

    #[test]
    fn checked_response_data_rejects_lengths_beyond_the_buffer() {
        let error = checked_response_data(&[0], 2).expect_err("oversized read length must fail");

        assert!(error.to_string().contains("read length exceeded buffer"));
    }

    #[tokio::test]
    async fn write_client_hello_preserves_io_errors() {
        let (mut writer, reader) = tokio::io::duplex(1);
        drop(reader);

        let error = write_client_hello(&mut writer, &[0; 2])
            .await
            .expect_err("closed writer should fail");

        assert!(matches!(error, TlsError::IoError { .. }));
    }

    #[test]
    fn test_client_hello_lengths_match() {
        let scanner = test_scanner();
        let client_hello = scanner
            .build_client_hello()
            .expect("test assertion should succeed");

        let record_len = u16::from_be_bytes([client_hello[3], client_hello[4]]) as usize;
        let handshake_len =
            u32::from_be_bytes([0, client_hello[6], client_hello[7], client_hello[8]]) as usize;

        assert_eq!(record_len, client_hello.len() - 5);
        assert_eq!(handshake_len, client_hello.len() - 9);
    }

    #[tokio::test]
    async fn scan_pre_handshake_captures_server_hello_from_loopback() {
        let server_hello_body = build_server_hello_body(0x03, 0x03, 0, 0x1301, 0x00);
        let server_hello = build_handshake_message(0x02, &server_hello_body);
        let response = build_handshake_record(&[server_hello, build_handshake_message(0x0e, &[])]);
        let expected_response = response.clone();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut record_header = [0; 5];
            socket
                .read_exact(&mut record_header)
                .await
                .expect("server should read ClientHello");
            let client_hello_len =
                u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
            let mut client_hello = vec![0; client_hello_len];
            socket
                .read_exact(&mut client_hello)
                .await
                .expect("server should drain ClientHello before replying");
            socket
                .write_all(&response)
                .await
                .expect("server should write handshake response");
            let mut client_closed = [0];
            let _ = socket.read(&mut client_closed).await;
        });

        let result = PreHandshakeScanner::new(loopback_target(port))
            .with_timeout(Duration::from_secs(2))
            .scan_pre_handshake()
            .await
            .expect("pre-handshake scan should succeed");

        assert!(result.success);
        assert_eq!(result.handshake_data, expected_response);
        assert!(result.server_hello_data.is_some());
        assert_eq!(result.protocol_version.as_deref(), Some("TLS 1.2"));
        assert_eq!(result.cipher_suite.as_deref(), Some("0x1301"));
        assert_eq!(result.compression_method, Some(0));
        assert!(result.certificate_data.is_none());
        server.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn scan_pre_handshake_reports_peer_closed_before_server_hello() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut client_hello_header = [0; 9];
            socket
                .read_exact(&mut client_hello_header)
                .await
                .expect("server should read ClientHello");
        });

        let error = PreHandshakeScanner::new(loopback_target(port))
            .with_timeout(Duration::from_secs(2))
            .scan_pre_handshake()
            .await
            .expect_err("closed peer should fail the scan");

        assert!(matches!(error, TlsError::ConnectionClosed { .. }));
        server.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn scan_pre_handshake_enforces_total_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut client_hello_header = [0; 9];
            socket
                .read_exact(&mut client_hello_header)
                .await
                .expect("server should read ClientHello");
            for _ in 0..20 {
                if socket.write_all(&[0x16]).await.is_err() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        });

        let error = PreHandshakeScanner::new(loopback_target(port))
            .with_timeout(Duration::from_millis(60))
            .scan_pre_handshake()
            .await
            .expect_err("partial reads should still obey the total timeout");

        assert!(matches!(error, TlsError::Timeout { .. }));
        server.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn scan_pre_handshake_rejects_target_without_addresses() {
        let target = Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let error = PreHandshakeScanner::new(target)
            .scan_pre_handshake()
            .await
            .expect_err("target without addresses should fail before connecting");

        assert!(matches!(error, TlsError::Other(_)));
    }

    #[test]
    fn test_sni_extension() {
        let scanner = test_scanner();
        let sni = scanner
            .build_sni_extension()
            .expect("SNI extension should build")
            .expect("a DNS target should carry SNI");

        assert_eq!(sni[0], 0x00);
        assert_eq!(sni[1], 0x00);
        assert!(sni.len() > 4);
    }

    #[test]
    fn client_hello_sends_sni_override_and_omits_ip_literal() {
        use crate::vulnerabilities::test_support::client_hello_sni;

        let hello = PreHandshakeScanner::new(test_target())
            .build_client_hello()
            .expect("client hello should build");
        assert_eq!(client_hello_sni(&hello).as_deref(), Some("example.com"));

        let hello = PreHandshakeScanner::new(test_target())
            .with_sni(Some("vhost.example".to_string()))
            .build_client_hello()
            .expect("client hello should build");
        assert_eq!(client_hello_sni(&hello).as_deref(), Some("vhost.example"));

        let ip_target = Target::with_ips(
            "93.184.216.34".to_string(),
            443,
            vec!["93.184.216.34".parse().expect("valid IP")],
        )
        .expect("target should build");
        let hello = PreHandshakeScanner::new(ip_target)
            .build_client_hello()
            .expect("client hello should build");
        assert_eq!(
            client_hello_sni(&hello),
            None,
            "an IP literal must not be sent as SNI"
        );
    }

    #[tokio::test]
    async fn scan_pre_handshake_sends_sni_override_on_the_wire() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let _ = PreHandshakeScanner::new(sni_capture_target(addr))
            .with_sni(Some("vhost.example".to_string()))
            .with_timeout(Duration::from_secs(2))
            .scan_pre_handshake()
            .await;
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example")
        );
    }

    #[test]
    fn test_parse_handshake_response_server_hello_only() {
        let scanner = test_scanner();
        let server_hello_body = build_server_hello_body(0x03, 0x03, 0, 0x1301, 0x00);
        let server_hello = build_handshake_message(0x02, &server_hello_body);
        let record = build_handshake_record(&[server_hello]);

        let parsed = scanner
            .parse_handshake_response(&record)
            .expect("test assertion should succeed");

        assert_eq!(parsed.protocol_version, Some("TLS 1.2".to_string()));
        assert_eq!(parsed.cipher_suite, Some("0x1301".to_string()));
        assert_eq!(parsed.compression_method, Some(0x00));
        assert!(parsed.server_hello_data.is_some());
        assert!(parsed.certificate_data.is_none());
    }

    #[test]
    fn test_parse_handshake_response_server_hello_with_session_id() {
        // Regression test for S2: cipher_offset must account for session_id_len.
        // Here session_id_len=16, so cipher lives at offset 35+16=51 within the
        // ServerHello body. The old `offset + 34` formula would read into the
        // session_id bytes (0x42) and produce cipher_suite = "0x4242".
        let scanner = test_scanner();
        let server_hello_body = build_server_hello_body(0x03, 0x03, 16, 0xc02f, 0x00);
        let server_hello = build_handshake_message(0x02, &server_hello_body);
        let record = build_handshake_record(&[server_hello]);

        let parsed = scanner
            .parse_handshake_response(&record)
            .expect("test assertion should succeed");

        assert_eq!(parsed.cipher_suite, Some("0xc02f".to_string()));
        assert_eq!(parsed.compression_method, Some(0x00));
    }

    #[test]
    fn test_parse_handshake_response_rejects_oversized_server_hello_session_id() {
        let scanner = test_scanner();
        let mut server_hello_body = build_server_hello_body(0x03, 0x03, 0, 0x1301, 0x00);
        server_hello_body[34] = 32;
        let server_hello = build_handshake_message(0x02, &server_hello_body);
        let record = build_handshake_record(&[server_hello]);

        let err = match scanner.parse_handshake_response(&record) {
            Ok(_) => panic!("oversized ServerHello session ID should fail"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("ServerHello session ID extends beyond handshake")
        );
    }

    #[test]
    fn test_parse_handshake_response_low_version_byte_does_not_panic() {
        // Regression test for S1: if a malformed or non-standard ServerHello
        // arrives with major version byte < 0x02 (legitimately SSLv2-era or
        // adversarial), the previous `version_maj - 2` arithmetic underflowed
        // u8 and panicked in debug builds. The replacement match on the u16
        // version field must map to "Unknown (...)" without panicking.
        let scanner = test_scanner();
        let server_hello_body = build_server_hello_body(0x01, 0x00, 0, 0x0700, 0x00);
        let server_hello = build_handshake_message(0x02, &server_hello_body);
        let record = build_handshake_record(&[server_hello]);

        let parsed = scanner
            .parse_handshake_response(&record)
            .expect("parser must not panic on version bytes < 0x02");
        assert_eq!(
            parsed.protocol_version,
            Some("Unknown (0x0100)".to_string())
        );
    }

    #[test]
    fn test_parse_handshake_response_maps_known_versions() {
        // Regression test: each supported version bytes-pair maps to its canonical
        // name via the u16 match (not arithmetic subtraction).
        let scanner = test_scanner();

        for (major, minor, expected) in [
            (0x03u8, 0x00u8, "SSL 3.0"),
            (0x03, 0x01, "TLS 1.0"),
            (0x03, 0x02, "TLS 1.1"),
            (0x03, 0x03, "TLS 1.2"),
            (0x03, 0x04, "TLS 1.3"),
        ] {
            let body = build_server_hello_body(major, minor, 0, 0x1301, 0x00);
            let msg = build_handshake_message(0x02, &body);
            let record = build_handshake_record(&[msg]);
            let parsed = scanner
                .parse_handshake_response(&record)
                .expect("parse should succeed");
            assert_eq!(parsed.protocol_version, Some(expected.to_string()));
        }
    }

    #[test]
    fn test_parse_handshake_response_with_certificate() {
        let scanner = test_scanner();

        let mut params =
            CertificateParams::new(vec!["example.com".to_string()]).expect("params should build");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "example.com");
        params.distinguished_name = dn;
        let key_pair = KeyPair::generate().expect("key pair should generate");
        let cert = params.self_signed(&key_pair).expect("cert should build");
        let cert_der = cert.der().as_ref().to_vec();

        let server_hello_body = build_server_hello_body(0x03, 0x03, 0, 0xc02f, 0x00);
        let server_hello = build_handshake_message(0x02, &server_hello_body);

        let certificate = build_certificate_record(&cert_der);

        let record = build_handshake_record(&[server_hello, certificate]);

        let parsed = scanner
            .parse_handshake_response(&record)
            .expect("test assertion should succeed");

        let cert_info = parsed
            .certificate_data
            .expect("certificate should be parsed");
        assert!(cert_info.subject.contains("CN=example.com"));
        assert!(cert_info.san.iter().any(|name| name == "example.com"));
        assert!(parsed.server_hello_data.is_some());
    }

    #[tokio::test]
    async fn test_read_until_server_hello_done_handles_fragmented_server_handshake() {
        let mut params =
            CertificateParams::new(vec!["example.com".to_string()]).expect("params should build");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "example.com");
        params.distinguished_name = dn;
        let key_pair = KeyPair::generate().expect("key pair should generate");
        let cert = params.self_signed(&key_pair).expect("cert should build");
        let cert_der = cert.der().as_ref().to_vec();

        let server_hello_body = build_server_hello_body(0x03, 0x03, 0, 0x1301, 0x00);
        let server_hello = build_handshake_message(0x02, &server_hello_body);
        let certificate = build_certificate_record(&cert_der);
        let server_hello_done = build_handshake_message(0x0e, &[]);

        let mut response = Vec::new();
        response.extend_from_slice(&server_hello);
        response.extend_from_slice(&certificate);
        response.extend_from_slice(&server_hello_done);
        let split = server_hello.len() + (certificate.len() / 2);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();

        let handle = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut client_hello = [0u8; 4096];
                let _ = socket
                    .read(&mut client_hello)
                    .await
                    .expect("server should read client hello");
                socket
                    .write_all(&response[..split])
                    .await
                    .expect("server should write first fragment");
                sleep(Duration::from_millis(50)).await;
                socket
                    .write_all(&response[split..])
                    .await
                    .expect("server should write second fragment");
            }
        });

        let bytes_read = read_server_hello_done_from_port(port).await;

        assert!(bytes_read > split);

        handle.await.expect("server task should complete");
    }

    #[tokio::test]
    async fn test_read_until_server_hello_done_allows_large_certificate_flight() {
        let server_hello_body = build_server_hello_body(0x03, 0x03, 0, 0x1301, 0x00);
        let server_hello =
            build_handshake_record(&[build_handshake_message(0x02, &server_hello_body)]);
        let certificate_a =
            build_handshake_record(&[build_handshake_message(0x0b, &[0u8; 10_000])]);
        let certificate_b = build_handshake_record(&[build_handshake_message(0x0b, &[0u8; 8_000])]);
        let server_hello_done = build_handshake_record(&[build_handshake_message(0x0e, &[])]);

        let mut response = Vec::new();
        response.extend_from_slice(&server_hello);
        response.extend_from_slice(&certificate_a);
        response.extend_from_slice(&certificate_b);
        response.extend_from_slice(&server_hello_done);
        let expected_len = response.len();
        assert!(response.len() > 16 * 1024);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();

        let handle = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut client_hello = [0u8; 4096];
                let _ = socket
                    .read(&mut client_hello)
                    .await
                    .expect("server should read client hello");
                socket
                    .write_all(&response)
                    .await
                    .expect("server should write handshake flight");
            }
        });

        let bytes_read = read_server_hello_done_from_port(port).await;

        assert!(bytes_read > 16 * 1024);
        assert_eq!(bytes_read, expected_len);

        handle.await.expect("server task should complete");
    }

    #[test]
    fn test_parse_handshake_response_skips_non_handshake_records() {
        let scanner = test_scanner();
        let mut record = Vec::new();
        record.push(0x15);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&1u16.to_be_bytes());
        record.push(0x00);

        let parsed = scanner
            .parse_handshake_response(&record)
            .expect("test assertion should succeed");
        assert!(parsed.server_hello_data.is_none());
        assert!(parsed.certificate_data.is_none());
    }

    #[test]
    fn test_parse_handshake_response_truncated_record_header() {
        let data = vec![0x16, 0x03, 0x03, 0x00];
        assert_parse_error_contains(&data, "TLS record header truncated");
    }

    #[test]
    fn test_parse_handshake_response_record_length_exceeds_buffer() {
        let mut record = Vec::new();
        record.push(0x16);
        record.push(0x03);
        record.push(0x03);
        record.extend_from_slice(&10u16.to_be_bytes());
        record.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);

        assert_parse_error_contains(&record, "TLS record length exceeds available data");
    }

    #[test]
    fn test_parse_handshake_response_truncated_handshake_message() {
        let mut message = Vec::new();
        message.push(0x02);
        message.extend_from_slice(&u24_len(10));
        message.extend_from_slice(&[0x03, 0x03]);
        let record = build_handshake_record(&[message]);

        assert_parse_error_contains(&record, "Handshake length exceeds available data");
    }

    #[test]
    fn test_parse_handshake_response_rejects_handshake_spanning_records() {
        let mut record = vec![0x16, 0x03, 0x03, 0x00, 0x06];
        record.extend_from_slice(&[
            0x02, // ServerHello
            0x00, 0x00, 0x06, // claims 6-byte body
            0x03, 0x03, // only 2 bytes of body are in this record
        ]);
        record.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x01, 0x00]);

        assert_parse_error_contains(&record, "Handshake length exceeds available data");
    }

    #[test]
    fn test_parse_handshake_response_certificate_length_exceeds() {
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&u24_len(6));
        cert_body.extend_from_slice(&u24_len(16));
        let certificate = build_handshake_message(0x0b, &cert_body);
        let record = build_handshake_record(&[certificate]);

        assert_parse_error_contains(&record, "Certificate list length exceeds available data");
    }

    #[test]
    fn test_parse_handshake_response_invalid_certificate_der_fails() {
        let cert_der = vec![0x30, 0x03, 0x01, 0x02, 0x03];
        let mut cert_body = Vec::new();
        let certs_len = cert_der.len() + 3;
        cert_body.extend_from_slice(&u24_len(certs_len));
        cert_body.extend_from_slice(&u24_len(cert_der.len()));
        cert_body.extend_from_slice(&cert_der);
        let certificate = build_handshake_message(0x0b, &cert_body);
        let record = build_handshake_record(&[certificate]);

        assert_parse_error_contains(&record, "Failed to parse certificate");
    }

    #[test]
    fn test_parse_handshake_response_rejects_truncated_record() {
        // TLS record claims 6 bytes, but only 1 byte of handshake body follows.
        let record = vec![0x16, 0x03, 0x03, 0x00, 0x06, 0x02];

        assert_parse_error_contains(&record, "TLS record length exceeds available data");
    }
}
