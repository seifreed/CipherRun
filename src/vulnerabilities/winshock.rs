// Winshock Vulnerability Test
// MS14-066, CVE-2014-6321
//
// Winshock is a vulnerability in Microsoft's Schannel (Windows TLS/SSL implementation)
// that allows remote code execution. The vulnerability exists in how Schannel processes
// specially crafted TLS packets during the handshake phase.

use crate::Result;
use crate::constants::{BUFFER_SIZE_MAX_WITH_OVERHEAD, TLS_HANDSHAKE_TIMEOUT};
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

mod client_hello;
mod messages;
mod read_io;
mod result;

pub use result::WinshockTestResult;

/// Winshock vulnerability tester
pub struct WinshockTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchannelDetectionStatus {
    Detected,
    NotDetected,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MalformedHandshakeStatus {
    Handled,
    Inconclusive,
}

impl WinshockTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before each Winshock probe.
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

    fn first_addr(&self) -> Result<std::net::SocketAddr> {
        self.target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)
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

    /// Test for Winshock vulnerability
    pub async fn test(&self) -> Result<WinshockTestResult> {
        let schannel_status = self.detect_schannel().await?;
        if schannel_status == SchannelDetectionStatus::Inconclusive {
            return Ok(WinshockTestResult::inconclusive_schannel_probe());
        }

        let malformed_status = if schannel_status == SchannelDetectionStatus::Detected {
            Some(self.test_malformed_handshake().await?)
        } else {
            None
        };

        Ok(WinshockTestResult::from_probe_status(
            schannel_status,
            malformed_status,
        ))
    }

    /// Detect if server is using Microsoft Schannel
    async fn detect_schannel(&self) -> Result<SchannelDetectionStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

        let addr = self.first_addr()?;

        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(SchannelDetectionStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(&self.target.hostname, None);
        let task_result = crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<SchannelDetectionStatus> {
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                // Certificate validity is irrelevant to which cipher a Schannel server
                // negotiates; a verifying connector would fail the handshake at cert
                // validation on bad-cert hosts and falsely report NotDetected.
                builder.set_verify(SslVerifyMode::NONE);
                let connector = builder.build();

                match connector
                    .configure()?
                    .use_server_name_indication(use_sni)
                    .connect(&hostname, std_stream)
                {
                    Ok(ssl_stream) => {
                        // Check cipher and version patterns typical of Schannel
                        let cipher = ssl_stream
                            .ssl()
                            .current_cipher()
                            .map(|c| c.name().to_string())
                            .unwrap_or_default();

                        // Schannel's top-negotiated ciphers. We check exact equality on the
                        // negotiated cipher (not substring) to avoid flagging servers that merely
                        // support these widely-used suites but prefer something else first.
                        let schannel_ciphers = [
                            "ECDHE-RSA-AES256-SHA384",
                            "ECDHE-RSA-AES128-SHA256",
                            "AES256-SHA256",
                            "AES128-SHA256",
                            "ECDHE-RSA-AES256-GCM-SHA384",
                            "ECDHE-RSA-AES128-GCM-SHA256",
                            "ECDHE-ECDSA-AES256-GCM-SHA384",
                            "ECDHE-ECDSA-AES128-GCM-SHA256",
                        ];

                        if schannel_ciphers.contains(&cipher.as_str()) {
                            Ok(SchannelDetectionStatus::Detected)
                        } else {
                            Ok(SchannelDetectionStatus::NotDetected)
                        }
                    }
                    Err(_) => Ok(SchannelDetectionStatus::Inconclusive),
                }
            },
        )
        .await;
        map_schannel_task_result(task_result)
    }

    /// Test with malformed handshake that triggers Winshock
    async fn test_malformed_handshake(&self) -> Result<MalformedHandshakeStatus> {
        let addr = self.first_addr()?;

        let mut stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(MalformedHandshakeStatus::Inconclusive),
        };

        // Send normal ClientHello first
        let client_hello = client_hello::tls12_rsa()?;
        stream.write_all(&client_hello).await?;

        // Read the full ServerHello record so a fragmented handshake does not
        // get misclassified as inconclusive.
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        match read_io::complete_tls_record(&mut stream, &mut buffer, Duration::from_secs(3)).await {
            Ok(n) if n > 0 => {
                // Send malformed ClientKeyExchange that triggers Winshock
                let malformed_cke = messages::malformed_client_key_exchange();
                stream.write_all(&malformed_cke).await?;

                // Try to read response
                let mut response = vec![0u8; 1024];
                match read_io::complete_tls_record(
                    &mut stream,
                    &mut response,
                    Duration::from_secs(2),
                )
                .await
                {
                    Ok(n) if n > 0 => {
                        // Any server response (TLS alert 0x15 or other) means it handled
                        // the malformed CKE without crashing. TCP RST (below) is the
                        // primary Winshock indicator.
                        Ok(MalformedHandshakeStatus::Handled)
                    }
                    Ok(_) => {
                        // Empty response - connection closed without error
                        Ok(MalformedHandshakeStatus::Handled)
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        // A TCP reset after a deliberately malformed ClientKeyExchange
                        // is the NORMAL response of essentially every TLS stack
                        // (patched Schannel, OpenSSL, BoringSSL, nginx, IIS) and is
                        // also routinely produced by load balancers, IDS/IPS and rate
                        // limiters. It is indistinguishable from the Winshock crash
                        // signature at this layer, so it must NOT be asserted as a
                        // confirmed RCE — that false-positives every well-behaved
                        // server. Remote confirmation of CVE-2014-6321 is not feasible.
                        Ok(MalformedHandshakeStatus::Inconclusive)
                    }
                    Err(_) => Ok(MalformedHandshakeStatus::Inconclusive),
                }
            }
            _ => Ok(MalformedHandshakeStatus::Inconclusive),
        }
    }
}

fn map_schannel_task_result(
    result: std::result::Result<Result<SchannelDetectionStatus>, tokio::task::JoinError>,
) -> Result<SchannelDetectionStatus> {
    result.map_err(|error| {
        crate::TlsError::Other(format!("Winshock blocking task failed: {}", error))
    })?
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{BUFFER_SIZE_DEFAULT, CONTENT_TYPE_HANDSHAKE};
    use crate::vulnerabilities::test_support::localhost_target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_malformed_cke_build() {
        let malformed = messages::malformed_client_key_exchange();

        assert!(malformed.len() > 10);
        assert_eq!(malformed[0], 0x16); // Handshake record
        assert_eq!(malformed[5], 0x10); // ClientKeyExchange
    }

    #[test]
    fn test_client_hello_builder_structure() {
        let hello = client_hello::tls12_rsa().expect("ClientHello should build");

        assert!(hello.len() > 40);
        assert_eq!(hello[0], 0x16); // Handshake record
        assert_eq!(hello[5], 0x01); // ClientHello
    }

    #[test]
    fn test_malformed_cke_contains_padding_pattern() {
        let malformed = messages::malformed_client_key_exchange();

        assert!(malformed.windows(4).any(|w| w == [0x41, 0x41, 0x41, 0x41]));
        assert!(malformed.len() >= 256);
    }

    #[test]
    fn test_malformed_cke_header_lengths() {
        let malformed = messages::malformed_client_key_exchange();

        assert_eq!(malformed[3], 0xff);
        assert_eq!(malformed[4], 0xff);
        assert_eq!(malformed[6], 0xff);
        assert_eq!(malformed[7], 0xff);
        assert_eq!(malformed[8], 0xff);
    }

    #[test]
    fn winshock_starttls_configuration_is_preserved() {
        let tester = WinshockTester::new(localhost_target(443)).with_starttls(
            Some(crate::starttls::StarttlsProtocol::SMTP),
            Some("mail.example.test".to_string()),
            true,
        );

        assert!(matches!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        ));
        assert_eq!(
            tester.starttls_hostname.as_deref(),
            Some("mail.example.test")
        );
        assert!(tester.starttls_server_mode);
    }

    #[tokio::test]
    async fn cancelled_schannel_task_maps_to_a_domain_error() {
        let task = tokio::spawn(async {});
        task.abort();
        let join_error = task.await.expect_err("aborted task should fail to join");

        let error = map_schannel_task_result(Err(join_error))
            .expect_err("join failure should become a domain error");
        assert!(error.to_string().contains("Winshock blocking task failed"));
    }

    #[test]
    fn test_winshock_schannel_probe_failure_is_inconclusive() {
        let result = WinshockTestResult::from_probe_status(
            SchannelDetectionStatus::Detected,
            Some(MalformedHandshakeStatus::Inconclusive),
        );

        assert!(!result.vulnerable);
        assert!(result.schannel_detected);
        assert!(result.inconclusive);
        assert!(result.details.contains("inconclusive"));
    }

    #[tokio::test]
    async fn test_winshock_inactive_target_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = localhost_target(port);

        let tester = WinshockTester::new(target);
        let result = tester.test().await.unwrap();

        assert!(!result.vulnerable);
        assert!(!result.schannel_detected);
        assert!(result.inconclusive, "{result:?}");
        assert!(result.details.contains("inconclusive"), "{result:?}");
    }

    #[tokio::test]
    async fn test_winshock_tls_handshake_failure_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let target = localhost_target(port);

        let tester = WinshockTester::new(target);
        let result = tester.test().await.unwrap();
        accept_task.await.unwrap();

        assert!(!result.vulnerable);
        assert!(!result.schannel_detected);
        assert!(result.inconclusive, "{result:?}");
        assert!(result.details.contains("inconclusive"), "{result:?}");
    }

    #[tokio::test]
    async fn test_winshock_successful_non_schannel_handshake_is_not_vulnerable() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should generate");
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![generated.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(
                        generated.signing_key.serialize_der(),
                    ),
                ),
            )
            .expect("test server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("Winshock probe should connect");
            acceptor
                .accept(stream)
                .await
                .expect("TLS handshake should complete");
        });

        let result = WinshockTester::new(localhost_target(port))
            .test()
            .await
            .expect("successful TLS should produce a classification");
        server.await.expect("test TLS server should complete");

        assert!(!result.vulnerable);
        assert!(!result.inconclusive, "{result:?}");
        assert!(!result.schannel_detected, "{result:?}");
        assert!(result.details.contains("Schannel not detected"));
    }

    #[tokio::test]
    async fn test_winshock_detected_schannel_completes_malformed_handshake_probe() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should generate");
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites.retain(|suite| {
            suite.suite() == rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        });
        let server_config =
            rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .expect("TLS 1.2 server config should build")
                .with_no_client_auth()
                .with_single_cert(
                    vec![generated.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(
                            generated.signing_key.serialize_der(),
                        ),
                    ),
                )
                .expect("test server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("Schannel detection should connect");
            acceptor
                .accept(stream)
                .await
                .expect("TLS 1.2 Schannel cipher handshake should complete");

            let (mut stream, _) = listener
                .accept()
                .await
                .expect("malformed handshake probe should reconnect");
            let mut hello_header = [0u8; 5];
            stream
                .read_exact(&mut hello_header)
                .await
                .expect("ClientHello header should arrive");
            let hello_length = u16::from_be_bytes([hello_header[3], hello_header[4]]) as usize;
            let mut hello_body = vec![0u8; hello_length];
            stream
                .read_exact(&mut hello_body)
                .await
                .expect("ClientHello body should arrive");
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("complete TLS record should be sent");

            let cke_remaining_len = messages::malformed_client_key_exchange().len() - 6;
            let mut cke = vec![0u8; 6 + cke_remaining_len];
            stream
                .read_exact(&mut cke)
                .await
                .expect("malformed ClientKeyExchange should arrive");
            assert_eq!(cke[0], 0x16);
            assert_eq!(cke[5], 0x10);
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .expect("TLS alert should be sent");
        });

        let result = WinshockTester::new(localhost_target(port))
            .test()
            .await
            .expect("detected Schannel should produce a classification");
        server.await.expect("local Schannel fixture should finish");

        assert!(result.schannel_detected, "{result:?}");
        assert!(!result.vulnerable, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
        assert!(result.details.contains("Likely patched or protected"));
    }

    #[tokio::test]
    async fn malformed_handshake_probe_treats_tls_alert_as_handled() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let cke_remaining_len = messages::malformed_client_key_exchange().len() - 6;
        let (close_server, wait_for_client) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("malformed probe should connect");
            let mut hello_header = [0u8; 5];
            stream
                .read_exact(&mut hello_header)
                .await
                .expect("ClientHello record header should arrive");
            let hello_length = u16::from_be_bytes([hello_header[3], hello_header[4]]) as usize;
            let mut hello_body = vec![0u8; hello_length];
            stream
                .read_exact(&mut hello_body)
                .await
                .expect("ClientHello record body should arrive");
            assert_eq!(hello_header[0], 0x16);

            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("complete TLS record should be sent");

            let mut cke_header = [0u8; 5];
            stream
                .read_exact(&mut cke_header)
                .await
                .expect("malformed ClientKeyExchange record header should arrive");
            let mut cke_message_type = [0u8; 1];
            stream
                .read_exact(&mut cke_message_type)
                .await
                .expect("ClientKeyExchange message type should arrive");
            let mut cke_remaining = vec![0u8; cke_remaining_len];
            stream
                .read_exact(&mut cke_remaining)
                .await
                .expect("malformed ClientKeyExchange body should arrive");
            assert_eq!(cke_header[0], 0x16);
            assert_eq!(cke_header[3..], [0xff, 0xff]);
            assert_eq!(cke_message_type[0], 0x10);

            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .expect("TLS alert should be sent");
            let _ = wait_for_client.await;
        });

        let tester = WinshockTester::new(
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );
        let status = tester
            .test_malformed_handshake()
            .await
            .expect("valid alert response should be classified");
        close_server
            .send(())
            .expect("test server should still be waiting for client read");
        server.await.expect("test server should complete");

        assert_eq!(status, MalformedHandshakeStatus::Handled);
    }

    #[tokio::test]
    async fn malformed_handshake_probe_treats_clean_close_as_handled() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("malformed probe should connect");
            let mut hello_header = [0u8; 5];
            stream
                .read_exact(&mut hello_header)
                .await
                .expect("ClientHello record header should arrive");
            let hello_length = u16::from_be_bytes([hello_header[3], hello_header[4]]) as usize;
            let mut hello_body = vec![0u8; hello_length];
            stream
                .read_exact(&mut hello_body)
                .await
                .expect("ClientHello record body should arrive");
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("complete TLS record should be sent");

            let mut cke_header = [0u8; 5];
            stream
                .read_exact(&mut cke_header)
                .await
                .expect("malformed ClientKeyExchange header should arrive");
            let cke_body_length = messages::malformed_client_key_exchange().len() - 5;
            let mut cke_body = vec![0u8; cke_body_length];
            stream
                .read_exact(&mut cke_body)
                .await
                .expect("malformed ClientKeyExchange body should arrive");
        });

        let tester = WinshockTester::new(
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );
        let status = tester
            .test_malformed_handshake()
            .await
            .expect("clean server close should be classified");
        server.await.expect("test server should complete");

        assert_eq!(status, MalformedHandshakeStatus::Handled);
    }

    #[tokio::test]
    async fn malformed_handshake_probe_classifies_tcp_reset_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("malformed probe should connect");
            let mut hello_header = [0u8; 5];
            stream
                .read_exact(&mut hello_header)
                .await
                .expect("ClientHello record header should arrive");
            let hello_length = u16::from_be_bytes([hello_header[3], hello_header[4]]) as usize;
            let mut hello_body = vec![0u8; hello_length];
            stream
                .read_exact(&mut hello_body)
                .await
                .expect("ClientHello record body should arrive");
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("complete TLS record should be sent");

            let mut first_cke_byte = [0u8; 1];
            stream
                .read_exact(&mut first_cke_byte)
                .await
                .expect("malformed ClientKeyExchange should arrive");
            tokio::time::sleep(Duration::from_millis(20)).await;
            // Closing with unread ClientKeyExchange bytes makes TCP report a reset.
        });

        let tester = WinshockTester::new(
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );
        let status = tester
            .test_malformed_handshake()
            .await
            .expect("TCP reset should be classified, not propagated");
        server.await.expect("test server should complete");

        assert_eq!(status, MalformedHandshakeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn malformed_handshake_probe_treats_invalid_response_record_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("malformed probe should connect");
            let mut hello_header = [0u8; 5];
            stream
                .read_exact(&mut hello_header)
                .await
                .expect("ClientHello record header should arrive");
            let hello_length = u16::from_be_bytes([hello_header[3], hello_header[4]]) as usize;
            let mut hello_body = vec![0u8; hello_length];
            stream
                .read_exact(&mut hello_body)
                .await
                .expect("ClientHello record body should arrive");
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("complete TLS record should be sent");

            let mut cke = vec![0u8; messages::malformed_client_key_exchange().len()];
            stream
                .read_exact(&mut cke)
                .await
                .expect("malformed ClientKeyExchange should arrive");
            stream
                .write_all(&[0x16, 0x03, 0x03, 0xff, 0xff])
                .await
                .expect("oversized TLS response header should be sent");
        });

        let tester = WinshockTester::new(
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );
        let status = tester
            .test_malformed_handshake()
            .await
            .expect("invalid response records should be classified, not propagated");
        server.await.expect("test server should complete");

        assert_eq!(status, MalformedHandshakeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn malformed_handshake_probe_without_server_hello_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("malformed probe should connect");
            let mut hello_header = [0u8; 5];
            stream
                .read_exact(&mut hello_header)
                .await
                .expect("ClientHello record header should arrive");
            let hello_length = u16::from_be_bytes([hello_header[3], hello_header[4]]) as usize;
            let mut hello_body = vec![0u8; hello_length];
            stream
                .read_exact(&mut hello_body)
                .await
                .expect("ClientHello record body should arrive");
        });

        let tester = WinshockTester::new(
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );
        let status = tester
            .test_malformed_handshake()
            .await
            .expect("missing ServerHello should produce an inconclusive outcome");
        server.await.expect("test server should complete");

        assert_eq!(status, MalformedHandshakeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn malformed_handshake_probe_connection_failure_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        drop(listener);
        let tester = WinshockTester::new(
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );

        let status = tester
            .test_malformed_handshake()
            .await
            .expect("connection failure should remain inconclusive");

        assert_eq!(status, MalformedHandshakeStatus::Inconclusive);
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_winshock_read_complete_tls_record_handles_fragmented_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let response = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
            let _ = socket.write_all(&response[..2]).await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let _ = socket.write_all(&response[2..]).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buffer = [0u8; 32];
        let n = read_io::complete_tls_record(&mut stream, &mut buffer, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(n, 7);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_winshock_read_complete_tls_record_returns_truncated_record_on_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket
                .write_all(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x02, 0x01])
                .await
                .unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut buffer = [0u8; 16];
        let n = read_io::complete_tls_record(&mut stream, &mut buffer, Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(n, 6);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_winshock_read_complete_tls_record_stops_on_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut buffer = [0u8; 16];
        let n = read_io::complete_tls_record(&mut stream, &mut buffer, Duration::from_millis(10))
            .await
            .unwrap();

        assert_eq!(n, 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_winshock_read_complete_tls_record_accepts_record_above_default_buffer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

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

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let n = read_io::complete_tls_record(&mut stream, &mut buffer, Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(n, 5 + BUFFER_SIZE_DEFAULT);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_winshock_read_complete_tls_record_rejects_oversized_record_for_buffer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket
                .write_all(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x20])
                .await
                .unwrap();
            socket.write_all(&[0u8; 8]).await.unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut buffer = [0u8; 16];
        let err = read_io::complete_tls_record(&mut stream, &mut buffer, Duration::from_secs(1))
            .await
            .expect_err("oversized record should fail");

        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        server.await.unwrap();
    }
}
