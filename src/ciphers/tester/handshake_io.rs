use super::{
    BUFFER_SIZE_MAX_WITH_OVERHEAD, CONTENT_TYPE_HANDSHAKE, CipherTestResult, CipherTester,
    HANDSHAKE_TYPE_SERVER_HELLO, Result, TlsConnectionPool, timeout,
};
use crate::ciphers::CipherSuite;
use crate::protocols::{Protocol, handshake::ClientHelloBuilder};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Error detail of a probe the server ended with a clean close (FIN, no
/// alert, no data) right after the ClientHello.
const SILENT_CLOSE_DETAILS: &str = "server closed connection before cipher probe response";

/// Whether a probe error is a clean close right after the ClientHello.
/// Schannel (Exchange Online, IIS) closes this way instead of sending a
/// `handshake_failure` alert when it shares no suite with the client.
pub(super) fn is_silent_close(error: &crate::TlsError) -> bool {
    matches!(error, crate::TlsError::ConnectionClosed { details } if details == SILENT_CLOSE_DETAILS)
}

/// Error detail of a probe whose STARTTLS exchange failed, before any
/// ClientHello was sent.
const STARTTLS_PROBE_FAILURE: &str = "STARTTLS negotiation failed before cipher probe";

/// Whether a probe failed in its STARTTLS exchange (a `421` greeting, a
/// `454` STARTTLS reply, no greeting in time): the server turned the session
/// away before it saw the suite, so the failure says nothing about it.
pub(super) fn is_session_refusal(error: &crate::TlsError) -> bool {
    matches!(error, crate::TlsError::StarttlsError { details, .. } if details.starts_with(STARTTLS_PROBE_FAILURE))
        || crate::utils::backend_pacer::is_sessions_blocked(error)
}

impl CipherTester {
    #[cfg_attr(coverage_nightly, inline(never))]
    pub async fn test_single_cipher(
        &self,
        cipher: &CipherSuite,
        protocol: Protocol,
    ) -> Result<CipherTestResult> {
        let (supported, handshake_time_ms) = self
            .test_cipher_handshake_only(cipher, protocol, None)
            .await?;

        Ok(CipherTestResult {
            cipher: cipher.clone(),
            supported,
            protocol,
            server_preference: None,
            handshake_time_ms,
        })
    }

    pub(super) async fn try_cipher_handshake_with_pool(
        &self,
        protocol: Protocol,
        cipher_hexcode: u16,
        pool: &Arc<TlsConnectionPool>,
    ) -> Result<bool> {
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        self.try_cipher_handshake_on_ip_with_pool(protocol, cipher_hexcode, addr, pool)
            .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    pub(super) async fn try_cipher_handshake(
        &self,
        protocol: Protocol,
        cipher_hexcode: u16,
    ) -> Result<bool> {
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        self.try_cipher_handshake_on_ip(protocol, cipher_hexcode, addr)
            .await
    }

    /// Run the STARTTLS exchange (when configured) before a probe's hello.
    pub(super) async fn negotiate_probe_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            // Keep the server's reply (e.g. SMTP "454 too many new TLS
            // sessions") in the error so a failed probe stays diagnosable.
            crate::starttls::protocols::negotiate_starttls_with_timeout(
                negotiator.as_ref(),
                stream,
                self.read_timeout,
            )
            .await
            .map_err(|error| {
                // A refused control probe keeps the backend's block.
                self.pacer.probe_refused();
                crate::TlsError::StarttlsError {
                    protocol: starttls_proto.to_string(),
                    details: format!("{STARTTLS_PROBE_FAILURE}: {error}"),
                }
            })?;
            // Later refusals on this backend are throttling, in every phase.
            self.pacer.session_taken();
        }
        Ok(())
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    pub(super) async fn perform_cipher_handshake(
        &self,
        stream: &mut TcpStream,
        protocol: Protocol,
        cipher_hexcode: u16,
    ) -> Result<bool> {
        self.negotiate_probe_starttls(stream).await?;

        let mut builder = ClientHelloBuilder::new(protocol);
        builder.add_cipher(cipher_hexcode);
        let sni_hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let client_hello = builder
            .build_with_group_defaults(sni_hostname.as_deref(), self.tls13_post_quantum_groups)?;

        match timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            let received = Self::read_cipher_probe_response(stream).await?;

            if received.first() == Some(&CONTENT_TYPE_HANDSHAKE)
                && received.get(5) == Some(&HANDSHAKE_TYPE_SERVER_HELLO)
            {
                return Self::server_hello_accepts(&received, protocol, cipher_hexcode);
            }

            if received.first() == Some(&0x15) {
                return Ok(false);
            }

            Err(crate::TlsError::UnexpectedResponse {
                details: "cipher probe did not receive a ServerHello or TLS alert".to_string(),
            })
        })
        .await
        {
            Ok(result) => result,
            Err(_) => Err(crate::TlsError::Timeout {
                duration: Some(self.read_timeout),
            }),
        }
    }

    /// A ServerHello only proves support for the offered suite in the probed
    /// protocol when the server picked that suite and that version: a server
    /// answering a TLS 1.1 offer with a TLS 1.0 ServerHello (or with another
    /// suite) does not accept it in TLS 1.1. TLS 1.3 carries its version in an
    /// extension, so only the suite is checked there.
    fn server_hello_accepts(received: &[u8], protocol: Protocol, cipher: u16) -> Result<bool> {
        let chosen =
            Self::parse_server_hello_cipher(received, received.len())?.ok_or_else(|| {
                crate::TlsError::UnexpectedResponse {
                    details: "cipher probe received a truncated ServerHello".to_string(),
                }
            })?;
        let version = received
            .get(9..11)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
        let version_matches = protocol == Protocol::TLS13 || version == Some(protocol.as_hex());
        let accepted = chosen == cipher && version_matches;
        if !accepted {
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher.probe.server_hello_mismatch", protocol = %protocol, offered_cipher = cipher, chosen_cipher = chosen, server_version = version.unwrap_or_default(), outcome = "not_supported", "ServerHello did not accept the offered suite in the probed protocol");
        }
        Ok(accepted)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    pub(super) async fn read_cipher_probe_response(stream: &mut TcpStream) -> Result<Vec<u8>> {
        let mut response = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let mut total = 0usize;

        loop {
            // A warning alert (unrecognized_name for the probe's SNI) comes
            // before the ServerHello and decides nothing.
            while let Some(skip) =
                crate::protocols::tls_record::leading_warning_alert_len(&response[..total])
            {
                response.copy_within(skip..total, 0);
                total -= skip;
            }
            if total >= 5 {
                let record_len = u16::from_be_bytes([response[3], response[4]]) as usize + 5;
                if record_len > response.len() {
                    return Err(crate::TlsError::UnexpectedResponse {
                        details: "cipher probe response exceeded buffer".to_string(),
                    });
                }
                if total >= record_len {
                    break;
                }
            }

            let n = stream.read(&mut response[total..]).await?;
            if n == 0 {
                if total == 0 {
                    return Err(crate::TlsError::ConnectionClosed {
                        details: SILENT_CLOSE_DETAILS.to_string(),
                    });
                }
                break;
            }
            total += n;
        }

        response.truncate(total);
        Ok(response)
    }

    pub(super) async fn try_cipher_handshake_on_ip_with_pool(
        &self,
        protocol: Protocol,
        cipher_hexcode: u16,
        _addr: std::net::SocketAddr,
        pool: &Arc<TlsConnectionPool>,
    ) -> Result<bool> {
        let mut stream = pool.acquire().await?;

        self.perform_cipher_handshake(&mut stream, protocol, cipher_hexcode)
            .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    pub(super) async fn try_cipher_handshake_on_ip(
        &self,
        protocol: Protocol,
        cipher_hexcode: u16,
        addr: std::net::SocketAddr,
    ) -> Result<bool> {
        let mut stream = match crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => return Err(e),
        };

        self.perform_cipher_handshake(&mut stream, protocol, cipher_hexcode)
            .await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::BUFFER_SIZE_DEFAULT;
    use std::net::IpAddr;

    async fn read_response_from_peer(response: Option<&'static [u8]>) -> Result<Vec<u8>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            if let Some(response) = response {
                socket.write_all(response).await.expect("write response");
            }
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        CipherTester::read_cipher_probe_response(&mut stream).await
    }

    async fn spawn_probe_response(response: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut client_hello = [0u8; 1024];
            let _ = socket.read(&mut client_hello).await;
            socket.write_all(response).await.expect("write response");
        });

        addr
    }

    #[tokio::test]
    async fn test_read_cipher_probe_response_rejects_empty_peer() {
        let error = read_response_from_peer(None)
            .await
            .expect_err("empty peer must be reported as closed");

        assert!(matches!(error, crate::TlsError::ConnectionClosed { .. }));
    }

    #[tokio::test]
    async fn test_read_cipher_probe_response_preserves_partial_header_at_eof() {
        let response = read_response_from_peer(Some(&[0x16, 0x03, 0x03]))
            .await
            .expect("partial response should be returned for caller classification");

        assert_eq!(response, [0x16, 0x03, 0x03]);
    }

    #[tokio::test]
    async fn test_read_cipher_probe_response_rejects_oversized_record() {
        let error = read_response_from_peer(Some(&[0x16, 0x03, 0x03, 0xff, 0xff]))
            .await
            .expect_err("oversized record must be rejected");

        assert!(matches!(error, crate::TlsError::UnexpectedResponse { .. }));
    }

    #[tokio::test]
    async fn cipher_probe_without_addresses_is_an_error() {
        let target = crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let tester = CipherTester::new(target);

        assert!(matches!(
            tester.try_cipher_handshake(Protocol::TLS12, 0xc02f).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[tokio::test]
    async fn cipher_probe_reports_rdp_preamble_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should have an address");
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut request = [0; 19];
            socket
                .read_exact(&mut request)
                .await
                .expect("RDP negotiation request should arrive");
            drop(socket);
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");
        let tester =
            CipherTester::new(target).with_starttls(Some(crate::starttls::StarttlsProtocol::RDP));
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("peer should accept the local connection");

        let error = tester
            .perform_cipher_handshake(&mut stream, Protocol::TLS12, 0xc02f)
            .await
            .expect_err("a peer that closes before RDP negotiation must fail the probe");
        peer.await.expect("mock peer should finish");
        assert!(
            matches!(error, crate::TlsError::StarttlsError { ref protocol, .. } if protocol == "RDP")
        );
    }

    #[tokio::test]
    async fn cipher_probe_pool_wrapper_without_addresses_is_an_error() {
        let target = crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let tester = CipherTester::new(target);
        let pool = Arc::new(TlsConnectionPool::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], 443)),
            1,
            std::time::Duration::from_secs(1),
            None,
        ));

        assert!(matches!(
            tester
                .try_cipher_handshake_with_pool(Protocol::TLS12, 0xc02f, &pool)
                .await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[tokio::test]
    async fn cipher_probe_completes_starttls_before_sending_client_hello() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should have an address");
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            socket
                .write_all(b"220 mail.example.test ESMTP ready\r\n")
                .await
                .expect("SMTP greeting should be sent");

            let mut command = [0; 256];
            let size = socket.read(&mut command).await.expect("EHLO should arrive");
            assert!(String::from_utf8_lossy(&command[..size]).starts_with("EHLO "));
            socket
                .write_all(b"250-mail.example.test\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .expect("SMTP capabilities should be sent");

            let size = socket
                .read(&mut command)
                .await
                .expect("STARTTLS command should arrive");
            assert_eq!(&command[..size], b"STARTTLS\r\n");
            socket
                .write_all(b"220 Ready to start TLS\r\n")
                .await
                .expect("SMTP STARTTLS success should be sent");

            let mut client_hello = [0; 4096];
            let size = socket
                .read(&mut client_hello)
                .await
                .expect("TLS ClientHello should arrive after STARTTLS");
            assert!(size > 0);
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .expect("TLS alert should be sent");
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");
        let tester = CipherTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .with_read_timeout(std::time::Duration::from_secs(1));
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("peer should accept the local connection");

        let supported = tester
            .perform_cipher_handshake(&mut stream, Protocol::TLS12, 0xc02f)
            .await
            .expect("successful STARTTLS negotiation should continue to the TLS probe");
        peer.await.expect("mock SMTP peer should finish");
        assert!(!supported, "a TLS alert is a conclusive cipher rejection");
    }

    #[tokio::test]
    async fn cipher_probe_classifies_alert_and_rejects_unexpected_records() {
        for (response, expected) in [
            (&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28][..], false),
            (&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00][..], true),
        ] {
            let addr = spawn_probe_response(response).await;
            let target = crate::utils::network::Target::with_ips(
                "localhost".to_string(),
                addr.port(),
                vec![IpAddr::from([127, 0, 0, 1])],
            )
            .expect("target should build");
            let result = CipherTester::new(target)
                .with_connect_timeout(std::time::Duration::from_secs(1))
                .with_read_timeout(std::time::Duration::from_secs(1))
                .try_cipher_handshake(Protocol::TLS12, 0xc02f)
                .await;

            if expected {
                assert!(matches!(
                    result,
                    Err(crate::TlsError::UnexpectedResponse { .. })
                ));
            } else {
                let supported = result.expect("TLS alert should be a conclusive rejection");
                assert!(!supported, "TLS alert must not be classified as support");
            }
        }
    }

    #[tokio::test]
    async fn cipher_probe_reads_past_a_warning_alert_before_the_server_hello() {
        // Regression: a server that does not know the SNI name sends a
        // warning unrecognized_name alert and then its ServerHello
        // (`openssl s_server -servername other`); every TLS 1.2 probe read the
        // alert as a rejection and the TLS 1.2 cipher list came out empty.
        let mut response = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70];
        response.extend_from_slice(SERVER_HELLO_TLS12_C02F);
        let addr = spawn_probe_response(Box::leak(response.into_boxed_slice())).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");
        let supported = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1))
            .try_cipher_handshake(Protocol::TLS12, 0xc02f)
            .await
            .expect("the ServerHello after the warning should be read");
        assert!(
            supported,
            "a warning alert must not hide the accepted suite"
        );
    }

    /// A complete TLS 1.2 ServerHello choosing 0xc02f with an empty session id.
    const SERVER_HELLO_TLS12_C02F: &[u8] = &[
        0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0xc0, 0x2f,
        0x00,
    ];

    #[tokio::test]
    async fn server_hello_must_choose_the_offered_suite_and_version() {
        let mut other_suite = SERVER_HELLO_TLS12_C02F.to_vec();
        other_suite[45] = 0x30;
        let mut tls10 = SERVER_HELLO_TLS12_C02F.to_vec();
        tls10[10] = 0x01;
        assert!(
            CipherTester::server_hello_accepts(SERVER_HELLO_TLS12_C02F, Protocol::TLS12, 0xc02f)
                .unwrap()
        );
        // Another suite, or a downgrade to TLS 1.0 for a TLS 1.2 offer, is no
        // proof of support for the offered suite in TLS 1.2.
        assert!(
            !CipherTester::server_hello_accepts(&other_suite, Protocol::TLS12, 0xc02f).unwrap()
        );
        assert!(!CipherTester::server_hello_accepts(&tls10, Protocol::TLS12, 0xc02f).unwrap());
        // TLS 1.3 negotiates its version in an extension; the suite decides.
        assert!(
            CipherTester::server_hello_accepts(SERVER_HELLO_TLS12_C02F, Protocol::TLS13, 0xc02f)
                .unwrap()
        );
        // A ServerHello too short to carry a suite is not proof of support.
        assert!(matches!(
            CipherTester::server_hello_accepts(
                &SERVER_HELLO_TLS12_C02F[..20],
                Protocol::TLS12,
                0xc02f
            ),
            Err(crate::TlsError::UnexpectedResponse { .. })
        ));
        assert!(
            CipherTester::server_hello_accepts(
                &SERVER_HELLO_TLS12_C02F[..45],
                Protocol::TLS12,
                0xc02f
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn cipher_probe_reports_a_matching_server_hello_as_supported() {
        let addr = spawn_probe_response(SERVER_HELLO_TLS12_C02F).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");

        let supported = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(200))
            .try_cipher_handshake(Protocol::TLS12, 0xc02f)
            .await
            .expect("a matching ServerHello should establish cipher support");

        assert!(supported);
    }

    #[tokio::test]
    async fn cipher_probe_times_out_when_peer_does_not_respond() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should have an address");
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut client_hello = [0; 1024];
            let bytes_read = socket
                .read(&mut client_hello)
                .await
                .expect("ClientHello should arrive");
            assert!(bytes_read > 0);
            std::future::pending::<()>().await;
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");

        let error = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_millis(10))
            .try_cipher_handshake(Protocol::TLS12, 0xc02f)
            .await
            .expect_err("a non-responsive peer should time out");
        peer.abort();

        assert!(matches!(error, crate::TlsError::Timeout { .. }));
    }

    #[tokio::test]
    async fn cipher_probe_maps_starttls_negotiation_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener
            .local_addr()
            .expect("listener should have an address");
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept should succeed");
            drop(socket);
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");

        let error = CipherTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1))
            .try_cipher_handshake(Protocol::TLS12, 0xc02f)
            .await
            .expect_err("a closed SMTP greeting should fail STARTTLS negotiation");
        peer.await.expect("mock peer should finish");

        assert!(matches!(error, crate::TlsError::StarttlsError { .. }));
    }

    #[tokio::test]
    async fn test_test_single_cipher_reports_server_hello_support() {
        let addr = spawn_probe_response(SERVER_HELLO_TLS12_C02F).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("target should build");
        let cipher = CipherSuite {
            hexcode: "c02f".to_string(),
            openssl_name: "TEST-CIPHER".to_string(),
            iana_name: "TLS_TEST_CIPHER".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AESGCM".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        };

        let result = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1))
            .test_single_cipher(&cipher, Protocol::TLS12)
            .await
            .expect("cipher probe should succeed");

        assert!(result.supported);
        assert_eq!(result.cipher.hexcode, "c02f");
    }

    #[tokio::test]
    async fn test_read_cipher_probe_response_accepts_record_above_default_buffer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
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

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let response = CipherTester::read_cipher_probe_response(&mut stream)
            .await
            .expect("record should read");

        assert_eq!(response.len(), 5 + BUFFER_SIZE_DEFAULT);
    }
}
