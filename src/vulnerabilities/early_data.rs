// 0-RTT / Early Data Replay Vulnerability Test
// TLS 1.3 0-RTT replay attacks
//
// TLS 1.3 allows 0-RTT (zero round-trip time) for faster reconnections,
// but this can enable replay attacks if the server doesn't implement
// proper anti-replay mechanisms.
//
// Attack vectors:
// - Replay of idempotent HTTP requests
// - Bypassing application-level replay protection
// - Duplicating sensitive operations
//
// References:
// - RFC 8446 Section 8 (TLS 1.3)
// - RFC 8470 (Using Early Data in HTTP)
// - OWASP: TLS 1.3 0-RTT Security Considerations

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::network::Target;
use rustls::ClientConfig;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::time::timeout;

mod replay;
mod result;
mod result_analysis;
mod status;

pub use result::{EarlyDataSizeInfo, EarlyDataTestResult, ReplayTestResult};
use status::{EarlyDataSupportStatus, Tls13SupportStatus};

/// 0-RTT / Early Data vulnerability tester
pub struct EarlyDataTester<'a> {
    target: &'a Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    /// Largest early-data allowance rustls reported for a resumed session
    /// (taken from the server's NewSessionTicket `early_data` extension).
    observed_max_early_data: AtomicU32,
}

/// Log why a 0-RTT probe could not complete; the verdict is then inconclusive.
fn log_zero_rtt_probe_incomplete(stage: &'static str, error: &dyn std::fmt::Display) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "vulnerability.early_data.probe_incomplete", stage, error = %error, outcome = "inconclusive", "0-RTT probe could not complete");
}

impl<'a> EarlyDataTester<'a> {
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            observed_max_early_data: AtomicU32::new(0),
        }
    }

    /// Configure STARTTLS negotiation before each 0-RTT probe.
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

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI
    /// and HTTP `Host`.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Name the TLS handshakes present: the SNI override or the target hostname.
    fn tls_hostname(&self) -> &str {
        self.sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname)
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(self.target)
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

    /// Test for 0-RTT / Early Data replay vulnerability
    pub async fn test(&self) -> Result<EarlyDataTestResult> {
        // Test 1: Check if server supports early_data extension
        let early_data_support = self.test_early_data_support().await?;
        let supports_early_data = matches!(early_data_support, EarlyDataSupportStatus::Supported);

        if matches!(early_data_support, EarlyDataSupportStatus::Inconclusive) {
            return Ok(result_analysis::early_data_support_inconclusive());
        }

        if !supports_early_data {
            return Ok(result_analysis::early_data_not_supported());
        }

        // Test 2: Check max_early_data_size
        let early_data_info = self.get_max_early_data_size().await?;

        // Test 3: Attempt to replay 0-RTT data
        let replay_result = self.test_replay_attack().await?;

        Ok(result_analysis::supported_early_data_result(
            &early_data_info,
            &replay_result,
        ))
    }

    /// Test if the server accepts TLS 1.3 0-RTT / early data.
    async fn test_early_data_support(&self) -> Result<EarlyDataSupportStatus> {
        // TLS 1.3 connectivity is NOT equivalent to early_data support; the
        // server must issue an early-data-capable ticket and accept replayed
        // early data, which is exercised via session resumption.
        self.probe_zero_rtt_early_data().await
    }

    /// Get max_early_data_size from the TLS 1.3 session ticket.
    ///
    /// The value is the early-data allowance carried in the server's
    /// NewSessionTicket `early_data` extension (RFC 8446 Section 4.6.1), as
    /// exposed by rustls when a resumed connection offers 0-RTT data.
    async fn get_max_early_data_size(&self) -> Result<EarlyDataSizeInfo> {
        match self.connect_tls13().await? {
            Tls13SupportStatus::Supported => {}
            Tls13SupportStatus::NotSupported => {
                return Ok(EarlyDataSizeInfo {
                    tls13_supported: false,
                    early_data_supported: false,
                    max_early_data_size: None,
                    is_estimated: false,
                    inconclusive: false,
                });
            }
            Tls13SupportStatus::Inconclusive => {
                return Ok(EarlyDataSizeInfo {
                    tls13_supported: false,
                    early_data_supported: false,
                    max_early_data_size: None,
                    is_estimated: false,
                    inconclusive: true,
                });
            }
        }

        // Determine real 0-RTT early-data acceptance via session resumption.
        let early_data_accepted = self.probe_zero_rtt_early_data().await?;

        if matches!(early_data_accepted, EarlyDataSupportStatus::Inconclusive) {
            return Ok(EarlyDataSizeInfo {
                tls13_supported: true,
                early_data_supported: false,
                max_early_data_size: None,
                is_estimated: false,
                inconclusive: true,
            });
        }

        if !matches!(early_data_accepted, EarlyDataSupportStatus::Supported) {
            return Ok(EarlyDataSizeInfo {
                tls13_supported: true,
                early_data_supported: false,
                max_early_data_size: None,
                is_estimated: false,
                inconclusive: false,
            });
        }

        let observed = self.observed_max_early_data.load(Ordering::Relaxed);
        Ok(EarlyDataSizeInfo {
            tls13_supported: true,
            early_data_supported: true,
            max_early_data_size: (observed > 0).then_some(observed),
            is_estimated: false,
            inconclusive: false,
        })
    }

    /// Detect whether the server accepts TLS 1.3 0-RTT (early data).
    ///
    /// 0-RTT acceptance is signalled in the encrypted EncryptedExtensions and is
    /// only exercised on a *resumed* connection, so it cannot be read from a
    /// single cleartext ServerHello (the previous approach reported a false
    /// negative for every standard server). This performs the real test: a
    /// warm-up handshake plus request/response makes the server issue a
    /// NewSessionTicket into a shared resumption store, then a resumed handshake
    /// offers early data and checks whether the server accepted it via rustls'
    /// `is_early_data_accepted`.
    async fn probe_zero_rtt_early_data(&self) -> Result<EarlyDataSupportStatus> {
        let domain = match crate::utils::network::server_name_for_hostname(self.tls_hostname()) {
            Ok(d) => d,
            Err(_) => return Ok(EarlyDataSupportStatus::Inconclusive),
        };

        // A scanner must be able to probe 0-RTT behaviour even on hosts with
        // expired/self-signed certificates (certificate validity is assessed
        // separately), so use the non-verifying connector — matching the rest of
        // the scanner's inspection paths. It offers the ML-KEM groups after the
        // classical ones, so a post-quantum-only server still completes the
        // handshake; rustls then remembers the group for the resumed hello.
        let mut config = crate::utils::insecure_tls::insecure_post_quantum_client_config()?;
        // Required for tokio-rustls to transmit early data on a resumed session.
        config.enable_early_data = true;
        let config = Arc::new(config);

        let addr = match self.probe_addr() {
            Ok(addr) => addr,
            Err(_) => return Ok(EarlyDataSupportStatus::Inconclusive),
        };

        Ok(self
            .probe_zero_rtt_early_data_on_addr(addr, &config, domain)
            .await)
    }

    async fn probe_zero_rtt_early_data_on_addr(
        &self,
        addr: std::net::SocketAddr,
        config: &Arc<ClientConfig>,
        domain: rustls::pki_types::ServerName<'static>,
    ) -> EarlyDataSupportStatus {
        // Warm-up: a full handshake plus a request/response exchange so the
        // server issues a NewSessionTicket, which rustls stores in the shared
        // resumption store. If this fails we cannot test 0-RTT — inconclusive.
        if let Err(error) = self.warm_up_session(addr, config, domain.clone()).await {
            log_zero_rtt_probe_incomplete("warm_up", &error);
            return EarlyDataSupportStatus::Inconclusive;
        }

        self.probe_resumed_early_data(addr, config, domain).await
    }

    /// Establish a resumable session by completing a handshake and exchanging a
    /// request so the server delivers a NewSessionTicket.
    async fn warm_up_session(
        &self,
        addr: std::net::SocketAddr,
        config: &Arc<ClientConfig>,
        domain: rustls::pki_types::ServerName<'static>,
    ) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let stream = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await?;
        let connector = tokio_rustls::TlsConnector::from(config.clone());
        let request = self.minimal_http_request();

        timeout(TLS_HANDSHAKE_TIMEOUT, async {
            let mut tls = connector.connect(domain, stream).await?;
            tls.write_all(request.as_bytes()).await?;
            tls.flush().await?;
            // Read the response so rustls processes the NewSessionTicket and
            // stores it in the resumption store for the resumed probe.
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf).await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| crate::TlsError::Other("0-RTT warm-up handshake timed out".to_string()))?
        .map_err(|e| crate::TlsError::Other(format!("0-RTT warm-up handshake failed: {e}")))?;
        Ok(())
    }

    /// Resume the session offering 0-RTT early data and report whether the
    /// server accepted it.
    async fn probe_resumed_early_data(
        &self,
        addr: std::net::SocketAddr,
        config: &Arc<ClientConfig>,
        domain: rustls::pki_types::ServerName<'static>,
    ) -> EarlyDataSupportStatus {
        #[cfg(not(feature = "rustls"))]
        {
            let _ = (addr, config, domain);
            EarlyDataSupportStatus::from_probe(None)
        }

        #[cfg(feature = "rustls")]
        {
            use tokio::io::AsyncWriteExt;

            let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
                Ok(s) => s,
                Err(error) => {
                    log_zero_rtt_probe_incomplete("resumed_connect", &error);
                    return EarlyDataSupportStatus::Inconclusive;
                }
            };
            let connector = tokio_rustls::TlsConnector::from(config.clone()).early_data(true);
            let request = self.minimal_http_request();

            let accepted = timeout(TLS_HANDSHAKE_TIMEOUT, async {
                let mut tls = connector.connect(domain, stream).await?;
                // A resumable early-data ticket exposes the server's allowance
                // before any early data is written.
                if let Some(early_data) = tls.get_mut().1.early_data() {
                    let allowance = u32::try_from(early_data.bytes_left()).unwrap_or(u32::MAX);
                    self.observed_max_early_data
                        .fetch_max(allowance, Ordering::Relaxed);
                }
                // With early data enabled and a resumable ticket, this write is sent
                // as 0-RTT data before the handshake completes.
                tls.write_all(request.as_bytes()).await?;
                // flush() drives the handshake to completion (tokio-rustls finishes
                // the handshake on the write path while early data is buffered), so
                // 0-RTT acceptance is decided once it returns — no read required.
                tls.flush().await?;
                Ok::<bool, std::io::Error>(tls.get_ref().1.is_early_data_accepted())
            })
            .await;

            EarlyDataSupportStatus::from_probe(
                match accepted.unwrap_or(Err(std::io::ErrorKind::TimedOut.into())) {
                    Ok(accepted) => Some(accepted),
                    Err(error) => {
                        log_zero_rtt_probe_incomplete("resumed_handshake", &error);
                        None
                    }
                },
            )
        }
    }

    /// The request whose response carries the session ticket. It sends the
    /// browser User-Agent: a CDN that stalls requests without one would time
    /// out the warm-up and leave 0-RTT untested.
    fn minimal_http_request(&self) -> String {
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nConnection: close\r\n\r\n",
            self.tls_hostname(),
            crate::utils::sneaky::BROWSER_USER_AGENT
        )
    }

    /// Send 0-RTT data on two consecutive resumed connections.
    ///
    /// rustls hands out each TLS 1.3 ticket at most once, so the two probes use
    /// distinct tickets and distinct ClientHellos. Acceptance of both therefore
    /// shows that 0-RTT is enabled, not that a byte-identical replay is accepted:
    /// servers with single-use tickets or ClientHello recording (RFC 8446
    /// Section 8) accept both probes and still reject a real replay. The result
    /// is reported as a potential exposure rather than a confirmed replay.
    async fn test_replay_attack(&self) -> Result<ReplayTestResult> {
        // First, check if TLS 1.3 is supported
        match self.connect_tls13().await? {
            Tls13SupportStatus::Supported => {}
            Tls13SupportStatus::NotSupported => {
                return Ok(ReplayTestResult {
                    tested: false,
                    vulnerable: false,
                    inconclusive: false,
                    details: "Server does not support TLS 1.3 - 0-RTT not applicable".to_string(),
                });
            }
            Tls13SupportStatus::Inconclusive => {
                return Ok(ReplayTestResult {
                    tested: false,
                    vulnerable: false,
                    inconclusive: true,
                    details:
                        "TLS 1.3 support inconclusive - 0-RTT replay test could not be performed"
                            .to_string(),
                });
            }
        }

        // Check if early_data extension is supported
        let early_data_info = self.get_max_early_data_size().await?;

        if early_data_info.inconclusive {
            return Ok(ReplayTestResult {
                tested: false,
                vulnerable: false,
                inconclusive: true,
                details: "Early Data support inconclusive - replay test could not be performed"
                    .to_string(),
            });
        }

        if !early_data_info.early_data_supported {
            return Ok(ReplayTestResult {
                tested: false,
                vulnerable: false,
                inconclusive: false,
                details: "Server does not advertise early_data support - 0-RTT not enabled"
                    .to_string(),
            });
        }

        // `connect_tls13` above already validated this same immutable target
        // hostname, so a second fallible conversion cannot produce a distinct
        // result here.
        let domain = crate::utils::network::server_name_for_hostname(self.tls_hostname())?;
        let mut config = crate::utils::insecure_tls::insecure_post_quantum_client_config()?;
        config.enable_early_data = true;
        let config = Arc::new(config);

        // The TLS 1.3 and early-data probes above already required this same
        // immutable target address to be available.
        let addr = self.probe_addr()?;

        if let Err(error) = self.warm_up_session(addr, &config, domain.clone()).await {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.early_data.replay.warm_up_failed", error_code = error.observability_code(), "0-RTT replay warm-up handshake failed");
            return Ok(replay::inconclusive_with_size(&early_data_info));
        }

        let first = self
            .probe_resumed_early_data(addr, &config, domain.clone())
            .await;
        let second = self.probe_resumed_early_data(addr, &config, domain).await;

        let decided = [first, second].contains(&EarlyDataSupportStatus::Supported)
            || (first, second)
                == (
                    EarlyDataSupportStatus::NotSupported,
                    EarlyDataSupportStatus::NotSupported,
                );
        if decided {
            Ok(replay::classify_pair(first, second))
        } else {
            Ok(replay::inconclusive_with_size(&early_data_info))
        }
    }

    /// Attempt to connect with TLS 1.3
    async fn connect_tls13(&self) -> Result<Tls13SupportStatus> {
        let addr = self.probe_addr()?;
        let domain = crate::utils::network::server_name_for_hostname(self.tls_hostname())?;
        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.early_data.tls13.connect_failed", error_code = error.observability_code(), "TLS 1.3 support probe could not connect");
                return Ok(Tls13SupportStatus::Inconclusive);
            }
        };

        // Certificate validity is assessed separately; use the non-verifying
        // connector, offering the ML-KEM groups for post-quantum-only servers.
        let config = crate::utils::insecure_tls::insecure_post_quantum_client_config()?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        match timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(domain, stream)).await {
            Ok(Ok(tls_stream)) => {
                let (_, connection) = tls_stream.get_ref();
                if connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                    Ok(Tls13SupportStatus::Supported)
                } else {
                    Ok(Tls13SupportStatus::NotSupported)
                }
            }
            Ok(Err(_)) | Err(_) => Ok(Tls13SupportStatus::Inconclusive),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::localhost_target;
    use std::net::{IpAddr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    /// Spawn a local TLS 1.3 server with the given early-data limit (0 disables
    /// 0-RTT). Returns the bound address; the server runs as a detached task.
    async fn spawn_tls13_server(max_early_data_size: u32) -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );

        let mut server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_config.max_early_data_size = max_early_data_size;
        spawn_tls_server(server_config).await
    }

    /// A TLS 1.3 server with 0-RTT enabled whose only key exchange group is
    /// X25519MLKEM768.
    async fn spawn_post_quantum_only_tls13_server() -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_config.max_early_data_size = 16384;
        spawn_tls_server(server_config).await
    }

    /// Regression: the 0-RTT probes offered classical groups only, so an
    /// X25519MLKEM768-only server failed every handshake and early data
    /// stayed inconclusive.
    #[tokio::test]
    async fn early_data_is_measured_on_post_quantum_only_server() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_post_quantum_only_tls13_server().await;
        let target = localhost_target(addr.port());
        let tester = EarlyDataTester::new(&target);

        assert_eq!(
            tester.connect_tls13().await.unwrap(),
            Tls13SupportStatus::Supported
        );
        assert_eq!(
            tester.probe_zero_rtt_early_data().await.unwrap(),
            EarlyDataSupportStatus::Supported
        );
        let result = tester.test().await.unwrap();
        assert!(result.supports_early_data);
        assert_eq!(result.max_early_data_size, Some(16384));
    }

    async fn spawn_tls12_server() -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let server_config =
            crate::utils::rustls_provider::test_config::server_builder_with_versions(&[
                &rustls::version::TLS12,
            ])
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        spawn_tls_server(server_config).await
    }

    async fn spawn_tls13_handshake_only_server(connection_count: usize) -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for _ in 0..connection_count {
                let (stream, _) = listener.accept().await.unwrap();
                let _ = acceptor.accept(stream).await;
            }
        });

        addr
    }

    /// A TLS 1.3 server with 0-RTT enabled that accepts `connections`
    /// connections, answering an HTTP request from the third one on, then
    /// stops listening.
    async fn spawn_tls13_server_for_replay_fallback(connections: usize) -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_config.max_early_data_size = 16_384;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for connection_index in 0..connections {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    continue;
                };
                if connection_index >= 2 {
                    let mut request = [0; 1024];
                    let _ = tls.read(&mut request).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = tls.flush().await;
                }
            }
        });

        addr
    }

    async fn spawn_tls_server(server_config: rustls::ServerConfig) -> SocketAddr {
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(stream).await {
                            // Consume the request (and any 0-RTT early data) and
                            // reply, so the session ticket flushes to the client.
                            let mut buf = [0u8; 1024];
                            let _ = tls.read(&mut buf).await;
                            let _ = tls
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            let _ = tls.flush().await;
                        }
                    });
                }
            }
        });

        addr
    }

    #[tokio::test]
    async fn test_probe_zero_rtt_without_early_data_reports_not_supported() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(0).await;
        let target = localhost_target(addr.port());

        let tester = EarlyDataTester::new(&target);
        let status = tester.probe_zero_rtt_early_data().await.unwrap();

        assert_eq!(status, EarlyDataSupportStatus::NotSupported);
    }

    #[tokio::test]
    async fn test_probe_zero_rtt_without_socket_addresses_is_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let target = Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let status = EarlyDataTester::new(&target)
            .probe_zero_rtt_early_data()
            .await
            .expect("an empty address list should be an inconclusive probe");

        assert_eq!(status, EarlyDataSupportStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_max_early_data_size_is_not_supported_on_tls12_only_server() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls12_server().await;
        let target = localhost_target(addr.port());

        let info = EarlyDataTester::new(&target)
            .get_max_early_data_size()
            .await
            .expect("TLS 1.2 should complete without a 0-RTT result");

        assert!(!info.tls13_supported);
        assert!(!info.early_data_supported);
        assert!(info.max_early_data_size.is_none());
        assert!(!info.is_estimated);
        assert!(!info.inconclusive);
    }

    #[tokio::test]
    async fn replay_test_reports_tls12_as_not_applicable() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls12_server().await;
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target)
            .test_replay_attack()
            .await
            .expect("TLS 1.2 should produce a completed not-applicable result");

        assert!(!result.tested);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(result.details.contains("does not support TLS 1.3"));
    }

    #[tokio::test]
    async fn replay_test_reports_inconclusive_when_tls13_cannot_be_checked() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target)
            .test_replay_attack()
            .await
            .expect("an unavailable TLS 1.3 endpoint should produce a result");

        assert!(!result.tested);
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.contains("TLS 1.3 support inconclusive"));
    }

    #[tokio::test]
    async fn replay_test_reports_inconclusive_when_early_data_probe_fails() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_handshake_only_server(2).await;
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target)
            .test_replay_attack()
            .await
            .expect("a failed 0-RTT probe after TLS 1.3 should be inconclusive");

        assert!(!result.tested);
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.contains("Early Data support inconclusive"));
    }

    /// A TLS 1.3 server that serves its first connection (handshake, HTTP
    /// response, session ticket), then drops a second connection unanswered
    /// when `drop_second`, or stops listening.
    async fn spawn_server_serving_one_connection(drop_second: bool) -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            if drop_second {
                drop(listener.accept().await.unwrap());
            }
        });
        addr
    }

    /// Stages of the `probe_incomplete` events the 0-RTT probe logs against
    /// the server at `addr`, which must leave the probe inconclusive.
    async fn zero_rtt_incomplete_stages(addr: SocketAddr) -> Vec<String> {
        crate::utils::insecure_tls::ensure_ring_provider();
        let target = localhost_target(addr.port());
        let (logs, guard) = crate::test_tracing::capture_json_logs();

        let status = EarlyDataTester::new(&target)
            .probe_zero_rtt_early_data()
            .await
            .unwrap();

        drop(guard);
        assert!(matches!(status, EarlyDataSupportStatus::Inconclusive));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        logs.lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|event| {
                event["fields"]["event_name"] == "vulnerability.early_data.probe_incomplete"
            })
            .map(|event| {
                assert_eq!(event["level"], "WARN", "{event}");
                assert_eq!(event["fields"]["outcome"], "inconclusive", "{event}");
                assert!(event["fields"]["error"].as_str().is_some(), "{event}");
                event["fields"]["stage"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[tokio::test]
    async fn incomplete_zero_rtt_probes_log_their_stage() {
        assert_eq!(
            zero_rtt_incomplete_stages(spawn_tls13_handshake_only_server(1).await).await,
            ["warm_up"]
        );
        assert_eq!(
            zero_rtt_incomplete_stages(spawn_server_serving_one_connection(false).await).await,
            ["resumed_connect"]
        );
        assert_eq!(
            zero_rtt_incomplete_stages(spawn_server_serving_one_connection(true).await).await,
            ["resumed_handshake"]
        );
    }

    #[derive(Clone)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Run the replay test against a server accepting `connections`
    /// connections; returns the result and the captured JSON log lines.
    async fn replay_against(connections: usize) -> (ReplayTestResult, Vec<serde_json::Value>) {
        use tracing::instrument::WithSubscriber;

        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server_for_replay_fallback(connections).await;
        let target = localhost_target(addr.port());
        let logs = LogBuffer(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish();

        let result = EarlyDataTester::new(&target)
            .test_replay_attack()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("a replay probe should return a result");
        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        (result, events)
    }

    fn has_event(events: &[serde_json::Value], name: &str) -> bool {
        events
            .iter()
            .any(|event| event["fields"]["event_name"] == name)
    }

    #[tokio::test]
    async fn replay_test_reports_inconclusive_pair() {
        let (result, events) = replay_against(5).await;

        assert!(!result.tested);
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(
            result.details.contains("max: 16384"),
            "unexpected replay outcome: {}",
            result.details
        );
        assert!(!has_event(
            &events,
            "vulnerability.early_data.replay.warm_up_failed"
        ));
    }

    #[tokio::test]
    async fn replay_warm_up_failure_is_logged_and_inconclusive() {
        // The server stops listening before the replay warm-up connection.
        let (result, events) = replay_against(4).await;

        assert!(!result.tested);
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.contains("max: 16384"), "{}", result.details);
        let event = events
            .iter()
            .find(|event| {
                event["fields"]["event_name"] == "vulnerability.early_data.replay.warm_up_failed"
            })
            .expect("the warm-up failure should be logged");
        assert_eq!(event["level"], "DEBUG");
        assert!(event["fields"]["error_code"].is_string(), "{event}");
        assert!(!event.to_string().contains("localhost"), "{event}");
    }

    #[tokio::test]
    async fn test_warm_up_session_reports_connection_refusal() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let target = localhost_target(addr.port());
        let tester = EarlyDataTester::new(&target);
        let config = Arc::new(crate::utils::insecure_tls::insecure_client_config());
        let domain = crate::utils::network::server_name_for_hostname("localhost").unwrap();

        let error = tester
            .warm_up_session(addr, &config, domain)
            .await
            .expect_err("a refused connection should fail the warm-up session");

        assert!(error.to_string().contains("Connection refused"));
    }

    #[tokio::test]
    async fn warm_up_session_reports_a_tls_handshake_timeout() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hello_tx, hello_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut client_hello = [0; 1];
            let bytes = stream.read(&mut client_hello).await.unwrap();
            assert!(bytes > 0, "client should send a TLS ClientHello");
            let _ = hello_tx.send(());
            let _stream = stream;
            std::future::pending::<()>().await;
        });
        let target = Arc::new(localhost_target(addr.port()));
        let target_for_task = Arc::clone(&target);
        let config = Arc::new(crate::utils::insecure_tls::insecure_client_config());
        let domain = crate::utils::network::server_name_for_hostname("localhost").unwrap();
        let warmup = tokio::spawn(async move {
            EarlyDataTester::new(&target_for_task)
                .warm_up_session(addr, &config, domain)
                .await
        });

        hello_rx
            .await
            .expect("the local peer should receive the TLS ClientHello");

        let error = warmup
            .await
            .expect("the warm-up task should complete")
            .expect_err("a peer that withholds TLS responses should time out");
        assert!(error.to_string().contains("timed out"));
        server.abort();
    }

    #[tokio::test]
    async fn resumed_probe_reports_connection_refusal_as_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let target = localhost_target(addr.port());
        let tester = EarlyDataTester::new(&target);
        let config = Arc::new(crate::utils::insecure_tls::insecure_client_config());
        let domain = crate::utils::network::server_name_for_hostname("localhost").unwrap();

        let status = tester.probe_resumed_early_data(addr, &config, domain).await;

        assert_eq!(status, EarlyDataSupportStatus::Inconclusive);
    }

    #[tokio::test]
    async fn resumed_probe_reports_malformed_tls_handshake_as_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 1024];
            assert!(stream.read(&mut hello).await.unwrap() > 0);
            stream.write_all(b"invalid TLS response").await.unwrap();
        });
        let target = localhost_target(addr.port());
        let tester = EarlyDataTester::new(&target);
        let mut config = crate::utils::insecure_tls::insecure_client_config();
        config.enable_early_data = true;
        let config = Arc::new(config);
        let domain = crate::utils::network::server_name_for_hostname("localhost").unwrap();

        let status = tester.probe_resumed_early_data(addr, &config, domain).await;
        server.await.unwrap();

        assert_eq!(status, EarlyDataSupportStatus::Inconclusive);
    }

    #[tokio::test]
    async fn resumed_probe_without_a_session_ticket_reports_not_supported() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(0).await;
        let target = localhost_target(addr.port());
        let tester = EarlyDataTester::new(&target);
        let mut config = crate::utils::insecure_tls::insecure_client_config();
        config.enable_early_data = true;
        let config = Arc::new(config);
        let domain = crate::utils::network::server_name_for_hostname("localhost").unwrap();

        let status = tester.probe_resumed_early_data(addr, &config, domain).await;

        assert_eq!(status, EarlyDataSupportStatus::NotSupported);
    }

    #[tokio::test]
    async fn test_early_data_full_flow_reports_tls13_without_early_data() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(0).await;
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target)
            .test()
            .await
            .expect("TLS 1.3 without early data should produce a completed result");

        assert!(!result.supports_early_data);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(result.max_early_data_size.is_none());
        assert!(result.details.contains("does not support 0-RTT"));
    }

    #[tokio::test]
    async fn invalid_dns_name_is_inconclusive_without_opening_a_probe_connection() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Target {
            hostname: "invalid..host".to_string(),
            port: addr.port(),
            ip_addresses: vec![addr.ip()],
        };

        let status = EarlyDataTester::new(&target)
            .probe_zero_rtt_early_data()
            .await
            .expect("invalid DNS names should be reported as an inconclusive probe");

        assert_eq!(status, EarlyDataSupportStatus::Inconclusive);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_probe_zero_rtt_with_early_data_reports_supported() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(16384).await;
        let target = localhost_target(addr.port());

        let tester = EarlyDataTester::new(&target);
        let status = tester.probe_zero_rtt_early_data().await.unwrap();

        assert_eq!(status, EarlyDataSupportStatus::Supported);
    }

    #[tokio::test]
    async fn test_early_data_full_flow_consistent_on_self_signed_tls13() {
        crate::utils::insecure_tls::ensure_ring_provider();
        // Self-signed cert (the common scanner case). connect_tls13 must use the
        // non-verifying connector, otherwise it false-reports "no TLS 1.3" and
        // contradicts the early-data support result.
        let addr = spawn_tls13_server(16384).await;
        let target = localhost_target(addr.port());

        let tester = EarlyDataTester::new(&target);
        let result = tester.test().await.unwrap();

        assert!(result.supports_early_data);
        // Internally consistent: early-data support implies a reported size.
        assert!(result.max_early_data_size.is_some());
    }

    #[tokio::test]
    async fn early_data_acceptance_is_potential_exposure_with_ticket_size() {
        crate::utils::insecure_tls::ensure_ring_provider();
        // rustls tickets are single-use, so both resumed probes use distinct
        // tickets: acceptance proves 0-RTT is enabled, not that a replay works.
        let addr = spawn_tls13_server(12_345).await;
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target).test().await.unwrap();

        assert!(result.supports_early_data);
        assert!(result.vulnerable);
        assert!(result.inconclusive, "{}", result.details);
        assert!(!result.accepts_replayed_data);
        assert_eq!(result.max_early_data_size, Some(12_345));
        assert!(result.details.contains("max_early_data_size: 12345"));
        assert!(!result.details.contains("accepts replayed requests"));
    }

    /// A 0-RTT server issuing one ticket per handshake leaves the second
    /// replay probe without a ticket. That was reported as "anti-replay
    /// mechanisms in place" and not vulnerable, although 0-RTT was accepted.
    #[tokio::test]
    async fn single_ticket_server_is_not_reported_as_replay_protected() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key_der)
            .unwrap();
        server_config.max_early_data_size = 16_384;
        server_config.send_tls13_tickets = 1;
        let addr = spawn_tls_server(server_config).await;
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target).test().await.unwrap();

        assert!(result.supports_early_data, "{result:?}");
        assert!(result.vulnerable, "{result:?}");
        assert!(result.inconclusive, "{result:?}");
        assert!(
            !result.issues.iter().any(|issue| issue.contains("✓")),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn test_replay_attack_exercises_two_resumed_early_data_connections() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(16384).await;
        let target = localhost_target(addr.port());

        let tester = EarlyDataTester::new(&target);
        let result = tester.test_replay_attack().await.unwrap();

        assert!(result.tested || result.inconclusive);
        if result.tested {
            assert!(
                result.details.contains("0-RTT")
                    || result.details.contains("early data")
                    || result.details.contains("Early Data")
            );
        }
    }

    #[tokio::test]
    async fn replay_test_skips_replay_when_tls13_server_rejects_early_data() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(0).await;
        let target = localhost_target(addr.port());

        let result = EarlyDataTester::new(&target)
            .test_replay_attack()
            .await
            .expect("the replay probe should complete when TLS 1.3 rejects early data");

        assert!(!result.tested);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(
            result
                .details
                .contains("does not advertise early_data support")
        );
    }

    #[tokio::test]
    async fn test_early_data_inactive_target_is_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let target = localhost_target(addr.port());

        let tester = EarlyDataTester::new(&target);
        let result = tester.test().await.unwrap();

        assert!(!result.vulnerable);
        assert!(
            result.inconclusive,
            "inactive target must not be reported as a clean Early Data pass: {}",
            result.details
        );
        assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
    }

    #[tokio::test]
    async fn test_connect_tls13_invalid_hostname() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.shutdown().await;
            }
        });

        let target = Target {
            hostname: "invalid..host".to_string(),
            port: addr.port(),
            ip_addresses: vec![IpAddr::from([127, 0, 0, 1])],
        };

        let tester = EarlyDataTester::new(&target);
        let err = tester.connect_tls13().await.unwrap_err();
        assert!(err.to_string().contains("Invalid DNS name"));
    }

    #[tokio::test]
    async fn test_zero_rtt_probe_invalid_hostname_is_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let target = Target {
            hostname: "invalid..host".to_string(),
            port: 443,
            ip_addresses: vec![IpAddr::from([127, 0, 0, 1])],
        };

        assert_eq!(
            EarlyDataTester::new(&target)
                .probe_zero_rtt_early_data()
                .await
                .unwrap(),
            EarlyDataSupportStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_connect_tls13_transport_anomaly_is_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = socket.read(&mut buf).await;
            }
        });

        let target = localhost_target(addr.port());

        let tester = EarlyDataTester::new(&target);
        let status = tester.connect_tls13().await.unwrap();

        assert!(matches!(status, Tls13SupportStatus::Inconclusive));
    }

    #[tokio::test]
    async fn test_max_early_data_size_none_when_no_tls13() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.shutdown().await;
            }
        });

        let target = Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = EarlyDataTester::new(&target);
        let info = tester
            .get_max_early_data_size()
            .await
            .expect("test assertion should succeed");
        assert!(!info.tls13_supported);
        assert!(info.max_early_data_size.is_none());
    }

    #[tokio::test]
    async fn test_max_early_data_size_marks_failed_tls13_handshake_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.shutdown().await;
            }
        });
        let target = localhost_target(addr.port());

        let info = EarlyDataTester::new(&target)
            .get_max_early_data_size()
            .await
            .expect("a failed TLS 1.3 probe should be classified, not propagated");

        assert!(!info.tls13_supported);
        assert!(info.inconclusive);
        assert!(info.max_early_data_size.is_none());
    }

    #[tokio::test]
    async fn test_max_early_data_size_marks_failed_resumption_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let target = localhost_target(addr.port());

        let info = EarlyDataTester::new(&target)
            .get_max_early_data_size()
            .await
            .expect("a failed session resumption should be classified, not propagated");

        assert!(info.tls13_supported);
        assert!(info.inconclusive);
        assert!(info.max_early_data_size.is_none());
    }

    #[tokio::test]
    async fn test_max_early_data_size_stays_empty_when_tls13_rejects_early_data() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let addr = spawn_tls13_server(0).await;
        let target = localhost_target(addr.port());
        let tester = EarlyDataTester::new(&target);

        let info = tester
            .get_max_early_data_size()
            .await
            .expect("TLS 1.3 and early-data probes should complete");

        assert!(info.tls13_supported);
        assert!(!info.early_data_supported);
        assert!(info.max_early_data_size.is_none());
        assert!(!info.inconclusive);
    }

    #[tokio::test]
    #[ignore] // Requires network access
    async fn test_early_data_detection() {
        let target = Target::with_ips(
            "www.cloudflare.com".to_string(),
            443,
            vec!["104.16.132.229".parse().unwrap()],
        )
        .unwrap();

        let tester = EarlyDataTester::new(&target);
        let result = tester.test().await.expect("test assertion should succeed");

        // Cloudflare supports TLS 1.3
        assert!(result.supports_early_data || !result.vulnerable);
    }

    #[test]
    fn sni_override_is_also_the_replay_request_host() {
        let target = crate::vulnerabilities::test_support::localhost_target(443);
        let tester = EarlyDataTester::new(&target).with_sni(Some("vhost.example.test".to_string()));
        assert!(
            tester
                .minimal_http_request()
                .contains("\r\nHost: vhost.example.test\r\n")
        );
        assert!(
            EarlyDataTester::new(&target)
                .minimal_http_request()
                .contains("\r\nHost: localhost\r\n")
        );
    }

    #[test]
    fn ticket_request_sends_the_browser_user_agent() {
        let target = crate::vulnerabilities::test_support::localhost_target(443);
        let request = EarlyDataTester::new(&target).minimal_http_request();
        let expected = format!(
            "\r\nUser-Agent: {}\r\n",
            crate::utils::sneaky::BROWSER_USER_AGENT
        );
        assert!(request.contains(&expected), "{request}");
    }
}
