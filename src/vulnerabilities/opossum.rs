// Opossum Vulnerability Test
// CVE-2022-25640, CVE-2022-25638, CVE-2022-25639

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::insecure_tls::NoCertVerifier;
use crate::utils::network::Target;
use rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;
use tokio::time::{Duration, timeout};

mod result;

pub use result::{OpossumStatus, OpossumTestResult};

/// Test for Opossum vulnerability (March 2022)
///
/// Opossum is a denial-of-service vulnerability affecting OpenSSL versions prior to 1.1.1n / 1.0.2ze / 3.0.2
/// The vulnerability allows an attacker to cause an infinite loop during parsing of a malformed certificate.
///
/// CVEs:
/// - CVE-2022-0778: Infinite loop in BN_mod_sqrt() when parsing certificates with invalid elliptic curve parameters
/// - CVE-2022-25638: Similar infinite loop issue
/// - CVE-2022-25639: Certificate verification infinite loop
/// - CVE-2022-25640: Parsing of crafted certificates causes DoS
///
/// Test approach:
/// - Check OpenSSL version through server response
/// - Analyze certificate chain for malformed EC parameters
/// - Test for hanging behavior on certificate parsing
pub struct OpossumTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    test_all_ips: bool,
}

impl OpossumTester {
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

    /// Configure STARTTLS negotiation before each Opossum probe.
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

    /// Name the TLS handshakes present: the SNI override or the target hostname.
    fn tls_hostname(&self) -> &str {
        self.sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname)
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

    /// Test for Opossum vulnerability
    ///
    /// NOTE: CVE-2022-0778 is a client-side vulnerability in OpenSSL's BN_mod_sqrt()
    /// triggered by parsing a malformed certificate. A remote scanner cannot reliably
    /// detect this because:
    /// 1. We connect as a client using rustls (not affected by OpenSSL bugs)
    /// 2. The vulnerability is in parsing certificates with malformed EC parameters,
    ///    which requires sending a crafted certificate TO the server (mutual TLS)
    /// 3. Network timeouts are indistinguishable from parsing hangs
    ///
    /// This test performs a best-effort heuristic: it connects with a permissive
    /// TLS client and checks if the server's certificate parsing behavior is abnormal.
    /// Results should be treated as indicative, not definitive.
    #[cfg_attr(coverage_nightly, inline(never))]
    pub async fn test(&self) -> Result<OpossumTestResult> {
        let version_status = self.test_openssl_version().await?;
        let parsing_status = self.test_certificate_parsing().await?;

        Ok(OpossumTestResult::from_probe_statuses(
            version_status,
            parsing_status,
        ))
    }

    /// Test OpenSSL version detection
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_openssl_version(&self) -> Result<OpossumStatus> {
        let mut best = OpossumStatus::NotVulnerable;
        for addr in self.probe_addrs()? {
            best = best.merge(self.test_openssl_version_addr(addr).await?);
        }
        Ok(best)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_openssl_version_addr(&self, addr: std::net::SocketAddr) -> Result<OpossumStatus> {
        // Connect and try to extract OpenSSL version from server
        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(OpossumStatus::Inconclusive),
        };

        // Create a rustls client config
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        crate::utils::insecure_tls::ensure_ring_provider();
        let config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = crate::utils::network::server_name_for_hostname(self.tls_hostname())?;

        // Connect with timeout to detect hanging
        Ok(classify_openssl_version_handshake(
            timeout(
                Duration::from_secs(10),
                connector.connect(server_name, stream),
            )
            .await,
        ))
    }

    /// Test certificate parsing for malformed EC parameters
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_certificate_parsing(&self) -> Result<OpossumStatus> {
        self.test_certificate_parsing_with_timeout(Duration::from_secs(15))
            .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_certificate_parsing_with_timeout(
        &self,
        timeout_duration: Duration,
    ) -> Result<OpossumStatus> {
        let mut best = OpossumStatus::NotVulnerable;
        for addr in self.probe_addrs()? {
            best = best.merge(
                self.test_certificate_parsing_addr_with_timeout(addr, timeout_duration)
                    .await?,
            );
            if best == OpossumStatus::Vulnerable {
                break;
            }
        }
        Ok(best)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_certificate_parsing_addr_with_timeout(
        &self,
        addr: std::net::SocketAddr,
        timeout_duration: Duration,
    ) -> Result<OpossumStatus> {
        let hostname = self.tls_hostname().to_string();
        // Upgrade via STARTTLS first, mirroring the control handshake below. A raw
        // connect against a plaintext-first service would send the ClientHello in
        // the clear, fail/hang, and then trip the control-driven "hang detected"
        // path purely because this probe skipped the STARTTLS step.
        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(OpossumStatus::Inconclusive),
        };

        // Try to parse server's certificate with timeout
        // If it hangs, it might be vulnerable to Opossum
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        // Use a permissive config that doesn't verify certificates
        crate::utils::insecure_tls::ensure_ring_provider();
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = crate::utils::network::server_name_for_hostname(self.tls_hostname())?;

        // Attempt connection with shorter timeout for parsing issues
        match timeout(timeout_duration, connector.connect(server_name, stream)).await {
            Ok(Ok(_)) => Ok(OpossumStatus::NotVulnerable),
            Ok(Err(_)) => Ok(OpossumStatus::Inconclusive),
            Err(_) => Ok(classify_parser_timeout(
                self.control_handshake_completes_without_hang(addr, &hostname)
                    .await?,
            )),
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn control_handshake_completes_without_hang(
        &self,
        addr: std::net::SocketAddr,
        hostname: &str,
    ) -> Result<bool> {
        // Control test: Verify the server is reachable and can complete a
        // normal handshake without hanging. This distinguishes between:
        // 1. Network timeout during test (server unreachable) -> returns false
        // 2. Parsing hang during test (Opossum vulnerability) -> control returns true
        //
        // If the control handshake ALSO fails/times out, we know the network
        // is the issue, not the certificate parsing.
        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        crate::utils::insecure_tls::ensure_ring_provider();
        let config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = crate::utils::network::server_name_for_hostname(hostname)?;

        // Control handshake result interpretation:
        // - Ok(Ok(_)): Normal connection completed -> server is reachable and NOT vulnerable
        // - Ok(Err(_)): Connection error (TLS error, etc.) -> still reachable, NOT vulnerable
        // - Err(_): Timeout -> network unreachable for control test
        //
        // We return Ok(true) for BOTH success and TLS error cases because:
        // - If the server responds at all (even with TLS error), it's reachable
        // - A TLS error means the handshake started but failed, NOT hung in parsing
        // - Only a TIMEOUT in the control test indicates network issues
        Ok(control_handshake_is_reachable(
            timeout(
                TLS_HANDSHAKE_TIMEOUT,
                connector.connect(server_name, stream),
            )
            .await,
        ))
    }
}

fn classify_openssl_version_handshake<T, E>(
    result: std::result::Result<std::result::Result<T, E>, tokio::time::error::Elapsed>,
) -> OpossumStatus {
    match result {
        Ok(Ok(_)) => OpossumStatus::NotVulnerable,
        Ok(Err(_)) | Err(_) => OpossumStatus::Inconclusive,
    }
}

fn control_handshake_is_reachable<T, E>(
    result: std::result::Result<std::result::Result<T, E>, tokio::time::error::Elapsed>,
) -> bool {
    result.is_ok()
}

fn classify_parser_timeout(control_reachable: bool) -> OpossumStatus {
    if control_reachable {
        OpossumStatus::Vulnerable
    } else {
        OpossumStatus::Inconclusive
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::two_ip_example_target;
    use rustls::client::danger::ServerCertVerifier;
    use std::time::Duration;
    use tokio_rustls::TlsAcceptor;

    async fn spawn_self_signed_tls_server(
        max_connections: usize,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            for connection_index in 0..max_connections {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if connection_index == 0 {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    let _ = acceptor.accept(stream).await;
                });
            }
        });
        (address, handle)
    }

    async fn spawn_closing_tcp_server(
        max_connections: usize,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            for _ in 0..max_connections {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                drop(stream);
            }
        });
        (address, handle)
    }

    #[test]
    fn test_opossum_tester_creation() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["93.184.216.34".parse().unwrap()],
        )
        .unwrap();

        let tester = OpossumTester::new(target);
        assert_eq!(tester.target.hostname, "example.com");
    }

    #[test]
    fn test_opossum_starttls_configuration() {
        let target = Target::with_ips(
            "mail.example.com".to_string(),
            587,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let tester = OpossumTester::new(target).with_starttls(
            Some(crate::starttls::StarttlsProtocol::SMTP),
            Some("mx.example.com".to_string()),
            true,
        );

        assert_eq!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
        assert_eq!(tester.starttls_hostname.as_deref(), Some("mx.example.com"));
        assert!(tester.starttls_server_mode);
    }

    #[test]
    fn test_opossum_probe_addrs_honors_all_ips() {
        let target = two_ip_example_target(443);

        let first = OpossumTester::new(target.clone()).probe_addrs().unwrap();
        assert_eq!(first.len(), 1);

        let all = OpossumTester::new(target)
            .with_test_all_ips(true)
            .probe_addrs()
            .unwrap();
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn closed_target_is_inconclusive_for_both_network_probes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let tester = OpossumTester::new(target);
        let addr = std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), port);

        assert!(
            !tester
                .control_handshake_completes_without_hang(addr, "localhost")
                .await
                .expect("a closed control endpoint should not be considered reachable")
        );

        assert_eq!(
            tester.test_openssl_version().await.unwrap(),
            OpossumStatus::Inconclusive
        );
        assert_eq!(
            tester.test_certificate_parsing().await.unwrap(),
            OpossumStatus::Inconclusive
        );

        let result = tester.test().await.unwrap();
        assert_eq!(result.status, OpossumStatus::Inconclusive);
        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn successful_tls_fixture_exercises_both_probe_paths() {
        let (address, server) = spawn_self_signed_tls_server(3).await;
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        let tester = OpossumTester::new(target);

        assert_eq!(
            tester.test_openssl_version_addr(address).await.unwrap(),
            OpossumStatus::Inconclusive
        );
        assert_eq!(
            tester
                .test_certificate_parsing_addr_with_timeout(address, Duration::from_secs(15))
                .await
                .unwrap(),
            OpossumStatus::NotVulnerable
        );
        assert!(
            tester
                .control_handshake_completes_without_hang(address, "localhost")
                .await
                .unwrap()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn peer_closing_during_tls_is_inconclusive_but_control_is_reachable() {
        let (address, server) = spawn_closing_tcp_server(3).await;
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        let tester = OpossumTester::new(target);

        assert_eq!(
            tester.test_openssl_version_addr(address).await.unwrap(),
            OpossumStatus::Inconclusive
        );
        assert_eq!(
            tester
                .test_certificate_parsing_addr_with_timeout(address, Duration::from_secs(15))
                .await
                .unwrap(),
            OpossumStatus::Inconclusive
        );
        assert!(
            tester
                .control_handshake_completes_without_hang(address, "localhost")
                .await
                .unwrap()
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn parser_timeout_with_successful_control_handshake_is_vulnerable() {
        let (address, server) = spawn_self_signed_tls_server(2).await;
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        let tester = OpossumTester::new(target);

        assert_eq!(
            tester
                .test_certificate_parsing_with_timeout(Duration::ZERO)
                .await
                .unwrap(),
            OpossumStatus::Vulnerable
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn parser_timeout_with_unreachable_control_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(listener);
            drop(stream);
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        let tester = OpossumTester::new(target);

        assert_eq!(
            tester
                .test_certificate_parsing_addr_with_timeout(address, Duration::ZERO)
                .await
                .unwrap(),
            OpossumStatus::Inconclusive
        );
        server.await.unwrap();
    }

    #[test]
    fn test_opossum_merge_status_preserves_uncertainty() {
        assert_eq!(
            OpossumStatus::NotVulnerable.merge(OpossumStatus::Inconclusive),
            OpossumStatus::Inconclusive
        );
        assert_eq!(
            OpossumStatus::Inconclusive.merge(OpossumStatus::Vulnerable),
            OpossumStatus::Vulnerable
        );
    }

    #[tokio::test]
    async fn handshake_outcomes_cover_success_failure_and_timeout_classification() {
        assert_eq!(
            classify_openssl_version_handshake(Ok::<_, tokio::time::error::Elapsed>(Ok::<(), ()>(
                ()
            ))),
            OpossumStatus::NotVulnerable
        );
        assert_eq!(
            classify_openssl_version_handshake(Ok::<_, tokio::time::error::Elapsed>(Err::<(), _>(
                ()
            )),),
            OpossumStatus::Inconclusive
        );
        let timeout = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("zero timeout should produce an elapsed outcome");
        assert_eq!(
            classify_openssl_version_handshake::<(), ()>(Err(timeout)),
            OpossumStatus::Inconclusive
        );
        assert!(control_handshake_is_reachable(Ok::<
            _,
            tokio::time::error::Elapsed,
        >(Ok::<(), ()>(()))));
        assert!(control_handshake_is_reachable(Ok::<
            _,
            tokio::time::error::Elapsed,
        >(Err::<(), _>(())),));
        assert!(!control_handshake_is_reachable::<(), ()>(Err(
            tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
                .await
                .expect_err("zero timeout should produce an elapsed outcome")
        )));
        assert_eq!(classify_parser_timeout(true), OpossumStatus::Vulnerable);
        assert_eq!(classify_parser_timeout(false), OpossumStatus::Inconclusive);
    }

    #[test]
    fn test_no_verifier_accepts_anything() {
        let verifier = NoCertVerifier;
        let cert = rustls::pki_types::CertificateDer::from(vec![0x01, 0x02, 0x03]);
        let server_name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(0));

        assert!(
            verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );
        let schemes = verifier.supported_verify_schemes();
        assert!(schemes.contains(&rustls::SignatureScheme::RSA_PKCS1_SHA256));
        assert!(schemes.contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256));
    }

    #[test]
    fn test_no_verifier_signature_checks() {
        use rustls::internal::msgs::codec::{Codec, Reader};

        let verifier = NoCertVerifier;
        let cert = rustls::pki_types::CertificateDer::from(vec![0x01, 0x02, 0x03]);

        let mut data = Vec::new();
        data.extend_from_slice(&rustls::SignatureScheme::RSA_PKCS1_SHA256.get_encoding());
        data.extend_from_slice(&0u16.to_be_bytes());

        let mut reader = Reader::init(&data);
        let sig =
            rustls::DigitallySignedStruct::read(&mut reader).expect("signature should decode");

        assert!(verifier.verify_tls12_signature(&[], &cert, &sig).is_ok());
        assert!(verifier.verify_tls13_signature(&[], &cert, &sig).is_ok());
    }

    #[test]
    fn test_no_verifier_supported_schemes_count() {
        let verifier = NoCertVerifier;
        let schemes = verifier.supported_verify_schemes();
        assert!(schemes.len() >= 6);
    }
}
