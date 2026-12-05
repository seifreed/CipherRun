// Protocol tester façade. Public API, configuration and tests stay here.

#[path = "tester/feature_detection.rs"]
mod feature_detection;
#[path = "tester/probing.rs"]
mod probing;

use super::{Protocol, ProtocolTestResult};
use crate::Result;
use crate::constants::{DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT};
use crate::utils::mtls::MtlsConfig;
use crate::utils::network::Target;
use std::time::Duration;

#[async_trait::async_trait]
pub trait ProtocolTestable: Send + Sync {
    async fn test_all_protocols(&self) -> Result<Vec<ProtocolTestResult>>;
    async fn test_protocol(&self, protocol: Protocol) -> Result<ProtocolTestResult>;
}

pub struct ProtocolTester {
    pub(super) target: Target,
    pub(super) connect_timeout: Duration,
    pub(super) read_timeout: Duration,
    pub(super) mtls_config: Option<MtlsConfig>,
    pub(super) use_rdp: bool,
    pub(super) enable_bugs_mode: bool,
    pub(super) starttls_protocol: Option<crate::starttls::StarttlsProtocol>,
    pub(super) starttls_server_mode: bool,
    pub(super) starttls_hostname: Option<String>,
    pub(super) sni_hostname: Option<String>,
    pub(super) protocol_filter: Option<Vec<Protocol>>,
    pub(super) test_all_ips: bool,
    pub(super) retry_config: Option<crate::utils::retry::RetryConfig>,
    pub(super) use_ech: bool,
}

impl ProtocolTester {
    pub fn new(target: Target) -> Self {
        let use_rdp = crate::protocols::rdp::RdpPreamble::should_use_rdp(target.port);

        Self {
            target,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            mtls_config: None,
            use_rdp,
            enable_bugs_mode: false,
            starttls_protocol: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            protocol_filter: None,
            test_all_ips: false,
            retry_config: None,
            use_ech: false,
        }
    }

    pub fn with_mtls(target: Target, mtls_config: MtlsConfig) -> Self {
        let use_rdp = crate::protocols::rdp::RdpPreamble::should_use_rdp(target.port);

        Self {
            target,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            mtls_config: Some(mtls_config),
            use_rdp,
            enable_bugs_mode: false,
            starttls_protocol: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            protocol_filter: None,
            test_all_ips: false,
            retry_config: None,
            use_ech: false,
        }
    }

    pub fn with_bugs_mode(mut self, enable: bool) -> Self {
        self.enable_bugs_mode = enable;
        self
    }

    pub fn with_starttls(mut self, protocol: Option<crate::starttls::StarttlsProtocol>) -> Self {
        self.starttls_protocol = protocol;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    pub fn with_starttls_hostname(mut self, hostname: Option<String>) -> Self {
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    pub fn with_protocol_filter(mut self, protocols: Option<Vec<Protocol>>) -> Self {
        self.protocol_filter = protocols;
        self
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    pub fn with_rdp(mut self, enable: bool) -> Self {
        self.use_rdp = enable;
        self
    }

    pub fn with_test_all_ips(mut self, enable: bool) -> Self {
        self.test_all_ips = enable;
        self
    }

    pub fn with_retry_config(mut self, config: Option<crate::utils::retry::RetryConfig>) -> Self {
        self.retry_config = config;
        self
    }

    pub fn with_ech(mut self, enable: bool) -> Self {
        self.use_ech = enable;
        self
    }

    pub(super) fn starttls_negotiation_hostname(&self) -> String {
        self.starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone())
    }

    pub async fn target_accepts_tcp(&self) -> Result<bool> {
        let addrs: Vec<_> = if self.test_all_ips {
            self.target.socket_addrs()
        } else {
            self.target
                .socket_addrs()
                .first()
                .copied()
                .into_iter()
                .collect()
        };
        if addrs.is_empty() {
            return Ok(false);
        };

        let mut last_error = None;
        for addr in addrs {
            match crate::utils::network::connect_with_timeout(
                addr,
                self.connect_timeout,
                self.retry_config.as_ref(),
            )
            .await
            {
                Ok(stream) => {
                    drop(stream);
                    return Ok(true);
                }
                Err(crate::TlsError::ConnectionRefused { .. }) => {}
                Err(error) => last_error = Some(error),
            }
        }

        if let Some(error) = last_error {
            Err(error)
        } else {
            Ok(false)
        }
    }

    pub async fn get_preferred_protocol(&self) -> Result<Option<Protocol>> {
        let results = self.test_all_protocols().await?;

        for protocol in [
            Protocol::TLS13,
            Protocol::TLS12,
            Protocol::TLS11,
            Protocol::TLS10,
            Protocol::SSLv3,
            Protocol::SSLv2,
        ] {
            if results
                .iter()
                .any(|r| r.protocol == protocol && r.supported)
            {
                return Ok(Some(protocol));
            }
        }

        Ok(None)
    }
}

#[async_trait::async_trait]
impl ProtocolTestable for ProtocolTester {
    async fn test_all_protocols(&self) -> Result<Vec<ProtocolTestResult>> {
        self.test_all_protocols().await
    }

    async fn test_protocol(&self, protocol: Protocol) -> Result<ProtocolTestResult> {
        self.test_protocol(protocol).await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_target;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn target_for_addr(addr: std::net::SocketAddr) -> Target {
        Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build")
    }

    fn timeout_tester(target: Target, millis: u64) -> ProtocolTester {
        ProtocolTester::new(target)
            .with_connect_timeout(Duration::from_millis(millis))
            .with_read_timeout(Duration::from_millis(millis))
    }

    fn heartbeat_server_hello_record() -> Vec<u8> {
        let mut hello = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(0x00);
        hello.extend_from_slice(&[0xc0, 0x2f]);
        hello.push(0x00);
        hello.extend_from_slice(&[0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01]);

        let record_len = (hello.len() - 5) as u16;
        hello[3] = (record_len >> 8) as u8;
        hello[4] = (record_len & 0xff) as u8;
        let hs_len = (hello.len() - 9) as u32;
        hello[6] = ((hs_len >> 16) & 0xff) as u8;
        hello[7] = ((hs_len >> 8) & 0xff) as u8;
        hello[8] = (hs_len & 0xff) as u8;
        hello
    }

    #[test]
    fn test_build_sslv2_client_hello_structure() {
        let hello = probing::sslv2::build_client_hello().expect("SSLv2 ClientHello should build");

        assert_eq!(hello[0] & 0x80, 0x80);
        assert_eq!(hello[2], 0x01);
        assert_eq!(hello[3], 0x00);
        assert_eq!(hello[4], 0x02);
        assert!(hello.len() >= 6 + 3 * 3 + 16);
    }

    #[tokio::test]
    async fn test_quic_explicit_probe_does_not_claim_support_without_udp_response() {
        let tester = ProtocolTester::new(example_target());
        let result = tester
            .test_protocol(Protocol::QUIC)
            .await
            .expect("test assertion should succeed");
        assert!(!result.supported);
    }

    #[tokio::test]
    async fn test_protocol_closed_target_is_inconclusive() {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        drop(listener);

        let target = target_for_addr(addr);

        let result = ProtocolTester::new(target)
            .with_connect_timeout(Duration::from_millis(100))
            .test_protocol(Protocol::TLS12)
            .await
            .expect("test assertion should succeed");

        assert!(!result.supported);
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn target_accepts_tcp_handles_empty_addresses_and_connection_errors() {
        let empty_target = Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        assert!(
            !ProtocolTester::new(empty_target)
                .target_accepts_tcp()
                .await
                .expect("an empty address list is not a connection error")
        );

        let addr = "192.0.2.1:443"
            .parse()
            .expect("documentation address should parse");
        let error = ProtocolTester::new(target_for_addr(addr))
            .with_connect_timeout(Duration::ZERO)
            .target_accepts_tcp()
            .await
            .expect_err("zero connection timeout should be returned");

        assert!(matches!(error, crate::TlsError::ConnectionTimeout { .. }));
    }

    #[tokio::test]
    async fn protocol_trait_delegates_to_the_tester() {
        let tester = ProtocolTester::new(Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        })
        .with_protocol_filter(Some(Vec::new()));

        let results = ProtocolTestable::test_all_protocols(&tester)
            .await
            .expect("an empty filter produces no protocol probes");
        assert!(results.is_empty());
        assert!(matches!(
            ProtocolTestable::test_protocol(&tester, Protocol::TLS12).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[test]
    fn test_setters_update_config() {
        let tester = ProtocolTester::new(example_target())
            .with_bugs_mode(true)
            .with_sni(Some("custom.test".to_string()))
            .with_protocol_filter(Some(vec![Protocol::TLS13]));

        assert!(tester.enable_bugs_mode);
        assert_eq!(tester.sni_hostname.as_deref(), Some("custom.test"));
        assert!(matches!(tester.protocol_filter, Some(ref p) if p == &[Protocol::TLS13]));
    }

    #[test]
    fn test_default_config_flags() {
        let tester = ProtocolTester::new(example_target());
        assert!(!tester.enable_bugs_mode);
        assert!(tester.sni_hostname.is_none());
        assert!(tester.protocol_filter.is_none());
    }

    #[test]
    fn test_additional_setters_update_config() {
        let retry = crate::utils::retry::RetryConfig::default();
        let tester = ProtocolTester::new(example_target())
            .with_connect_timeout(Duration::from_secs(3))
            .with_read_timeout(Duration::from_secs(4))
            .with_rdp(true)
            .with_test_all_ips(true)
            .with_retry_config(Some(retry.clone()))
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP));

        assert_eq!(tester.connect_timeout, Duration::from_secs(3));
        assert_eq!(tester.read_timeout, Duration::from_secs(4));
        assert!(tester.use_rdp);
        assert!(tester.test_all_ips);
        assert!(tester.retry_config.is_some());
        assert_eq!(
            tester.starttls_protocol,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
    }

    #[test]
    fn test_with_mtls_sets_config() {
        let cert = CertificateDer::from(vec![0x01, 0x02, 0x03]);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x04, 0x05, 0x06]));
        let mtls = MtlsConfig {
            cert_chain: vec![cert],
            private_key: key,
        };

        let tester = ProtocolTester::with_mtls(example_target(), mtls);
        assert!(tester.mtls_config.is_some());
    }

    #[tokio::test]
    #[ignore]
    async fn test_protocol_detection() {
        let target = Target::parse("www.google.com:443")
            .await
            .expect("test assertion should succeed");
        let tester = ProtocolTester::new(target);

        let results = tester
            .test_all_protocols()
            .await
            .expect("test assertion should succeed");

        assert!(
            results
                .iter()
                .any(|r| r.protocol == Protocol::TLS12 && r.supported)
        );
        assert!(
            results
                .iter()
                .any(|r| r.protocol == Protocol::TLS13 && r.supported)
        );
        assert!(
            results
                .iter()
                .any(|r| r.protocol == Protocol::SSLv2 && !r.supported)
        );
        assert!(
            results
                .iter()
                .any(|r| r.protocol == Protocol::SSLv3 && !r.supported)
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_preferred_protocol() {
        let target = Target::parse("www.google.com:443")
            .await
            .expect("test assertion should succeed");
        let tester = ProtocolTester::new(target);

        let preferred = tester
            .get_preferred_protocol()
            .await
            .expect("test assertion should succeed");

        assert_eq!(preferred, Some(Protocol::TLS13));
    }

    #[test]
    fn test_sslv2_client_hello_build() {
        let hello = probing::sslv2::build_client_hello().expect("SSLv2 ClientHello should build");

        assert!(hello.len() > 30);
        assert_eq!(hello[0], 0x80);
        assert_eq!(hello[2], 0x01);
    }

    async fn spawn_sslv2_dummy_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&[0x80, 0x01, 0x04]).await;
                let _ = stream.flush().await;
            }
        });

        addr
    }

    async fn spawn_close_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move { if let Ok((_stream, _)) = listener.accept().await {} });

        addr
    }

    #[tokio::test]
    async fn test_sslv2_protocol_success_with_dummy_server() {
        let addr = spawn_sslv2_dummy_server().await;
        let tester = timeout_tester(target_for_addr(addr), 200)
            .with_protocol_filter(Some(vec![Protocol::SSLv2]));

        let preferred = tester
            .get_preferred_protocol()
            .await
            .expect("test assertion should succeed");

        assert_eq!(preferred, Some(Protocol::SSLv2));
    }

    #[tokio::test]
    async fn test_sslv2_connection_closed_without_response_is_not_supported() {
        // A server that accepts the TCP connection then closes without sending an
        // SSLv2 SERVER-HELLO does not speak SSLv2. The verdict must be a
        // deterministic NotSupported (not Inconclusive) — a real SSLv2 server
        // would have answered, so a close can never mask genuine support. This
        // mirrors the legacy-TLS probe and keeps the result stable across runs.
        let addr = spawn_close_server().await;
        let target = target_for_addr(addr);
        let tester = timeout_tester(target, 200);

        let result = tester
            .test_protocol(Protocol::SSLv2)
            .await
            .expect("test assertion should succeed");

        assert!(!result.supported);
        assert!(!result.inconclusive);
    }

    #[tokio::test]
    async fn test_test_all_ips_reports_supported_when_any_ip_supports() {
        // Union semantics: protocol is "supported" if ANY IP in the target supports it.
        // This ensures security scanners surface vulnerabilities present on any backend,
        // even in mixed CDN/load-balancer setups.
        let addr = spawn_sslv2_dummy_server().await;
        let target = Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip(), "127.0.0.2".parse().expect("valid IP")],
        )
        .expect("target should build");
        let tester = timeout_tester(target, 100).with_test_all_ips(true);

        let result = tester
            .test_protocol(Protocol::SSLv2)
            .await
            .expect("test assertion should succeed");

        assert!(result.supported);
    }

    #[tokio::test]
    async fn test_all_ips_reports_not_supported_when_server_closes_without_protocol_response() {
        for protocol in [
            Protocol::SSLv2,
            Protocol::SSLv3,
            Protocol::TLS10,
            Protocol::TLS11,
        ] {
            let addr = spawn_close_server().await;
            let tester = timeout_tester(target_for_addr(addr), 200).with_test_all_ips(true);

            let result = tester
                .test_protocol_all_ips(protocol)
                .await
                .expect("a clean peer close should produce a conclusive unsupported result");

            assert_eq!(
                result,
                probing::ProtocolProbeOutcome::NotSupported,
                "{protocol:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_test_all_ips_reports_inconclusive_when_any_ip_is_inconclusive() {
        let close_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("close listener should bind");
        let port = close_listener
            .local_addr()
            .expect("local addr should exist")
            .port();

        tokio::spawn(async move {
            if let Ok((_, _)) = close_listener.accept().await {
                // Drop the socket immediately to force a clean handshake refusal.
            }
        });

        let target = Target::with_ips(
            "example.test".to_string(),
            port,
            vec![
                "127.0.0.1".parse().expect("valid IP"),
                "192.0.2.1".parse().expect("valid IP"),
            ],
        )
        .expect("target should build");
        let tester = timeout_tester(target, 100).with_test_all_ips(true);

        let result = tester
            .test_protocol(Protocol::SSLv3)
            .await
            .expect("test assertion should succeed");

        assert!(!result.supported);
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn test_detect_heartbeat_extension_returns_none_on_close() {
        let addr = spawn_close_server().await;
        let target = target_for_addr(addr);
        let tester = timeout_tester(target, 100);

        let supported = tester
            .detect_heartbeat_extension(Protocol::TLS12)
            .await
            .expect("test assertion should succeed");

        assert_eq!(supported, None);
    }

    #[tokio::test]
    async fn test_detect_heartbeat_extension_returns_none_on_unparseable_server_hello() {
        // A successfully-read record that is not a parseable ServerHello (here a
        // 7-byte handshake record, <43 bytes) must NOT propagate as a fatal error.
        // Earlier it surfaced as "ServerHello too short" and, via test_all_protocols
        // propagating the first error, aborted the entire protocol enumeration and
        // the whole vulnerability phase. Feature detection now degrades to
        // "unknown" (Ok(None)) so a single malformed probe response cannot take down
        // the rest of the scan.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x01, 0x02])
                    .await;
            }
        });

        let target = target_for_addr(addr);
        let tester = timeout_tester(target, 100);

        let result = tester
            .detect_heartbeat_extension(Protocol::TLS12)
            .await
            .expect("unparseable ServerHello must not propagate as an error");
        assert!(
            result.is_none(),
            "heartbeat status should be unknown (None)"
        );
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_detect_heartbeat_extension_handles_fragmented_server_hello() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let hello = heartbeat_server_hello_record();
                socket
                    .write_all(&hello[..8])
                    .await
                    .expect("write first fragment");
                socket.flush().await.expect("flush first fragment");
                tokio::time::sleep(Duration::from_millis(20)).await;
                socket
                    .write_all(&hello[8..])
                    .await
                    .expect("write second fragment");
                socket.flush().await.expect("flush second fragment");
            }
        });

        let target = target_for_addr(addr);
        let tester = timeout_tester(target, 100);

        let supported = tester
            .detect_heartbeat_extension(Protocol::TLS12)
            .await
            .expect("fragmented ServerHello should be parsed");

        assert_eq!(supported, Some(true));
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_detect_heartbeat_extension_handles_server_hello_split_across_tls_records() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let hello = heartbeat_server_hello_record();
                let split = 20;

                let first_payload = &hello[5..split];
                let mut first_record = vec![0x16, 0x03, 0x03];
                first_record.extend_from_slice(&(first_payload.len() as u16).to_be_bytes());
                first_record.extend_from_slice(first_payload);

                let second_payload = &hello[split..];
                let mut second_record = vec![0x16, 0x03, 0x03];
                second_record.extend_from_slice(&(second_payload.len() as u16).to_be_bytes());
                second_record.extend_from_slice(second_payload);

                first_record.extend_from_slice(&second_record);
                socket
                    .write_all(&first_record)
                    .await
                    .expect("write split TLS records");
            }
        });

        let target = target_for_addr(addr);
        let tester = timeout_tester(target, 100);

        let supported = tester
            .detect_heartbeat_extension(Protocol::TLS12)
            .await
            .expect("multi-record ServerHello should be parsed");

        assert_eq!(supported, Some(true));
    }

    #[tokio::test]
    async fn test_target_accepts_tcp_open_port_true() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let target = target_for_addr(addr);
        let tester = ProtocolTester::new(target).with_connect_timeout(Duration::from_millis(100));

        let accepts_tcp = tester
            .target_accepts_tcp()
            .await
            .expect("target TCP probe should succeed");

        assert!(accepts_tcp);
    }

    #[tokio::test]
    async fn test_target_accepts_tcp_all_ips_uses_any_reachable_ip() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let target = Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec!["127.0.0.2".parse().unwrap(), addr.ip()],
        )
        .expect("target should build");
        let tester = ProtocolTester::new(target)
            .with_test_all_ips(true)
            .with_connect_timeout(Duration::from_millis(100));

        let accepts_tcp = tester
            .target_accepts_tcp()
            .await
            .expect("target TCP probe should succeed");

        assert!(accepts_tcp);
    }

    #[cfg_attr(windows, ignore = "closed-port error semantics differ on Windows")]
    #[tokio::test]
    async fn test_target_accepts_tcp_closed_port_false() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);

        let target = target_for_addr(addr);
        let tester = ProtocolTester::new(target).with_connect_timeout(Duration::from_millis(100));

        let accepts_tcp = tester
            .target_accepts_tcp()
            .await
            .expect("target TCP probe should succeed");

        assert!(!accepts_tcp);
    }
}
