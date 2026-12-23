// TLS Fallback SCSV (Signaling Cipher Suite Value) Testing
// RFC 7507 - TLS_FALLBACK_SCSV prevents protocol downgrade attacks
// Protects against attacks like POODLE by preventing fallback to older protocols

mod client_hello;
mod model;
mod network;
mod orchestration;
pub use model::FallbackScsvTestResult;

use crate::Result;
use crate::protocols::tester::ProtocolTester;
use crate::utils::network::Target;
use std::time::Instant;

/// TLS Fallback SCSV tester
pub struct FallbackScsvTester<'a> {
    target: &'a Target,
    sni_hostname: Option<String>,
    max_supported_protocol: Option<crate::protocols::Protocol>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    max_concurrent_probes: usize,
}

impl<'a> FallbackScsvTester<'a> {
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            max_supported_protocol: None,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            max_concurrent_probes: crate::protocols::tester::DEFAULT_MAX_CONCURRENT_PROTOCOL_PROBES,
        }
    }

    /// Probe at most `max` protocols at once while detecting the server's
    /// highest version.
    pub fn with_max_concurrent_probes(mut self, max: usize) -> Self {
        self.max_concurrent_probes = max;
        self
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Configure STARTTLS negotiation before SCSV probing.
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
    pub(super) async fn starttls_connect(
        &self,
        addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> Result<tokio::net::TcpStream> {
        let hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        crate::utils::network::connect_with_starttls(
            addr,
            timeout,
            self.starttls,
            &hostname,
            self.starttls_server_mode,
        )
        .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    pub async fn test(&mut self) -> Result<FallbackScsvTestResult> {
        let started = Instant::now();
        #[rustfmt::skip]
        tracing::debug!(event_name = "tls_fallback_scsv.protocol_detection.started", "Detecting maximum supported protocol version");
        let protocol_tester = ProtocolTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(self.starttls)
            .with_starttls_hostname(self.starttls_hostname.clone())
            .with_starttls_server_mode(self.starttls_server_mode)
            .with_max_concurrent_probes(self.max_concurrent_probes);

        match protocol_tester.get_preferred_protocol().await? {
            Some(max_protocol) => {
                self.max_supported_protocol = Some(max_protocol);
                #[rustfmt::skip]
                tracing::debug!(event_name = "tls_fallback_scsv.protocol_detection.completed", protocol = max_protocol.name(), outcome = "supported", "Maximum supported protocol detected");
            }
            None => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "tls_fallback_scsv.protocol_detection.completed", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), error_type = "no_supported_protocol", outcome = "inconclusive", "Could not detect any supported protocol");
                return Ok(FallbackScsvTestResult {
                    supported: false,
                    accepts_downgrade: false,
                    vulnerable: false,
                    inconclusive: true,
                    not_applicable: false,
                    details: "Unable to detect supported protocols - server may be unreachable"
                        .to_string(),
                    has_tls13_or_higher: false,
                });
            }
        }

        let (supported_protocols, undetermined_protocols) =
            self.count_supported_protocols(&protocol_tester).await?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "tls_fallback_scsv.protocols_detected", protocol_count = supported_protocols.len(), undetermined_count = undetermined_protocols.len(), "Supported TLS/SSL protocols detected");

        let result = if supported_protocols.len() <= 1 && !undetermined_protocols.is_empty() {
            self.undetermined_protocols_result(&supported_protocols, &undetermined_protocols)
        } else {
            self.build_scsv_result(&supported_protocols).await?
        };
        let outcome = result_outcome(&result);
        #[rustfmt::skip]
        tracing::info!(event_name = "tls_fallback_scsv.completed", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), supported = result.supported, vulnerable = result.vulnerable, inconclusive = result.inconclusive, not_applicable = result.not_applicable, outcome, "TLS_FALLBACK_SCSV test completed");
        Ok(result)
    }
}

fn result_outcome(result: &FallbackScsvTestResult) -> &'static str {
    if result.inconclusive {
        "inconclusive"
    } else if result.not_applicable {
        "not_applicable"
    } else if result.vulnerable {
        "vulnerable"
    } else if result.supported {
        "protected"
    } else {
        "not_supported"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{COMPRESSION_NULL, CONTENT_TYPE_ALERT, VERSION_TLS_1_2};
    use crate::protocols::Protocol;
    use crate::utils::test_support::{example_com_target, localhost_target};

    fn example_client_hello(include_scsv: bool) -> Vec<u8> {
        let target = example_com_target();
        FallbackScsvTester::new(&target)
            .build_client_hello_with_scsv(VERSION_TLS_1_2, include_scsv)
            .expect("ClientHello should build")
    }

    #[test]
    fn test_fallback_scsv_result() {
        let result = FallbackScsvTestResult {
            supported: true,
            accepts_downgrade: false,
            vulnerable: false,
            inconclusive: false,
            not_applicable: false,
            details: "Test".to_string(),
            has_tls13_or_higher: false,
        };
        assert!(result.supported);
        assert!(!result.vulnerable);
    }

    #[test]
    fn reports_stable_outcomes_for_each_scsv_result() {
        let results = [
            (true, false, false, false, false, "protected"),
            (false, true, true, false, false, "vulnerable"),
            (false, false, false, true, false, "inconclusive"),
            (false, false, false, false, true, "not_applicable"),
            (false, false, false, false, false, "not_supported"),
        ];

        for (supported, vulnerable, accepts_downgrade, inconclusive, not_applicable, expected) in
            results
        {
            let result = FallbackScsvTestResult {
                supported,
                accepts_downgrade,
                vulnerable,
                inconclusive,
                not_applicable,
                details: String::new(),
                has_tls13_or_higher: false,
            };
            assert_eq!(result_outcome(&result), expected);
        }
    }

    #[tokio::test]
    async fn test_reports_inconclusive_when_target_is_unreachable() {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("loopback port should be available");
        let addr = listener
            .local_addr()
            .expect("loopback address should exist");
        drop(listener);
        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("loopback target should build");

        let result = FallbackScsvTester::new(&target)
            .test()
            .await
            .expect("unreachable target should return an inconclusive result");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
        assert!(!result.not_applicable);
        assert_eq!(
            result.details,
            "Unable to detect supported protocols - server may be unreachable"
        );
    }

    #[test]
    fn test_client_hello_scsv_toggle() {
        let target = example_com_target();
        let tester = FallbackScsvTester::new(&target);

        for include_scsv in [true, false] {
            let hello = tester
                .build_client_hello_with_scsv(0x0303, include_scsv)
                .expect("ClientHello should build");

            assert!(hello.len() > 50);
            let has_scsv = hello.windows(2).any(|window| window == [0x56, 0x00]);
            assert_eq!(has_scsv, include_scsv);
        }
    }

    #[test]
    fn test_client_hello_reaches_ecdsa_and_ecdhe_only_servers() {
        for include_scsv in [true, false] {
            let hello = example_client_hello(include_scsv);
            let ciphers = crate::vulnerabilities::test_support::offered_cipher_suites(&hello);
            assert!(ciphers.contains(&0xc02b), "ECDHE-ECDSA suite missing");
            assert!(
                ciphers.contains(&0xc013),
                "CBC suite for TLS 1.0/1.1 missing"
            );
            assert_eq!(ciphers.contains(&0x5600), include_scsv);
            let extensions = crate::vulnerabilities::test_support::offered_extension_types(&hello);
            for extension in [0x0000, 0x000a, 0x000b, 0x000d] {
                assert!(extensions.contains(&extension), "missing {extension:#06x}");
            }
        }
    }

    #[test]
    fn test_client_hello_encodes_explicit_sni() {
        let target = example_com_target();
        let hostname = "scan.example.test";
        let hello = FallbackScsvTester::new(&target)
            .with_sni(Some(hostname.to_string()))
            .build_client_hello_with_scsv(VERSION_TLS_1_2, false)
            .expect("ClientHello with SNI should build");

        assert!(
            hello
                .windows(hostname.len())
                .any(|window| window == hostname.as_bytes())
        );
    }

    #[test]
    fn test_format_protocol_list_and_select_fallback() {
        let target = example_com_target();

        let tester = FallbackScsvTester::new(&target);
        let list = tester.format_protocol_list(&[Protocol::TLS12, Protocol::TLS13]);
        assert!(list.contains("TLS 1.2"));
        assert!(list.contains("TLS 1.3"));

        let fallback =
            tester.select_fallback_protocol(&[Protocol::TLS10, Protocol::TLS12], Protocol::TLS12);
        assert_eq!(fallback, Some(Protocol::TLS10));

        let none = tester.select_fallback_protocol(&[Protocol::TLS12], Protocol::TLS12);
        assert!(none.is_none());
    }

    #[tokio::test]
    async fn test_rejects_inappropriate_fallback_early_returns() {
        let target = example_com_target();

        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::SSLv3);
        let support = tester
            .test_rejects_inappropriate_fallback(&[Protocol::SSLv3])
            .await
            .expect("test assertion should succeed");
        assert!(!support.supported);
        assert!(support.inconclusive);

        tester.max_supported_protocol = Some(Protocol::QUIC);
        let support = tester
            .test_rejects_inappropriate_fallback(&[Protocol::QUIC])
            .await
            .expect("test assertion should succeed");
        assert!(!support.supported);
        assert!(support.not_applicable);

        tester.max_supported_protocol = Some(Protocol::TLS12);
        let support = tester
            .test_rejects_inappropriate_fallback(&[Protocol::TLS12])
            .await
            .expect("test assertion should succeed");
        assert!(!support.supported);
        assert!(support.inconclusive);
    }

    #[tokio::test]
    async fn test_single_supported_protocol_result_is_inconclusive() {
        let target = example_com_target();

        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::TLS12);

        let result = tester
            .build_scsv_result(&[Protocol::TLS12])
            .await
            .expect("test assertion should succeed");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_build_scsv_result_handles_protocol_and_configuration_outcomes() {
        let target = example_com_target();
        let mut tester = FallbackScsvTester::new(&target);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let _guard = crate::test_tracing::set_dispatch(&dispatch);

        let missing_max = tester
            .build_scsv_result(&[Protocol::TLS12])
            .await
            .expect_err("missing maximum protocol must be rejected");
        assert!(missing_max.to_string().contains("max_supported_protocol"));

        tester.max_supported_protocol = Some(Protocol::TLS13);
        let single_tls13 = tester
            .build_scsv_result(&[Protocol::TLS13])
            .await
            .expect("single TLS 1.3 result should be built");
        assert!(!single_tls13.inconclusive);
        assert!(single_tls13.not_applicable);
        assert!(single_tls13.has_tls13_or_higher);

        for (max_protocol, not_applicable) in [
            (Protocol::SSLv3, false),
            (Protocol::SSLv2, true),
            (Protocol::QUIC, true),
        ] {
            tester.max_supported_protocol = Some(max_protocol);
            let result = tester
                .build_scsv_result(&[Protocol::TLS12, Protocol::TLS13])
                .await
                .expect("protocol-specific early result should succeed");

            assert!(result.has_tls13_or_higher);
            assert_eq!(result.not_applicable, not_applicable);
            assert_eq!(result.inconclusive, !not_applicable);
        }

        tester.max_supported_protocol = None;
        let error = tester
            .test_rejects_inappropriate_fallback(&[Protocol::TLS12])
            .await
            .expect_err("fallback test requires a maximum protocol");
        assert!(error.to_string().contains("max_supported_protocol"));
    }

    #[test]
    fn test_select_fallback_protocol() {
        let target = localhost_target(443);
        let tester = FallbackScsvTester::new(&target);
        let supported = vec![Protocol::TLS10, Protocol::TLS11, Protocol::TLS12];
        let fallback = tester.select_fallback_protocol(&supported, Protocol::TLS12);
        assert_eq!(fallback, Some(Protocol::TLS11));
    }

    #[test]
    fn test_format_protocol_list_empty() {
        let target = localhost_target(443);
        let tester = FallbackScsvTester::new(&target);
        let formatted = tester.format_protocol_list(&[]);
        assert!(formatted.is_empty());
    }

    #[test]
    fn test_scsv_support_variants() {
        let supported = crate::protocols::fallback_scsv::model::ScsvSupport::supported();
        assert!(supported.supported);
        assert!(!supported.vulnerable);
        assert!(!supported.accepts_downgrade);
        assert!(!supported.inconclusive);
        assert!(!supported.not_applicable);

        let not_supported = crate::protocols::fallback_scsv::model::ScsvSupport::not_supported();
        assert!(!not_supported.supported);
        assert!(not_supported.vulnerable);
        assert!(not_supported.accepts_downgrade);
        assert!(!not_supported.inconclusive);
        assert!(!not_supported.not_applicable);

        let inconclusive = crate::protocols::fallback_scsv::model::ScsvSupport::inconclusive();
        assert!(!inconclusive.supported);
        assert!(!inconclusive.vulnerable);
        assert!(!inconclusive.accepts_downgrade);
        assert!(inconclusive.inconclusive);
        assert!(!inconclusive.not_applicable);

        let not_applicable = crate::protocols::fallback_scsv::model::ScsvSupport::not_applicable();
        assert!(!not_applicable.supported);
        assert!(!not_applicable.vulnerable);
        assert!(!not_applicable.accepts_downgrade);
        assert!(!not_applicable.inconclusive);
        assert!(not_applicable.not_applicable);
    }

    #[test]
    fn test_baseline_fallback_accepted_logic() {
        let target = localhost_target(443);
        let tester = FallbackScsvTester::new(&target);

        let mut buffer = [0u8; 8];
        assert!(tester.baseline_fallback_accepted(Ok(Ok(5)), &buffer));

        buffer[0] = CONTENT_TYPE_ALERT;
        assert!(!tester.baseline_fallback_accepted(Ok(Ok(7)), &buffer));

        let err = std::io::Error::other("read error");
        assert!(!tester.baseline_fallback_accepted(Ok(Err(err)), &buffer));
    }

    #[test]
    fn test_client_hello_length_fields() {
        for include_scsv in [true, false] {
            let hello = example_client_hello(include_scsv);

            let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
            assert_eq!(record_len, hello.len() - 5);

            let hs_len =
                ((hello[6] as usize) << 16) | ((hello[7] as usize) << 8) | (hello[8] as usize);
            assert_eq!(hs_len, hello.len() - 9);
        }
    }

    #[test]
    fn test_client_hello_includes_null_compression() {
        let hello = example_client_hello(true);
        assert!(hello.contains(&COMPRESSION_NULL));
    }

    #[test]
    fn test_client_hello_sni_extension_encodes_hostname() {
        let hostname = "example.com";
        let target = Target::with_ips(
            hostname.to_string(),
            443,
            vec!["93.184.216.34".parse().unwrap()],
        )
        .unwrap();

        let tester = FallbackScsvTester::new(&target);
        let hello = tester
            .build_client_hello_with_scsv(VERSION_TLS_1_2, true)
            .expect("ClientHello should build");

        let cipher_count = crate::protocols::handshake::BROAD_PROBE_CIPHERS.len() + 1;
        let ext_len_pos = 5 + 1 + 3 + 2 + 32 + 1 + 2 + cipher_count * 2 + 1 + 1;

        // Bounds check before accessing hello array
        assert!(
            ext_len_pos + 9 < hello.len(),
            "ClientHello too short for SNI extraction"
        );

        let ext_len = u16::from_be_bytes([hello[ext_len_pos], hello[ext_len_pos + 1]]) as usize;
        assert_eq!(ext_len, hello.len() - ext_len_pos - 2);

        let sni_type_pos = ext_len_pos + 2;
        assert_eq!(hello[sni_type_pos], 0x00);
        assert_eq!(hello[sni_type_pos + 1], 0x00);

        let sni_len =
            u16::from_be_bytes([hello[sni_type_pos + 2], hello[sni_type_pos + 3]]) as usize;
        let list_len =
            u16::from_be_bytes([hello[sni_type_pos + 4], hello[sni_type_pos + 5]]) as usize;
        let name_len =
            u16::from_be_bytes([hello[sni_type_pos + 7], hello[sni_type_pos + 8]]) as usize;
        let name_start = sni_type_pos + 9;
        let name_end = name_start + name_len;

        assert_eq!(sni_len, hostname.len() + 5);
        assert_eq!(list_len, hostname.len() + 3);
        assert_eq!(&hello[name_start..name_end], hostname.as_bytes());
    }
}
