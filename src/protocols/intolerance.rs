// TLS intolerance façade.

#[path = "intolerance/client_hello.rs"]
mod client_hello;
#[path = "intolerance/dh_prime.rs"]
mod dh_prime;
#[path = "intolerance/network.rs"]
mod network;
#[path = "intolerance/orchestration.rs"]
mod orchestration;

#[cfg(test)]
pub(crate) use dh_prime::tests::spawn_tls12_server;
pub use dh_prime::{DhGroupSize, MIN_STRONG_DH_BITS};

use crate::utils::network::Target;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Result of intolerance testing
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IntoleranceTestResult {
    pub extension_intolerance: bool,
    pub version_intolerance: bool,
    pub long_handshake_intolerance: bool,
    pub incorrect_sni_alerts: bool,
    pub uses_common_dh_primes: bool,
    #[serde(default)]
    pub inconclusive: bool,
    #[serde(default)]
    pub inconclusive_checks: Vec<String>,
    // Serialize with sorted keys so JSON/XML output is deterministic across runs
    // (a raw HashMap serializes in arbitrary iteration order).
    #[serde(serialize_with = "crate::scanner::results::serialize_sorted_map")]
    pub details: HashMap<String, String>,
}

/// TLS Intolerance Tester
pub struct IntoleranceTester {
    pub(super) target: Target,
    pub(super) sni_hostname: Option<String>,
    pub(super) starttls: Option<crate::starttls::StarttlsProtocol>,
    pub(super) starttls_hostname: Option<String>,
    pub(super) starttls_server_mode: bool,
    pub(super) connect_timeout: Duration,
    pub(super) read_timeout: Duration,
}

impl IntoleranceTester {
    /// Create new intolerance tester
    pub fn new(target: Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            connect_timeout: crate::constants::DEFAULT_CONNECT_TIMEOUT,
            read_timeout: crate::constants::DEFAULT_READ_TIMEOUT,
        }
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Upgrade every probe connection via STARTTLS before the ClientHello, so
    /// plaintext-first services are probed at their TLS layer instead of having
    /// their application greeting compared as if it were a TLS response.
    pub fn with_starttls(
        mut self,
        starttls: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
    ) -> Self {
        self.starttls = starttls;
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::client_hello::{HelloKind, HelloProfile};
    use super::*;
    use crate::constants::{
        CONTENT_TYPE_HANDSHAKE, EXTENSION_EC_POINT_FORMATS, EXTENSION_SERVER_NAME,
        EXTENSION_SIGNATURE_ALGORITHMS, EXTENSION_SUPPORTED_GROUPS, HANDSHAKE_TYPE_CLIENT_HELLO,
        VERSION_TLS_1_0,
    };

    #[test]
    fn test_details_serialize_with_sorted_keys_for_deterministic_output() {
        let mut result = IntoleranceTestResult::default();
        result.details.insert("zeta".to_string(), "1".to_string());
        result.details.insert("alpha".to_string(), "2".to_string());
        result.details.insert("mu".to_string(), "3".to_string());

        let json = serde_json::to_string(&result).expect("serialization should succeed");
        let alpha = json.find("alpha").expect("alpha present");
        let mu = json.find("mu").expect("mu present");
        let zeta = json.find("zeta").expect("zeta present");
        assert!(
            alpha < mu && mu < zeta,
            "details keys must serialize sorted"
        );
    }

    fn parse_client_hello_extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        assert!(hello.len() >= 5);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        let record_end = 5 + record_len;
        assert!(record_end <= hello.len());

        let mut offset = 5;
        assert_eq!(hello[offset], HANDSHAKE_TYPE_CLIENT_HELLO);
        offset += 1;
        let hs_len = ((hello[offset] as usize) << 16)
            | ((hello[offset + 1] as usize) << 8)
            | hello[offset + 2] as usize;
        offset += 3;
        assert!(offset + hs_len <= hello.len());

        offset += 2 + 32;
        let session_len = hello[offset] as usize;
        offset += 1 + session_len;

        let cipher_len = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
        offset += 2 + cipher_len;

        let comp_len = hello[offset] as usize;
        offset += 1 + comp_len;

        if offset >= record_end {
            return Vec::new();
        }

        let extensions_len = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
        offset += 2;
        let end = offset + extensions_len;
        assert!(end <= record_end);

        let mut extensions = Vec::new();
        while offset + 4 <= end {
            let ext_type = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
            let ext_len = u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]) as usize;
            offset += 4;

            // Bounds check before slicing
            if offset + ext_len > hello.len() {
                break;
            }

            let data = hello[offset..offset + ext_len].to_vec();
            offset += ext_len;
            extensions.push((ext_type, data));
        }

        extensions
    }

    use crate::utils::test_support::example_com_target;

    fn example_tester() -> IntoleranceTester {
        IntoleranceTester::new(example_com_target())
    }

    fn ip_literal_tester() -> IntoleranceTester {
        IntoleranceTester::new(
            Target::with_ips(
                "127.0.0.1".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("IP target should build"),
        )
    }

    #[test]
    fn test_load_common_primes() {
        let primes =
            IntoleranceTester::load_common_primes().expect("test assertion should succeed");
        assert!(!primes.is_empty());
        assert!(primes.len() > 10);
    }

    #[test]
    fn test_intolerance_result_default() {
        let result = IntoleranceTestResult::default();
        assert!(!result.extension_intolerance);
        assert!(!result.version_intolerance);
        assert!(!result.long_handshake_intolerance);
        assert!(!result.incorrect_sni_alerts);
        assert!(!result.uses_common_dh_primes);
        assert!(result.details.is_empty());
    }

    #[tokio::test]
    async fn test_build_minimal_client_hello() {
        let tester = example_tester();
        let hello = tester
            .build_minimal_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");

        assert_eq!(hello[0], 0x16);
        assert_eq!(hello[5], 0x01);
    }

    #[test]
    fn test_timestamp_from_system_time_handles_out_of_range_values() {
        use std::time::{Duration, UNIX_EPOCH};

        assert_eq!(
            crate::protocols::timestamp_from_system_time(UNIX_EPOCH - Duration::from_secs(1)),
            0
        );
        assert_eq!(
            crate::protocols::timestamp_from_system_time(
                UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) + 1)
            ),
            u32::MAX
        );
    }

    #[tokio::test]
    async fn test_build_extended_client_hello() {
        let tester = example_tester();
        let hello = tester
            .build_extended_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");

        assert_eq!(hello[0], 0x16);
        assert_eq!(hello[5], 0x01);

        let minimal = tester
            .build_minimal_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");
        assert!(hello.len() > minimal.len());
    }

    #[tokio::test]
    async fn test_build_long_client_hello() {
        let tester = example_tester();
        let hello = tester
            .build_long_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");

        assert!(hello.len() > 256);
    }

    #[tokio::test]
    async fn test_build_versioned_client_hello() {
        let tester = example_tester();
        let hello = tester
            .build_versioned_client_hello(VERSION_TLS_1_0, HelloProfile::Tls12)
            .expect("test assertion should succeed");

        assert_eq!(hello[1], (VERSION_TLS_1_0 >> 8) as u8);
        assert_eq!(hello[2], (VERSION_TLS_1_0 & 0xff) as u8);
        assert_eq!(hello[0], CONTENT_TYPE_HANDSHAKE);
    }

    #[test]
    fn client_version_hello_claims_the_version_without_supported_versions() {
        let tester = example_tester();
        let hello = tester
            .build_hello(HelloKind::ClientVersion(0x0304), HelloProfile::Tls12)
            .expect("hello should build");

        assert_eq!(&hello[1..3], &VERSION_TLS_1_0.to_be_bytes());
        assert_eq!(&hello[9..11], &[0x03, 0x04]);
        let types: Vec<u16> = parse_client_hello_extensions(&hello)
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        assert!(types.contains(&EXTENSION_SERVER_NAME));
        assert!(types.contains(&EXTENSION_SIGNATURE_ALGORITHMS));
        assert!(!types.contains(&crate::constants::EXTENSION_SUPPORTED_VERSIONS));
    }

    #[tokio::test]
    async fn test_build_invalid_sni_client_hello() {
        let tester = example_tester();
        let hello = tester
            .build_invalid_sni_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");

        assert_eq!(hello[0], CONTENT_TYPE_HANDSHAKE);
        assert_eq!(hello[5], HANDSHAKE_TYPE_CLIENT_HELLO);
        assert!(hello.len() > 50);
    }

    #[test]
    fn test_minimal_client_hello_has_no_extensions() {
        let tester = example_tester();
        let hello = tester
            .build_minimal_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");
        let extensions = parse_client_hello_extensions(&hello);
        assert!(extensions.is_empty());
    }

    #[test]
    fn test_extended_client_hello_includes_expected_extensions() {
        let tester = example_tester();
        let hello = tester
            .build_extended_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");
        let types: Vec<u16> = parse_client_hello_extensions(&hello)
            .into_iter()
            .map(|(t, _)| t)
            .collect();

        assert!(types.contains(&EXTENSION_SERVER_NAME));
        assert!(types.contains(&EXTENSION_SUPPORTED_GROUPS));
        assert!(types.contains(&EXTENSION_EC_POINT_FORMATS));
        assert!(types.contains(&EXTENSION_SIGNATURE_ALGORITHMS));
    }

    #[test]
    fn test_long_client_hello_includes_padding_extension() {
        let tester = example_tester();
        let hello = tester
            .build_long_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");
        let types: Vec<u16> = parse_client_hello_extensions(&hello)
            .into_iter()
            .map(|(t, _)| t)
            .collect();

        assert!(types.contains(&0x0015));
    }

    #[test]
    fn test_client_hello_sni_and_large_padding_paths() {
        let tester = ip_literal_tester();
        let extended = tester
            .build_extended_client_hello(HelloProfile::Tls12)
            .expect("ClientHello should build");
        assert!(
            parse_client_hello_extensions(&extended)
                .iter()
                .all(|(extension, _)| *extension != EXTENSION_SERVER_NAME)
        );
        let long_without_sni = tester
            .build_long_client_hello(HelloProfile::Tls12)
            .expect("IP target ClientHello should build");
        assert!(
            parse_client_hello_extensions(&long_without_sni)
                .iter()
                .all(|(extension, _)| *extension != EXTENSION_SERVER_NAME)
        );

        let long = example_tester()
            .with_sni(Some("a".repeat(300)))
            .build_long_client_hello(HelloProfile::Tls12)
            .expect("long ClientHello should build");
        let padding = parse_client_hello_extensions(&long)
            .into_iter()
            .find(|(extension, _)| *extension == 0x0015)
            .expect("padding extension should exist");
        assert_eq!(padding.1.len(), 100);
    }

    #[test]
    fn test_sni_extension_rejects_nested_length_overflow() {
        for hostname_len in [65_531, 65_533] {
            let mut extension = bytes::BytesMut::new();
            let error = example_tester()
                .add_sni_extension(&mut extension, &"a".repeat(hostname_len))
                .expect_err("nested SNI lengths must fit in 16 bits");
            assert!(error.to_string().contains("SNI"));
        }
    }

    #[test]
    fn test_extension_parser_stops_at_truncated_extension_data() {
        let mut hello = example_tester()
            .build_extended_client_hello(HelloProfile::Tls12)
            .expect("ClientHello should build");
        let mut offset = 5 + 1 + 3 + 2 + 32;
        offset += 1 + hello[offset] as usize;
        let cipher_len = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
        offset += 2 + cipher_len;
        offset += 1 + hello[offset] as usize;
        offset += 2;
        let first_extension_len = offset + 2;
        hello[first_extension_len..first_extension_len + 2]
            .copy_from_slice(&u16::MAX.to_be_bytes());

        assert!(parse_client_hello_extensions(&hello).is_empty());
    }

    #[test]
    fn test_invalid_sni_client_hello_contains_invalid_hostname() {
        let tester = example_tester();
        let hello = tester
            .build_invalid_sni_client_hello(HelloProfile::Tls12)
            .expect("test assertion should succeed");
        let extensions = parse_client_hello_extensions(&hello);
        let sni = extensions
            .into_iter()
            .find(|(t, _)| *t == EXTENSION_SERVER_NAME)
            .expect("SNI extension should exist");
        let data = sni.1;
        assert!(data.len() >= 5);
        let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        let hostname =
            std::str::from_utf8(&data[5..5 + name_len]).expect("hostname should be utf8");
        assert_eq!(hostname, "invalid.nonexistent.example.com");
    }

    #[tokio::test]
    async fn test_intolerance_closed_target_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    Ok((socket, _)) = listener.accept() => drop(socket),
                }
            }
        });

        let target = Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("test assertion should succeed");

        let result = IntoleranceTester::new(target)
            .test_all()
            .await
            .expect("test assertion should succeed");

        assert!(result.inconclusive);
        assert!(!result.inconclusive_checks.is_empty());
        assert!(!result.extension_intolerance);
        shutdown_tx
            .send(())
            .expect("listener task should still be active");
        accept_task
            .await
            .expect("listener task should stop cleanly");
    }
}
