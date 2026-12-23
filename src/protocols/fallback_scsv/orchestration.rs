use super::model::ScsvSupport;
use super::{FallbackScsvTestResult, FallbackScsvTester};
use crate::Result;
use crate::protocols::{Protocol, tester::ProtocolTester};

/// A TLS 1.3-only server has no lower protocol to fall back to, and TLS 1.3
/// carries its own downgrade sentinel (RFC 8446 §4.1.3): not vulnerable, as
/// testssl.sh reports it ("No fallback possible (OK), TLS 1.3 is the only
/// protocol").
fn tls13_only_result() -> FallbackScsvTestResult {
    #[rustfmt::skip]
    tracing::debug!(event_name = "tls_fallback_scsv.not_applicable", protocol = "TLS 1.3", reason = "tls13_only", outcome = "not_applicable", "No fallback possible on a TLS 1.3-only server");
    FallbackScsvTestResult {
        supported: false,
        accepts_downgrade: false,
        vulnerable: false,
        inconclusive: false,
        not_applicable: true,
        details: "Not vulnerable - no fallback possible: TLS 1.3 is the only protocol offered (TLS 1.3 has its own downgrade protection, RFC 8446 §4.1.3)".to_string(),
        has_tls13_or_higher: true,
    }
}

impl FallbackScsvTester<'_> {
    /// Probe every SCSV-relevant protocol, returning the supported ones and
    /// those whose probe was inconclusive (e.g. a rate-limited connection).
    pub(super) async fn count_supported_protocols(
        &self,
        protocol_tester: &ProtocolTester,
    ) -> Result<(Vec<Protocol>, Vec<Protocol>)> {
        let mut supported = Vec::new();
        let mut undetermined = Vec::new();

        for protocol in Protocol::all() {
            if matches!(protocol, Protocol::SSLv2 | Protocol::QUIC) {
                continue;
            }

            let result = protocol_tester.test_protocol(protocol).await?;
            if result.supported {
                supported.push(protocol);
            } else if result.inconclusive {
                undetermined.push(protocol);
            }
        }

        Ok((supported, undetermined))
    }

    /// Inconclusive result for when fewer than two protocols were confirmed
    /// but others could not be probed: the server may well support a fallback
    /// version, so "the server only supports X" would be a false claim.
    pub(super) fn undetermined_protocols_result(
        &self,
        supported_protocols: &[Protocol],
        undetermined_protocols: &[Protocol],
    ) -> FallbackScsvTestResult {
        #[rustfmt::skip]
        tracing::debug!(event_name = "tls_fallback_scsv.inconclusive", reason = "protocol_support_undetermined", undetermined_count = undetermined_protocols.len(), outcome = "inconclusive", "SCSV protection cannot be determined");
        FallbackScsvTestResult {
            supported: false,
            accepts_downgrade: false,
            vulnerable: false,
            inconclusive: true,
            not_applicable: false,
            details: format!(
                "Downgrade attack prevention: Unknown (support for {} could not be determined; confirmed: {})",
                self.format_protocol_list(undetermined_protocols),
                if supported_protocols.is_empty() {
                    "none".to_string()
                } else {
                    self.format_protocol_list(supported_protocols)
                }
            ),
            has_tls13_or_higher: supported_protocols.contains(&Protocol::TLS13),
        }
    }

    pub(super) async fn build_scsv_result(
        &self,
        supported_protocols: &[Protocol],
    ) -> Result<FallbackScsvTestResult> {
        if supported_protocols.len() <= 1 {
            let max_protocol = self.max_supported_protocol.ok_or_else(|| {
                crate::error::TlsError::Other(
                    "max_supported_protocol is None when it should be Some".into(),
                )
            })?;
            let protocol_name = max_protocol.name();
            let has_tls13 = matches!(max_protocol, Protocol::TLS13);
            if supported_protocols == [Protocol::TLS13] {
                return Ok(tls13_only_result());
            }
            #[rustfmt::skip]
            tracing::debug!(event_name = "tls_fallback_scsv.inconclusive", protocol = protocol_name, reason = "insufficient_protocol_count", outcome = "inconclusive", "SCSV protection cannot be determined");
            return Ok(FallbackScsvTestResult {
                supported: false,
                accepts_downgrade: false,
                vulnerable: false,
                inconclusive: true,
                not_applicable: false,
                details: format!(
                    "Downgrade attack prevention: Unknown (Server only supports {} - requires at least two protocols excluding SSL 2)",
                    protocol_name
                ),
                has_tls13_or_higher: has_tls13,
            });
        }

        let supported = self
            .test_rejects_inappropriate_fallback(supported_protocols)
            .await?;
        let has_tls13 = supported_protocols
            .iter()
            .any(|protocol| matches!(protocol, Protocol::TLS13));

        let details = if supported.supported {
            format!(
                "TLS_FALLBACK_SCSV supported - Protected against downgrade attacks (Protocols: {})",
                self.format_protocol_list(supported_protocols)
            )
        } else if supported.not_applicable {
            format!(
                "TLS_FALLBACK_SCSV not applicable for negotiated protocol set (Protocols: {})",
                self.format_protocol_list(supported_protocols)
            )
        } else if supported.inconclusive {
            format!(
                "Downgrade attack prevention: Inconclusive (fallback test did not complete cleanly) (Protocols: {})",
                self.format_protocol_list(supported_protocols)
            )
        } else {
            format!(
                "TLS_FALLBACK_SCSV NOT supported - Vulnerable to downgrade attacks (Protocols: {})",
                self.format_protocol_list(supported_protocols)
            )
        };

        Ok(FallbackScsvTestResult {
            supported: supported.supported,
            accepts_downgrade: supported.accepts_downgrade,
            vulnerable: supported.vulnerable,
            inconclusive: supported.inconclusive,
            not_applicable: supported.not_applicable,
            details,
            has_tls13_or_higher: has_tls13,
        })
    }

    pub(super) fn format_protocol_list(&self, protocols: &[Protocol]) -> String {
        protocols
            .iter()
            .map(|protocol| protocol.name())
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn select_fallback_protocol(
        &self,
        supported_protocols: &[Protocol],
        max_protocol: Protocol,
    ) -> Option<Protocol> {
        supported_protocols
            .iter()
            .copied()
            .filter(|protocol| *protocol < max_protocol)
            .max()
    }

    pub(super) async fn test_rejects_inappropriate_fallback(
        &self,
        supported_protocols: &[Protocol],
    ) -> Result<ScsvSupport> {
        let max_protocol = self.max_supported_protocol.ok_or_else(|| {
            crate::error::TlsError::Other(
                "max_supported_protocol must be set before calling this method".into(),
            )
        })?;

        let fallback_protocol = match max_protocol {
            Protocol::SSLv3 => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "tls_fallback_scsv.not_applicable", protocol = max_protocol.name(), reason = "no_lower_protocol", outcome = "inconclusive", "Cannot test SCSV without a lower fallback protocol");
                return Ok(ScsvSupport::inconclusive());
            }
            Protocol::SSLv2 => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "tls_fallback_scsv.not_applicable", protocol = max_protocol.name(), reason = "protocol_not_applicable", outcome = "not_applicable", "SCSV is not applicable to the negotiated protocol");
                return Ok(ScsvSupport::not_applicable());
            }
            Protocol::QUIC => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "tls_fallback_scsv.not_applicable", protocol = max_protocol.name(), reason = "protocol_not_applicable", outcome = "not_applicable", "SCSV is not applicable to the negotiated protocol");
                return Ok(ScsvSupport::not_applicable());
            }
            _ => {
                let fallback = self.select_fallback_protocol(supported_protocols, max_protocol);
                let Some(fallback) = fallback else {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "tls_fallback_scsv.inconclusive", protocol = max_protocol.name(), reason = "no_lower_protocol", outcome = "inconclusive", "No lower supported protocol is available for the SCSV test");
                    return Ok(ScsvSupport::inconclusive());
                };
                fallback
            }
        };

        let test_version = fallback_protocol.as_hex();
        #[rustfmt::skip]
        tracing::debug!(event_name = "tls_fallback_scsv.probe.started", max_protocol = max_protocol.name(), fallback_protocol = fallback_protocol.name(), "Testing TLS_FALLBACK_SCSV");

        self.test_scsv_first_address(test_version).await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::network::Target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn target() -> Target {
        Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap()
    }

    async fn mock_tls_server(
        responses: Vec<&'static [u8]>,
    ) -> (Target, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).await.unwrap();
                let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                stream.read_exact(&mut client_hello).await.unwrap();
                stream.write_all(response).await.unwrap();
            }
        });
        (
            Target::with_ips(
                "example.com".to_string(),
                address.port(),
                vec![address.ip()],
            )
            .unwrap(),
            server,
        )
    }

    #[test]
    fn formats_protocol_list_and_selects_highest_lower_protocol() {
        let target = target();
        let tester = FallbackScsvTester::new(&target);
        let protocols = [Protocol::TLS10, Protocol::TLS11, Protocol::TLS12];

        assert_eq!(
            tester.format_protocol_list(&protocols),
            "TLS 1.0, TLS 1.1, TLS 1.2"
        );
        assert_eq!(
            tester.select_fallback_protocol(&protocols, Protocol::TLS13),
            Some(Protocol::TLS12)
        );
        assert_eq!(
            tester.select_fallback_protocol(&protocols, Protocol::TLS10),
            None
        );
    }

    #[test]
    fn client_hello_omits_sni_extension_for_ip_literal_targets() {
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            443,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let tester = FallbackScsvTester::new(&target);

        let hello = tester
            .build_client_hello_with_scsv(Protocol::TLS12.as_hex(), true)
            .unwrap();

        assert!(
            !crate::vulnerabilities::test_support::offered_extension_types(&hello)
                .contains(&0x0000)
        );
    }

    #[tokio::test]
    async fn insufficient_protocol_results_are_inconclusive_and_require_detected_maximum() {
        let target = target();
        let mut tester = FallbackScsvTester::new(&target);
        assert!(tester.build_scsv_result(&[]).await.is_err());
        assert!(
            tester
                .test_rejects_inappropriate_fallback(&[])
                .await
                .is_err()
        );

        tester.max_supported_protocol = Some(Protocol::TLS12);
        let result = tester.build_scsv_result(&[Protocol::TLS12]).await.unwrap();
        assert!(result.inconclusive);
        assert!(!result.has_tls13_or_higher);
        assert!(result.details.contains("only supports TLS 1.2"));
    }

    /// Regression: a TLS 1.3-only server (`openssl s_server -tls1_3`) was
    /// reported as an inconclusive downgrade check; with no lower protocol
    /// there is no fallback, as testssl.sh reports.
    #[tokio::test]
    async fn tls13_only_server_is_not_vulnerable() {
        let target = target();
        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::TLS13);
        let result = tester.build_scsv_result(&[Protocol::TLS13]).await.unwrap();
        assert!(!result.inconclusive);
        assert!(!result.vulnerable);
        assert!(result.not_applicable);
        assert!(result.has_tls13_or_higher);
        assert!(result.details.contains("no fallback possible"));
    }

    #[tokio::test]
    async fn single_ip_probe_requires_a_resolved_socket_address() {
        let target = Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::TLS12);

        assert!(matches!(
            tester
                .build_scsv_result(&[Protocol::TLS11, Protocol::TLS12])
                .await,
            Err(crate::error::TlsError::NoSocketAddresses)
        ));
    }

    #[tokio::test]
    async fn unsupported_maximum_protocols_are_not_applicable() {
        let target = target();
        for protocol in [Protocol::SSLv2, Protocol::QUIC] {
            let mut tester = FallbackScsvTester::new(&target);
            tester.max_supported_protocol = Some(protocol);

            let result = tester
                .test_rejects_inappropriate_fallback(&[protocol])
                .await
                .unwrap();

            assert!(result.not_applicable);
            assert!(!result.inconclusive);
        }

        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::QUIC);
        let result = tester
            .build_scsv_result(&[Protocol::TLS13, Protocol::QUIC])
            .await
            .unwrap();
        assert!(result.not_applicable);
        assert!(result.has_tls13_or_higher);
        assert!(result.details.contains("not applicable"));
    }

    #[tokio::test]
    async fn absent_lower_protocol_and_ssl3_fallback_are_inconclusive() {
        let target = target();
        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::SSLv3);
        let result = tester
            .test_rejects_inappropriate_fallback(&[Protocol::SSLv3])
            .await
            .unwrap();
        assert!(result.inconclusive);

        tester.max_supported_protocol = Some(Protocol::TLS12);
        let result = tester
            .test_rejects_inappropriate_fallback(&[Protocol::TLS12])
            .await
            .unwrap();
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn counts_supported_protocols_while_skipping_ssl2_and_quic() {
        let alert = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        let (target, server) = mock_tls_server(vec![alert, alert, alert, alert, alert]).await;
        let tester = FallbackScsvTester::new(&target);
        let (protocols, _) = tester
            .count_supported_protocols(&ProtocolTester::new(target.clone()))
            .await
            .unwrap();

        server.await.unwrap();
        assert!(protocols.is_empty());
    }

    #[tokio::test]
    async fn counts_a_protocol_confirmed_by_server_hello() {
        const TLS10_SERVER_HELLO: &[u8] = &[
            0x16, 0x03, 0x01, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xc0, 0x13, 0x00,
        ];
        let alert = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        let (target, server) =
            mock_tls_server(vec![alert, TLS10_SERVER_HELLO, alert, alert, alert]).await;
        let tester = FallbackScsvTester::new(&target);

        let (protocols, _) = tester
            .count_supported_protocols(&ProtocolTester::new(target.clone()))
            .await
            .unwrap();

        server.await.unwrap();
        assert_eq!(protocols, [Protocol::TLS10]);
    }

    #[tokio::test]
    async fn undetermined_fallback_protocols_are_not_reported_as_unsupported() {
        const TLS12_SERVER_HELLO: &[u8] = &[
            0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x03, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xc0, 0x13, 0x00,
        ];
        // SSLv3 refused, TLS 1.0 and 1.1 probes answered with a malformed alert
        // (inconclusive, as a rate-limited or flaky backend would), TLS 1.2
        // accepted by the raw probe, TLS 1.3 refused.
        let alert = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        let malformed = &[0x15, 0x03, 0x03, 0x00, 0x03, 0x02, 0x46, 0x00];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                if stream.read_exact(&mut header).await.is_err() {
                    continue;
                }
                let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                if stream.read_exact(&mut client_hello).await.is_err() {
                    continue;
                }
                // The raw TLS 1.2 fallback probe advertises the legacy 0x0303
                // hello without supported_versions; OpenSSL/rustls hellos are
                // refused so only the raw probe confirms TLS 1.2. OpenSSL's
                // TLS 1.2-only hello has no supported_versions either, but it
                // offers encrypt_then_mac (empty extension 0x0016), which the
                // raw one does not.
                let openssl_tls12 = client_hello
                    .windows(4)
                    .any(|w| w == [0x00, 0x16, 0x00, 0x00]);
                let raw_tls12 = client_hello.get(4..6) == Some(&[0x03, 0x03])
                    && !openssl_tls12
                    && !client_hello.windows(2).any(|w| w == [0x00, 0x2b]);
                let response: &[u8] = match client_hello.get(4..6) {
                    Some([0x03, 0x01]) | Some([0x03, 0x02]) => malformed,
                    _ if raw_tls12 => TLS12_SERVER_HELLO,
                    _ => alert,
                };
                let _ = stream.write_all(response).await;
            }
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();
        let mut tester = FallbackScsvTester::new(&target);

        let result = tester.test().await.unwrap();

        server.abort();
        let _ = server.await;
        assert!(result.inconclusive);
        assert!(!result.vulnerable);
        assert!(
            result
                .details
                .contains("TLS 1.0, TLS 1.1 could not be determined"),
            "{}",
            result.details
        );
        assert!(!result.details.contains("only supports"));
    }

    #[test]
    fn undetermined_protocols_result_names_confirmed_protocols() {
        let target = target();
        let tester = FallbackScsvTester::new(&target);

        let none = tester.undetermined_protocols_result(&[], &[Protocol::TLS10]);
        assert!(none.details.ends_with("confirmed: none)"));
        assert!(!none.has_tls13_or_higher);

        let tls13 = tester.undetermined_protocols_result(&[Protocol::TLS13], &[Protocol::TLS12]);
        assert!(tls13.details.ends_with("confirmed: TLS 1.3)"));
        assert!(tls13.has_tls13_or_higher);
    }

    #[tokio::test]
    async fn test_detects_maximum_protocol_and_returns_inconclusive_for_single_protocol() {
        const TLS10_SERVER_HELLO: &[u8] = &[
            0x16, 0x03, 0x01, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xc0, 0x13, 0x00,
        ];
        let alert = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).await.unwrap();
                let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                stream.read_exact(&mut client_hello).await.unwrap();
                let response = if client_hello.get(4..6) == Some(&[0x03, 0x01]) {
                    TLS10_SERVER_HELLO
                } else {
                    alert
                };
                stream.write_all(response).await.unwrap();
            }
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();
        let mut tester = FallbackScsvTester::new(&target);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);

        let result = tester.test().await.unwrap();

        server.abort();
        let _ = server.await;
        assert_eq!(tester.max_supported_protocol, Some(Protocol::TLS10));
        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn builds_protected_result_from_first_address_probe() {
        let baseline = &[0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
        let alert = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56];
        let (target, server) = mock_tls_server(vec![baseline, alert]).await;
        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::TLS12);

        let result = tester
            .build_scsv_result(&[Protocol::TLS11, Protocol::TLS12])
            .await
            .unwrap();

        server.await.unwrap();
        assert!(result.supported);
        assert!(!result.inconclusive);
        assert!(
            result
                .details
                .contains("Protected against downgrade attacks")
        );
    }

    #[tokio::test]
    async fn builds_inconclusive_and_vulnerable_results_from_single_ip_probes() {
        let alert = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        let (target, server) = mock_tls_server(vec![alert]).await;
        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::TLS12);
        let result = tester
            .build_scsv_result(&[Protocol::TLS11, Protocol::TLS12])
            .await
            .unwrap();
        server.await.unwrap();
        assert!(result.inconclusive);
        assert!(result.details.contains("Inconclusive"));

        let baseline = &[0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
        let handshake = &[0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
        let (target, server) = mock_tls_server(vec![baseline, handshake]).await;
        let mut tester = FallbackScsvTester::new(&target);
        tester.max_supported_protocol = Some(Protocol::TLS12);
        let result = tester
            .build_scsv_result(&[Protocol::TLS11, Protocol::TLS12])
            .await
            .unwrap();
        server.await.unwrap();
        assert!(result.vulnerable);
        assert!(result.accepts_downgrade);
        assert!(result.details.contains("Vulnerable to downgrade attacks"));
    }
}
